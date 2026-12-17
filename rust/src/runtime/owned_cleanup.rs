//! Cleanup jobs retain the service lease and the global operation lock throughout deletion.
use super::{invalid, stream, Publisher};
use crate::speedscan::{
    command_lifecycle::{wait_checked, OwnedChild},
    remote_control, remote_link, runtime_conf, web_settings,
};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

struct Lease {
    file: File,
    path: PathBuf,
}
impl Lease {
    fn open() -> io::Result<Self> {
        let path = PathBuf::from(env::var_os("SPEEDBACKUP_CLEANUP_LEASE").ok_or_else(invalid)?);
        let file = File::open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || env::var("SPEEDBACKUP_CLEANUP_LEASE_ID").unwrap_or_default()
                != format!("{}:{}", meta.dev(), meta.ino())
        {
            return Err(invalid());
        }
        Ok(Self { file, path })
    }
    fn alive(&self) -> bool {
        self.file.metadata().is_ok_and(|m| {
            fs::metadata(&self.path).is_ok_and(|p| m.dev() == p.dev() && m.ino() == p.ino())
        })
    }
}
fn lan(record: &str) -> Option<(&str, &str, &str)> {
    let (job, net) = record.split_once('\t')?;
    let (host, mac) = net.split_once('\t')?;
    (remote_link::private(host) && remote_link::mac(mac)).then_some((job, host, mac))
}
fn valid(ticket: &str) -> bool {
    !ticket.is_empty()
        && ticket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
fn run_child(c: &mut Command, data: &[u8], seconds: u64) -> io::Result<i32> {
    stream::tie_owner(c);
    c.stdin(Stdio::piped());
    let mut child = OwnedChild::spawn(c)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data)?;
    }
    Ok(
        wait_checked(&mut child, Duration::from_secs(seconds), || Ok(()))?
            .code()
            .unwrap_or(1),
    )
}
fn schedule(root: &Path, tmp: &str, proto: &str, user: &str) -> io::Result<i32> {
    if !matches!(proto, "smb" | "dav") || user.parse::<u32>().is_err() {
        return Err(invalid());
    }
    let dir = root.join("upload-cleanup").join(proto);
    if !dir.is_dir() {
        return Ok(0);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let ticket = format!("{proto}-{}", entry.file_name().to_string_lossy());
        let sent = Path::new(tmp).join(format!(".cleanup-queued-{ticket}"));
        if !valid(&ticket) || sent.exists() {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        if !text
            .lines()
            .next()
            .and_then(lan)
            .is_some_and(|v| v.0 == tmp)
        {
            continue;
        }
        let mut c = Command::new("/system/bin/am");
        c.args([
            "broadcast",
            "--user",
            user,
            "-a",
            "io.github.yawasau.speedbackup.webview.RETRY_OWNED_PARTS",
            "-n",
            "io.github.yawasau.speedbackup.webview/.PartCleanupRequestReceiver",
            "--es",
            "ticket",
            &ticket,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        if matches!(run_child(&mut c, &[], 15), Ok(0)) {
            let _ = File::create_new(sent);
        }
    }
    Ok(0)
}
fn auth_file(root: &Path, user: &str, password: &str) -> io::Result<Option<File>> {
    if user.is_empty() {
        return Ok(None);
    }
    if user.contains(['\n', '\r']) || password.contains(['\r', '\n']) {
        return Err(invalid());
    }
    let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let path = root.join(format!(".cleanup-auth-{}", uuid.trim()));
    let mut f = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    fs::remove_file(path)?;
    write!(f, "username = {user}\npassword = {password}\n")?;
    Ok(Some(f))
}
fn cleanup(files: &Path, root: &Path, iface: &str, ticket: &str) -> io::Result<i32> {
    extern "C" {
        fn geteuid() -> u32;
        fn flock(fd: i32, op: i32) -> i32;
    }
    if unsafe { geteuid() } != 0 || !valid(ticket) {
        return Err(invalid());
    }
    let (proto, name) = ticket.split_once('-').ok_or_else(invalid)?;
    if !matches!(proto, "dav" | "smb") || name.is_empty() || matches!(name, "." | "..") {
        return Err(invalid());
    }
    let dir = root.join("upload-cleanup").join(proto);
    let path = dir.join(name);
    if !path.try_exists()? {
        return Ok(0);
    }
    if !remote_link::lan(iface) {
        return Ok(69);
    }
    let Ok(lease) = Lease::open() else {
        return Ok(75);
    };
    let lock = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open("/data/misc/speedbackup-operation.lock")?;
    if unsafe { flock(lock.as_raw_fd(), 2 | 4) } != 0 || !lease.alive() {
        return Ok(75);
    }
    if !path.try_exists()? {
        return Ok(0);
    }
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(invalid());
    }
    let text = fs::read_to_string(&path)?;
    let mut fields = text.lines();
    let Some((_, host, peer)) = fields.next().and_then(lan) else {
        return Ok(69);
    };
    let settings = runtime_conf::read(&files.join("backup_settings.json"))?;
    let config: BTreeMap<_, _> = web_settings::parse_runtime(&settings)?
        .into_iter()
        .map(|v| (v.key, v.value))
        .collect();
    let value = |k: &str| config.get(k).map(String::as_str).unwrap_or_default();
    let kind = value("remote_type");
    if value("backup_location") != "remote"
        || !matches!((proto, kind), ("smb", "smb") | ("dav", "webdav"))
    {
        return Ok(69);
    }
    let url = value(&format!("{kind}_url"));
    let user = value(&format!("{kind}_remote_user"));
    let pass = value(&format!("{kind}_remote_pass"));
    if [user, pass, url].iter().any(|v| v.contains('\0')) {
        return Ok(69);
    }
    if !remote_control::endpoint(kind, url).is_ok_and(|v| v.0 == host) {
        return Ok(69);
    }
    let network = || {
        lease.alive()
            && remote_link::observe(host, true)
                .is_some_and(|(device, _, mac)| device == iface && mac == peer)
            && lease.alive()
    };
    if proto == "dav" {
        if !network() {
            return Ok(75);
        }
        let mut c = Command::new("/system/bin/app_process");
        c.args([
            "/system/bin",
            "com.xayah.dex.WebDavUtil",
            "cleanupOwnedTicket",
            name,
        ])
        .env("SB_DAV_CLEANUP_DIR", dir)
        .env("CLASSPATH", root.join("tools/classes.dex"));
        return run_child(&mut c, format!("{user}\0{pass}\0{url}\0").as_bytes(), 90);
    }
    let (Some(remote), Some(final_name)) = (fields.next(), fields.next()) else {
        return Err(invalid());
    };
    let Some(part) = name.splitn(3, '.').nth(2) else {
        return Ok(69);
    };
    let file = auth_file(root, user, pass)?;
    let auth = file.as_ref().map_or_else(
        || "-N".into(),
        |f| format!("-A /proc/{}/fd/{}", std::process::id(), f.as_raw_fd()),
    );
    let args = [
        root.display().to_string(),
        files.display().to_string(),
        root.join("tools/smbclient").display().to_string(),
        url.into(),
        user.into(),
        auth,
        root.join("tools/smbclient_runtime/smb.conf")
            .display()
            .to_string(),
        String::new(),
        String::new(),
        String::new(),
    ];
    let mut client = Publisher::new(&args)?;
    if !client
        .marker(remote, final_name, part)
        .is_ok_and(|p| p == path)
    {
        return Ok(69);
    }
    client.pinned = Some(host);
    if !network() || !client.delete(remote, part)? {
        return Ok(75);
    }
    if lease.alive() && fs::read_to_string(&path)? == text {
        let parent = File::open(dir)?;
        fs::remove_file(path)?;
        parent.sync_all()?;
        return Ok(0);
    }
    Ok(75)
}
fn checked_cleanup(
    files: &Path,
    root: &Path,
    iface: &str,
    ticket: &str,
    nonce: &str,
    hashes: [&str; 3],
) -> io::Result<i32> {
    unsafe extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    let tools = root.join("tools");
    for p in [root, tools.as_path()] {
        let m = p.symlink_metadata()?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(invalid());
        }
    }
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(root.join("deploy.lock"))?;
    let m = lock.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || unsafe { flock(lock.as_raw_fd(), 6) } != 0
    {
        return Ok(75);
    }
    let actual = root.join("deploy.lock").symlink_metadata()?;
    if (m.dev(), m.ino()) != (actual.dev(), actual.ino()) {
        return Ok(75);
    }
    for (name, sha) in ["speednative", "classes.dex", "smbclient"]
        .into_iter()
        .zip(hashes)
    {
        let path = tools.join(name);
        let meta = path.symlink_metadata()?;
        if !meta.is_file()
            || meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || crate::speedscan::sha256_file_hex(&path)? != sha
        {
            return Ok(75);
        }
        if name == "speednative" {
            let exe = fs::metadata("/proc/self/exe")?;
            if (exe.dev(), exe.ino()) != (meta.dev(), meta.ino()) {
                return Ok(75);
            }
        }
    }
    let lease = Lease::open()?;
    if nonce.len() != 36
        || lease.file.metadata()?.len() != 36
        || fs::read_to_string(&lease.path)? != nonce
        || !lease.alive()
    {
        return Ok(75);
    }
    std::env::set_current_dir(root)?;
    cleanup(files, root, iface, ticket)
}
pub(super) fn run(args: &[String]) -> i32 {
    let user = env::var("SPEEDBACKUP_HOST_USER").unwrap_or_default();
    if user.parse::<u32>().is_err() {
        return 1;
    }
    let files = PathBuf::from(format!(
        "/data/user/{user}/io.github.yawasau.speedbackup.webview/files"
    ));
    let root = files.join(".speedbackup");
    match args {
        [op, iface, ticket, nonce, native, dex, smb] if op == "cleanup" => {
            checked_cleanup(&files, &root, iface, ticket, nonce, [native, dex, smb])
        }
        [op, tmp, proto] if op == "schedule" => schedule(&root, tmp, proto, &user),
        _ => return 2,
    }
    .unwrap_or(1)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_descriptor_reuse_invalidates_job() -> io::Result<()> {
        let path = env::temp_dir().join(format!("sb-lease-{}", std::process::id()));
        let source = File::create_new(&path)?;
        fs::remove_file(&path)?;
        let proc = PathBuf::from(format!("/proc/self/fd/{}", source.as_raw_fd()));
        let pin = Lease {
            file: File::open(&proc)?,
            path: proc,
        };
        assert!(pin.alive());
        drop(source);
        let replacement = File::create_new(&path)?;
        fs::remove_file(&path)?;
        assert!(!pin.alive());
        drop(replacement);
        Ok(())
    }
    #[test]
    fn auth_has_no_directory_entry() -> io::Result<()> {
        let tmp = env::temp_dir();
        let file = auth_file(&tmp, "sample", "")?.ok_or_else(invalid)?;
        assert_eq!(file.metadata()?.nlink(), 0);
        assert_eq!(file.metadata()?.mode() & 0o777, 0o600);
        assert!(auth_file(&tmp, "sample", "pass\nusername=x").is_err());
        Ok(())
    }
    #[test]
    fn reject_off_lan_and_untrusted_identifiers() {
        assert!(lan("/job\t10.0.0.5\t02:ab:cd:34:56:78").is_some());
        for v in [
            "/job\t8.8.8.8\t02:ab:cd:34:56:78",
            "/job\t10.0.0.1\t00:00:00:00:00:00",
            "/job",
        ] {
            assert!(lan(v).is_none())
        }
        assert!(!valid("dav-../x") && !valid("smb-a\nb"))
    }
}

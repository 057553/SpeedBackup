//! SMB connection material. Keep passwords out of argv and out of session records.
use super::{publish_file::publish_bytes_guarded, remote_control::endpoint};
use std::{env, fs, io, os::unix::fs::MetadataExt, path::Path};
struct Target<'a> {
    host: String,
    port: u16,
    share: String,
    remote: &'a str,
}
fn safe(path: &str) -> bool {
    !path
        .chars()
        .any(|c| c.is_control() || ";!\"\x60|<>?*:\\".contains(c))
        && !path.split('/').any(|v| matches!(v, "." | ".."))
}
fn parse(url: &str) -> io::Result<Target<'_>> {
    let (host, port) = endpoint("smb", url)?;
    let path = url[6..].split_once('/').map_or("", |v| v.1);
    let name = path.split('/').next().unwrap_or_default();
    if name.is_empty() {
        return Err(io::Error::other("share_required"));
    }
    if !safe(path) || name.contains('#') {
        return Err(io::Error::other("invalid_address"));
    }
    let share = if host.contains(':') {
        format!("//[{host}]/{name}")
    } else {
        format!("//{host}/{name}")
    };
    Ok(Target {
        host,
        port,
        share,
        remote: path[name.len()..].trim_end_matches('/'),
    })
}
fn save(path: &Path, contents: &str) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("missing directory"))?;
    fs::create_dir_all(dir)?;
    let owner = fs::metadata("/proc/self")?.uid();
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    // Android/Linux O_NOFOLLOW | O_NONBLOCK. Inspect and read the same descriptor.
    if let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
        .open(path)
    {
        let m = file.metadata()?;
        if m.is_file()
            && m.nlink() == 1
            && m.uid() == owner
            && m.mode() & 0o777 == 0o600
            && m.len() == contents.len() as u64
        {
            let mut b = Vec::new();
            file.take(m.len() + 1).read_to_end(&mut b)?;
            if b == contents.as_bytes() {
                return Ok(());
            }
        }
    }
    publish_bytes_guarded(
        contents.as_bytes(),
        path,
        Some(0o600),
        false,
        &mut || Ok(()),
    )
    .map(drop)
}
pub(super) fn config(files: &str) -> io::Result<String> {
    let mut addresses = vec![String::from("127.0.0.1/8")];
    for interface in if_addrs::get_if_addrs()? {
        if let if_addrs::IfAddr::V4(a) = interface.addr {
            if !a.ip.is_loopback() && !a.ip.is_unspecified() && !a.ip.is_link_local() {
                addresses.push(format!("{}/{}", a.ip, u32::from(a.netmask).count_ones()));
            }
        }
    }
    let path = Path::new(files).join(".speedbackup/tools/smbclient_runtime/smb.conf");
    let content=format!("[global]\nclient min protocol = SMB2_02\nclient max protocol = SMB3\ninterfaces = {}\nbind interfaces only = no\ndisable netbios = yes\nname resolve order = host\n",addresses.join(" "));
    save(&path, &content)?;
    Ok(path.display().to_string())
}
pub(super) fn auth(path: &str, user: &str, password: &str) -> io::Result<String> {
    if user.contains(['\r', '\n']) || password.contains(['\r', '\n']) {
        return Err(io::Error::other("invalid credentials"));
    }
    let name = user.trim();
    if name.is_empty() {
        return Ok("-N".into());
    }
    save(
        Path::new(path),
        &format!("username = {name}\npassword = {password}\n"),
    )?;
    Ok(format!("-A {path}"))
}
fn credentials(path: &str) -> io::Result<String> {
    let var = |k| env::var(k).map_err(|_| io::Error::other("missing credentials"));
    auth(path, &var("SB_SMB_USER")?, &var("SB_SMB_PASS")?)
}
fn execute(args: &[String]) -> io::Result<String> {
    match args {
        [op, files] if op == "config" => config(files),
        [op, path] if op == "auth" => credentials(path),
        [op, url, ..]
            if (op == "target" && args.len() == 2) || (op == "session" && args.len() == 6) =>
        {
            let t = parse(url)?;
            let mut row = format!("{}\t{}\t{}\t:{}", t.host, t.port, t.share, t.remote);
            if let [_, _, files, path, timeout, suffix] = args {
                if !safe(suffix) {
                    return Err(io::Error::other("unsafe backup name"));
                }
                let base = [t.remote.trim_matches('/'), suffix.trim_matches('/')]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("/");
                let dir = if base.is_empty() {
                    "\\".into()
                } else {
                    base.replace('/', "\\")
                };
                let conf = config(files)?;
                let opts = format!(
                    "-t {} -s {conf} -p {} -m SMB3",
                    timeout.parse::<u32>().unwrap_or(300),
                    t.port
                );
                let auth = credentials(path)?;
                if [&opts, &auth]
                    .iter()
                    .any(|v| v.contains(['\r', '\n', '\t']))
                {
                    return Err(io::Error::other("invalid session path"));
                }
                row.push_str(&format!("\t:{base}\t{dir}\t{auth}\t{opts}"));
            }
            Ok(row)
        }
        _ => Err(io::Error::other("invalid request")),
    }
}
#[path = "../runtime/owned_cleanup.rs"]
mod owned_cleanup;
pub(crate) fn schedule_pending(
    files: &std::path::Path,
    tmp: &str,
    protocol: &str,
) -> std::io::Result<()> {
    let user = std::env::var("SPEEDBACKUP_HOST_USER").map_err(std::io::Error::other)?;
    if files
        != std::path::Path::new(&format!(
            "/data/user/{user}/io.github.yawasau.speedbackup.webview/files"
        ))
    {
        return Err(std::io::Error::other("cleanup owner"));
    }
    let proto = match protocol {
        "webdav" => "dav",
        "smb" => "smb",
        _ => return Ok(()),
    };
    if owned_cleanup::run(&["schedule".into(), tmp.into(), proto.into()]) != 0 {
        return Err(std::io::Error::other("cleanup schedule"));
    }
    Ok(())
}
#[path = "smb_stream.rs"]
mod stream;
pub(super) use stream::{inventory_into, manage, preflight_into, transfer, SmbAction, SmbContext};
pub(super) fn remote_path(url: &str) -> io::Result<&str> {
    Ok(parse(url)?.remote)
}
pub(super) fn destination(url: &str, suffix: &str) -> io::Result<(String, String)> {
    let target = parse(url)?;
    if !safe(suffix) || suffix.is_empty() || suffix.contains('/') {
        return Err(invalid());
    }
    let dir = [target.remote.trim_matches('/'), suffix]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    Ok((target.share, dir))
}
pub fn run(args: &[String]) -> i32 {
    match args {
        [op, rest @ ..] if op == "inventory" => {
            return stream::inventory(rest).map_or_else(
                |e| {
                    eprintln!("SMB_INVENTORY_FAILED {e}");
                    1
                },
                |_| 0,
            )
        }
        [op] if op == "classify" || op == "filter" => return stream::classify_log(op).unwrap_or(1),
        [op, ..] if op == "target-check" || op == "write-check" => {
            return stream::preflight(args).unwrap_or(1)
        }
        _ => (),
    }
    if args.first().is_some_and(|v| v == "client") {
        return stream::client(&args[1..]).unwrap_or(125);
    }
    if matches!(
        args.first().map(String::as_str),
        Some("cleanup" | "schedule")
    ) {
        return owned_cleanup::run(args);
    }
    if matches!(
        args.first().map(String::as_str),
        Some("download" | "upload")
    ) {
        return stream::run(args);
    }
    if matches!(
        args.first().map(String::as_str),
        Some("publish" | "retry" | "ls")
    ) {
        return finish(args).unwrap_or_else(|e| {
            eprintln!("SMB_TRANSACTION_FAILED {e}");
            1
        });
    }
    match execute(args) {
        Ok(row) => {
            println!("{row}");
            0
        }
        Err(e) if e.to_string() == "share_required" => 2,
        Err(_) => 1,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn smb_targets() -> io::Result<()> {
        let t = parse("smb://[::1]:1445/備份/My Dir/")?;
        assert_eq!(
            (t.port, t.share.as_str(), t.remote),
            (1445, "//[::1]/備份", "/My Dir")
        );
        assert_eq!(parse("smb://nas/share/")?.remote, "");
        for s in ["", "../x", "share/..", "a;quit", "a\\b", "d/*", "d/\n"] {
            assert!(parse(&format!("smb://nas/{s}")).is_err())
        }
        Ok(())
    }
    #[test]
    fn auth_is_private() -> io::Result<()> {
        let p = env::temp_dir().join(format!("sb-auth-test-{}", std::process::id()));
        let path = p.to_string_lossy();
        assert_eq!(auth(&path, "  ", "")?, "-N");
        assert!(auth(&path, "user", "p\nusername=guest").is_err());
        auth(&path, " user ", "")?;
        assert_eq!(fs::metadata(&p)?.mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(&p)?, "username = user\npassword = \n");
        fs::remove_file(&p)
    }
}
use super::command_lifecycle::{wait_checked, OwnedChild};
use crate::smb_publisher::{failed, invoke, listed_bytes, valid_owned_part};
use std::{
    io::Read,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

fn invalid() -> io::Error {
    io::Error::other("invalid SMB transaction")
}
struct Ticket<'a> {
    dir: &'a str,
    part: &'a str,
    name: &'a str,
    relative: &'a str,
    ready: bool,
}
fn valid_path(dir: &str, name: &str, part: &str) -> bool {
    let valid = |s: &str| {
        !s.contains([
            '\0', '\n', '\r', ';', '!', '"', '\x60', '|', '<', '>', '*', '?', ':',
        ]) && !s.split(['\\', '/']).any(|v| matches!(v, "." | ".."))
    };
    valid_owned_part(part)
        && !dir.is_empty()
        && !dir.replace('/', "\\").contains("\\\\")
        && !name.is_empty()
        && !name.eq_ignore_ascii_case(part)
        && valid(dir)
        && valid(name)
        && !name.contains(['\\', '/'])
}
fn ticket(text: &str) -> io::Result<Ticket<'_>> {
    let mut f = text.split_terminator('\n');
    let mut field = || f.next().ok_or_else(invalid);
    let (dir, part, name, relative) = (field()?, field()?, field()?, field()?);
    if !valid_path(dir, name, part) || relative.is_empty() || relative.contains(['\r', '\0']) {
        return Err(invalid());
    }
    Ok(Ticket {
        dir,
        part,
        name,
        relative,
        ready: f.next() == Some("ready") && f.next().is_none() && text.ends_with('\n'),
    })
}
fn digest(fields: &[&str]) -> io::Result<String> {
    let mut bytes = Vec::new();
    for value in fields {
        bytes.extend_from_slice(value.as_bytes());
        bytes.push(0)
    }
    super::sha256_reader_hex(bytes.as_slice())
}
struct Publisher<'a> {
    tmp: &'a Path,
    root: PathBuf,
    scope: String,
    common: Vec<String>,
    watch: &'a str,
    bound: bool,
    pinned: Option<&'a str>,
}
impl<'a> Publisher<'a> {
    fn new(args: &'a [String]) -> io::Result<Self> {
        let [tmp, files, bin, url, user, auth, conf, owner, watch, binding] = args else {
            return Err(invalid());
        };
        let t = parse(url)?;
        let port = t.port.to_string();
        let scope = digest(&[&t.share, &port, user, t.remote])?;
        let tmp = Path::new(tmp);
        let auth = match auth.as_str() {
            "-N" => "-",
            v => v.strip_prefix("-A ").ok_or_else(invalid)?,
        };
        let common = vec![
            tmp.join(".smb-publisher").display().to_string(),
            bin.clone(),
            t.share,
            auth.to_owned(),
            conf.clone(),
            port,
            owner.clone(),
        ];
        Ok(Self {
            tmp,
            root: Path::new(files).join(".speedbackup/upload-cleanup/smb"),
            scope,
            common,
            watch,
            bound: !binding.is_empty(),
            pinned: None,
        })
    }
    fn changed(&self) -> bool {
        !self.watch.is_empty() && fs::metadata(self.watch).is_ok_and(|m| m.len() > 0)
    }
    fn once(&self, dir: &str, cmd: &str) -> io::Result<(bool, Vec<u8>)> {
        let a = &self.common;
        let mut c = Command::new(&a[1]);
        speedbackup_native_rs::check_deployed_tool(std::path::Path::new(c.get_program()))?;
        c.arg(&a[2]);
        if let Some(ip) = self.pinned {
            c.args(["-I", ip]);
        }
        if a[3] == "-" {
            c.arg("-N");
        } else {
            c.arg("-A").arg(&a[3]);
        }
        c.args([
            "-t",
            if self.pinned.is_some() { "8" } else { "30" },
            "-s",
            &a[4],
            "-p",
            &a[5],
            "-m",
            "SMB3",
            "-D",
            dir,
            "-c",
            cmd,
        ])
        .env_remove("SB_SMB_PASS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        stream::tie_owner(&mut c);
        let mut child = OwnedChild::spawn(&mut c)?;
        let capture = |stream: Box<dyn Read + Send>| {
            std::thread::Builder::new().spawn(move || -> io::Result<Vec<u8>> {
                let mut b = Vec::new();
                stream.take(1048577).read_to_end(&mut b)?;
                if b.len() > 1048576 {
                    return Err(invalid());
                }
                Ok(b)
            })
        };
        let stdout = capture(Box::new(child.stdout.take().ok_or_else(invalid)?))?;
        let stderr = capture(Box::new(child.stderr.take().ok_or_else(invalid)?))?;
        let result = wait_checked(&mut child, Duration::from_secs(40), || Ok(()));
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let mut out = stdout.join().map_err(|_| invalid())??;
        out.push(b'\n');
        out.extend(stderr.join().map_err(|_| invalid())??);
        Ok((result?.success(), out))
    }
    fn request(&self, op: &str, fields: &[&str]) -> (i32, Vec<u8>) {
        self.checked_request(op, fields, None)
    }
    fn checked_request(&self, op: &str, fields: &[&str], expected: Option<u64>) -> (i32, Vec<u8>) {
        use crate::smb_publisher::invoke_expected;
        let unavailable = self.tmp.join(".smb-publisher-unavailable");
        if unavailable.exists() || self.common[6].is_empty() {
            return (78, Vec::new());
        }
        let mut a = vec![format!("{op}-registered")];
        a.extend_from_slice(&self.common);
        a.extend(fields.iter().map(|v| v.to_string()));
        let mut response = Vec::new();
        let mut rc = invoke_expected(&a, &mut response, expected);
        if rc == 79 {
            // Cold registration is possible only before sending an SMB frame.
            crate::dex_client::protect();
            let mut prepare = vec!["prepare".to_owned()];
            prepare.extend_from_slice(&self.common);
            rc = invoke(&prepare, &mut io::sink());
            if rc == 0 {
                response.clear();
                rc = invoke_expected(&a, &mut response, expected);
            }
        }
        if rc == 78 {
            let _ = fs::write(unavailable, b"");
        }
        (rc, response)
    }
    fn commit(&self, t: &Ticket<'_>, expected: Option<u64>) -> io::Result<u64> {
        if self.changed() {
            return Err(invalid());
        }
        let (rc, out) = self.checked_request("commit", &[t.dir, t.part, t.name], expected);
        match rc {
            0 => listed_bytes(&out, t.part).ok_or_else(invalid),
            78 => {
                let (ok, data) = self.once(t.dir, &format!("ls \"{}\"", t.part))?;
                if !ok || failed(&data) {
                    return Err(invalid());
                }
                let size = listed_bytes(&data, t.part)
                    .filter(|n| expected.is_none_or(|length| *n == length))
                    .ok_or_else(invalid)?;
                if self.changed() {
                    return Err(invalid());
                }
                let (ok, data) =
                    self.once(t.dir, &format!("rename \"{}\" \"{}\" -f", t.part, t.name))?;
                if !ok || failed(&data) {
                    return Err(invalid());
                }
                Ok(size)
            }
            _ => Err(invalid()),
        }
    }
    fn delete(&self, dir: &str, part: &str) -> io::Result<bool> {
        if self.changed() {
            return Ok(false);
        }
        let (rc, _) = self.request("del-owned", &[dir, part]);
        if rc != 78 {
            return Ok(rc == 0);
        }
        let full = crate::smb_publisher::smb_join_path(dir, part);
        let _ = self.once("\\", &format!("del \"{full}\""))?;
        let (_, out) = self.once("\\", &format!("allinfo \"{full}\""))?;
        let text = String::from_utf8_lossy(&out);
        Ok(
            ["NT_STATUS_OBJECT_NAME_NOT_FOUND", "NT_STATUS_NO_SUCH_FILE"]
                .iter()
                .any(|code| {
                    text.trim_end()
                        .ends_with(&format!("{code} getting alt name for {full}"))
                }),
        )
    }
    fn marker(&self, dir: &str, name: &str, part: &str) -> io::Result<PathBuf> {
        if !valid_path(dir, name, part) {
            return Err(invalid());
        }
        let key = digest(&[dir, name])?;
        Ok(self.root.join(format!("{}.{key}.{part}", self.scope)))
    }
    fn cleanup(&self, t: &Ticket<'_>) -> io::Result<()> {
        let marker = self.marker(t.dir, t.name, t.part)?;
        for delay in [0, 1, 3, 7] {
            if delay != 0 && self.bound {
                break;
            }
            if self.changed() {
                break;
            }
            std::thread::sleep(Duration::from_secs(delay));
            if self.delete(t.dir, t.part).unwrap_or(false) {
                let _ = fs::remove_file(marker);
                return Ok(());
            }
        }
        let network = fs::read_to_string(self.tmp.join(".owned-part-lan")).unwrap_or_default();
        let lan = network
            .lines()
            .next()
            .filter(|v| !v.is_empty())
            .map(|v| format!("\t{v}"))
            .unwrap_or_default();
        save(
            &marker,
            &format!("{}{lan}\n{}\n{}\n", self.tmp.display(), t.dir, t.name),
        )
    }
    fn replay(&self, filter: &[String]) -> io::Result<()> {
        let prefix = format!("{}.", self.scope);
        if !self.root.is_dir() {
            return Ok(());
        }
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if !entry.file_type()?.is_file()
                || !entry.file_name().to_string_lossy().starts_with(&prefix)
            {
                continue;
            }
            let path = entry.path();
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            let mut lines = text.lines();
            let (Some(job), Some(dir), Some(name)) = (lines.next(), lines.next(), lines.next())
            else {
                continue;
            };
            match filter {
                [] if job.split('\t').next() == self.tmp.to_str() => {}
                [d, n] if d == dir && n == name => {}
                _ => continue,
            }
            let file = entry.file_name();
            let Some(part) = file.to_str().and_then(|v| v.splitn(3, '.').nth(2)) else {
                continue;
            };
            if self.marker(dir, name, part).is_ok_and(|p| p == path)
                && self.delete(dir, part).unwrap_or(false)
            {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}
fn scoped_ticket(ticket: &Ticket<'_>, remote: &str, base: &str) -> bool {
    let root = remote.trim_matches('/');
    if base.is_empty() || base.contains(['\\', '\r', '\n', '\0']) || ticket.relative.contains('\\')
    {
        return false;
    }
    let rel = format!("{base}/{}", ticket.relative);
    let expected = if root.is_empty() {
        rel
    } else {
        format!("{root}/{rel}")
    };
    if expected.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return false;
    }
    expected == format!("{}/{}", ticket.dir.replace('\\', "/"), ticket.name)
}
#[test]
fn publication_checks_generation_and_directory() {
    let t = Ticket {
        dir: "share\\Backup\\App",
        part: "part",
        name: "user.tar",
        relative: "App/user.tar",
        ready: true,
    };
    assert!(scoped_ticket(&t, "/share", "Backup"));
    assert!(!scoped_ticket(&t, "/share", "Other"));
    assert!(!scoped_ticket(&t, "/other", "Backup"));
}
fn finish(args: &[String]) -> io::Result<i32> {
    finish_into(args, &mut io::stdout(), None)
}
pub(super) fn finish_into(
    args: &[String],
    out: &mut dyn io::Write,
    expected: Option<u64>,
) -> io::Result<i32> {
    if args.len() < 11 {
        return Err(invalid());
    }
    let client = Publisher::new(&args[1..11])?;
    if args[0] == "ls" {
        let [rel, expected, kind] = &args[11..] else {
            return Err(invalid());
        };
        if !safe(rel) || rel.starts_with('/') || rel.ends_with('/') || rel.contains("//") {
            return Err(invalid());
        }
        let base = parse(&args[4])?;
        let path = format!("{}/{}", base.remote, rel);
        let (dir, name) = path
            .trim_start_matches('/')
            .rsplit_once('/')
            .unwrap_or(("", rel.as_str()));
        let dir = if dir.is_empty() {
            "\\".to_owned()
        } else {
            dir.replace('/', "\\")
        };
        let present = |b: &[u8]| {
            super::upload_ledger::remote_bundle_stat(
                "smb",
                name,
                expected,
                &String::from_utf8_lossy(b),
            )
        };
        let (rc, data) = client.request("ls", &[&dir, name]);
        if rc == 0 && present(&data) {
            return Ok(0);
        }
        if kind != "restore" && rc != 78 {
            return Ok(1);
        }
        if client.changed() {
            return Ok(1);
        }
        let (ok, out) = client.once(&dir, &format!("ls \"{name}\""))?;
        return Ok(i32::from(!ok || !present(&out)));
    }
    if args[0] == "retry" {
        client.replay(&args[11..])?;
        return Ok(0);
    }
    let [receipt, status, scope @ ..] = &args[11..] else {
        return Err(invalid());
    };
    let status = status.parse::<u8>().map_err(|_| invalid())?;
    let text = fs::read_to_string(receipt)?;
    let t = ticket(&text)?;
    if scope.len() > 1
        || (status == 0
            && !scope.is_empty()
            && !scoped_ticket(&t, parse(&args[4])?.remote, &scope[0]))
    {
        return Err(invalid());
    }
    // Atomically consume producer authority before either transport can issue
    // a rename. A killed publisher leaves a claim, never another ready ticket.
    let path = Path::new(receipt);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let claim = parent.join(format!("{}.publishing", t.part));
    fs::rename(path, &claim)?;
    let directory = fs::File::open(parent)?;
    directory.sync_all()?;
    if fs::read_to_string(&claim)? != text {
        return Err(invalid());
    }
    if status == 0 && t.ready {
        if let Ok(bytes) = client.commit(&t, expected) {
            writeln!(out, "{bytes}|{}", t.relative)?;
            let _ = fs::remove_file(&claim);
            return Ok(0);
        }
    }
    client.cleanup(&t)?;
    let _ = fs::remove_file(&claim);
    Ok(i32::from(status.max(1)))
}

#[cfg(test)]
mod receipt_tests {
    use super::*;
    #[test]
    fn producer_gate() -> io::Result<()> {
        let part = ".speedbackup_f9a66121-964d-4aa9-81a0-1e06f91eadc7.part";
        let record = format!("app dir\n{part}\nmy tar\napp dir/my tar\n");
        for suffix in ["", "ready", "ready\nother\n"] {
            assert!(!ticket(&(record.clone() + suffix))?.ready)
        }
        assert!(ticket(&(record + "ready\n"))?.ready);
        for name in ["*.tar", "file;del", "..", part, "a/b", "a\\b"] {
            assert!(!valid_path("dir", name, part))
        }
        for dir in ["", "a\\..\\b", "a//b", "a\\/b"] {
            assert!(!valid_path(dir, "user.tar", part));
        }
        Ok(())
    }
}

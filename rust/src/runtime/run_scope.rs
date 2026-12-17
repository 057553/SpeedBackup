//! Run directory ownership and recovery. A stale candidate is only a ticket:
//! removal must see the same directory after the recovery services have run.
use speedbackup_native_rs::{host_identity, host_path, proc_stat, O_NOFOLLOW_NATIVE, O_NONBLOCK};
use std::{
    ffi::{CStr, CString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("run owner or path mismatch"))
    }
}
fn base() -> &'static Path {
    Path::new(host_path!("/.r/t"))
}
fn legacy() -> &'static Path {
    Path::new(host_path!("/.speedbackup_tmp"))
}
fn directory(p: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    require(m.uid() == 0 && m.is_dir() && host_identity(p)?)?;
    Ok(f)
}
fn private(p: &Path) -> io::Result<File> {
    let f = directory(p)?;
    require(f.metadata()?.mode() & 0o7777 == 0o700)?;
    Ok(f)
}
fn ensure(p: &Path, parent: bool) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(p) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    let d = directory(p)?;
    let m = d.metadata()?;
    let mode = m.mode() & 0o7777;
    if parent {
        return require(matches!(mode, 0o700 | 0o711 | 0o755));
    }
    if mode == 0o755 {
        d.set_permissions(fs::Permissions::from_mode(0o700))?;
        let after = private(p)?.metadata()?;
        require(m.dev() == after.dev() && m.ino() == after.ino())?;
        eprintln!(
            "{}",
            super::terminal_text("SpeedBackup: 已將舊暫存目錄權限更新為 700；原有工作資料保留。")
        );
    }
    require(d.metadata()?.mode() & 0o7777 == 0o700)
}
fn read(path: &Path) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    require(m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.len() <= 512)?;
    let mut s = String::new();
    file.take(513).read_to_string(&mut s)?;
    require(s.len() <= 512)?;
    Ok(s.trim_end_matches('\n').to_owned())
}
fn pid(value: &str) -> io::Result<i32> {
    value
        .parse::<i32>()
        .ok()
        .filter(|n| *n > 1 && n.to_string() == value)
        .ok_or(io::ErrorKind::InvalidInput.into())
}
fn identity(owner: &str) -> io::Result<String> {
    let owner = pid(owner)?;
    let stat = fs::read_to_string(format!("/proc/{owner}/stat"))?;
    let start = proc_stat::starttime(&stat).ok_or(io::ErrorKind::InvalidData)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    require(!boot.trim().is_empty() && start.parse::<u64>().is_ok())?;
    Ok(format!("{}:{start}", boot.trim()))
}
fn child_name(dir: &Path, prefix: &str) -> bool {
    dir.file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix(prefix))
        .is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}
pub(super) fn run_dir(p: &Path) -> io::Result<File> {
    let parent = p.parent().ok_or(io::ErrorKind::InvalidInput)?;
    require((parent == base() || parent == legacy()) && child_name(p, ".run_"))?;
    private(parent)?;
    private(p)
}
/// An independently launched scheduler has no session environment. Only use
/// an existing private run whose owner still matches its boot and birth stamp.
pub(super) fn schedule_socket() -> Option<PathBuf> {
    use std::os::unix::fs::FileTypeExt;
    private(base()).ok()?;
    let mut candidates = fs::read_dir(base())
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| child_name(p, ".run_"))
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.into_iter().find_map(|run| {
        let _dir = run_dir(&run).ok()?;
        let socket = run.join(".rd.sock");
        if !socket.symlink_metadata().ok()?.file_type().is_socket() {
            return None;
        }
        owner(&run, &read(&run.join("owner.pid")).ok()?).ok()?;
        Some(socket)
    })
}
fn owner(run: &Path, value: &str) -> io::Result<()> {
    run_dir(run)?;
    require(
        read(&run.join("owner.pid"))? == value
            && read(&run.join("owner.identity"))? == identity(value)?,
    )
}
fn receipt(p: &Path, text: &str) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(p)?;
    writeln!(f, "{text}")?;
    f.sync_all()
}
fn temporary(parent: &Path, prefix: &str) -> io::Result<PathBuf> {
    unsafe extern "C" {
        fn mkdtemp(path: *mut std::ffi::c_char) -> *mut std::ffi::c_char;
    }
    let mut buf = CString::new(
        parent
            .join(format!("{prefix}XXXXXXXX"))
            .as_os_str()
            .as_bytes(),
    )?
    .into_bytes_with_nul();
    // mkdtemp replaces only the trailing Xs in this writable, NUL-terminated buffer.
    let out = unsafe { mkdtemp(buf.as_mut_ptr().cast()) };
    if out.is_null() {
        return Err(io::Error::last_os_error());
    }
    let raw = CStr::from_bytes_with_nul(&buf).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(raw.to_bytes())))
}
fn create(root: &Path, value: &str) -> io::Result<PathBuf> {
    let id = identity(value)?;
    let run = temporary(root, ".run_")?;
    let result = (|| {
        let dir = private(&run)?;
        receipt(&run.join("owner.pid"), value)?;
        receipt(&run.join("owner.identity"), &id)?;
        dir.sync_all()?;
        private(root)?.sync_all()
    })();
    if let Err(e) = result {
        for k in ["owner.pid", "owner.identity"] {
            let _ = fs::remove_file(run.join(k));
        }
        let _ = fs::remove_dir(&run);
        return Err(e);
    }
    Ok(run)
}
fn stale(dir: &Path) -> io::Result<bool> {
    let owner = read(&dir.join("owner.pid"))?;
    let pid = pid(&owner)?;
    if !Path::new(&format!("/proc/{pid}")).try_exists()? {
        return Ok(true);
    }
    match read(&dir.join("owner.identity")) {
        Ok(saved) => {
            require(!saved.is_empty())?;
            Ok(identity(&owner)? != saved)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // With no birth receipt a live process cannot be distinguished from PID reuse.
            Ok(false)
        }
        Err(e) => Err(e),
    }
}
fn ticket(dir: &Path) -> io::Result<String> {
    let m = run_dir(dir)?.metadata()?;
    require(stale(dir)?)?;
    Ok(format!("{}:{}", m.dev(), m.ino()))
}
fn list(current: &Path) -> io::Result<()> {
    for parent in [base(), legacy()] {
        if !parent.try_exists()? {
            continue;
        }
        private(parent)?;
        for e in fs::read_dir(parent)? {
            let path = e?.path();
            if path != current {
                if let Ok(token) = ticket(&path) {
                    println!("{token}\t{}", path.display());
                }
            }
        }
    }
    Ok(())
}
fn prune(root: &Path) -> io::Result<usize> {
    private(root)?;
    let mut count = 0;
    for name in [
        ".restore_install_issues",
        ".restore_install_vendor_warnings",
        ".restore_media_space_skips",
    ] {
        let path = root.join(name);
        if path
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() == 0 && m.uid() == 0 && m.nlink() == 1)
        {
            fs::remove_file(path)?;
            count += 1;
        }
    }
    Ok(count)
}
#[path = "../android/apk_workspace.rs"]
mod apk_workspace;
pub(super) fn apk_root(run: &Path, log: &str) -> io::Result<std::path::PathBuf> {
    apk_workspace::root(run, log)
}
#[path = "../storage/restore_block.rs"]
pub(super) mod blocks;
#[path = "run_recovery.rs"]
mod run_recovery;

fn locked_ticket(path: &Path, value: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
    }
    let expected = Path::new("/data/misc/speedbackup-operation.lock").symlink_metadata()?;
    let actual = fs::metadata("/proc/self/fd/7")?;
    require(
        expected.is_file() && expected.dev() == actual.dev() && expected.ino() == actual.ino(),
    )?;
    // Same inherited open description as the parent. A competing lock must fail.
    require(unsafe { flock(7, 2 | 4) } == 0)?;
    let dir = run_dir(path)?;
    require(dir.as_raw_fd() != 7 && ticket(path)? == value)
}
fn execute(args: &[String]) -> io::Result<()> {
    let [op, path, rest @ ..] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let p = Path::new(path);
    match (op.as_str(), rest) {
        ("init", [id, prior]) => {
            require(p == base())?;
            ensure(p.parent().ok_or(io::ErrorKind::InvalidInput)?, true)?;
            ensure(p, false)?;
            let run = if prior.is_empty() {
                create(p, id)?
            } else {
                let dir = Path::new(prior);
                require(dir.parent() == Some(p))?;
                owner(dir, id)?;
                dir.to_owned()
            };
            println!("{}", run.display());
        }
        ("list", []) => list(p)?,
        ("claim", [value]) => locked_ticket(p, value)?,
        ("apk", args) => apk_workspace::execute(p, args)?,
        ("release", args) => run_recovery::execute(p, args)?,
        ("recovered", [token]) => {
            locked_ticket(p, token)?;
            fs::remove_dir_all(p)?;
        }
        ("check", [id]) => owner(p, id)?,
        ("finish", [id, debug]) => {
            owner(p, id)?;
            let root = p.parent().ok_or(io::ErrorKind::InvalidInput)?;
            if !debug.is_empty() && private(Path::new(debug)).is_ok() {
                if let Some(out) = Path::new(debug)
                    .join("native_run_tmpdir_facts.tsv")
                    .to_str()
                {
                    let _ =
                        super::cmd_run_tmpdir_facts(&root.to_string_lossy(), out, Some(".run_"));
                }
            }
            owner(p, id)?;
            require(crate::eventwait::cleanup_owned(id, path) == 0 && !p.try_exists()?)?;
            let _ = prune(root);
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    Ok(())
}
pub(super) fn command(args: &[String]) -> i32 {
    match execute(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!(
                "RUN_SCOPE_FAILED op={} {e}",
                args.first().map_or("-", String::as_str)
            );
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_matches_boot_and_process() -> io::Result<()> {
        let root = temporary(&std::env::temp_dir(), "scope_")?;
        let id = std::process::id().to_string();
        let dir = create(&root, &id)?;
        assert!(!stale(&dir)?);
        let receipt = dir.join("owner.identity");
        fs::write(&receipt, "previous-boot:123\n")?;
        assert!(stale(&dir)?);
        fs::write(&receipt, "")?;
        assert!(stale(&dir).is_err());
        fs::remove_file(&receipt)?;
        std::os::unix::fs::symlink("owner.pid", &receipt)?;
        assert!(stale(&dir).is_err());
        fs::write(root.join(".restore_media_space_skips"), "keep")?;
        fs::write(root.join(".restore_install_issues"), "")?;
        assert_eq!(prune(&root)?, 1);
        assert!(root.join(".restore_media_space_skips").exists());
        fs::remove_dir_all(root)
    }
    #[test]
    fn restrict_runs() {
        assert!(child_name(Path::new(".run_A125"), ".run_"));
        assert!(!child_name(Path::new(".run_a\nb"), ".run_"));
        assert!(run_dir(Path::new("/data/local/tmp/.run_bad")).is_err());
    }
}

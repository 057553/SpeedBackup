//! Optional live backup pause. Record exact identities before the first STOP.
use super::{
    collect_package_targets, is_valid_pkg_name, proc_state_char_rs, read_proc_start_time,
    signal_pid_user_checked, snapshot_package_target, KillTarget,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn boot() -> io::Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = id.trim();
    if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(invalid());
    }
    Ok(id.to_owned())
}
#[derive(Clone, Copy, Debug, PartialEq)]
struct Id {
    pid: i32,
    uid: i32,
    birth: u64,
}
impl Id {
    fn new(t: &KillTarget) -> Self {
        Self {
            pid: t.pid,
            uid: t.uid,
            birth: t.start_time,
        }
    }
    fn valid(self) -> bool {
        self.pid > 1 && self.uid >= 0 && self.uid % 100000 >= 10000 && self.birth > 0
    }
    fn signal(self, sig: i32) -> io::Result<()> {
        if !self.valid() {
            return Err(invalid());
        }
        let (rc, _, _, errno) = signal_pid_user_checked(
            self.pid,
            self.uid / 100000,
            sig,
            Some((self.birth, self.uid)),
        );
        if rc == 0 {
            return Ok(());
        }
        // Never resume a reused PID. An unreadable stat alone cannot establish death.
        if sig == 18
            && (read_proc_start_time(self.pid).is_some_and(|s| s != self.birth)
                || !Path::new(&format!("/proc/{}", self.pid)).try_exists()?)
        {
            return Ok(());
        }
        Err(io::Error::from_raw_os_error(errno))
    }
}
fn parse(raw: &str) -> io::Result<Vec<Id>> {
    let mut lines = raw.lines();
    if !raw.ends_with('\n') {
        return Err(invalid());
    }
    let saved = lines.next().ok_or_else(invalid)?;
    let mut ids = Vec::new();
    for line in lines {
        let mut parts = line.split(':');
        let id = Id {
            pid: parts
                .next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(invalid)?,
            uid: parts
                .next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(invalid)?,
            birth: parts
                .next()
                .and_then(|v| v.parse().ok())
                .ok_or_else(invalid)?,
        };
        if !id.valid() || parts.next().is_some() {
            return Err(invalid());
        }
        ids.push(id)
    }
    if ids.is_empty()
        || saved.len() != 36
        || !saved.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
    {
        return Err(invalid());
    }
    if saved != boot()? {
        ids.clear()
    }
    Ok(ids)
}
fn resume(path: &Path, ids: &[Id]) -> io::Result<()> {
    resume_with(path, ids, |id| id.signal(18))
}
fn resume_with(
    path: &Path,
    ids: &[Id],
    release: impl FnMut(Id) -> io::Result<()>,
) -> io::Result<()> {
    resume_prepared(path, ids, release, prepare_resume)
}
fn prepare_resume(path: &Path) -> io::Result<(PathBuf, File, String)> {
    let raw = boot()?;
    let tmp = path.with_file_name(format!(
        ".pause-resume-{}-{}",
        std::process::id(),
        fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim()
    ));
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    Ok((tmp, file, raw))
}
fn resume_prepared(
    path: &Path,
    ids: &[Id],
    mut release: impl FnMut(Id) -> io::Result<()>,
    prepare: impl FnOnce(&Path) -> io::Result<(PathBuf, File, String)>,
) -> io::Result<()> {
    let (tmp, mut file, mut raw) = match prepare(path) {
        Ok(stage) => stage,
        Err(error) => {
            // These identities were already checked against this boot (or
            // retained by Pending). Never strand a process on staging failure.
            let mut failed = 0;
            for &id in ids {
                if release(id).is_err() {
                    failed += 1;
                }
            }
            if failed != 0 {
                eprintln!("PAUSE_RESUME_LEASE_UNCHANGED failed={failed} error={error}");
                return Err(error);
            }
            // No pending identity remains. Avoid replaying a successful CONT.
            return retire_pause(path);
        }
    };
    raw.push('\n');
    for id in ids {
        if release(*id).is_err() {
            raw.push_str(&format!("{}:{}:{}\n", id.pid, id.uid, id.birth));
        }
    }
    if raw.lines().count() > 1 {
        let update = (|| -> io::Result<()> {
            file.write_all(raw.as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, path)?;
            File::open(path.parent().ok_or_else(invalid)?)?.sync_all()
        })();
        if update.is_err() {
            let _ = fs::remove_file(tmp);
        }
        update?;
        return Err(io::Error::other("pause recovery incomplete"));
    }
    let _ = fs::remove_file(tmp);
    retire_pause(path)
}
fn retire_pause(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    File::open(path.parent().ok_or_else(invalid)?)?.sync_all()
}
struct Pending<'a> {
    path: &'a Path,
    held: Vec<Id>,
    committed: bool,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = resume(self.path, &self.held);
        }
    }
}
fn pause(path: &Path, pkg: &str, user: i32) -> io::Result<()> {
    let scan = collect_package_targets(pkg, user);
    if scan.rc != 0 || scan.overflow != 0 || scan.targets.is_empty() {
        return Err(invalid());
    }
    let mut raw = boot()?;
    raw.push('\n');
    for t in &scan.targets {
        if !Id::new(t).valid() || matches!(proc_state_char_rs(t.pid), 'T' | 't' | '-' | 'Z' | 'X') {
            return Err(invalid());
        }
        raw.push_str(&format!("{}:{}:{}\n", t.pid, t.uid, t.start_time));
    }
    let draft = path.with_file_name(format!(
        ".pause-new-{}-{}",
        std::process::id(),
        fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(&draft)?;
    let res = (|| {
        f.write_all(raw.as_bytes())?;
        f.sync_all()?;
        fs::hard_link(&draft, path)
    })();
    let _ = fs::remove_file(&draft);
    res?;
    let mut pending = Pending {
        path,
        held: Vec::new(),
        committed: false,
    };
    File::open(path.parent().ok_or_else(invalid)?)?.sync_all()?;
    for t in &scan.targets {
        if !snapshot_package_target(t.pid, pkg, user).is_some_and(|v| v.same_as(t)) {
            return Err(invalid());
        }
        let id = Id::new(t);
        id.signal(19)?;
        pending.held.push(id);
    }
    std::thread::sleep(Duration::from_millis(100));
    let check = collect_package_targets(pkg, user);
    if check.rc != 0
        || check.overflow != 0
        || check.targets.len() != pending.held.len()
        || check
            .targets
            .iter()
            .any(|t| !pending.held.contains(&Id::new(t)) || proc_state_char_rs(t.pid) != 'T')
    {
        return Err(invalid());
    }
    pending.committed = true;
    Ok(())
}
fn recover(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.len() <= 1024 * 1024 => {
            resume(path, &parse(&fs::read_to_string(path)?)?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(invalid()),
    }
}
fn apply(args: &[String]) -> io::Result<()> {
    let [op, dir, rest @ ..] = args else {
        return Err(invalid());
    };
    let root = PathBuf::from(dir);
    if !root.is_absolute() {
        return Err(invalid());
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(root.join(".pause.lock"))?;
    if !lock.metadata()?.is_file() {
        return Err(invalid());
    }
    lock.lock()?;
    match (op.as_str(), rest) {
        ("pause", [pkg, user]) if is_valid_pkg_name(pkg) => {
            let user = user.parse().map_err(|_| invalid())?;
            pause(&root.join(format!(".pause-{pkg}.lease")), pkg, user)
        }
        ("resume", [pkg]) if is_valid_pkg_name(pkg) => {
            recover(&root.join(format!(".pause-{pkg}.lease")))
        }
        ("recover", []) => {
            let mut result = Ok(());
            for entry in fs::read_dir(root)? {
                let entry = entry?;
                // Pause and resume writers share .pause.lock with recovery.
                let file_name = entry.file_name();
                let name = file_name.to_str().unwrap_or_default();
                if let Some((pid, uuid)) = name
                    .strip_prefix(".pause-new-")
                    .or_else(|| name.strip_prefix(".pause-resume-"))
                    .and_then(|v| v.split_once('-'))
                {
                    if pid.parse::<u32>().is_ok()
                        && uuid.len() == 36
                        && uuid.bytes().enumerate().all(|(i, b)| {
                            if matches!(i, 8 | 13 | 18 | 23) {
                                b == b'-'
                            } else {
                                b.is_ascii_hexdigit()
                            }
                        })
                        && entry.file_type()?.is_file()
                    {
                        if let Err(e) = fs::remove_file(entry.path()) {
                            result = Err(e);
                        }
                    }
                }
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".pause-") && n.ends_with(".lease"))
                {
                    if let Err(e) = recover(&entry.path()) {
                        result = Err(e)
                    }
                }
            }
            result
        }
        _ => Err(invalid()),
    }
}
pub(crate) fn run(args: &[String]) -> i32 {
    match apply(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("guard-pause: {e}");
            1
        }
    }
}
#[test]
fn pause_receipts_validate_all_identities_before_resume() -> io::Result<()> {
    let id = boot()?;
    for bad in [
        "1:10001:20",
        "123:0:20",
        "123:10001:0",
        "22:10001:1:2",
        "2:10001:2\ninvalid",
    ] {
        assert!(parse(&format!("{id}\n{bad}\n")).is_err())
    }
    assert_eq!(parse(&format!("{id}\n42:110012:111\n"))?.len(), 1);
    assert!(parse("00000000-0000-0000-0000-000000000000\n42:110012:111\n")?.is_empty());
    Ok(())
}

#[test]
fn partial_resume_keeps_only_failed_identities() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("pause-test-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let mut signalled = false;
    assert!(resume_with(
        &dir.join("absent/fixture"),
        &[Id {
            pid: 42,
            uid: 110012,
            birth: 801
        }],
        |_| {
            signalled = true;
            Ok(())
        }
    )
    .is_err());
    assert!(signalled);
    let path = dir.join("fixture.lease");
    let ids = [
        Id {
            pid: 42,
            uid: 110012,
            birth: 801,
        },
        Id {
            pid: 43,
            uid: 110012,
            birth: 804,
        },
    ];
    fs::write(&path, b"fixture")?;
    let mut signalled = Vec::new();
    let failure = resume_prepared(
        &path,
        &ids,
        |id| {
            signalled.push(id);
            if id == ids[0] {
                Err(invalid())
            } else {
                Ok(())
            }
        },
        |_| Err(io::Error::from_raw_os_error(28)),
    )
    .unwrap_err();
    assert_eq!(failure.raw_os_error(), Some(28));
    assert_eq!(signalled, ids);
    assert_eq!(fs::read(&path)?, b"fixture");
    assert!(resume_with(&path, &ids, |id| if id.pid == 42 {
        Err(invalid())
    } else {
        Ok(())
    })
    .is_err());
    let pending = parse(&fs::read_to_string(&path)?)?;
    assert_eq!(pending, &ids[..1]);
    resume_with(&path, &pending, |_| Ok(()))?;
    // A valid lease whose prospective temporary name exceeds NAME_MAX.
    let long = dir.join("a".repeat(250));
    fs::write(&long, b"fixture")?;
    assert!(resume_with(&long, &ids, |id| {
        if id.pid == 42 {
            Err(invalid())
        } else {
            Ok(())
        }
    })
    .is_err());
    let pending = parse(&fs::read_to_string(&long)?)?;
    assert_eq!(pending, &ids[..1]);
    let mut released = 0;
    resume_with(&long, &pending, |_| {
        released += 1;
        Ok(())
    })?;
    assert_eq!(released, 1);
    fs::remove_dir(dir)
}

#[test]
#[ignore = "requires an isolated Android root test device"]
fn enospc_resumes_stopped_child_android() -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    let path = std::env::temp_dir().join(format!("sb-enospc-{}.lease", std::process::id()));
    let mut child = std::process::Command::new("/system/bin/sleep")
        .arg("30")
        .uid(19999)
        .gid(19999)
        .spawn()?;
    let pid = child.id() as i32;
    let result = (|| -> io::Result<()> {
        let id = Id {
            pid,
            uid: 19999,
            birth: read_proc_start_time(pid).ok_or_else(invalid)?,
        };
        let wait = |stopped: bool| -> io::Result<()> {
            for _ in 0..100 {
                let state = proc_state_char_rs(pid);
                if (stopped && matches!(state, 'T' | 't'))
                    || (!stopped && matches!(state, 'R' | 'S'))
                {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(io::ErrorKind::TimedOut.into())
        };
        fs::write(&path, format!("{}\n{pid}:19999:{}\n", boot()?, id.birth))?;
        // This test owns the unreaped child, so its PID cannot be reused.
        // Production deliberately refuses numeric signals without pidfd.
        let signal = |target: Id, sig: i32| -> io::Result<()> {
            if target != id || read_proc_start_time(pid) != Some(id.birth) {
                return Err(invalid());
            }
            match target.signal(sig) {
                Err(e) if e.raw_os_error() == Some(38) => {
                    eprintln!(
                        "PAUSE_TEST pidfd=unsupported transport=test_owned_child signal={sig}"
                    );
                    if unsafe { super::kill(pid, sig) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                }
                other => other,
            }
        };
        signal(id, 19)?;
        wait(true)?;
        let ids = parse(&fs::read_to_string(&path)?)?;
        resume_prepared(
            &path,
            &ids,
            |id| signal(id, 18),
            |_| Err(io::Error::from_raw_os_error(28)),
        )?;
        wait(false)?;
        if child.try_wait()?.is_some() || path.try_exists()? {
            return Err(invalid());
        }
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(path);
    result
}

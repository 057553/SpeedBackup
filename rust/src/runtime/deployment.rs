//! Android deployment, update admission, and exclusive handoff to the console.
use super::web_console::{flock, getuid};
use crate::io_trace::IoTrace;
use speedbackup_native_rs::{host_path, O_NOFOLLOW_NATIVE, O_NONBLOCK};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
type Result<T = ()> = io::Result<T>;
#[track_caller]
fn check(ok: bool) -> Result {
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "admission check failed at {}",
                std::panic::Location::caller().line()
            ),
        ))
    }
}
fn present(p: &Path) -> Result<bool> {
    match p.symlink_metadata().optional_at("deployment.stat", p) {
        Ok(m) => {
            check(m.is_file())?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn lock(path: &Path, create: bool, deadline: Option<Instant>) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(path)
        .at("deployment.lock.open", path)?;
    let m = f.metadata()?;
    check(m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o022 == 0)?;
    loop {
        if unsafe { flock(f.as_raw_fd(), 6) } == 0 {
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::WouldBlock || deadline.is_some_and(|t| Instant::now() >= t) {
            return Err(e).at("deployment.flock", path);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let disk = path.symlink_metadata().at("deployment.stat", path)?;
    check(disk.ino() == m.ino() && disk.dev() == m.dev())?;
    Ok(f)
}
fn remove(path: &Path) -> Result {
    match fs::remove_file(path).optional_at("deployment.unlink", path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        v => v,
    }
}
const TOOLS: [&str; 6] = [
    "classes.dex",
    "tar",
    "zstd",
    "soc.json",
    "smbclient",
    "speednative",
];
struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        for name in TOOLS
            .into_iter()
            .chain(["backup_settings.json", "deployed"])
        {
            let _ = remove(&self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
// APatch and KernelSU may retain the app mount namespace after granting root.
// This runs before creating threads. The controller checks storage accessibility
// again at admission, including on ROMs which prohibit joining PID 1.
pub(in crate::speedscan) fn enter_storage_namespace() {
    unsafe extern "C" {
        fn setns(fd: i32, kind: i32) -> i32;
        fn umask(mask: u32) -> u32;
    }
    if unsafe { getuid() } != 0 {
        return;
    }
    unsafe {
        umask(0o077);
    }
    let Ok(target) = File::open("/proc/1/ns/mnt") else {
        return;
    };
    if let (Ok(a), Ok(b)) = (target.metadata(), fs::metadata("/proc/self/ns/mnt")) {
        if a.dev() == b.dev() && a.ino() == b.ino() {
            return;
        }
    }
    if unsafe { setns(target.as_raw_fd(), 0x00020000) } != 0 {
        eprintln!("mount namespace: {}", io::Error::last_os_error());
    }
}
fn publish(root: &Path, dir: &Path, release: &str) -> Result {
    let tools = root.join("tools");
    let marker = tools.join(".deployed");
    match fs::create_dir(&tools) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        other => other.at("deployment.mkdir", &tools)?,
    }
    let m = tools.symlink_metadata()?;
    check(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)?;
    fs::set_permissions(&tools, fs::Permissions::from_mode(0o755))
        .at("deployment.chmod", &tools)?;
    for name in TOOLS {
        let m = dir
            .join(name)
            .symlink_metadata()
            .at("deployment.stage.stat", &dir.join(name))?;
        check(m.is_file() && m.uid() == 0 && m.len() > 0 && m.mode() & 0o077 == 0)?;
    }
    remove(&marker)?;
    remove(&tools.join(".release"))?;
    File::open(&tools)?
        .sync_all()
        .at("deployment.tools.sync", &tools)?;
    for name in TOOLS {
        fs::rename(dir.join(name), tools.join(name)).at("deployment.publish", &tools.join(name))?;
    }
    for name in [
        "tools.sh",
        "cmd",
        "dex_check.sh",
        "find",
        "busybox",
        "keycheck",
    ] {
        remove(&tools.join(name))?
    }
    // Older releases installed BusyBox applets as relative links. Never
    // follow an applet, or delete a regular file with the same name.
    for entry in fs::read_dir(&tools).at("deployment.list", &tools)? {
        let entry = entry?;
        if !entry.file_type()?.is_symlink() {
            continue;
        }
        let target = fs::read_link(entry.path())?;
        let legacy = entry
            .file_name()
            .to_str()
            .is_some_and(|n| crate::multicall::APPLETS.contains(&n));
        if target == Path::new("busybox") || (legacy && target == Path::new("speednative")) {
            remove(&entry.path())?;
        }
    }
    remove(&root.join("start.sh"))?;
    let temp = dir.join("deployed");
    let mut f = File::create_new(&temp).at("deployment.marker.create", &temp)?;
    writeln!(f, "{release}").at("deployment.marker.write", &temp)?;
    f.sync_all().at("deployment.marker.sync", &temp)?;
    File::open(&tools)?
        .sync_all()
        .at("deployment.tools.sync", &tools)?;
    fs::rename(temp, &marker).at("deployment.publish", &marker)?;
    File::open(&tools)?
        .sync_all()
        .at("deployment.tools.sync", &tools)?;
    File::open(root)?.sync_all()
}
enum Admission {
    Publish(Option<File>),
    Reattached,
}
fn admit_console(
    service: &Path,
    foreground: bool,
    reconnect: impl FnOnce(&Path) -> Result<bool>,
) -> Result<Admission> {
    if !present(service)? {
        return Ok(Admission::Publish(None));
    }
    let acquire = || lock(service, false, Some(Instant::now()));
    match acquire() {
        Err(e) if foreground && e.kind() == io::ErrorKind::WouldBlock => {
            let dir = service.parent().ok_or(io::ErrorKind::InvalidInput)?;
            if reconnect(dir)? {
                return Ok(Admission::Reattached);
            }
            // A finished console may have closed during OPEN. Never publish
            // without taking and revalidating the actual lock again.
            acquire().map(|file| Admission::Publish(Some(file)))
        }
        result => result.map(|file| Admission::Publish(Some(file))),
    }
}
// An APK restored with an old tools directory can have a matching package
// timestamp. Compare against the staged executable before trusting its marker.
// This runs only on the cold path and does not execute the old binary.
fn deployed_native_matches(entry: &Path, staged: &Path) -> Result<bool> {
    use std::io::Read;
    let mut disk = crate::speedscan::workflow::read_regular(entry)?;
    let mut bundled = crate::speedscan::workflow::read_regular(staged)?;
    let m = disk.metadata()?;
    let mut remaining = bundled.metadata()?.len();
    if remaining == 0
        || m.len() != remaining
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o777 != 0o700
    {
        return Ok(false);
    }
    let mut a = [0u8; 16384];
    let mut b = [0u8; 16384];
    while remaining != 0 {
        let n = remaining.min(a.len() as u64) as usize;
        disk.read_exact(&mut a[..n])?;
        bundled.read_exact(&mut b[..n])?;
        if a[..n] != b[..n] {
            return Ok(false);
        }
        remaining -= n as u64;
    }
    Ok(true)
}

fn deploy(args: &[String]) -> Result<i32> {
    let [mode, release, imported, legacy, apk] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let bg = mode == "schedule";
    check(
        unsafe { getuid() } == 0
            && (bg || mode == "launch")
            && release
                .strip_prefix("release-")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
    )?;
    let files = Path::new(host_path!(""));
    let root = files.join(".speedbackup");
    // A mount namespace switch can change the spelling of /proc/self/exe.
    // Rebuild from the trusted host root and pin the actual running inode.
    let exe = std::env::current_exe()?;
    let name = exe
        .parent()
        .and_then(Path::file_name)
        .and_then(|x| x.to_str())
        .ok_or(io::ErrorKind::InvalidInput)?;
    check(
        name.starts_with("sb-stage-")
            && name.len() == 45
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
    )?;
    let owned = root.join(name);
    let dir = owned.as_path();
    let disk = dir.join("speednative").symlink_metadata()?;
    let running = fs::metadata("/proc/self/exe")?;
    check(
        disk.is_file()
            && disk.uid() == 0
            && disk.nlink() == 1
            && disk.mode() & 0o077 == 0
            && disk.dev() == running.dev()
            && disk.ino() == running.ino(),
    )?;
    for p in [root.as_path(), dir] {
        let m = p.symlink_metadata().optional_at("deployment.stat", p)?;
        check(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)?;
    }
    let stage = Stage(dir.into());
    let current = root.join("schedule/current");
    let service = root.join("console/active/lock");
    let old = files.join(".speedbackup_console/active/lock");
    // If a foreground session wins after the idle check, drop all leases
    // before waiting again. Revalidate the APK and schedule on each attempt.
    enum Pending {
        Change(speedbackup_native_rs::event_condition::PathWake),
        Release(PathBuf),
    }
    let mut pending_wait = None;
    let (_lease, user, entry) = loop {
        // Only wait outside the publication critical section. A new iteration
        // always checks the package path and deployed stamp again.
        match pending_wait.take() {
            Some(Pending::Change(mut wake)) => wake.wait(None, Duration::from_secs(30), false)?,
            Some(Pending::Release(path)) => {
                match lock(&path, false, Some(Instant::now() + Duration::from_secs(12))) {
                    Ok(file) => drop(file),
                    Err(e) if bg && e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            None => {}
        }
        let _lease = lock(
            &root.join("deploy.lock"),
            true,
            Some(Instant::now() + Duration::from_secs(60)),
        )?;
        let user = speedbackup_native_rs::host_user().to_string();
        let (status, paths) = super::bounded_output_limit(
            Command::new("/system/bin/cmd").args([
                "package",
                "path",
                "--user",
                &user,
                "io.github.yawasau.speedbackup.webview",
            ]),
            10,
            65536,
        )?;
        check(
            status.success()
                && paths
                    .lines()
                    .any(|l| l.strip_prefix("package:") == Some(apk.as_str())),
        )?;
        let tools = root.join("tools");
        let entry = tools.join("speednative");
        let marker = tools.join(".deployed");
        let installed = present(&marker)?
            && fs::read_to_string(&marker)
                .at("deployment.read", &marker)?
                .trim()
                == release
            && present(&entry)?
            && deployed_native_matches(&entry, &dir.join("speednative"))?;
        if !installed || root.join("schedule/upgrade.pending").try_exists()? {
            // Revalidate APK under deploy.lock on every wake. Console ownership
            // remains authoritative even after a successful cancel response.
            if !installed && present(&service)? {
                let console = service.parent().ok_or(io::ErrorKind::InvalidInput)?;
                let wake = speedbackup_native_rs::event_condition::PathWake::new(&[
                    &console.join("page"),
                    &console.join("control"),
                    &console.join("guard-active"),
                    &tools.join(".deployed"),
                ]);
                match lock(&service, false, Some(Instant::now())) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let retiring = super::web_console::retire_idle(console).unwrap_or(false);
                        if retiring || bg {
                            pending_wait = Some(if retiring {
                                Pending::Release(service.clone())
                            } else {
                                Pending::Change(wake)
                            });
                            continue;
                        }
                    }
                    Err(e) => return Err(e),
                    Ok(_) => {}
                }
            }
            let now = Some(Instant::now());
            let active =
                match admit_console(&service, !bg, super::web_console::reconnect_for_deployment) {
                    Err(e) if bg && e.kind() == io::ErrorKind::WouldBlock => {
                        pending_wait = Some(Pending::Release(service.clone()));
                        continue;
                    }
                    Err(e) => return Err(e),
                    Ok(Admission::Reattached) => return Ok(0),
                    Ok(Admission::Publish(lease)) => lease,
                };
            let _old = if present(&old)? {
                match lock(&old, false, now) {
                    Err(e) if bg && e.kind() == io::ErrorKind::WouldBlock => {
                        pending_wait = Some(Pending::Release(old.clone()));
                        continue;
                    }
                    other => Some(other?),
                }
            } else {
                None
            };
            if !installed {
                publish(&root, dir, release)?;
            }
            if present(&current)? {
                let pending = root.join("schedule/upgrade.pending");
                let log = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .custom_flags(O_NOFOLLOW_NATIVE)
                    .open(root.join("schedule/upgrade.log"))?;
                let mut cmd = Command::new(&entry);
                cmd.args(["speedscan", "schedule", "upgrade"])
                    .stdout(log.try_clone()?)
                    .stderr(log);
                if let Some(f) = &active {
                    let fd = f.as_raw_fd();
                    unsafe {
                        cmd.pre_exec(move || {
                            unsafe extern "C" {
                                fn dup2(a: i32, b: i32) -> i32;
                                fn fcntl(fd: i32, cmd: i32, ...) -> i32;
                            }
                            if dup2(fd, 9) < 0 || fcntl(9, 2, 0) < 0 {
                                return Err(io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                }
                if crate::speedscan::command_lifecycle::OwnedChild::spawn(&mut cmd)
                    .and_then(|mut process| {
                        crate::speedscan::command_lifecycle::wait_checked(
                            &mut process,
                            std::time::Duration::from_secs(60),
                            || Ok(()),
                        )
                    })
                    .trace("deployment.start", "schedule")
                    .is_ok_and(|s| s.success())
                {
                    remove(&pending)?
                } else if !present(&pending)? {
                    File::create_new(pending)?.sync_all()?;
                }
            }
        }
        if bg {
            return Ok(0);
        }
        break (_lease, user, entry);
    };
    let config = files.join("backup_settings.json");
    let previous = files.join("backup_settings.conf");
    if !present(&config)? {
        if present(&previous)? {
            check(
                crate::speedscan::runtime_conf::command(&[
                    "migrate-to-json".into(),
                    previous.display().to_string(),
                    config.display().to_string(),
                ]) == 0,
            )?;
            let _ = crate::speedscan::renameat2_noreplace(
                &previous,
                &previous.with_added_extension("migrated"),
            );
        } else {
            let template = dir.join("backup_settings.json");
            check(
                crate::speedscan::runtime_conf::command(&[
                    "set-user".into(),
                    template.display().to_string(),
                    user,
                ]) == 0,
            )?;
            crate::speedscan::renameat2_noreplace(&template, &config)?;
        }
        File::open(files)?.sync_all()?;
    }
    drop(stage);
    // Always reopen the published image under the lease. The original
    // staging executable may still refer to a detached app mount.
    let status = Command::new(&entry)
        .args(["speedscan", "console-start"])
        .arg(&entry)
        .args([imported, legacy])
        .status()?;
    Ok(status.code().unwrap_or(1))
}
fn still_owner(pid: i32, start: u64) -> bool {
    speedbackup_native_rs::wait_pid_identity(pid).is_ok_and(|now| now == start)
}
#[test]
fn legacy_update_lease_rejects_a_recycled_pid() -> Result {
    let pid = std::process::id() as i32;
    let start = speedbackup_native_rs::wait_pid_identity(pid)?;
    assert!(still_owner(pid, start));
    assert!(!still_owner(pid, start.wrapping_add(1)));
    Ok(())
}
fn update(args: &[String]) -> Result<i32> {
    let [session, pid, client] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    check(
        unsafe { getuid() } == 0
            && session.len() == 32
            && session.bytes().all(|b| b.is_ascii_hexdigit())
            && pid
                .parse::<i32>()
                .is_ok_and(|p| p > 1 && p.to_string() == *pid),
    )?;
    use speedbackup_native_rs::{pidfd_open, poll, PollFd, POLLIN};
    use std::os::fd::FromRawFd;
    let owner = client
        .parse::<i32>()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    check(owner > 1)?;
    let pin = match pidfd_open(owner) {
        Ok(fd) => Some(unsafe { File::from_raw_fd(fd) }),
        Err(e) if e.raw_os_error() == Some(38) => None,
        Err(e) => return Err(e),
    };
    let legacy = if pin.is_none() {
        Some(speedbackup_native_rs::wait_pid_identity(owner)?)
    } else {
        None
    };
    let dir = Path::new(host_path!("/.speedbackup/console/active"));
    let end = Instant::now() + Duration::from_secs(120);
    let active = lock(&dir.join("lock"), false, Some(end))?;
    check(
        fs::read_to_string(dir.join("apk-update-finish"))?.trim_end() == session
            && !dir.join("control").try_exists()?
            && !dir.join("ready").try_exists()?,
    )?;
    let old_pid = pid
        .parse::<u32>()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let exit = crate::speedscan::command_lifecycle::ExitWait::new(old_pid);
    while Path::new("/proc").join(old_pid.to_string()).try_exists()? {
        check(Instant::now() < end)?;
        if let Some(fd) = exit.fd() {
            let mut p = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let left = end
                .saturating_duration_since(Instant::now())
                .as_millis()
                .max(1) as i32;
            let rc = unsafe { poll(&mut p, 1, left) };
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            check(rc > 0 && p.revents & (POLLIN | speedbackup_native_rs::POLLHUP) != 0)?;
            break;
        }
        crate::speedscan::command_lifecycle::wait_activity(
            &[&exit],
            &[],
            end.saturating_duration_since(Instant::now()),
            100,
        )?;
    }
    let now = Some(Instant::now());
    let mut held = vec![];
    let acquire = |p: &Path| match lock(p, false, now) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            println!("BUSY");
            Err(e)
        }
        v => v,
    };
    held.push(acquire(Path::new("/data/misc/speedbackup-update.lock"))?);
    let pinned = active.metadata()?;
    for user in fs::read_dir("/data/user")? {
        let user = user?;
        if !user
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let path = user
            .path()
            .join("io.github.yawasau.speedbackup.webview/files/.speedbackup/console/active/lock");
        if !present(&path)? {
            continue;
        }
        let m = path.symlink_metadata().at("deployment.stat", &path)?;
        if m.dev() != pinned.dev() || m.ino() != pinned.ino() {
            held.push(acquire(&path)?);
        }
    }
    check(legacy.is_none_or(|start| still_owner(owner, start)))?;
    println!("READY");
    io::stdout().flush()?;
    // Android releases by closing stdin. A pidfd also catches a crashed Activity
    // when the su implementation retains a duplicate writer.
    let mut fds = [
        PollFd {
            fd: 0,
            events: POLLIN,
            revents: 0,
        },
        PollFd {
            fd: pin.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            events: POLLIN,
            revents: 0,
        },
    ];
    loop {
        let n = unsafe { poll(fds.as_mut_ptr(), 2, 30000) };
        if n > 0 {
            break;
        }
        if n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err(io::Error::last_os_error());
        }
        if legacy.is_some_and(|start| !still_owner(owner, start)) {
            break;
        }
    }
    Ok(0)
}
pub(super) fn run(args: &[String], installer: bool) -> i32 {
    match if installer {
        update(args)
    } else {
        deploy(args)
    } {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("runtime deployment: {e}");
            1
        }
    }
}
#[test]
fn lease_excludes_another_launcher_until_release() -> Result {
    let path = std::env::temp_dir().join(format!("sb-deploy-{}", std::process::id()));
    let path =
        Path::new("/data/local/tmp").join(path.file_name().ok_or(io::ErrorKind::InvalidInput)?);
    File::create_new(&path)?.write_all(b"unchanged")?;
    let first = lock(&path, false, Some(Instant::now()))?;
    assert_eq!(
        lock(&path, true, Some(Instant::now()))
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
    assert!(matches!(
        admit_console(&path, true, |_| Ok(true))?,
        Admission::Reattached
    ));
    assert!(admit_console(&path, true, |_| Ok(false)).is_err());
    assert!(admit_console(&path, true, |_| Err(io::ErrorKind::PermissionDenied.into())).is_err());
    assert!(admit_console(&path, false, |_| Ok(true)).is_err());
    let lease = admit_console(&path, true, |_| {
        // Parallel test processes may inherit the fd between fork and exec.
        // Simulate a completed unlock, not just closing this thread's copy.
        first.unlock()?;
        drop(first);
        Ok(false)
    })?;
    assert!(matches!(lease, Admission::Publish(Some(_))));
    assert!(lock(&path, false, Some(Instant::now())).is_err());
    if let Admission::Publish(Some(file)) = &lease {
        file.unlock()?;
    }
    drop(lease);
    drop(lock(&path, false, Some(Instant::now()))?);
    assert_eq!(fs::read(&path)?, b"unchanged");
    fs::remove_file(path)
}

#[test]
fn publication_validates_all_inputs_before_replacing_a_release() -> Result {
    let root = PathBuf::from(format!(
        "/data/local/tmp/sb-publish-test-{}",
        std::process::id()
    ));
    fs::create_dir(&root)?;
    let tools = root.join("tools");
    let stage = root.join("stage");
    fs::create_dir(&tools)?;
    fs::create_dir(&stage)?;
    fs::write(tools.join(".deployed"), "release-1")?;
    fs::write(tools.join("speednative"), "prior")?;
    for name in TOOLS {
        if name != "speednative" {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .open(stage.join(name))?
                .write_all(name.as_bytes())?;
        }
    }
    std::os::unix::fs::symlink(tools.join("speednative"), stage.join("speednative"))?;
    assert!(publish(&root, &stage, "release-2").is_err());
    assert_eq!(fs::read(tools.join("speednative"))?, b"prior");
    assert_eq!(fs::read(tools.join(".deployed"))?, b"release-1");
    fs::remove_file(stage.join("speednative"))?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(stage.join("speednative"))?
        .write_all(b"next")?;
    let prior = tools.join("speednative");
    let candidate = stage.join("speednative");
    fs::set_permissions(&prior, fs::Permissions::from_mode(0o700))?;
    assert!(!deployed_native_matches(&prior, &candidate)?);
    fs::write(&prior, b"prev")?;
    assert!(!deployed_native_matches(&prior, &candidate)?);
    fs::write(&prior, b"next")?;
    assert!(deployed_native_matches(&prior, &candidate)?);
    fs::write(&prior, b"prior")?;
    std::os::unix::fs::symlink("busybox", tools.join("awk"))?;
    for name in crate::multicall::APPLETS {
        std::os::unix::fs::symlink("speednative", tools.join(name))?;
    }
    std::os::unix::fs::symlink("speednative", tools.join("custom"))?;
    publish(&root, &stage, "release-2")?;
    assert_eq!(
        tools.join("awk").symlink_metadata().err().map(|e| e.kind()),
        Some(io::ErrorKind::NotFound)
    );
    for name in crate::multicall::APPLETS {
        assert_eq!(
            tools.join(name).symlink_metadata().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
    assert_eq!(
        fs::read_link(tools.join("custom"))?,
        Path::new("speednative")
    );
    assert_eq!(fs::read(tools.join("speednative"))?, b"next");
    assert_eq!(fs::read(tools.join(".deployed"))?, b"release-2\n");
    fs::remove_dir_all(root)
}

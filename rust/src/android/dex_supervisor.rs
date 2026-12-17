//! Owner-scoped Dex watchdogs. Detached children never own the caller's pipes.
use super::{birth, line, write_record};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub(super) fn env(k: &str, default: &str) -> String {
    std::env::var(k)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}
pub(super) fn lock(path: &Path) -> io::Result<File> {
    lock_for(path, Duration::from_secs(10))
}
fn lock_for(path: &Path, budget: Duration) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a lock file"));
    }
    match file.try_lock() {
        Ok(()) => return Ok(file),
        Err(std::fs::TryLockError::WouldBlock) if !budget.is_zero() => {}
        Err(e) => return Err(e.into()),
    }
    wait_lock(&file, budget)?;
    Ok(file)
}

// Enumerate the child's *actual* fd table after fork. A parent-side
// snapshot misses locks opened by another thread just before fork.
// No allocator, libc directory streams or locks in the child. getdents64
// works on pre-close_range Android kernels too.
unsafe fn close_inherited(lock: i32, signal: i32) -> bool {
    use speedbackup_native_rs::{close, open, syscall};
    #[cfg(target_arch = "aarch64")]
    const GETDENTS64: std::ffi::c_long = 61;
    #[cfg(target_arch = "x86_64")]
    const GETDENTS64: std::ffi::c_long = 217;
    #[cfg(any(target_arch = "arm", target_arch = "x86"))]
    const GETDENTS64: std::ffi::c_long = 220;
    let dir = open(c"/proc/self/fd".as_ptr(), 0);
    if dir < 0 {
        return false;
    }
    let mut buf = [0u8; 4096];
    loop {
        let n = syscall(GETDENTS64, dir, buf.as_mut_ptr(), buf.len());
        if n == 0 {
            close(dir);
            return true;
        }
        if n < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(4) {
                continue;
            }
            return false;
        }
        let mut at = 0;
        while at < n as usize {
            // linux_dirent64: d_reclen at byte 16, d_name at byte 19.
            if at + 20 > n as usize {
                return false;
            }
            let len = u16::from_ne_bytes([buf[at + 16], buf[at + 17]]) as usize;
            if len < 20 || at + len > n as usize {
                return false;
            }
            let mut fd: i32 = 0;
            if buf[at + 19] != b'.' {
                for &digit in &buf[at + 19..at + len] {
                    if digit == 0 {
                        break;
                    }
                    if !digit.is_ascii_digit() {
                        return false;
                    }
                    fd = fd
                        .saturating_mul(10)
                        .saturating_add(i32::from(digit - b'0'));
                }
                if fd != dir && fd != lock && fd != signal {
                    close(fd);
                }
            }
            at += len;
        }
    }
}

// flock is attached to the open file description shared across fork. The
// helper can therefore block in the kernel and exit without dropping the
// parent's lock. On timeout we kill and reap it before dropping the file.
// No detached waiter can later acquire a lock on behalf of a failed caller.
fn wait_lock(file: &File, budget: Duration) -> io::Result<()> {
    use std::os::{fd::AsRawFd, unix::net::UnixStream};
    unsafe extern "C" {
        fn flock(fd: i32, op: i32) -> i32;
        fn prctl(op: i32, arg: u64, a: u64, b: u64, c: u64) -> i32;
        fn getppid() -> i32;
        fn write(fd: i32, buf: *const std::ffi::c_void, n: usize) -> isize;
        fn _exit(status: i32) -> !;
    }
    let start = Instant::now();
    let (reader, writer) = UnixStream::pair()?;
    let fd = file.as_raw_fd();
    let signal = writer.as_raw_fd();
    let owner = std::process::id() as i32;
    let pid = unsafe { speedbackup_native_rs::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // Async-signal-safe syscalls only. Never unwind or run destructors.
        unsafe {
            if prctl(1, 9, 0, 0, 0) != 0 || getppid() != owner {
                _exit(125);
            }
            if !close_inherited(fd, signal) {
                _exit(125);
            }
            let errno = loop {
                if flock(fd, 2) == 0 {
                    break 0i32;
                }
                let e = io::Error::last_os_error().raw_os_error().unwrap_or(5);
                if e != 4 {
                    break e;
                }
            };
            let data = errno.to_ne_bytes();
            let ok = write(signal, data.as_ptr().cast(), data.len()) == data.len() as isize;
            _exit(if ok { 0 } else { 125 });
        }
    }
    drop(writer);
    let result = (|| {
        use std::io::Read;
        let mut reader = reader;
        let mut data = [0; 4];
        let mut filled = 0;
        while filled < data.len() {
            let left = budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            reader.set_read_timeout(Some(left))?;
            match reader.read(&mut data[filled..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        match i32::from_ne_bytes(data) {
            0 => Ok(()),
            e => Err(io::Error::from_raw_os_error(e)),
        }
    })();
    if result.is_err() {
        unsafe {
            speedbackup_native_rs::kill(pid, 9);
        }
    }
    let mut status = 0;
    while unsafe { speedbackup_native_rs::waitpid(pid, &mut status, 0) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    result?;
    if status != 0 {
        return Err(io::Error::other("lock helper failed"));
    }
    Ok(())
}

#[test]
fn lock_timeout_and_handoff() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("sb-lock-handoff-{}", std::process::id()));
    let held = lock(&path)?;
    let start = Instant::now();
    assert_eq!(
        lock_for(&path, Duration::from_millis(60))
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(
        start.elapsed() >= Duration::from_millis(50) && start.elapsed() < Duration::from_secs(2)
    );
    let other = path.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || tx.send(lock(&other)).unwrap());
    assert!(matches!(
        rx.recv_timeout(Duration::from_millis(45)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));
    drop(held);
    let acquired = rx.recv_timeout(Duration::from_secs(1)).unwrap()?;
    worker.join().unwrap();
    assert!(lock_for(&path, Duration::ZERO).is_err());
    drop(acquired);
    drop(lock_for(&path, Duration::ZERO)?);
    fs::remove_file(path)
}
pub(super) fn output(path: &Path, append: bool) -> io::Result<File> {
    if path == Path::new("/dev/null") {
        return File::options().write(true).open(path);
    }
    let f = OpenOptions::new()
        .write(true)
        .create(true)
        .append(append)
        .truncate(!append)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other("not a log file"));
    }
    Ok(f)
}

pub(super) fn spawn(command: Command, out: File, err: File) -> io::Result<Child> {
    spawn_input(command, out, err, Stdio::null())
}
fn spawn_input(mut command: Command, out: File, err: File, input: Stdio) -> io::Result<Child> {
    command.stdin(input).stdout(out).stderr(err);
    for k in [
        "SB_DAV_USER",
        "SB_DAV_PASSWORD",
        "SB_DAV_BASE",
        "remote_user",
        "remote_pass",
    ] {
        command.env_remove(k);
    }
    // The CLI is single threaded. Snapshot inherited fds before Command creates
    // its internal spawn-error pipe and mark them close-on-exec only in the fork child.
    let fds = fs::read_dir("/proc/self/fd")?
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|f| *f > 2)
        .collect::<Vec<_>>();
    unsafe {
        command.pre_exec(move || {
            unsafe extern "C" {
                fn setsid() -> i32;
                fn signal(sig: i32, handler: usize) -> usize;
                fn fcntl(fd: i32, op: i32, ...) -> i32;
            }
            if setsid() < 0 || signal(1, 1) == usize::MAX {
                return Err(io::Error::last_os_error());
            }
            for &fd in &fds {
                fcntl(fd, 2, 1i32);
            }
            Ok(())
        });
    }
    command.spawn()
}
pub(super) fn terminate(pid: u32, start: u64) -> io::Result<()> {
    if birth(pid) != Some(start) {
        return Ok(());
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    if boot.trim().is_empty() {
        return Err(io::Error::other("missing boot id"));
    }
    let rc = crate::eventwait::stream_wait::run(&[
        "terminate-job".into(),
        pid.to_string(),
        format!("{}:{start}", boot.trim()),
    ]);
    if rc != 0 && birth(pid) == Some(start) {
        return Err(io::Error::other("daemon still active"));
    }
    Ok(())
}
pub(super) fn remove(p: &Path) -> io::Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}
const SUPERVISOR: &str = "com.xayah.dex.DaemonSupervisorUtil";

pub(super) struct Watch<'a> {
    pub dir: &'a Path,
    pub tag: &'a str,
    pub pid_file: &'a str,
    pub socket: &'a str,
    pub owner: &'a str,
}
impl Watch<'_> {
    fn class(&self) -> io::Result<&'static str> {
        match self.tag {
            "webdav" => Ok("com.xayah.dex.WebDavUtil"),
            "rootdex" => Ok("com.xayah.dex.SpeedBackupRootDaemon"),
            _ => Err(io::Error::other("unknown supervisor")),
        }
    }
    fn matches(&self, data: &[u8]) -> bool {
        ["supervise", "supervise-pending"].iter().any(|&mode| {
            let args = [
                SUPERVISOR,
                mode,
                self.tag,
                self.pid_file,
                self.socket,
                self.owner,
                "1500",
                "--",
            ];
            data.split(|v| *v == 0)
                .collect::<Vec<_>>()
                .windows(args.len())
                .any(|part| part.iter().zip(args).all(|(a, b)| *a == b.as_bytes()))
        })
    }
    pub fn update(
        &self,
        start: bool,
        configure: impl FnOnce(&mut Command),
    ) -> io::Result<Option<u32>> {
        self.update_with_lock(start, configure, Duration::from_secs(10))
    }
    fn update_with_lock(
        &self,
        start: bool,
        configure: impl FnOnce(&mut Command),
        budget: Duration,
    ) -> io::Result<Option<u32>> {
        let class = self.class()?;
        if !self.dir.is_absolute() || !self.owner.parse::<u32>().is_ok_and(|v| v > 1) {
            return Err(io::Error::other("invalid supervisor scope"));
        }
        if !start && !self.dir.try_exists()? {
            return Ok(None);
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.dir)?;
        if !self.dir.symlink_metadata()?.is_dir() {
            return Err(io::Error::other("bad supervisor directory"));
        }
        let path = |suffix: &str| self.dir.join(format!("{}.{suffix}", self.tag));
        let _guard = lock_for(&path("lock"), budget)?;
        let pidfile = path("pid");
        let identity = path("identity");
        if let Some(pid) = line(&pidfile).and_then(|p| p.parse::<u32>().ok()) {
            if let Some(tick) = birth(pid) {
                let token = format!("{pid} {tick} {} {}", self.owner, self.socket);
                let matches = line(&identity) == Some(token)
                    || match fs::read(format!("/proc/{pid}/cmdline")) {
                        Ok(data) => self.matches(&data),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                        Err(e) => return Err(e),
                    };
                if matches && birth(pid) == Some(tick) {
                    if start {
                        return Ok(None);
                    }
                    terminate(pid, tick)?;
                } else if birth(pid) == Some(tick)
                    && line(&identity).is_some_and(|s| s.starts_with(&format!("{pid} {tick} ")))
                {
                    return Err(io::Error::other("watchdog belongs to a different run"));
                }
            }
        }
        remove(&pidfile)?;
        remove(&identity)?;
        if !start {
            return Ok(None);
        }
        let app = env("DEX_APP_PROCESS_BIN", "/system/bin/app_process");
        let base = env("DEX_APP_PROCESS_BASE", "/system/bin");
        let mut command = Command::new(&app);
        command.args([
            base.as_str(),
            SUPERVISOR,
            "supervise-pending",
            self.tag,
            self.pid_file,
            self.socket,
            self.owner,
            "1500",
            "--",
            app.as_str(),
            base.as_str(),
            class,
            "daemonunix",
            self.socket,
            "1800",
            self.owner,
        ]);
        configure(&mut command);
        let mut child = spawn_input(
            command,
            output(&path("out"), false)?,
            output(&path("err"), true)?,
            Stdio::piped(),
        )?;
        let pid = child.id();
        let publish = (|| {
            let tick = birth(pid).ok_or_else(|| io::Error::other("watchdog exited"))?;
            write_record(
                &identity,
                &format!("{pid} {tick} {} {}", self.owner, self.socket),
            )?;
            write_record(&pidfile, &pid.to_string())?;
            // A killed repair CLI closes the only writer. Never supervise an unpublished PID.
            use std::io::Write;
            child
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("missing watchdog gate"))?
                .write_all(b"1")
        })();
        if let Err(e) = publish {
            let _ = child.kill();
            let _ = child.wait();
            let _ = remove(&pidfile);
            let _ = remove(&identity);
            return Err(e);
        }
        Ok(Some(pid))
    }
}
pub(super) fn run(args: &[String]) -> i32 {
    let [op, dir, tag, pid_file, socket, owner] = args else {
        return 2;
    };
    if !matches!(op.as_str(), "start" | "stop") && !(op == "repair" && tag == "rootdex") {
        return 2;
    }
    let watch = Watch {
        dir: Path::new(dir),
        tag,
        pid_file,
        socket,
        owner,
    };
    let result = if op == "repair" {
        watch.update_with_lock(true, |_| {}, Duration::ZERO)
    } else {
        watch.update(op == "start", |_| {})
    };
    match result {
        Ok(None) if op == "repair" => 3,
        Ok(pid) => {
            if let Some(p) = pid {
                println!("{p}")
            }
            0
        }
        Err(e) => {
            eprintln!("Dex supervisor: {e}");
            1
        }
    }
}
#[test]
fn watchdog_scope() {
    let w = Watch {
        dir: Path::new("/a"),
        tag: "rootdex",
        pid_file: "/a/p",
        socket: "/a/s",
        owner: "523",
    };
    let cmd="app_process\0com.xayah.dex.DaemonSupervisorUtil\0supervise\0rootdex\0/a/p\0/a/s\0523\01500\0--\0";
    assert!(w.matches(cmd.as_bytes()));
    for bad in [
        cmd.replace("523", "52"),
        cmd.replace("rootdex", "webdav"),
        cmd.replace("/a/s", "/b/s"),
    ] {
        assert!(!w.matches(bad.as_bytes()))
    }
}

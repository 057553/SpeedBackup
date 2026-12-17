//! Owned-child supervision; no shell watchdog and no PID-reuse window.
use speedbackup_native_rs::{kill, poll, PollFd, POLLIN, SIGKILL, SIGTERM};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};
static CANCEL: AtomicI32 = AtomicI32::new(0);
// Handlers can be suspended after loading the descriptor. Keep both ends
// alive until process exit so a delayed write can never hit a recycled fd.
// UnixStream::pair creates CLOEXEC descriptors on Android.
type WakeStream = std::os::unix::net::UnixStream;
static SIGNAL_PIPE: std::sync::OnceLock<(WakeStream, WakeStream)> = std::sync::OnceLock::new();
static CANCEL_FD: AtomicI32 = AtomicI32::new(-1);
extern "C" fn cancelled(sig: i32) {
    CANCEL.store(sig, Ordering::Release);
    let fd = CANCEL_FD.load(Ordering::Acquire);
    if fd >= 0 {
        unsafe {
            write(fd, [1u8].as_ptr() as _, 1);
        }
    }
}
impl SignalWake {
    pub(crate) fn install() -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        if SIGNAL_PIPE.get().is_none() {
            let pair = WakeStream::pair()?;
            pair.0.set_nonblocking(true)?;
            pair.1.set_nonblocking(true)?;
            let _ = SIGNAL_PIPE.set(pair);
        }
        let (reader, writer) = SIGNAL_PIPE
            .get()
            .ok_or_else(|| io::Error::other("signal pipe unavailable"))?;
        let mut reader = reader;
        CANCEL_FD
            .compare_exchange(-1, writer.as_raw_fd(), Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "signal listener already active",
                )
            })?;
        // Only a successful claimant may disarm the listener in Drop.
        let wake = Self(reader);
        CANCEL.store(0, Ordering::Release);
        let mut bytes = [0u8; 256];
        loop {
            match reader.read(&mut bytes) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        for sig in [1, 2, 15] {
            unsafe {
                signal(sig, cancelled as *const () as usize);
            }
        }
        Ok(wake)
    }
    // Only the controller thread calls this while its SignalWake guard is alive.
    pub(crate) fn controller_fd() -> i32 {
        use std::os::fd::AsRawFd;
        SIGNAL_PIPE
            .get()
            .map_or(-1, |(reader, _)| reader.as_raw_fd())
    }
    pub(crate) fn received() -> i32 {
        CANCEL.load(Ordering::Acquire)
    }
    pub(crate) fn fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.0.as_raw_fd()
    }
    pub(crate) fn check(&self) -> io::Result<()> {
        if Self::received() != 0 {
            Err(io::ErrorKind::Interrupted.into())
        } else {
            Ok(())
        }
    }
}
pub(crate) struct SignalWake(&'static WakeStream);
impl Drop for SignalWake {
    fn drop(&mut self) {
        CANCEL_FD.store(-1, Ordering::Release);
    }
}
extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
    fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
}

/// Kill helpers when their spawning thread exits; close the pre-exec owner race.
pub fn parent_guard(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    unsafe {
        command.pre_exec(|| {
            unsafe extern "C" {
                fn getppid() -> i32;
                fn prctl(
                    option: i32,
                    a: std::os::raw::c_ulong,
                    b: std::os::raw::c_ulong,
                    c: std::os::raw::c_ulong,
                    d: std::os::raw::c_ulong,
                ) -> i32;
            }
            let parent = getppid();
            if parent <= 1 || prctl(1, 9, 0, 0, 0) != 0 || getppid() != parent {
                return Err(io::Error::other("helper owner exited"));
            }
            Ok(())
        });
    }
}

/// Own the child until reaped; all early exits kill only this unreaped child.
struct Reaper {
    pending: std::sync::Mutex<Vec<(std::process::Child, Option<ExitWait>)>>,
    wake: std::os::unix::net::UnixStream,
}
fn reaper() -> io::Result<std::sync::Arc<Reaper>> {
    use std::sync::{Arc, Mutex, OnceLock};
    static INSTANCE: OnceLock<Mutex<Option<Arc<Reaper>>>> = OnceLock::new();
    let mut slot = INSTANCE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(value) = slot.as_ref() {
        return Ok(value.clone());
    }
    let (read, write) = std::os::unix::net::UnixStream::pair()?;
    read.set_nonblocking(true)?;
    write.set_nonblocking(true)?;
    let value = Arc::new(Reaper {
        pending: Mutex::new(Vec::new()),
        wake: write,
    });
    let worker = value.clone();
    let (started, ready) = if translated_arm() {
        let (tx, rx) = std::sync::mpsc::sync_channel(0);
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    // Create the supervisor before any child: resource exhaustion cannot lose ownership.
    std::thread::Builder::new()
        .name("child-reaper".into())
        .spawn(move || {
            use std::os::fd::AsRawFd;
            if let Some(tx) = started {
                let _ = tx.send(());
            }
            let mut children: Vec<(std::process::Child, ExitWait)> = Vec::new();
            loop {
                let pending = std::mem::take(
                    &mut *worker
                        .pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                for (child, existing) in pending {
                    let fd = existing.unwrap_or_else(|| ExitWait::owned(child.id()));
                    children.push((child, fd));
                }
                children.retain_mut(|(child, _)| match child.try_wait() {
                    Ok(Some(_)) => false,
                    Err(e) if e.raw_os_error() == Some(10) => false,
                    _ => true,
                });
                if wait_set(
                    children.iter().map(|(_, exit)| exit),
                    &[read.as_raw_fd()],
                    Duration::MAX,
                    10,
                )
                .is_err()
                {
                    // A hard poll failure must not drop unreaped children or spin.
                    std::thread::sleep(Duration::from_millis(10));
                }
                let mut bytes = [0u8; 256];
                while (&read).read(&mut bytes).is_ok_and(|n| n > 0) {}
            }
        })?;
    if let Some(rx) = ready {
        rx.recv_timeout(Duration::from_secs(2))
            .map_err(io::Error::other)?;
    }
    *slot = Some(value.clone());
    Ok(value)
}
pub struct OwnedChild {
    child: std::mem::ManuallyDrop<std::process::Child>,
    reaper: std::sync::Arc<Reaper>,
    exit: Option<ExitWait>,
}
// Under ARM translation a fork concurrent with worker start/teardown can
// inherit a locked translator futex before exec. Native devices keep fan-out.
pub fn translated_arm() -> bool {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        static TRANSLATED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *TRANSLATED.get_or_init(|| {
            fs::read_to_string("/proc/cpuinfo")
                .is_ok_and(|s| s.lines().any(|l| l.starts_with("vendor_id")))
        })
    }
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    {
        false
    }
}
impl OwnedChild {
    pub(crate) fn exit_event(&mut self) -> &ExitWait {
        let pid = self.id();
        self.exit.get_or_insert_with(|| ExitWait::owned(pid))
    }
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        speedbackup_native_rs::check_deployed_tool(std::path::Path::new(command.get_program()))?;
        let reaper = reaper()?;
        Ok(Self {
            child: std::mem::ManuallyDrop::new(command.spawn()?),
            reaper,
            exit: None,
        })
    }
}
impl std::ops::Deref for OwnedChild {
    type Target = std::process::Child;
    fn deref(&self) -> &Self::Target {
        &self.child
    }
}
impl std::ops::DerefMut for OwnedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        // SAFETY: Drop has exclusive ownership. Move the child exactly once,
        // before any operation that could unwind, and never access it again.
        let mut child = unsafe { std::mem::ManuallyDrop::take(&mut self.child) };
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        let _ = child.kill();
        self.reaper
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((child, self.exit.take()));
        let _ = (&self.reaper.wake).write_all(&[1]);
    }
}

/// Cancellation is both state and a pollable event, so idle helpers never tick.
pub struct CancelEvent {
    flag: std::sync::atomic::AtomicBool,
    read: std::os::unix::net::UnixStream,
    write: std::os::unix::net::UnixStream,
}
impl CancelEvent {
    pub fn new() -> io::Result<Self> {
        let (read, write) = std::os::unix::net::UnixStream::pair()?;
        write.set_nonblocking(true)?;
        Ok(Self {
            flag: std::sync::atomic::AtomicBool::new(false),
            read,
            write,
        })
    }
    pub fn store(&self, value: bool, order: Ordering) {
        if value && !self.flag.swap(true, order) {
            let _ = (&self.write).write_all(&[1]);
        }
    }
    pub fn fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.read.as_raw_fd()
    }
}
impl std::ops::Deref for CancelEvent {
    type Target = std::sync::atomic::AtomicBool;
    fn deref(&self) -> &Self::Target {
        &self.flag
    }
}

pub fn wait_checked(
    child: &mut OwnedChild,
    timeout: Duration,
    check: impl FnMut() -> io::Result<()>,
) -> io::Result<std::process::ExitStatus> {
    wait_events(child, timeout, &[], check)
}
/// Open once while the caller still owns the unreaped child. Readiness is
/// only a wakeup: the owner retains sole responsibility for try_wait/reaping.
pub(crate) enum ExitWait {
    Native(Option<std::os::fd::OwnedFd>),
    Observer(WakeStream, std::sync::Arc<std::sync::atomic::AtomicBool>),
}
impl ExitWait {
    // Only direct children support waitid. Never apply this to owner/peer PIDs.
    fn owned(pid: u32) -> Self {
        let native = Self::new(pid);
        if native.fd().is_some()
            || std::env::var("SPEEDBACKUP_NATIVE_WAIT_BACKEND").as_deref() == Ok("poll")
        {
            return native;
        }
        // Keep the bounded fallback for fd/thread exhaustion.
        Self::observe_child(pid).unwrap_or(native)
    }

    fn observe_child(pid: u32) -> io::Result<Self> {
        let (read, notify) = WakeStream::pair()?;
        let failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failure = failed.clone();
        std::thread::Builder::new()
            .name("child-exit".into())
            .spawn(move || {
                unsafe extern "C" {
                    fn waitid(kind: i32, id: u32, info: *mut std::ffi::c_void, options: i32)
                        -> i32;
                }
                const P_PID: i32 = 1;
                const WEXITED: i32 = 4;
                const WNOWAIT: i32 = 0x01000000;
                // Linux siginfo_t is 128 bytes. WNOWAIT leaves status and PID
                // ownership with Child even across cancellation and timeout.
                let mut info = std::mem::MaybeUninit::<[u64; 16]>::uninit();
                loop {
                    let rc =
                        unsafe { waitid(P_PID, pid, info.as_mut_ptr().cast(), WEXITED | WNOWAIT) };
                    if rc == 0 {
                        let _ = (&notify).write_all(&[1]);
                        break;
                    }
                    if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                        // Closing the peer wakes poll once. Do not loop on POLLHUP
                        // if a restricted kernel rejects waitid.
                        failure.store(true, Ordering::Release);
                        break;
                    }
                }
            })?;
        Ok(Self::Observer(read, failed))
    }

    pub(crate) fn new(pid: u32) -> Self {
        Self::Native(
            if std::env::var("SPEEDBACKUP_NATIVE_WAIT_BACKEND").as_deref() == Ok("poll") {
                None
            } else {
                i32::try_from(pid)
                    .ok()
                    .and_then(speedbackup_native_rs::event_condition::exit_fd)
            },
        )
    }
    pub(crate) fn fd(&self) -> Option<i32> {
        use std::os::fd::AsRawFd;
        match self {
            Self::Native(fd) => fd.as_ref().map(AsRawFd::as_raw_fd),
            Self::Observer(reader, failed) => {
                (!failed.load(Ordering::Acquire)).then(|| reader.as_raw_fd())
            }
        }
    }
}
pub(crate) fn wait_activity(
    children: &[&ExitWait],
    events: &[i32],
    remaining: Duration,
    fallback_ms: u64,
) -> io::Result<()> {
    wait_set(children.iter().copied(), events, remaining, fallback_ms)
}
fn wait_set<'a>(
    children: impl ExactSizeIterator<Item = &'a ExitWait>,
    events: &[i32],
    remaining: Duration,
    fallback_ms: u64,
) -> io::Result<()> {
    let mut limit = remaining;
    let mut fds = Vec::with_capacity(children.len() + events.len());
    for child in children {
        if let Some(fd) = child.fd() {
            fds.push(PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            })
        } else {
            limit = limit.min(Duration::from_millis(fallback_ms));
        }
    }
    fds.extend(events.iter().map(|&fd| PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    }));
    let ms = limit.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
    if unsafe { poll(fds.as_mut_ptr(), fds.len() as _, ms) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    // A previous handler may complete its write after a subsequent install.
    // A stale byte is only a wakeup. The caller always rechecks CANCEL.
    if let Some((reader, _)) = SIGNAL_PIPE.get() {
        use std::os::fd::AsRawFd;
        if fds
            .iter()
            .any(|p| p.fd == reader.as_raw_fd() && p.revents & POLLIN != 0)
            && SignalWake::received() == 0
        {
            let _ = (&*reader).read(&mut [0u8; 256]);
        }
    }
    if fds.iter().any(|p| p.revents & 0x20 != 0) {
        return Err(io::Error::other("invalid wait descriptor"));
    }
    Ok(())
}

#[test]
fn event_wait_legacy_missing_child_still_wakes_on_control() -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (reader, mut writer) = std::os::unix::net::UnixStream::pair()?;
    writer.write_all(b"x")?;
    let start = Instant::now();
    wait_activity(
        &[&ExitWait::Native(None)],
        &[reader.as_raw_fd()],
        Duration::from_secs(3),
        2000,
    )?;
    assert!(start.elapsed() < Duration::from_secs(1));
    Ok(())
}

/// Wait on child completion, cancellation/output events, or the absolute timeout.
/// A cached observer survives retries and transfers to the reaper on drop.
pub fn wait_events(
    child: &mut OwnedChild,
    timeout: Duration,
    events: &[std::os::fd::RawFd],
    mut check: impl FnMut() -> io::Result<()>,
) -> io::Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        check()?;
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
            _ => {}
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "child timeout"));
        }
        let descriptor = child.exit_event();
        wait_activity(
            &[descriptor],
            events,
            deadline.saturating_duration_since(Instant::now()),
            10,
        )?;
    }
}

fn trace_open() -> Option<File> {
    let path = std::env::var_os("SPEEDBACKUP_BOUNDED_LOG").filter(|p| !p.is_empty())?;
    match fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => Some(f),
        Err(e) => {
            eprintln!("NATIVE_BOUNDED_LOG_FAILED stage=open error={}", e);
            None
        }
    }
}
fn trace(file: &mut Option<File>, line: String) {
    if let Some(f) = file {
        if let Err(e) = writeln!(f, "{}", line) {
            eprintln!("NATIVE_BOUNDED_LOG_FAILED stage=write error={}", e);
            *file = None;
        }
    }
}

pub fn bounded(args: &[String]) -> i32 {
    if args.len() < 4 {
        return 2;
    }
    let ms = match args[0].parse::<u64>() {
        Ok(v) if v <= 600_000 => v,
        _ => return 2,
    };
    // Recursive supervisors are not meaningful. Only this executable is launched.
    if matches!(args[3].as_str(), "bounded-run" | "facts-result") {
        return 2;
    }
    let output = match File::create(&args[2]) {
        Ok(f) => f,
        Err(_) => return 1,
    };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return 1,
    };
    let start = Instant::now();
    use std::os::fd::AsRawFd;
    let wake = match SignalWake::install() {
        Ok(v) => v,
        Err(_) => return 125,
    };
    let mut child = match OwnedChild::spawn(
        Command::new(exe)
            .arg("speedscan")
            .args(&args[3..])
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(Stdio::inherit()),
    ) {
        Ok(c) => c,
        Err(_) => return 1,
    };
    let pid = child.id() as i32;
    let backend = if std::env::var("SPEEDBACKUP_NATIVE_WAIT_BACKEND").as_deref() == Ok("poll") {
        "waitpid"
    } else {
        "pidfd-or-waitpid"
    };
    let mut diagnostic = trace_open();
    trace(
        &mut diagnostic,
        format!(
            "NATIVE_BOUNDED_BEGIN tag={} pid={} timeoutMs={} backend={}",
            args[1], pid, ms, backend
        ),
    );
    let result = wait_events(
        &mut child,
        Duration::from_millis(ms),
        &[wake.0.as_raw_fd()],
        || {
            if CANCEL.load(Ordering::Relaxed) != 0 {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(())
            }
        },
    );
    let rc = match result {
        Ok(status) => status.code().unwrap_or(128 + status.signal().unwrap_or(0)),
        Err(error) => {
            // Preserve TERM grace, then KILL grace, and retain ownership throughout.
            unsafe {
                kill(pid, SIGTERM);
            }
            if wait_checked(&mut child, Duration::from_millis(700), || Ok(())).is_err() {
                unsafe {
                    kill(pid, SIGKILL);
                }
                if wait_checked(&mut child, Duration::from_millis(700), || Ok(())).is_err() {
                    eprintln!("NATIVE_BOUNDED_UNREAPED pid={pid}");
                }
            }
            let cancel = CANCEL.load(Ordering::Relaxed);
            if cancel != 0 {
                128 + cancel
            } else if error.kind() == io::ErrorKind::TimedOut {
                124
            } else {
                125
            }
        }
    };
    let done = format!(
        "NATIVE_BOUNDED_DONE tag={} pid={} rc={} elapsedMs={} backend={}",
        args[1],
        pid,
        rc,
        start.elapsed().as_millis(),
        backend
    );
    if rc != 0 {
        eprintln!("{}", done);
    }
    trace(&mut diagnostic, done);
    rc
}

fn regular(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "regular file required",
        )),
    }
}
fn read_regular(path: &Path) -> io::Result<File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            speedbackup_native_rs::O_NOFOLLOW_NATIVE
                | speedbackup_native_rs::O_NONBLOCK
                | speedbackup_native_rs::O_CLOEXEC,
        )
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "regular file required",
        ));
    }
    Ok(file)
}
fn remove(path: &Path) -> io::Result<()> {
    if regular(path)? {
        fs::remove_file(path)?;
    }
    Ok(())
}
fn preserve(src: &Path, dir: &Path, name: &str) -> io::Result<String> {
    if !regular(src)? || fs::metadata(src)?.len() == 0 {
        return Ok("none".into());
    }
    let dst = dir.join(name);
    if dst.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "detail exists",
        ));
    }
    // create_new prevents following a concurrently introduced symlink.
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dst)?;
    io::copy(&mut read_regular(src)?, &mut out)?;
    Ok(name.into())
}
struct Facts {
    ok: bool,
    rows: usize,
    detail: String,
    summary: String,
}
fn result(args: &[String]) -> io::Result<Facts> {
    if args.len() != 9 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "arguments"));
    }
    let data = Path::new(&args[0]);
    let sum = Path::new(&args[1]);
    let dir = Path::new(&args[5]);
    let stem = &args[6];
    if !stem.starts_with("speedscan_")
        || stem.contains('/')
        || stem.contains('\\')
        || stem.contains("..")
        || !dir.is_dir()
        || data == sum
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "scope"));
    }
    // Only diagnostic files under the explicitly supplied scratch/log directories.
    let scratch = fs::canonicalize(&args[8])?;
    let logs = fs::canonicalize(dir)?;
    for p in [data, sum] {
        let parent = fs::canonicalize(p.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
        if parent != scratch && parent != logs {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "outside scope"));
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !name.starts_with(stem) && !name.starts_with(&format!(".{}", stem)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "file name"));
        }
        regular(p)?;
    }
    let mut rows = 0;
    if regular(data)? {
        for line in BufReader::new(read_regular(data)?).split(b'\n') {
            if line?.starts_with(args[7].as_bytes()) {
                rows += 1;
            }
        }
    }
    let mut summary = Vec::new();
    if regular(sum)? {
        read_regular(sum)?.take(700).read_to_end(&mut summary)?;
    }
    let summary = String::from_utf8_lossy(&summary).replace(['\n', '\r'], "|");
    let ok = args[2] == "0" && regular(data)? && fs::metadata(data)?.len() > 0;
    let detail = if ok && args[3] == "1" {
        format!(
            "kept:{}",
            data.file_name()
                .ok_or(io::ErrorKind::InvalidInput)?
                .to_string_lossy()
        )
    } else if !ok && args[4] == "1" {
        let a = preserve(data, dir, &format!("{}.error.tsv", stem))?;
        let b = preserve(sum, dir, &format!("{}.error.summary.txt", stem))?;
        format!("error:{},{}", a, b)
    } else if ok {
        "summary-only".into()
    } else {
        "none".into()
    };
    if !(ok && args[3] == "1") {
        remove(data)?;
        remove(sum)?;
    }
    Ok(Facts {
        ok,
        rows,
        detail,
        summary,
    })
}
pub fn facts_result(args: &[String]) -> i32 {
    let run = result(args).and_then(|r| {
        writeln!(
            io::stdout().lock(),
            "status={}\nrows={}\ndetail={}\nsummary={}",
            if r.ok { "ok" } else { "fail" },
            r.rows,
            r.detail,
            r.summary
        )
    });
    match run {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("FACTS_RESULT_FAILED {}", e);
            1
        }
    }
}

pub fn prune_legacy(args: &[String]) -> i32 {
    if args.len() != 1 || args[0] != speedbackup_native_rs::host_path!("/.r/t") {
        return 2;
    }
    let base = Path::new(&args[0]);
    if !base.exists() {
        return 0;
    }
    if !speedbackup_native_rs::host_identity(&base).unwrap_or(false) {
        return 1;
    }
    let entries = match fs::read_dir(base) {
        Ok(e) => e,
        Err(_) => return 1,
    };
    let mut removed = 0;
    let mut retained = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        let p = e.path();
        let kind = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if !kind.is_dir() || kind.is_symlink() {
            continue;
        }
        let res = if let Some(raw) = name.strip_prefix(".smbclient_pids_") {
            let pid = match raw.parse::<u32>() {
                Ok(p) if p > 1 => p,
                _ => {
                    retained += 1;
                    continue;
                }
            };
            if Path::new(&format!("/proc/{}", pid)).exists() {
                retained += 1;
                continue;
            }
            fs::remove_dir_all(&p)
        } else if [
            ".speedbackup_process_observer_batch_state",
            ".speedbackup_uid_netblock_state",
            ".speedbackup_wakeblock_state",
            ".speedbackup_notify_state",
        ]
        .contains(&name.as_ref())
        {
            fs::remove_dir(&p)
        } else {
            continue;
        };
        if res.is_ok() {
            removed += 1
        } else {
            retained += 1
        }
    }
    println!(
        "TMPDIR_ROOT_NAMESPACE_PRUNE removed={} retained={} legacyOnly=1 backend=rust",
        removed, retained
    );
    0
}

#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    #[test]
    fn legacy_exit_is_event_driven_and_status_remains_owned() -> io::Result<()> {
        verify_idle_child(true)
    }

    #[test]
    fn automatic_child_backend_has_no_idle_tick() -> io::Result<()> {
        if std::env::var("SPEEDBACKUP_NATIVE_WAIT_BACKEND").as_deref() == Ok("poll") {
            return Ok(());
        }
        verify_idle_child(false)
    }

    fn verify_idle_child(force_legacy: bool) -> io::Result<()> {
        let mut child = OwnedChild::spawn(
            Command::new("/system/bin/sh")
                .args(["-c", "read line; exit 37"])
                .stdin(Stdio::piped()),
        )?;
        if force_legacy {
            child.exit = Some(ExitWait::observe_child(child.id())?);
        }
        let backend = match child.exit_event() {
            ExitWait::Observer(..) => "waitid",
            ExitWait::Native(Some(_)) => "pidfd",
            ExitWait::Native(None) => panic!("missing exit event"),
        };
        let mut checks = 0;
        let mut input = child.stdin.take().unwrap();
        let err = wait_checked(&mut child, Duration::from_millis(220), || {
            checks += 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        eprintln!("{backend} idle 220ms checks={checks}");
        assert!(checks <= 3, "unexpected idle checks: {checks}");
        input.write_all(b"done\n")?;
        let start = Instant::now();
        let status = wait_checked(&mut child, Duration::from_secs(5), || Ok(()))?;
        assert_eq!(status.code(), Some(37));
        assert!(start.elapsed() < Duration::from_secs(2));
        Ok(())
    }
    #[test]
    fn completion_and_timeout() {
        let mut child =
            OwnedChild::spawn(Command::new("/system/bin/sh").args(["-c", "exit 7"])).unwrap();
        assert_eq!(
            wait_checked(&mut child, Duration::from_secs(2), || Ok(()))
                .unwrap()
                .code(),
            Some(7)
        );
        let mut child =
            OwnedChild::spawn(Command::new("/system/bin/sh").args(["-c", "exec sleep 30"]))
                .unwrap();
        let start = Instant::now();
        assert_eq!(
            wait_checked(&mut child, Duration::from_millis(50), || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        drop(child);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn cancellation_wakes_wait() {
        let cancel = std::sync::Arc::new(CancelEvent::new().unwrap());
        let flag = cancel.clone();
        let mut child =
            OwnedChild::spawn(Command::new("/system/bin/sh").args(["-c", "exec sleep 30"]))
                .unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            flag.store(true, Ordering::Release);
        });
        let start = Instant::now();
        let result = wait_events(&mut child, Duration::from_secs(30), &[cancel.fd()], || {
            if cancel.load(Ordering::Acquire) {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(start.elapsed() < Duration::from_secs(2));
        writer.join().unwrap();
    }
}

fn enabled(value: &str) -> bool {
    !matches!(
        value,
        "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disabled" | "DISABLED"
    )
}
fn decimal<'a>(value: &'a str, default: &'a str) -> &'a str {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        default
    } else {
        value
    }
}
fn kv(s: &str) -> String {
    s.replace(['\r', '\n', '\t', ' '], "_")
        .replace('=', "％3D")
        .chars()
        .take(700)
        .collect()
}
fn exclusions(pack: &str, options: &[String]) -> String {
    let mut out = String::new();
    for arg in options {
        let Some(raw) = arg.strip_prefix("--exclude=") else {
            continue;
        };
        if raw == pack {
            continue;
        }
        let value = raw
            .strip_prefix(pack)
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(raw);
        if !matches!(value, "" | ".") {
            out.push_str(value);
            out.push('\n')
        }
    }
    out
}
struct PrivateDir(std::path::PathBuf);
impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn diagnostic(args: &[String]) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use std::time::{SystemTime, UNIX_EPOCH};
    let [scratch, log, keep, error, kind, normal, on_error, max, timeout, package, entry, reason, base, root, label, extra @ ..] =
        args
    else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let media = kind == "media";
    let pack = kind == "pack";
    if !media && !pack && kind != "root" {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let pre = reason == "pre" || reason.starts_with("pre-") || reason.starts_with("backup-pre");
    if !enabled(if pre || media { normal } else { on_error }) {
        return Ok(());
    }
    let dir = Path::new(log);
    if !dir.symlink_metadata()?.is_dir() || !Path::new(scratch).symlink_metadata()?.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let root = if pack {
        if label.is_empty() {
            return Ok(());
        }
        format!("{root}/{label}")
    } else {
        root.clone()
    };
    if !Path::new(&root).is_dir() {
        return Ok(());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_nanos();
    let owner = if package.is_empty() {
        base.rsplit('/').next().unwrap_or("root")
    } else {
        package
    };
    let safe: String = format!("{owner}_{label}_{reason}")
        .chars()
        .take(120)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let (name, cmd, prefix) = if media {
        ("app_media_index", "app-media-index", "APP_MEDIA_INDEX_ROW")
    } else {
        ("tree_pack_plan", "tree-pack-plan", "PACK_PLAN_ROW")
    };
    let stem = format!("speedscan_{name}_{safe}_{}_{now}", std::process::id());
    let temp = Path::new(scratch).join(format!(".{stem}"));
    fs::DirBuilder::new().mode(0o700).create(&temp)?;
    let temp = PrivateDir(temp);
    let data = temp.0.join(format!("{stem}.tsv"));
    let sum = temp.0.join(format!("{stem}.summary.txt"));
    let path = |p: &Path| p.to_string_lossy().into_owned();
    let max = decimal(max, "20000");
    let depth = decimal(base, "4");
    let mut child = vec![
        decimal(timeout, "5000").into(),
        format!("{name}_{}", kv(reason)),
        path(&sum),
        cmd.into(),
        root.clone(),
        path(&data),
    ];
    if media {
        child.extend([depth.into(), max.into(), "-".into()]);
    } else {
        let file = temp.0.join("exclude");
        fs::write(
            &file,
            if pack {
                exclusions(label, extra)
            } else {
                String::new()
            },
        )?;
        child.extend([path(&file), max.into()]);
    }
    let rc = bounded(&child);
    let keep = enabled(keep);
    let error = enabled(error);
    let receipt = result(&[
        path(&data),
        path(&sum),
        rc.to_string(),
        u8::from(keep).to_string(),
        u8::from(error).to_string(),
        log.clone(),
        stem.clone(),
        prefix.into(),
        path(&temp.0),
    ])?;
    if receipt.ok && keep {
        preserve(&data, dir, &format!("{stem}.tsv"))?;
        preserve(&sum, dir, &format!("{stem}.summary.txt"))?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .mode(0o600)
        .append(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join("speedscan_native_facts_summary.log"))?;
    let mut line = String::new();
    if file.metadata()?.len() == 0 {
        line.push_str(&format!("# SpeedBackup speedscan native facts summary\n# policy=summary-log detailDefault={} errorDetailDefault={}\n# generatedUnixNs={now}\n",u8::from(keep),u8::from(error)))
    }
    let label_key = if pack { "pack" } else { "label" };
    let depth = if media {
        format!(" maxDepth={depth}")
    } else {
        String::new()
    };
    let status = if receipt.ok {
        "ok".to_owned()
    } else {
        format!("fail rc={rc} optional=1")
    };
    line.push_str(&format!("type={cmd} status={status} reason={} root={} {label_key}={} entry={} rows={}{} maxRows={max} detail={} summary={}\n",kv(reason),kv(&root),kv(label),kv(entry),receipt.rows,depth,kv(&receipt.detail),kv(&receipt.summary)));
    file.write_all(line.as_bytes())
}
pub(super) fn facts_command(args: &[String]) -> i32 {
    match diagnostic(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("NATIVE_FACTS_FAILED {e}");
            1
        }
    }
}
#[cfg(test)]
mod fact_tests {
    use super::*;
    #[test]
    fn exclusion_scope() {
        assert_eq!(
            exclusions(
                "pkg",
                &[
                    "--exclude=pkg/cache".into(),
                    "--exclude=pkg".into(),
                    "--exclude=pkg2/cache".into(),
                    "--exclude=.".into(),
                    "--other".into()
                ]
            ),
            "cache\npkg2/cache\n"
        );
        assert_eq!(decimal("3s", "5000"), "5000");
        assert!(!enabled("OFF"));
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Group<'a> {
    Number(&'a str),
    Summary,
    Detail(&'a str, &'a str),
}
fn group(name: &str, all: bool) -> Option<Group<'static>> {
    for prefix in [
        "speedscan_tree_pack_plan_",
        "speedscan_app_media_index_",
        "speedscan_restore_tree_verify_",
    ] {
        if name.starts_with(prefix) && name.ends_with(".summary.txt") {
            return Some(Group::Summary);
        }
    }
    if all {
        for base in [
            "compress",
            "extract",
            "checksum",
            "app_state_stdinput",
            "verify_app_state_stdinput",
        ] {
            if name
                .strip_prefix(base)
                .and_then(|s| s.strip_prefix('_'))
                .and_then(|s| s.strip_suffix(".log"))
                .is_some_and(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
            {
                return Some(Group::Number(base));
            }
        }
        for (pattern, dest) in [
            (
                "process_observer_foreground_",
                "process_observer_foreground_details.log",
            ),
            ("process_observer_top_", "process_observer_top_details.log"),
            ("package_live_state_", "package_live_state_details.log"),
            (
                "package_install_snapshot_",
                "package_install_snapshot_details.log",
            ),
            (
                "package_restriction_snapshot_",
                "package_restriction_snapshot_details.log",
            ),
            ("uid_live_state_", "uid_live_state_details.log"),
            ("uid_observer_probe_", "uid_observer_probe_details.log"),
            ("cgroup_proc_snapshot_", "cgroup_proc_snapshot_details.log"),
            ("cgroup_kill_pid_list_", "cgroup_kill_pid_list_details.log"),
            ("cgroup_native_kill_", "cgroup_native_kill_details.log"),
        ] {
            if name.starts_with(pattern) && name.ends_with(".txt") {
                return Some(Group::Detail(pattern, dest));
            }
        }
    }
    None
}
pub(crate) fn same_file(a: &Path, b: &Path) -> io::Result<bool> {
    if !regular(a)? || fs::metadata(a)?.len() != fs::metadata(b)?.len() {
        return Ok(false);
    }
    let (mut l, mut r) = (read_regular(a)?, read_regular(b)?);
    let (mut left, mut right) = ([0; 8192], [0; 8192]);
    loop {
        let n = l.read(&mut left)?;
        if n == 0 {
            return Ok(true);
        }
        r.read_exact(&mut right[..n])?;
        if left[..n] != right[..n] {
            return Ok(false);
        }
    }
}
fn merge_folder(dir: &Path, all: bool) -> io::Result<usize> {
    use std::os::unix::fs::MetadataExt;
    if !dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("run_"))
        || !dir.is_absolute()
        || !dir.symlink_metadata()?.is_dir()
        || dir.parent().is_none()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let file = entry?;
        if file.file_type()?.is_file() {
            if let Ok(name) = file.file_name().into_string() {
                if !name.chars().any(char::is_control) {
                    names.push(name)
                }
            }
        }
    }
    names.sort();
    let mut count = 0;
    for name in names {
        let src = dir.join(&name);
        if all && name == "command.log" && regular(&src)? && src.symlink_metadata()?.len() == 0 {
            remove(&src)?;
            continue;
        }
        let Some(bucket) = group(&name, all) else {
            continue;
        };
        let (dest, header) = match bucket {
            Group::Number(base) => (format!("{base}.log"), String::new()),
            Group::Summary => (
                "speedscan_native_facts_summary.log".into(),
                "# SpeedBackup speedscan native facts summary\n# policy=summary-log-consolidated\n"
                    .into(),
            ),
            Group::Detail(prefix, file) => (
                file.into(),
                format!("# SpeedBackup consolidated debug detail\n# pattern={prefix}*.txt\n"),
            ),
        };
        let dst = dir.join(dest);
        let mut input = read_regular(&src)?;
        let before = input.metadata()?;
        let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec());
        let numbered = matches!(bucket, Group::Number(_));
        if !numbered || !same_file(&dst, &src)? {
            let mut output = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(
                    speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
                )
                .open(&dst)?;
            let meta = output.metadata()?;
            if !meta.is_file() || meta.ino() == before.ino() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if meta.len() == 0 {
                output.write_all(header.as_bytes())?
            }
            let (tag, size) = if numbered {
                ("MERGED ", String::new())
            } else {
                ("", format!(" size={}", before.len()))
            };
            writeln!(output, "\n===== {tag}{name} BEGIN{size} =====")?;
            let written = io::copy(
                &mut Read::by_ref(&mut input).take(before.len()),
                &mut output,
            )?;
            if written != before.len() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            writeln!(output, "===== {tag}{name} END =====")?;
            output.sync_all()?;
        }
        if stamp(&before) == stamp(&src.symlink_metadata()?) {
            remove(&src)?;
            count += 1
        }
    }
    Ok(count)
}
pub(super) fn merge_logs(args: &[String]) -> i32 {
    let [dir, all] = args else { return 2 };
    match merge_folder(Path::new(dir), all == "1") {
        Ok(count) => {
            i32::from(writeln!(io::stdout().lock(), "DEBUG_MERGED files={count}").is_err())
        }
        Err(e) => {
            eprintln!("DEBUG_MERGE_FAILED {e}");
            1
        }
    }
}
#[cfg(test)]
mod merge_tests {
    use super::*;
    #[test]
    fn scoped_sources() {
        assert!(group("compress_001.log", false).is_none());
        assert!(group("compress_001.log", true).is_some());
        assert!(group("compress_00a.log", true).is_none());
        assert!(group("speedscan_app_media_index_1.summary.txt", false).is_some());
        assert!(group("speedscan_native_facts_summary.log", true).is_none());
    }
}

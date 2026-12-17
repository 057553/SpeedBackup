// Keep output failure handling active inside library modules too.
pub static OUTPUT_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn output_status(rc: i32) -> i32 {
    if rc == 0 && OUTPUT_FAILED.load(std::sync::atomic::Ordering::Relaxed) {
        1
    } else {
        rc
    }
}
macro_rules! checked_output {
    ($op:ident, $($arg:tt)*) => {{
        use std::io::Write as _;
        if $op!(std::io::stdout().lock(), $($arg)*).is_err() {
            $crate::OUTPUT_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }};
}
macro_rules! println {
    () => { checked_output!(writeln, "") };
    ($($arg:tt)*) => { checked_output!(writeln, $($arg)*) };
}
#[allow(unused_macros)]
macro_rules! print {
    ($($arg:tt)*) => { checked_output!(write, $($arg)*) };
}
macro_rules! eprintln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}
#[path = "storage/dir_fingerprint.rs"]
pub mod dir_fingerprint;
#[path = "ui/display_size.rs"]
pub mod display_size;
#[path = "runtime/event_condition.rs"]
pub mod event_condition;
#[path = "storage/file_rpc_plan.rs"]
pub mod file_rpc_plan;
#[path = "runtime/handoff.rs"]
pub mod handoff;
#[path = "runtime/proc_stat.rs"]
pub mod proc_stat;
#[path = "runtime/signal_wait.rs"]
pub mod signal_wait;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Run two independent reads, with at most one extra thread. A resource
/// shortage retains serial execution. Never replay a started request.
pub fn read_pair<A: Send, B>(
    left: impl Fn() -> A + Sync,
    right: impl FnOnce() -> B,
) -> io::Result<(A, B)> {
    std::thread::scope(|scope| {
        match std::thread::Builder::new()
            .name("sb-query".into())
            .spawn_scoped(scope, &left)
        {
            Ok(worker) => {
                let b = right();
                let a = worker
                    .join()
                    .map_err(|_| io::Error::other("query worker failed"))?;
                Ok((a, b))
            }
            Err(_) => Ok((left(), right())),
        }
    })
}

#[test]
fn independent_reads_overlap_and_join_on_failure() -> io::Result<()> {
    use std::sync::mpsc::channel;
    let (send, recv) = channel();
    let (a, b) = read_pair(
        || send.send(7).is_ok(),
        || recv.recv_timeout(Duration::from_secs(3)),
    )?;
    assert!(a);
    assert_eq!(b, Ok(7));
    let complete = std::sync::atomic::AtomicBool::new(false);
    let (failed, _) = read_pair(
        || {
            std::thread::sleep(Duration::from_millis(5));
            complete.store(true, std::sync::atomic::Ordering::Release);
            Err::<(), _>(74)
        },
        || Err::<(), _>(1),
    )?;
    assert_eq!(failed, Err(74));
    assert!(complete.load(std::sync::atomic::Ordering::Acquire));
    Ok(())
}

pub fn metadata_workers() -> usize {
    std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2)
        .clamp(2, 4)
}
/// Each chunk has a single owner. Merge in slice order, including errors.
/// Only use for independent reads or disjoint staging files.
pub fn ordered_io<T: Sync, U: Send>(rows: &[T], f: impl Fn(&T) -> U + Sync) -> io::Result<Vec<U>> {
    ordered_io_limit(rows, 4, f)
}
pub fn ordered_io_limit<T: Sync, U: Send>(
    rows: &[T],
    limit: usize,
    f: impl Fn(&T) -> U + Sync,
) -> io::Result<Vec<U>> {
    let workers = limit.clamp(1, 4);
    if rows.len() < 4 || workers == 1 {
        return Ok(rows.iter().map(f).collect());
    }
    std::thread::scope(|s| {
        let run = |part: &[T]| part.iter().map(&f).collect::<Vec<_>>();
        let mut parts = rows.chunks(rows.len().div_ceil(workers));
        let first = parts.next().unwrap_or_default();
        let mut pending = Vec::new();
        for part in parts {
            let work = run;
            let handle = std::thread::Builder::new()
                .name("sb-io".into())
                .spawn_scoped(s, move || work(part));
            pending.push((part, handle));
        }
        let mut result = run(first);
        let mut failed = false;
        for (part, handle) in pending {
            match handle {
                Ok(h) => match h.join() {
                    Ok(v) => result.extend(v),
                    Err(_) => failed = true,
                },
                Err(_) => result.extend(run(part)),
            }
        }
        if failed {
            return Err(io::Error::other("I/O worker failed"));
        }
        Ok(result)
    })
}
#[test]
fn bounded_io_merges_in_input_order() -> io::Result<()> {
    let rows = (0..43).collect::<Vec<_>>();
    let result = ordered_io(&rows, |i| {
        if *i == 0 {
            std::thread::sleep(Duration::from_millis(8));
        }
        (*i, std::thread::current().id())
    })?;
    assert_eq!(rows, result.iter().map(|p| p.0).collect::<Vec<_>>());
    assert!(result.iter().map(|p| p.1).collect::<HashSet<_>>().len() <= 4);
    Ok(())
}
pub const BUILD_VERSION: &str = env!("SPEEDBACKUP_BUILD_VERSION");

/// Independent functional versions embedded at compile time.
pub mod versions {
    pub const CGFREEZER: &str = env!("SPEEDBACKUP_CGFREEZER_VERSION");
    pub const EVENTWAIT: &str = env!("SPEEDBACKUP_EVENTWAIT_VERSION");
    pub const FILEWATCH: &str = env!("SPEEDBACKUP_FILEWATCH_VERSION");
    pub const NETWATCH: &str = env!("SPEEDBACKUP_NETWATCH_VERSION");
    pub const PROCWAIT: &str = env!("SPEEDBACKUP_PROCWAIT_VERSION");
    pub const SPEEDSCAN: &str = env!("SPEEDBACKUP_SPEEDSCAN_VERSION");
    pub const UIDEXEC: &str = env!("SPEEDBACKUP_UIDEXEC_VERSION");
    pub const UNIXSOCK: &str = env!("SPEEDBACKUP_UNIXSOCK_VERSION");
}

pub const APPLET_VERSIONS: [(&str, &str); 8] = [
    ("cgfreezer", versions::CGFREEZER),
    ("eventwait", versions::EVENTWAIT),
    ("filewatch", versions::FILEWATCH),
    ("netwatch", versions::NETWATCH),
    ("procwait", versions::PROCWAIT),
    ("speedscan", versions::SPEEDSCAN),
    ("uidexec", versions::UIDEXEC),
    ("unixsock", versions::UNIXSOCK),
];
pub const PATH_MAX_SAFE: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const SIGTERM: c_int = 15;
pub const SIGKILL: c_int = 9;
pub const F_OK: c_int = 0;
pub const W_OK: c_int = 2;
pub const R_OK: c_int = 4;

#[cfg(target_arch = "aarch64")]
pub const SYS_PIDFD_OPEN: c_long = 434;
#[cfg(target_arch = "x86_64")]
pub const SYS_PIDFD_OPEN: c_long = 434;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub const SYS_PIDFD_OPEN: c_long = 434;

extern "C" {
    pub fn syscall(num: c_long, ...) -> c_long;
    pub fn close(fd: c_int) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_long, timeout: c_int) -> c_int;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn fork() -> c_int;
    pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    pub fn execvp(file: *const c_char, argv: *const *const c_char) -> c_int;
    pub fn access(path: *const c_char, mode: c_int) -> c_int;
}

pub fn monotonic_ms(start: &Instant) -> u128 {
    start.elapsed().as_millis()
}
pub fn wall_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// C parity for eventwait parse_int(): strtol base10, allow leading
/// whitespace, require full suffix consumption, accept 0..=86400000 only.
/// Invalid input returns the caller supplied fallback.
pub fn parse_eventwait_int(s: Option<&str>, fallback: i64) -> i64 {
    let raw = match s {
        Some(v) if !v.is_empty() => v,
        _ => return fallback,
    };
    let left = raw.trim_start_matches([' ', '\t', '\r', '\n', '\u{000b}', '\u{000c}']);
    if left.is_empty() {
        return fallback;
    }
    match left.parse::<i64>() {
        Ok(v) if (0..=86_400_000).contains(&v) => v,
        _ => fallback,
    }
}
/// Faithful port of strerror(errno): Rust's io::Error Display appends
/// "(os error N)" which C's strerror() never does; strip that suffix so
/// printed error text matches C exactly.
pub fn c_strerror(e: &std::io::Error) -> String {
    let s = e.to_string();
    if let Some(pos) = s.find(" (os error ") {
        s[..pos].to_string()
    } else {
        s
    }
}
pub fn parse_u64_default(s: Option<&str>, fallback: u64) -> u64 {
    let raw = match s {
        Some(v) if !v.is_empty() && v != "-" => v.as_bytes(),
        _ => return fallback,
    };
    let mut i = 0usize;
    while i < raw.len() && matches!(raw[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        i += 1;
    }
    if i >= raw.len() {
        return fallback;
    }
    let neg = if raw[i] == b'+' {
        i += 1;
        false
    } else if raw[i] == b'-' {
        i += 1;
        true
    } else {
        false
    };
    let start = i;
    let mut v: u128 = 0;
    while i < raw.len() && raw[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((raw[i] - b'0') as u128);
        if v > u64::MAX as u128 {
            return fallback;
        }
        i += 1;
    }
    if i == start || i != raw.len() {
        return fallback;
    }
    let u = v as u64;
    if neg {
        0u64.wrapping_sub(u)
    } else {
        u
    }
}

pub fn tsv_sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\t' || c == '\n' || c == '\r' {
                '_'
            } else {
                c
            }
        })
        .collect()
}
pub fn shell_sanitize(s: &str) -> String {
    // cgfreezer.c sanitize_print() is byte-oriented and caps at 1800 input
    // bytes. Every non-printable/non-ASCII byte becomes one underscore, so a
    // multi-byte UTF-8 character intentionally expands to multiple '_'.
    if s.is_empty() {
        return "-".to_string();
    }
    let mut out = String::new();
    for &c in s.as_bytes().iter().take(1800) {
        if c == b'\n' || c == b'\r' || c == b'\t' || c == b' ' {
            out.push('_');
        } else if (0x21..=0x7e).contains(&c) {
            out.push(c as char);
        } else {
            out.push('_');
        }
    }
    out
}
pub fn file_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}
pub fn file_nonempty(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false)
}
pub fn socket_ready(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}
pub fn pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { kill(pid, 0) };
    rc == 0 || io::Error::last_os_error().raw_os_error() == Some(1)
}
pub fn pidfd_open(pid: i32) -> io::Result<c_int> {
    if pid <= 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad pid"));
    }
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_int, 0 as c_int) } as c_int;
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn wait_pid_exit_pidfd(pid: i32, timeout_ms: i64, tag: &str) -> Option<i32> {
    wait_pinned_pidfd(pid, timeout_ms, tag, wait_pid_identity(pid).ok()?)
}
fn wait_pinned_pidfd(pid: i32, timeout_ms: i64, tag: &str, expected: u64) -> Option<i32> {
    let safe_tag = if tag.is_empty() { "pid_exit" } else { tag };
    let fd = match pidfd_open(pid) {
        Ok(fd) => fd,
        Err(_) => return None,
    };
    if wait_pid_identity(pid).ok() != Some(expected) {
        unsafe { close(fd) };
        return None;
    }
    let start = Instant::now();
    loop {
        let wait_ms = if timeout_ms > 0 {
            let elapsed = start.elapsed().as_millis() as i64;
            if elapsed >= timeout_ms {
                unsafe { close(fd) };
                println!("timeout\t124\t{}\tpidfd-timeout", safe_tag);
                return Some(124);
            }
            (timeout_ms - elapsed) as i32
        } else {
            -1
        };
        let mut pfd = PollFd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        let r = unsafe { poll(&mut pfd as *mut PollFd, 1, wait_ms) };
        if r > 0 {
            unsafe { close(fd) };
            println!("done\t0\t{}\tpid-exit-pidfd", safe_tag);
            return Some(0);
        }
        if r == 0 {
            unsafe { close(fd) };
            println!("timeout\t124\t{}\tpidfd-timeout", safe_tag);
            return Some(124);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        unsafe { close(fd) };
        return None;
    }
}
pub fn wait_pid_identity(pid: i32) -> io::Result<u64> {
    // A task can disappear between open and read. Linux then returns ESRCH
    // instead of ENOENT. Confirm absence separately before normalizing it.
    let stat = match std::fs::read_to_string(format!("/proc/{}/stat", pid)) {
        Err(e)
            if e.raw_os_error() == Some(3)
                && unsafe { kill(pid, 0) } < 0
                && io::Error::last_os_error().raw_os_error() == Some(3) =>
        {
            return Err(io::ErrorKind::NotFound.into())
        }
        result => result?,
    };
    let fields = stat
        .rsplit_once(')')
        .map(|(_, tail)| tail)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "proc stat comm"))?;
    fields
        .split_whitespace()
        .nth(19)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "proc stat starttime"))
}
// Android kernels predating pidfd can signal task exit via POLLHUP on
// a disabled software dummy event. No counters, samples or tracepoints.
// A mapped ring is required: without it poll can report HUP immediately.
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
struct ExitHint {
    fd: File,
    map: *mut c_void,
    size: usize,
}
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
impl ExitHint {
    fn open(pid: i32) -> Option<Self> {
        use std::os::fd::FromRawFd;
        unsafe extern "C" {
            fn getpagesize() -> c_int;
            fn mmap(
                addr: *mut c_void,
                len: usize,
                prot: c_int,
                flags: c_int,
                fd: c_int,
                offset: i64,
            ) -> *mut c_void;
        }
        // PERF_ATTR_SIZE_VER0. type=SOFTWARE, config=DUMMY, disabled,
        // exclude_kernel, exclude_hv. Bind only the specified thread.
        let mut attr = [0u64; 8];
        attr[0] = 1 | (64 << 32);
        attr[1] = 9;
        attr[5] = 1 | (1 << 5) | (1 << 6);
        let size = usize::try_from(unsafe { getpagesize() })
            .ok()?
            .checked_mul(2)?;
        let raw = unsafe { syscall(241, attr.as_ptr(), pid, -1i32, -1i32, 8u64) } as c_int;
        if raw < 0 {
            return None;
        }
        let fd = unsafe { File::from_raw_fd(raw) };
        let map = unsafe { mmap(std::ptr::null_mut(), size, 3, 1, raw, 0) };
        if map as isize == -1 {
            return None;
        }
        Some(Self { fd, map, size })
    }
}
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
impl Drop for ExitHint {
    fn drop(&mut self) {
        unsafe extern "C" {
            fn munmap(addr: *mut c_void, len: usize) -> c_int;
        }
        unsafe {
            munmap(self.map, self.size);
        }
    }
}

pub fn wait_pid_exit_poll(pid: i32, timeout_ms: i64, tag: &str) -> i32 {
    let safe_tag = if tag.is_empty() { "pid_exit" } else { tag };
    if pid <= 0 {
        return 2;
    }
    if !pid_alive(pid) {
        println!("done\t0\t{}\tpid-exit", safe_tag);
        return 0;
    }
    let identity = wait_pid_identity(pid);

    let expected = match identity {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("done\t0\t{}\tpid-exit", safe_tag);
            return 0;
        }
        Err(_) => return 4,
    };
    if let Some(rc) = wait_pinned_pidfd(pid, timeout_ms, safe_tag, expected) {
        return rc;
    }
    let start = Instant::now();
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    let mut hint = ExitHint::open(pid);
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    let mut hint_fd = hint
        .as_ref()
        .map(|h| std::os::fd::AsRawFd::as_raw_fd(&h.fd))
        .unwrap_or(-1);
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    let mut hint_fd = -1;
    let mut reaping = false;
    let mut retry_ms = 1i64;
    let mut ifd: c_int = -1;
    if let Some(pc) = (hint_fd < 0)
        .then(|| CString::new(format!("/proc/{pid}")).ok())
        .flatten()
    {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd >= 0 {
            ifd = fd;
            unsafe {
                inotify_add_watch(
                    ifd,
                    pc.as_ptr(),
                    IN_DELETE_SELF | IN_ATTRIB | IN_MOVE_SELF | IN_IGNORED,
                )
            };
        }
    }
    loop {
        let now = start.elapsed().as_millis() as i64;
        // A task may still be visible until its parent reaps it. Keep the
        // same identity checks and deadline, backing off on delayed reaping.
        let mut wait_ms = if reaping {
            let d = retry_ms;
            retry_ms = (d * 2).min(1000);
            d
        } else {
            1000
        };
        let current = wait_pid_identity(pid);
        let gone = match current {
            Ok(value) => value != expected,
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(_) => {
                if ifd >= 0 {
                    unsafe { close(ifd) };
                }
                return 4;
            }
        };
        if gone || !pid_alive(pid) {
            if ifd >= 0 {
                unsafe { close(ifd) };
            }
            println!("done\t0\t{}\tpid-exit", safe_tag);
            return 0;
        }
        if timeout_ms > 0 {
            if now >= timeout_ms {
                if ifd >= 0 {
                    unsafe { close(ifd) };
                }
                println!("timeout\t124\t{}\ttimeout", safe_tag);
                return 124;
            }
            if timeout_ms - now < wait_ms {
                wait_ms = timeout_ms - now;
            }
        }
        if ifd >= 0 || hint_fd >= 0 {
            let mut fds = [
                PollFd {
                    fd: ifd,
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: hint_fd,
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let prc = unsafe { poll(fds.as_mut_ptr(), 2, wait_ms as i32) };
            if prc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                unsafe { close(ifd) };
                return 4;
            }
            if fds[1].revents != 0 {
                // Never treat HUP as proof of exit. Drop the level-triggered
                // descriptor and re-read PID identity at the top of the loop.
                reaping = fds[1].revents & POLLHUP != 0;
                hint_fd = -1;
                #[cfg(all(target_os = "android", target_arch = "aarch64"))]
                drop(hint.take());
            }
            if fds[0].revents & POLLIN != 0 {
                let mut evbuf = [0u8; 1024];
                unsafe { read(ifd, evbuf.as_mut_ptr() as *mut c_void, evbuf.len()) };
            }
        } else {
            std::thread::sleep(Duration::from_millis(if wait_ms > 0 {
                wait_ms as u64
            } else {
                100
            }));
        }
    }
}
pub fn file_contains(path: &Path, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let n = needle.as_bytes();
    let keep = n.len().saturating_sub(1).min(511);
    let mut buf = [0u8; 4096];
    let mut tail_len = 0usize;
    loop {
        let room = 4095usize.saturating_sub(tail_len);
        let nr = match f.read(&mut buf[tail_len..tail_len + room]) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let total = tail_len + nr;
        // C writes a terminating NUL then calls strstr(), so embedded NUL bytes
        // terminate the searchable portion of this iteration.
        let searchable = buf[..total].iter().position(|&b| b == 0).unwrap_or(total);
        if n.len() <= searchable && buf[..searchable].windows(n.len()).any(|w| w == n) {
            return true;
        }
        if nr == 0 {
            break;
        }
        if keep > 0 {
            tail_len = total.min(keep);
            buf.copy_within(total - tail_len..total, 0);
        } else {
            tail_len = 0;
        }
    }
    false
}
pub const IN_NONBLOCK: c_int = 0o4000;
pub const IN_CLOEXEC: c_int = 0o2000000;
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
pub const IN_IGNORED: u32 = 0x0000_8000;

pub const O_RDWR: c_int = 0o2;
pub const O_NONBLOCK: c_int = 0o4000;
pub const O_CLOEXEC: c_int = 0o2000000;

extern "C" {
    pub fn open(path: *const c_char, flags: c_int, ...) -> c_int;
}

extern "C" {
    pub fn inotify_init1(flags: c_int) -> c_int;
    pub fn inotify_add_watch(fd: c_int, path: *const c_char, mask: u32) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
}

fn condition_met(kind: &str, path: &Path, arg: &str) -> bool {
    match kind {
        "file-created" => file_exists(path),
        "sibling-created" => file_exists(path) || file_exists(Path::new(arg)),
        "file-nonempty" => file_nonempty(path),
        "file-contains" => file_contains(path, arg),
        "socket-ready" => socket_ready(path),
        _ => false,
    }
}

fn eventwait_parent_for_watch(path: &Path) -> Option<PathBuf> {
    // C parent_dir_of()+basename_of() both use PATH_MAX-sized output buffers.
    // basename is only a gate; wait_path_condition() watches the parent path.
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() {
        return None;
    }
    let slash = raw.iter().rposition(|&b| b == b'/');
    let (parent_b, base_b): (&[u8], &[u8]) = match slash {
        None => (b"." as &[u8], raw),
        Some(0) => (b"/" as &[u8], &raw[1..]),
        Some(pos) => (&raw[..pos], &raw[pos + 1..]),
    };
    if parent_b.len() + 1 > PATH_MAX_SAFE || base_b.len() + 1 > PATH_MAX_SAFE {
        return None;
    }
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(parent_b)))
}

/// Faithful port of wait_path_condition(): watches the parent directory (and,
/// once it exists, the target path itself) via inotify, blocking in poll()
/// with a 1000ms safety-net tick rather than a fixed-interval sleep loop.
/// This matters: the previous fixed 50ms sleep-poll implementation added up
/// to 50ms of latency to every check and woke the process 20x/second even
/// when idle, which is exactly the polling behavior eventwait exists to
// / avoid (see the /// rounds fixing the same class of issue
/// in the *-cmd-bounded wrappers this binary's callers rely on).
pub fn wait_file_condition(kind: &str, path: &Path, arg: &str, timeout_ms: i64, tag: &str) -> i32 {
    file_condition(kind, path, arg, timeout_ms, tag, true)
}

pub fn wait_created_quiet(path: &Path, timeout_ms: i64) -> i32 {
    file_condition(
        "file-created",
        path,
        "",
        timeout_ms,
        "remote_lan_recovery",
        false,
    )
}

pub fn wait_stable_quiet(path: &Path, stable_ms: &str, timeout_ms: i64) -> i32 {
    file_condition(
        "file-size-stable",
        path,
        stable_ms,
        timeout_ms,
        "stable",
        false,
    )
}

fn file_condition(
    kind: &str,
    path: &Path,
    arg: &str,
    timeout_ms: i64,
    tag: &str,
    report: bool,
) -> i32 {
    if path.as_os_str().is_empty() {
        return 2;
    }
    let tag = if tag.is_empty() { "eventwait" } else { tag };
    let start = Instant::now();
    let stable_ms = if kind == "file-size-stable" {
        parse_eventwait_int(Some(arg), 500)
    } else {
        0
    };
    let mut last_size: i64 = -1;
    // None == C's "last_change == 0" (not yet initialized); Some(ms) is
    // relative-to-start elapsed time, matching C's absolute monotonic
    // "last_change" field compared as `now - last_change`.
    let mut last_change_ms: Option<i64> = None;

    // Upfront check before touching inotify at all: if already satisfied,
    // report "immediate" (matches C's pre-watch condition_met() check),
    // distinct from "condition" which means it became true while watching.
    if kind != "file-size-stable" && condition_met(kind, path, arg) {
        if report {
            println!("ready\t0\t{}\timmediate", tag);
        }
        return 0;
    }
    if kind == "file-size-stable" {
        if let Ok(m) = fs::metadata(path) {
            last_size = m.len() as i64;
            last_change_ms = Some(0); // relative-to-start, matches C's last_change = start
            if stable_ms <= 0 {
                if report {
                    println!("ready\t0\t{}\tsize-stable", tag);
                }
                return 0;
            }
        }
    }

    let parent_c = eventwait_parent_for_watch(path)
        .and_then(|parent| CString::new(parent.as_os_str().as_bytes()).ok());

    let mut ifd: c_int = -1;
    let mut wd_file: c_int = -1;
    if let Some(pc) = parent_c {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd >= 0 {
            ifd = fd;
            let dir_mask = IN_CREATE
                | IN_MOVED_TO
                | IN_CLOSE_WRITE
                | IN_MODIFY
                | IN_ATTRIB
                | IN_DELETE_SELF
                | IN_MOVE_SELF;
            unsafe { inotify_add_watch(ifd, pc.as_ptr(), dir_mask) };
            if file_exists(path) {
                if let Ok(fc) = CString::new(path.as_os_str().as_bytes()) {
                    let file_mask =
                        IN_CLOSE_WRITE | IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF;
                    wd_file = unsafe { inotify_add_watch(ifd, fc.as_ptr(), file_mask) };
                }
            }
        }
    }

    let finish = |ifd: c_int| {
        if ifd >= 0 {
            unsafe { close(ifd) };
        }
    };

    loop {
        let now = start.elapsed().as_millis() as i64;
        let mut wait_ms: i64 = 1000;
        if timeout_ms > 0 {
            let elapsed = now;
            if elapsed >= timeout_ms {
                finish(ifd);
                if report {
                    println!("timeout\t124\t{}\ttimeout", tag);
                }
                return 124;
            }
            if timeout_ms - elapsed < wait_ms {
                wait_ms = timeout_ms - elapsed;
            }
        }

        if kind == "file-size-stable" {
            if let Ok(m) = fs::metadata(path) {
                let sz = m.len() as i64;
                if last_size != sz {
                    last_size = sz;
                    last_change_ms = Some(now);
                } else if let Some(lc) = last_change_ms {
                    if now - lc >= stable_ms {
                        finish(ifd);
                        if report {
                            println!("ready\t0\t{}\tsize-stable", tag);
                        }
                        return 0;
                    }
                }
            }
            if let Some(lc) = last_change_ms {
                let to_stable = stable_ms - (now - lc);
                if to_stable >= 0 && to_stable < wait_ms {
                    wait_ms = to_stable + 1;
                }
            }
        } else if condition_met(kind, path, arg) {
            finish(ifd);
            if report {
                println!("ready\t0\t{}\tcondition", tag);
            }
            return 0;
        }

        if ifd >= 0 {
            let mut pfd = PollFd {
                fd: ifd,
                events: POLLIN,
                revents: 0,
            };
            let prc = unsafe { poll(&mut pfd as *mut PollFd, 1, wait_ms.max(0) as c_int) };
            if prc < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if e == 4 {
                    continue;
                } // EINTR
                finish(ifd);
                return 4;
            }
            if prc > 0 && pfd.revents & POLLIN != 0 {
                let mut evbuf = [0u8; 4096];
                unsafe { read(ifd, evbuf.as_mut_ptr() as *mut c_void, evbuf.len()) };
                if wd_file < 0 && file_exists(path) {
                    if let Ok(fc) = CString::new(path.as_os_str().as_bytes()) {
                        let file_mask =
                            IN_CLOSE_WRITE | IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF;
                        wd_file = unsafe { inotify_add_watch(ifd, fc.as_ptr(), file_mask) };
                    }
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(if wait_ms > 0 {
                wait_ms as u64
            } else {
                100
            }));
        }
    }
}
pub fn trim_line(mut s: String) -> String {
    while s.ends_with('\n') || s.ends_with('\r') {
        s.pop();
    }
    s
}
pub fn read_lines(path: &Path) -> io::Result<Vec<String>> {
    // C reference uses getline()/fgets(): byte oriented, CR/LF trimmed by
    // trim_line(), and invalid UTF-8 does not make the whole row disappear.
    // Keep the public String API but read raw bytes and decode lossily rather
    // than BufRead::lines(), which would skip/abort on non-UTF8 list rows.
    let f = File::open(path)?;
    let mut br = BufReader::new(f);
    let mut out = Vec::new();
    let mut buf = Vec::<u8>::new();
    loop {
        buf.clear();
        let n = br.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        out.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(out)
}
pub fn load_set(path: &str) -> HashSet<String> {
    load_set_checked(path).unwrap_or_default()
}
pub fn load_set_checked(path: &str) -> io::Result<HashSet<String>> {
    let mut set = HashSet::new();
    if !path.is_empty() && path != "-" {
        let raw = std::fs::read(path)?;
        for bytes in raw
            .strip_prefix(b"\xef\xbb\xbf")
            .unwrap_or(&raw)
            .split(|&b| b == b'\n')
        {
            let Ok(line) = std::str::from_utf8(bytes) else {
                continue;
            };
            let line = line.trim_end_matches('\r');
            if !line.is_empty() && !line.starts_with('#') {
                set.insert(line.to_owned());
            }
        }
    }
    Ok(set)
}
#[derive(Default, Clone)]
pub struct ScanResult {
    pub bytes: u64,
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    pub specials: u64,
    pub errors: u64,
    pub max_mtime: u64,
    pub blocks512: u64,
}

pub fn stat_kind(meta: &fs::Metadata) -> &'static str {
    let ft = meta.file_type();
    if ft.is_file() {
        "file"
    } else if ft.is_dir() {
        "dir"
    } else if ft.is_symlink() {
        "link"
    } else if ft.is_char_device() {
        "char"
    } else if ft.is_block_device() {
        "block"
    } else if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "sock"
    } else {
        "other"
    }
}
pub fn mode_octal(meta: &fs::Metadata) -> u32 {
    meta.mode() & 0o7777
}
pub fn note_stat(res: &mut ScanResult, meta: &fs::Metadata) {
    // C casts st_mtime to uint64_t and uses ordinary unsigned arithmetic.
    let mtime = meta.mtime() as u64;
    if mtime > res.max_mtime {
        res.max_mtime = mtime;
    }
    let ft = meta.file_type();
    if ft.is_file() {
        res.bytes = res.bytes.wrapping_add(meta.len());
        res.files = res.files.wrapping_add(1);
        res.blocks512 = res.blocks512.wrapping_add(meta.blocks());
    } else if ft.is_dir() {
        res.dirs = res.dirs.wrapping_add(1);
    } else if ft.is_symlink() {
        res.links = res.links.wrapping_add(1);
    } else {
        res.specials = res.specials.wrapping_add(1);
    }
}
pub fn walk_no_follow<F>(
    root: &Path,
    path: &Path,
    depth: usize,
    max_depth: Option<usize>,
    res: &mut ScanResult,
    f: &mut F,
) -> io::Result<()>
where
    F: FnMut(&Path, &fs::Metadata, usize, &mut ScanResult) -> io::Result<()>,
{
    walk_no_follow_except(root, path, depth, max_depth, res, f, Path::new(""))
}
pub fn walk_no_follow_except<F>(
    root: &Path,
    path: &Path,
    depth: usize,
    max_depth: Option<usize>,
    res: &mut ScanResult,
    f: &mut F,
    excluded: &Path,
) -> io::Result<()>
where
    F: FnMut(&Path, &fs::Metadata, usize, &mut ScanResult) -> io::Result<()>,
{
    let _ = root;
    walk_pinned(path, path, depth, max_depth, res, f, excluded)
}

/// Callback paths are logical labels only. Never reopen them for privileged I/O.
fn walk_pinned<F>(
    access: &Path,
    path: &Path,
    depth: usize,
    max_depth: Option<usize>,
    res: &mut ScanResult,
    f: &mut F,
    excluded: &Path,
) -> io::Result<()>
where
    F: FnMut(&Path, &fs::Metadata, usize, &mut ScanResult) -> io::Result<()>,
{
    if !excluded.as_os_str().is_empty() && path.starts_with(excluded) {
        return Ok(());
    }
    let errors_before = res.errors;
    let _depth = WalkDepthGuard::enter().inspect_err(|_e| {
        res.errors += 1;
    })?;
    let meta = match fs::symlink_metadata(access) {
        Ok(m) => m,
        Err(e) => {
            res.errors += 1;
            return Err(e);
        }
    };
    note_stat(res, &meta);
    f(path, &meta, depth, res).inspect_err(|_| {
        res.errors += 1;
    })?;
    if meta.file_type().is_dir() && max_depth.map(|m| depth < m).unwrap_or(true) {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        // Pin each parent while descending. Report the logical path to callbacks.
        let pinned = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
            .open(access)
            .inspect_err(|_| res.errors += 1)?;
        let current = pinned.metadata().inspect_err(|_| res.errors += 1)?;
        if !current.is_dir() || current.dev() != meta.dev() || current.ino() != meta.ino() {
            res.errors += 1;
            return Err(io::Error::other("directory changed during scan"));
        }
        let rd = match fs::read_dir(format!("/proc/self/fd/{}", pinned.as_raw_fd())) {
            Ok(r) => r,
            Err(e) => {
                res.errors += 1;
                return Err(e);
            }
        };
        for entry in rd {
            let ent = match entry {
                Ok(ent) => ent,
                Err(_) => {
                    res.errors += 1;
                    continue;
                }
            };
            // Every C recursive walker builds child in char child[PATH_MAX]
            // through join_path(), including its deliberately conservative
            // +1 separator allowance even when the parent ends in '/'.
            let blen = path.as_os_str().as_bytes().len();
            let nlen = ent.file_name().as_os_str().as_bytes().len();
            if blen + 1 + nlen + 1 > PATH_MAX_SAFE {
                res.errors = res.errors.wrapping_add(1);
                continue;
            }
            let _ = walk_pinned(
                &ent.path(),
                &path.join(ent.file_name()),
                depth + 1,
                max_depth,
                res,
                f,
                excluded,
            );
        }
    }
    if res.errors == errors_before {
        Ok(())
    } else {
        Err(io::Error::other("incomplete directory traversal"))
    }
}
#[cfg(unix)]
pub fn open_diagnostic_log(path: impl AsRef<Path>) -> io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::other("invalid diagnostic log"));
    }
    Ok(file)
}
pub fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .trim_start_matches('/')
        .to_string()
}
pub fn has_prefix_path(path: &Path, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "-" {
        return false;
    }
    let b = path.as_os_str().as_bytes();
    let p = prefix.as_bytes();
    b.starts_with(p) && (b.len() == p.len() || b.get(p.len()) == Some(&b'/'))
}
pub fn fnv1a64_file(path: &Path) -> io::Result<u64> {
    let mut f = File::open(path)?;
    let mut h: u64 = 1469598103934665603;
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        for b in &buf[..n] {
            h ^= *b as u64;
            h = h.wrapping_mul(1099511628211);
        }
    }
    Ok(h)
}

pub fn list_pids() -> io::Result<Vec<i32>> {
    let mut v = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let e = entry?;
        if let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() {
            v.push(pid);
        }
    }
    Ok(v)
}
pub fn is_valid_pkg_name(pkg: &str) -> bool {
    // Faithful port of is_valid_pkg_name()/is_pkg_char(): 3-128 chars,
    // only [a-zA-Z0-9._], and must contain at least one '.'.
    let len = pkg.len();
    if !(3..=128).contains(&len) {
        return false;
    }
    let mut dot = false;
    for c in pkg.chars() {
        if c == '.' {
            dot = true;
        }
        if !(c.is_ascii_alphanumeric() || c == '.' || c == '_') {
            return false;
        }
    }
    dot
}
pub fn parse_app_line(line: &str) -> Option<(String, String, bool)> {
    // Faithful port of parse_app_line() in speedscan.c: format is
    // "name pkg" (first space separates name from pkg; the '!' or fullwidth
    // '！' prefix on name marks nodata). The previous implementation split
    // on '|' instead of space, which doesn't match the C reference format
    // at all and would silently drop every line of a real applist file.
    let s = line.trim_end_matches(['\n', '\r']);
    if s.is_empty() || s.starts_with('#') || s.starts_with('＃') {
        return None;
    }
    let sp = s.find(' ')?;
    let mut name = &s[..sp];
    let mut rest = s[sp + 1..].trim_start_matches(' ');
    let pkg_end = rest.find(' ').unwrap_or(rest.len());
    let pkg = &rest[..pkg_end];
    let _ = &mut rest;
    if name.is_empty() || pkg.is_empty() {
        return None;
    }
    let mut no_data = false;
    if let Some(r) = name.strip_prefix('!') {
        no_data = true;
        name = r;
    } else if let Some(r) = name.strip_prefix('！') {
        no_data = true;
        name = r;
    }
    // C checks name/pkg emptiness before removing the nodata marker and does
    // not check name again afterwards. Thus a line like "! pkg" is valid and
    // leaves an empty name for safe_name_for_backup() to fall back to pkg.
    Some((name.to_string(), pkg.to_string(), no_data))
}
pub fn safe_name_for_backup(name: &str, pkg: &str) -> String {
    let source = if name.is_empty() {
        if pkg.is_empty() {
            "app"
        } else {
            pkg
        }
    } else {
        name
    };
    let bad = "/\\ :\t\r\n\"`$;|&()<>!*?[]{}=#~^'";
    let mut out: String = source
        .chars()
        .map(|c| {
            if bad.contains(c) || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    out = out.replace("..", "__");
    if out == "." {
        out = "_".into();
    }
    if ["media", "log", "tools", "wifi", "communications"]
        .contains(&out.to_ascii_lowercase().as_str())
    {
        out = format!("app_{out}");
    }
    out
}

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub const O_NOFOLLOW_NATIVE: i32 = 0o100000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
pub const O_NOFOLLOW_NATIVE: i32 = 0o400000;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub const O_DIRECTORY_NATIVE: i32 = 0o40000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
pub const O_DIRECTORY_NATIVE: i32 = 0o200000;

thread_local! { static WALK_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
pub struct WalkDepthGuard;
impl WalkDepthGuard {
    pub fn enter() -> io::Result<Self> {
        WALK_DEPTH.with(|d| {
            let n = d.get();
            if n >= 256 {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory depth exceeds 256",
                ))
            } else {
                d.set(n + 1);
                Ok(Self)
            }
        })
    }
}
impl Drop for WalkDepthGuard {
    fn drop(&mut self) {
        WALK_DEPTH.with(|d| d.set(d.get() - 1));
    }
}

/// The launcher exports the Android user who owns its files before entering su.
/// Backup target selection is separate and may change during a session.
pub fn host_user() -> u32 {
    static USER: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *USER.get_or_init(|| match std::env::var_os("SPEEDBACKUP_HOST_USER") {
        None => 0,
        Some(raw) => raw
            .to_str()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or_else(|| {
                eprintln!("invalid SpeedBackup host user");
                std::process::exit(2)
            }),
    })
}

#[macro_export]
macro_rules! host_path {
    ($suffix:literal) => {{
        static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        PATH.get_or_init(|| {
            format!(
                "/data/user/{}/io.github.yawasau.speedbackup.webview/files{}",
                $crate::host_user(),
                $suffix
            )
        })
        .as_str()
    }};
}

// Only the Android-managed user-0 prefix can be an alias. Never use the
// canonicalized app directory as a trust anchor: files/ is app-writable.
pub const OWNER_FILES: &str = "/data/user/0/io.github.yawasau.speedbackup.webview/files";
pub const OWNER_REAL_FILES: &str = "/data/data/io.github.yawasau.speedbackup.webview/files";
pub fn host_resolved_matches(path: &Path, actual: &Path) -> bool {
    let raw = path.as_os_str().as_bytes();
    let real = actual.as_os_str().as_bytes();
    if raw == real {
        return true;
    }
    let Some(suffix) = raw.strip_prefix(OWNER_FILES.as_bytes()) else {
        return false;
    };
    if (!suffix.is_empty() && !suffix.starts_with(b"/"))
        || real.strip_prefix(OWNER_REAL_FILES.as_bytes()) != Some(suffix)
        || host_user() != 0
    {
        return false;
    }
    system_alias()
}

static SYSTEM_ALIAS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
pub fn owner_alias_active() -> bool {
    SYSTEM_ALIAS.get() == Some(&true)
}
fn system_alias() -> bool {
    *SYSTEM_ALIAS.get_or_init(|| {
        Path::new("/data/user/0")
            .canonicalize()
            .is_ok_and(|p| p == Path::new("/data/data"))
    })
}

#[cold]
pub fn host_identity_error(path: &Path, meta: Option<&fs::Metadata>, why: &str) -> io::Error {
    let actual = path
        .canonicalize()
        .map(|p| format!("{p:?}"))
        .unwrap_or_else(|e| format!("unresolved({e})"));
    let fallback = if meta.is_none() {
        fs::symlink_metadata(path).ok()
    } else {
        None
    };
    let details = meta
        .or(fallback.as_ref())
        .map(|m| format!("uid={} mode={:04o}", m.uid(), m.mode() & 0o7777))
        .unwrap_or_else(|| "uid=unknown".into());
    io::Error::other(format!("{why} expected={path:?} actual={actual} {details}"))
}

pub fn host_identity(path: &Path) -> io::Result<bool> {
    let actual = path
        .canonicalize()
        .map_err(|e| host_identity_error(path, None, &e.to_string()))?;
    if host_resolved_matches(path, &actual) {
        return Ok(true);
    }
    eprintln!(
        "{}",
        host_identity_error(path, None, "path identity rejected")
    );
    Ok(false)
}

pub fn check_runtime_root(path: &Path, m: &fs::Metadata, strict_mode: bool) -> io::Result<()> {
    if !m.is_dir()
        || m.uid() != 0
        || (strict_mode && m.mode() & 0o7777 != 0o711)
        || !path
            .canonicalize()
            .is_ok_and(|p| host_resolved_matches(path, &p))
    {
        return Err(host_identity_error(path, Some(m), "runtime root identity"));
    }
    Ok(())
}

pub fn archive_path_command(path: impl AsRef<Path>) -> io::Result<std::process::Command> {
    let path = path.as_ref();
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let bundled = Path::new(host_path!("/.speedbackup/tools")).join(name);
    if path != Path::new(name) && !host_resolved_matches(&bundled, path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected archive tool path",
        ));
    }
    archive_command(name)
}

#[test]
#[ignore = "requires installed SpeedBackup archive tools"]
fn pinned_archive_tools_android() -> io::Result<()> {
    for name in ["tar", "zstd"] {
        let result = archive_path_command(name)?.arg("--version").output()?;
        assert!(result.status.success(), "{result:?}");
        assert!(!result.stdout.is_empty());
    }
    assert!(archive_path_command("/data/local/tmp/tar").is_err());
    Ok(())
}

/// Bind the executable to verified directory descriptors even if the app
/// replaces its files directory between validation and exec.
pub fn archive_command(name: &str) -> io::Result<std::process::Command> {
    use std::os::{
        fd::AsRawFd,
        unix::{fs::OpenOptionsExt, process::CommandExt},
    };
    if !matches!(name, "tar" | "zstd") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let root = Path::new(host_path!("/.speedbackup"));
    let reject = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unsafe archive tool {name}"),
        )
    };
    let dir = |path: &Path| -> io::Result<fs::File> {
        let fd = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECTORY_NATIVE | O_NOFOLLOW_NATIVE)
            .open(path)?;
        let m = fd.metadata()?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(reject());
        }
        Ok(fd)
    };
    let parent = dir(root)?;
    let fdpath =
        |file: &fs::File| std::path::PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    if !host_resolved_matches(root, &fs::read_link(fdpath(&parent))?) {
        return Err(reject());
    }
    let tools = dir(&fdpath(&parent).join("tools"))?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | 0o4000)
        .open(fdpath(&tools).join(name))?;
    let m = file.metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o022 != 0
        || m.mode() & 0o111 == 0
    {
        return Err(reject());
    }
    let mut cmd = std::process::Command::new(fdpath(&file));
    cmd.arg0(root.join("tools").join(name));
    // File is CLOEXEC. Keep it alive until exec without new work after fork.
    unsafe {
        cmd.pre_exec(move || {
            let _keep = &file;
            Ok(())
        });
    }
    Ok(cmd)
}

/// Check deployed tools at dispatch, including the two root-managed directories.
/// Android owns the ancestors above .speedbackup (user 0 can be an alias).
pub fn check_deployed_tool(path: &Path) -> io::Result<()> {
    let tools = Path::new(host_path!("/.speedbackup/tools"));
    if !path.starts_with(tools) {
        return Ok(());
    }
    let reject = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unsafe deployed tool {}", path.display()),
        )
    };
    if path.parent() != Some(tools) || !host_identity(tools)? {
        return Err(reject());
    }
    for dir in [tools, tools.parent().ok_or_else(reject)?] {
        let m = dir.symlink_metadata()?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(reject());
        }
    }
    let m = path.symlink_metadata()?;
    if !m.is_file()
        || m.uid() != 0
        || m.nlink() != 1
        || m.mode() & 0o022 != 0
        || m.mode() & 0o111 == 0
    {
        return Err(reject());
    }
    Ok(())
}

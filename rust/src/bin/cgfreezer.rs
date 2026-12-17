use speedbackup_native_rs::*;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use std::cell::RefCell;

#[path = "../storage/attempt_stage.rs"]
mod attempt_stage;
#[path = "../guard/cgroup_lease.rs"]
mod cgroup_lease;
#[path = "../runtime/subscription_watch.rs"]
mod subscription_watch;
use cgroup_lease::backup_scope;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
#[path = "../runtime/task_rename_events.rs"]
mod task_rename_events;

#[derive(Clone, Copy)]
struct CgfreezerPrintSink {
    ptr: *mut (),
    write_bytes: unsafe fn(*mut (), &[u8]),
    write_fmt: for<'a> unsafe fn(*mut (), std::fmt::Arguments<'a>),
}

unsafe fn sink_write_bytes<W: Write>(ptr: *mut (), bytes: &[u8]) {
    let out = &mut *(ptr as *mut W);
    let _ = out.write_all(bytes);
    let _ = out.flush();
}

unsafe fn sink_write_fmt<W: Write>(ptr: *mut (), args: std::fmt::Arguments<'_>) {
    let out = &mut *(ptr as *mut W);
    let _ = out.write_fmt(args);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

thread_local! {
    static CGFREEZER_PRINT_SINK: RefCell<Option<CgfreezerPrintSink>> = const { RefCell::new(None) };
}

fn cgfreezer_write_bytes(bytes: &[u8]) {
    CGFREEZER_PRINT_SINK.with(|cell| {
        if let Some(sink) = *cell.borrow() {
            unsafe {
                (sink.write_bytes)(sink.ptr, bytes);
            }
        } else {
            let mut out = io::stdout().lock();
            let _ = out.write_all(bytes);
            let _ = out.flush();
        }
    });
}

// A dead controller closes the diagnostic pipe before lease recovery finishes.
// Logging must never abort the daemon or interrupt its restore/cleanup path.
fn diagnostic_to(out: &mut impl Write, args: std::fmt::Arguments<'_>) {
    let _ = out.write_fmt(args);
    let _ = out.write_all(b"\n");
}
fn cgfreezer_stderr(args: std::fmt::Arguments<'_>) {
    diagnostic_to(&mut io::stderr().lock(), args);
}

fn cgfreezer_println(args: std::fmt::Arguments<'_>) {
    CGFREEZER_PRINT_SINK.with(|cell| {
        if let Some(sink) = *cell.borrow() {
            unsafe {
                (sink.write_fmt)(sink.ptr, args);
            }
        } else {
            let mut out = io::stdout().lock();
            let _ = out.write_fmt(args);
            let _ = out.write_all(b"\n");
            let _ = out.flush();
        }
    });
}

struct CgfreezerCurrentOutput;
impl Write for CgfreezerCurrentOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        cgfreezer_write_bytes(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

macro_rules! println {
    ($($arg:tt)*) => {{
        cgfreezer_println(format_args!($($arg)*));
    }};
}

pub(crate) fn with_cgfreezer_output<T, W: Write, F: FnOnce() -> T>(out: &mut W, f: F) -> T {
    // Sink is installed only for the dynamic extent of this function, and the
    // daemon handles one worker command per stream before restoring the prior
    // sink. This avoids fd-level capture while sharing the CLI command logic.
    let sink = CgfreezerPrintSink {
        ptr: out as *mut W as *mut (),
        write_bytes: sink_write_bytes::<W>,
        write_fmt: sink_write_fmt::<W>,
    };
    CGFREEZER_PRINT_SINK.with(|cell| {
        let prev = cell.replace(Some(sink));
        let ret = f();
        cell.replace(prev);
        ret
    })
}

const VERSION: &str = speedbackup_native_rs::versions::CGFREEZER;
use speedbackup_native_rs::BUILD_VERSION;
const PROTOCOL: &str = "line-v9-backend-select-r485";
// Wire identity is stable; release identity is available through --version.
const LEGACY_PROTOCOL: &str = "plain-lines-r253";
const MAX_TEXT: usize = 16384;
const MAX_PATH_LEN: usize = 2048;
const UNIX_SUN_PATH_MAX: usize = 108;
const MAX_KILL_TARGETS: usize = 512;
const MAX_UID_PATHS: usize = 128;
const MAX_UID_PIDS: usize = 512;
const MAX_DAEMON_CHILDREN: usize = 64;
const WNOHANG: c_int = 1;
const SIGTERM_DAEMON: c_int = 15;
const CAPS: &str = "check-root,backend-probe,scan,freeze,freeze-package-single-request-v1,freeze-package-refresh-v1,freeze-identity-report-v1,daemon-worker-error-detail-v1,subscribe-peer-close-v1,daemon-worker-admission-v1,daemon-stop-reaped-v1,kill-package-live-rescan-v1,rust-convergence-source-v1,pidfd-signal-optional-v1,thaw,thaw-uid-emergency-v1,thaw-package-isolated-v1,freeze-peer-cancel-v1,binder-freeze,binder-info,subscribe-logd,pid-cache,uid-cache,cgroup-v2-events,cgroup-v2-uid-root-fallback,cgroup-v1-freezer,daemon-parent-control-v1,daemon-diagnostics-batch-v1,daemon-stats-v1,daemon-stats-detail-v1,last-error-v1,daemon-control-plain-lines-v2,kill-report-v2,batch-pid-list-v1,proc-snapshot-v1,pidfd-kill-v1,cgroup-kill-fastpath-v1,cgroup-wchan-confirm-v1,proc-wchan-v1,uid-wchan-v1,backend-select-cache-v1,daemon-single-owner-v1,app-uid-attempt-v1";

extern "C" {
    fn _exit(status: c_int) -> !;
    fn umask(mask: u32) -> u32;
}
#[repr(C)]
struct SockAddrUn {
    sun_family: u16,
    sun_path: [c_char; UNIX_SUN_PATH_MAX],
}

extern "C" {
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    fn ioctl(fd: c_int, request: c_ulong, argp: *mut c_void) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn listen(fd: c_int, backlog: c_int) -> c_int;
    fn flock(fd: c_int, operation: c_int) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn accept4(fd: c_int, addr: *mut c_void, addrlen: *mut u32, flags: c_int) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, opt: c_int, value: *mut c_void, len: *mut u32) -> c_int;
}
#[repr(C)]
struct PeerCredentials {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn daemon_peer_is_root(fd: c_int) -> bool {
    root_peer_pid(fd).is_some()
}

pub(crate) fn root_peer_pid(fd: c_int) -> Option<i32> {
    let mut peer = PeerCredentials {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<PeerCredentials>() as u32;
    // Linux/Android SOL_SOCKET=1, SO_PEERCRED=17; fail closed if unavailable.
    let ok = unsafe { getsockopt(fd, 1, 17, &mut peer as *mut _ as *mut c_void, &mut len) == 0 };
    (ok && len as usize == std::mem::size_of::<PeerCredentials>() && peer.uid == 0 && peer.pid > 1)
        .then_some(peer.pid)
}
const BINDER_O_RDWR: c_int = 0o2;
const BINDER_O_CLOEXEC: c_int = 0o2000000;
const C_O_WRONLY: c_int = 0o1;
const C_O_CLOEXEC: c_int = 0o2000000;
const C_AF_UNIX: c_int = 1;
const C_SOCK_STREAM: c_int = 1;
const C_SOCK_CLOEXEC: c_int = 0o2000000;

// _IOW('b', 14, struct binder_freeze_info)  where sizeof(binder_freeze_info)=12
const BINDER_FREEZE: c_ulong = 0x400c620e;
// _IOWR('b', 15, struct binder_frozen_status_info)  where sizeof(...)=12
const BINDER_GET_FROZEN_INFO: c_ulong = 0xc00c620f;
const ENOTTY: i32 = 25;
const EINVAL: i32 = 22;
const EAGAIN: i32 = 11;
const EINTR: i32 = 4;

#[repr(C)]
struct BinderFreezeInfo {
    pid: u32,
    enable: u32,
    timeout_ms: u32,
}
#[repr(C)]
struct BinderFrozenStatusInfo {
    pid: u32,
    sync_recv: u32,
    async_recv: u32,
}

#[derive(Clone)]
struct BinderStatus {
    supported: bool,
    ok: bool,
    err: i32,
    sync_recv: u32,
    async_recv: u32,
    device: &'static str,
}
impl Default for BinderStatus {
    fn default() -> Self {
        BinderStatus {
            supported: false,
            ok: false,
            err: 0,
            sync_recv: 0,
            async_recv: 0,
            device: "-",
        }
    }
}

/// Faithful port of open_binder_device(): tries /dev/binder then
/// /dev/binderfs/binder, returns the fd and which path worked.
fn open_binder_device() -> (c_int, &'static str) {
    for (path, name) in [
        ("/dev/binder\0", "/dev/binder"),
        ("/dev/binderfs/binder\0", "/dev/binderfs/binder"),
    ] {
        let fd = unsafe {
            open(
                path.as_ptr() as *const std::os::raw::c_char,
                BINDER_O_RDWR | BINDER_O_CLOEXEC,
                0,
            )
        };
        if fd >= 0 {
            return (fd, name);
        }
    }
    (-1, "-")
}

fn errno_now() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Faithful port of binder_get_status(): BINDER_GET_FROZEN_INFO ioctl.
fn binder_get_status(pid: i32) -> BinderStatus {
    let mut st = BinderStatus::default();
    let (fd, dev) = open_binder_device();
    st.device = dev;
    if fd < 0 {
        st.err = errno_now();
        return st;
    }
    let result = binder_status_on(fd, dev, pid);
    unsafe { close(fd) };
    result
}

// Keep the post-ioctl status query on the same open Binder device.
fn binder_status_on(fd: c_int, dev: &'static str, pid: i32) -> BinderStatus {
    let mut st = BinderStatus::default();
    st.device = dev;
    let mut info = BinderFrozenStatusInfo {
        pid: pid as u32,
        sync_recv: 0,
        async_recv: 0,
    };
    let mut rc;
    loop {
        rc = unsafe {
            ioctl(
                fd,
                BINDER_GET_FROZEN_INFO,
                &mut info as *mut _ as *mut c_void,
            )
        };
        if rc == 0 || errno_now() != EINTR {
            break;
        }
    }
    let err = if rc == 0 { 0 } else { errno_now() };
    st.err = err;
    st.supported = rc == 0 || (err != ENOTTY && err != EINVAL);
    st.ok = rc == 0;
    if rc == 0 {
        st.sync_recv = info.sync_recv;
        st.async_recv = info.async_recv;
    }
    st
}

/// Require a successful barrier. On EAGAIN use Binder completion as a
/// retry hint within the former 3 x 40 ms retry budget.
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
struct DrainHint {
    building: Option<std::thread::JoinHandle<Option<task_rename_events::BinderProgress>>>,
    ready: Option<task_rename_events::BinderProgress>,
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
impl DrainHint {
    fn start(pid: i32, parallel: bool) -> Option<Self> {
        if parallel {
            if let Ok(worker) = std::thread::Builder::new()
                .name("cgfreezer".into())
                .spawn(move || task_rename_events::BinderProgress::new(pid))
            {
                return Some(Self {
                    building: Some(worker),
                    ready: None,
                });
            }
        }
        Some(Self {
            building: None,
            ready: Some(task_rename_events::BinderProgress::new(pid)?),
        })
    }

    fn finish(&mut self) -> Option<&mut task_rename_events::BinderProgress> {
        if let Some(worker) = self.building.take() {
            self.ready = worker.join().ok().flatten();
        }
        self.ready.as_mut()
    }
}

#[cfg(all(target_os = "android", target_arch = "aarch64"))]
impl Drop for DrainHint {
    fn drop(&mut self) {
        if let Some(worker) = self.building.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
type DrainHint = ();

// Only the open and read-only counter snapshot overlap journaling.
// Mutating ioctls stay on the identity-checking worker. A failed preopen
// falls back to the ordinary synchronous open.
struct LeafBinder {
    fd: OwnedFd,
    dev: &'static str,
}
impl LeafBinder {
    fn open() -> Option<Self> {
        let (fd, dev) = open_binder_device();
        (fd >= 0).then(|| Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            dev,
        })
    }
    fn status(&self, pid: i32, result: &mut BinderStatus) {
        let after = binder_status_on(self.fd.as_raw_fd(), self.dev, pid);
        if after.ok {
            result.sync_recv = after.sync_recv;
            result.async_recv = after.async_recv;
            result.supported = true;
        }
    }
}

fn binder_freeze_set(pid: i32, enable: bool, timeout_ms: i64) -> BinderStatus {
    binder_barrier(pid, enable, timeout_ms, &mut None, None, &mut None)
}

fn binder_barrier(
    pid: i32,
    enable: bool,
    timeout_ms: i64,
    _hold: &mut Option<DrainHint>,
    before: Option<&mut BinderStatus>,
    device: &mut Option<LeafBinder>,
) -> BinderStatus {
    let mut st = BinderStatus::default();
    let leaf = before.is_some();
    let prefetched = device.is_some();
    let Some(binder) = device.take().or_else(LeafBinder::open) else {
        st.err = errno_now();
        st.device = "-";
        if let Some(status) = before {
            *status = st.clone();
        }
        // A missing device must never become a successful checked freeze.
        st.supported = true;
        return st;
    };
    let fd = binder.fd.as_raw_fd();
    let dev = binder.dev;
    st.device = dev;
    if !prefetched {
        if let Some(status) = before {
            *status = binder_status_on(fd, dev, pid);
        }
    }
    let mut info = BinderFreezeInfo {
        pid: pid as u32,
        enable: if enable { 1 } else { 0 },
        timeout_ms: if timeout_ms < 0 { 0 } else { timeout_ms as u32 },
    };
    // One in-flight transaction on a dying process can otherwise
    // occupy the entire worker deadline while the next PID is waiting.
    // Keep a positive kernel timeout (zero bypasses the drain wait).
    // Every retry requires the same live identity and a full ioctl barrier.
    let checked = enable
        && timeout_ms > 0
        && EXPECTED_FREEZE.with(|e| {
            e.borrow()
                .as_ref()
                .is_some_and(|identity| identity.pid == pid)
        });
    // Keep one kernel drain armed over short transaction bursts. A
    // one-tick expiry clears is_frozen and admits more incoming calls.
    // This is an upper bound on the driver's event wait, never a sleep.
    // A dying target must still yield within a fraction of the budget.
    let requested = info.timeout_ms;
    if checked {
        info.timeout_ms = requested.min(16);
    }
    let mut rc = -1;
    let mut last_errno = 0;
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    let mut progress: Option<DrainHint> = None;
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    let mut subscribed_replies = false;
    let started = Instant::now();
    let budget = Duration::from_millis(120);
    let mut attempts = 0;
    let mut driver_waited = false;
    let mut first_ioctl_us = 0u128;
    let mut ioctl_us = 0u128;
    let mut hint_us = 0u128;
    for attempt in 0..16 {
        if checked && attempt > 0 && last_errno == EAGAIN {
            let remaining = budget.saturating_sub(started.elapsed()).as_millis() as u32;
            // Event subscriptions can miss a reply from a newly created
            // thread. Always perform the final checked ioctl after poll,
            // with a positive drain deadline. Never infer
            // success from timeout, process activity or signal delivery.
            info.timeout_ms = if remaining == 0 {
                requested.min(4)
            } else if driver_waited {
                requested.min(remaining).min(16)
            } else {
                requested.min(remaining).min(4u32 << attempt.min(2))
            };
        }
        attempts += 1;
        let submitted = Instant::now();
        rc = unsafe { ioctl(fd, BINDER_FREEZE, &mut info as *mut _ as *mut c_void) };
        let err = if rc == 0 { 0 } else { errno_now() };
        let elapsed = submitted.elapsed();
        if attempts == 1 {
            first_ioctl_us = elapsed.as_micros();
        }
        ioctl_us += elapsed.as_micros();
        if rc == 0 {
            break;
        }
        last_errno = err;
        if last_errno == EINTR {
            continue;
        }
        if enable && last_errno == EAGAIN && attempt < 15 && started.elapsed() < budget {
            if freeze_peer_closed() || !freeze_identity_valid(pid) {
                break;
            }
            // Kernel timeouts are in jiffies. Even an expired drain can
            // return before the requested millisecond duration (e.g. 15.8
            // ms for 16 ms). A second poll can then miss the transaction
            // completion entirely. After a blocking attempt, keep the next
            // barrier armed for another bounded kernel drain within the
            // original budget. Subscribe only for back-to-back quick
            // EAGAINs such as an outbound binder call awaiting a reply.
            driver_waited = checked && elapsed >= Duration::from_millis(1);
            let hints = Instant::now();
            #[cfg(all(target_os = "android", target_arch = "aarch64"))]
            if !driver_waited {
                // Only a checked leaf worker may build read-only perf
                // subscriptions in parallel with the next validated ioctl.
                // A successful retry retains the join handle through ack.
                // After another EAGAIN finish registration, then
                // always retry once more before any blocking poll.
                if progress.is_none() {
                    subscribed_replies = false;
                    progress = DrainHint::start(pid, checked && leaf);
                } else {
                    if let Some(signal) = progress.as_mut().and_then(DrainHint::finish) {
                        if !subscribed_replies {
                            // Retry immediately while CPU-wide filters attach.
                            // Their completion wakes poll for a fresh ioctl.
                            subscribed_replies = true;
                            signal.arm_replies(pid, checked && leaf);
                        } else if !signal.wait(budget.saturating_sub(started.elapsed())) {
                            progress = None;
                        }
                    } else {
                        progress = None;
                    }
                }
            }
            hint_us += hints.elapsed().as_micros();
            if freeze_peer_closed() || !freeze_identity_valid(pid) {
                break;
            }
            continue;
        }
        break;
    }
    // perf teardown can wait for a remote CPU. Keep successful drain
    // subscriptions scoped to this leaf until the kernel confirms it.
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    if rc == 0 {
        *_hold = progress;
    }
    if checked && (started.elapsed() >= Duration::from_millis(5) || rc != 0) {
        leaf_sample(format_args!(
            "CGFREEZER_BINDER_DRAIN pid={pid} attempts={attempts} rc={rc} lastErrno={last_errno} ioctlUs={ioctl_us} hintUs={hint_us} elapsedUs={} firstIoctlUs={first_ioctl_us}", started.elapsed().as_micros()));
    }
    st.err = if rc == 0 {
        0
    } else if last_errno != 0 {
        last_errno
    } else {
        errno_now()
    };
    st.supported = rc == 0 || (st.err != ENOTTY && st.err != EINVAL);
    st.ok = rc == 0;
    if leaf && rc == 0 {
        // The successful ioctl is the barrier. The counters are diagnostics
        // and are read after requesting cgroup suspension, before receipt.
        *device = Some(binder);
    } else {
        binder.status(pid, &mut st);
    }
    st
}

/// Faithful port of print_binder_fields().
fn binder_fields(prefix: &str, st: &BinderStatus) -> String {
    format!(
        " {p}binderSupported={} {p}binderOk={} {p}binderErrno={} {p}binderDevice={} {p}binderSyncRecv={} {p}binderAsyncRecv={}",
        st.supported, st.ok, st.err, shell_sanitize(st.device), st.sync_recv, st.async_recv, p = prefix
    )
}

fn usage() -> i32 {
    println!("CGFREEZER_USAGE commands=check-root,backend-probe,scan-package,freeze-pid,freeze-pid-list,freeze-package,kill-pid-list,kill-package,proc-snapshot,proc-wchan,uid-wchan,thaw-path,thaw-pid,thaw-uid,binder-info,watch-logd,daemon");
    64
}

fn unknown_usage(cmd: &str) -> i32 {
    println!("CGFREEZER_USAGE unknown={}", shell_sanitize(cmd));
    64
}

fn bounded_timeout_ms(v: i64, d: i64) -> i64 {
    if !(100..=5000).contains(&v) {
        d
    } else {
        v
    }
}

fn parse_i(s: Option<&String>, d: i32) -> i32 {
    s.map(|v| parse_int_arg_rs(v, d)).unwrap_or(d)
}
fn parse_ms(s: Option<&String>, d: i64) -> i64 {
    s.map(|v| parse_int_arg_rs(v, d as i32) as i64).unwrap_or(d)
}

fn read_file_c_bytes(path: &str, cap: usize) -> Option<Vec<u8>> {
    if cap == 0 {
        return None;
    }
    let mut f = File::open(path).ok()?;
    // procfs can return short reads before EOF. Read to EOF, but never
    // silently accept a value truncated by the caller's bounded contract.
    let mut buf = Vec::with_capacity(cap.min(8192));
    if std::io::Read::by_ref(&mut f)
        .take(cap as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() >= cap
    {
        return None;
    }
    while matches!(buf.last(), Some(b'\n' | b'\r' | b' ' | b'\t')) {
        buf.pop();
    }
    Some(buf)
}

fn read_file_c(path: &str, cap: usize) -> Option<String> {
    read_file_c_bytes(path, cap).map(|buf| {
        // Reuse the owned bytes for normal procfs text. Preserve lossy
        // decoding for malformed input without caching any live state.
        String::from_utf8(buf)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    })
}

// Read small, frequently sampled proc files into caller-owned storage.
// A short read is not EOF. Reject a full buffer, even for exact-size
// input, just as read_file_c_bytes does. Do not cache live identities.
fn read_proc_bounded<'a>(mut file: impl io::Read, buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut len = 0;
    while len < buf.len() {
        match file.read(&mut buf[len..]) {
            Ok(0) => {
                while len > 0 && matches!(buf[len - 1], b'\n' | b'\r' | b' ' | b'\t') {
                    len -= 1;
                }
                return Some(&buf[..len]);
            }
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    None
}

#[test]
fn small_proc_read_preserves_bounds_and_short_reads() {
    use std::io::Read;
    let mut buf = [0; 8];
    assert_eq!(
        read_proc_bounded((&b"abc"[..]).chain(&b"d \n"[..]), &mut buf),
        Some(&b"abcd"[..])
    );
    assert_eq!(read_proc_bounded(&b"12345678"[..], &mut buf), None);
    assert_eq!(read_proc_bounded(&b"1234567\nmore"[..], &mut buf), None);
    assert_eq!(read_proc_bounded(&b""[..], &mut buf), Some(&b""[..]));
    assert_eq!(read_proc_bounded(&b"x"[..], &mut []), None);
}

fn read_cmdline_c(pid: i32, cap: usize) -> Option<String> {
    let path = format!("/proc/{pid}/cmdline");
    let mut small = [0u8; 512];
    let large;
    let buf = if cap <= small.len() {
        read_proc_bounded(File::open(path).ok()?, &mut small[..cap])?
    } else {
        large = read_file_c_bytes(&path, cap)?;
        large.as_slice()
    };
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

fn parse_status_uid_c(pid: i32) -> i32 {
    let mut storage = [0u8; 4096];
    let Ok(file) = File::open(format!("/proc/{pid}/status")) else {
        return -1;
    };
    let Some(body) = read_proc_bounded(file, &mut storage) else {
        return -1;
    };
    for line in body.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Uid:") {
            return atoi_prefix_i32(&String::from_utf8_lossy(rest));
        }
    }
    -1
}

fn write_file_c(path: &str, value: &str) -> io::Result<()> {
    // Match C write_file(): open existing path O_WRONLY|O_CLOEXEC only
    // (no O_CREAT/O_TRUNC), perform exactly one write(), save errno before
    // close(), and treat any short write as failure.
    let cpath = CString::new(path).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let fd = unsafe { open(cpath.as_ptr(), C_O_WRONLY | C_O_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(errno_now()));
    }
    let bytes = value.as_bytes();
    let n = unsafe { write(fd, bytes.as_ptr() as *const c_void, bytes.len()) };
    let saved = errno_now();
    unsafe {
        close(fd);
    }
    if n != bytes.len() as isize {
        return Err(io::Error::from_raw_os_error(if saved != 0 {
            saved
        } else {
            5 /* EIO */
        }));
    }
    Ok(())
}

fn c_trim_start_ascii_space(s: &str) -> &str {
    s.trim_start_matches([' ', '\t', '\n', '\r', '\u{000b}', '\u{000c}'])
}

fn parse_unified_path_rs(raw: &str, cg_cap: usize) -> Option<String> {
    if cg_cap == 0 {
        return None;
    }
    for line in raw.split('\n') {
        if let Some(mut path) = line.strip_prefix("0::") {
            path = path.trim_start_matches([' ', '\t']);
            let rel = if path.is_empty() {
                "/".to_string()
            } else if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{}", path)
            };
            return Some(if rel.len() <= cg_cap.saturating_sub(1) {
                rel
            } else {
                c_truncate_bytes(&rel, cg_cap.saturating_sub(1))
            });
        }
    }
    None
}

fn c_truncate_bytes(s: &str, max_bytes: usize) -> String {
    bounded_text(s, max_bytes).to_owned()
}

fn bounded_text(s: &str, max_bytes: usize) -> &str {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// Reuse storage only. Every membership check reopens procfs, reads to
// EOF, and applies the original size bound. A nested call uses its own
// buffer rather than exposing the previous PID's bytes.
fn with_controller_text<T>(file: impl io::Read, parse: impl FnOnce(&str) -> T) -> Option<T> {
    thread_local! {
        static STORAGE: RefCell<Vec<u8>> = RefCell::new(vec![0; 16_384]);
    }
    STORAGE.with(|cell| {
        let mut local;
        let mut shared;
        let buf = match cell.try_borrow_mut() {
            Ok(slot) => {
                shared = slot;
                shared.as_mut_slice()
            }
            Err(_) => {
                local = vec![0; 16_384];
                local.as_mut_slice()
            }
        };
        let text = read_proc_bounded(file, buf)?;
        Some(parse(&String::from_utf8_lossy(text)))
    })
}

#[test]
fn controller_storage_never_reuses_membership() {
    let old = b"0::/old";
    let new = b"0::/n";
    assert_eq!(
        with_controller_text(&old[..], |text| {
            let short = with_controller_text(&new[..], str::to_owned);
            assert_eq!(short.as_deref(), Some("0::/n"));
            text.to_owned()
        })
        .as_deref(),
        Some("0::/old")
    );
    assert_eq!(
        with_controller_text(&new[..], str::to_owned).as_deref(),
        Some("0::/n")
    );
    assert_eq!(with_controller_text(&[1u8; 16_384][..], str::len), None);
    assert_eq!(with_controller_text(&b""[..], str::len), Some(0));
}

fn cg_v2_dir_for_pid_result(pid: i32) -> Result<PathBuf, i32> {
    let file = File::open(format!("/proc/{pid}/cgroup")).map_err(|_| -1)?;
    with_controller_text(file, unified_dir_from_body).ok_or(-1)?
}

fn unified_dir_from_body(body: &str) -> Result<PathBuf, i32> {
    let cg = parse_unified_path_rs(body, 1024).ok_or(-2)?;
    if cg == "/" {
        Ok(PathBuf::from("/sys/fs/cgroup"))
    } else {
        Ok(Path::new("/sys/fs/cgroup").join(cg.trim_start_matches('/')))
    }
}

fn cg_v2_dir_for_pid(pid: i32) -> Option<PathBuf> {
    cg_v2_dir_for_pid_result(pid).ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CgFreezeBackend {
    Unknown,
    V2,
    V1,
    None,
}
impl CgFreezeBackend {
    fn name(self) -> &'static str {
        match self {
            CgFreezeBackend::V2 => "v2",
            CgFreezeBackend::V1 => "v1",
            CgFreezeBackend::None => "none",
            CgFreezeBackend::Unknown => "unknown",
        }
    }
}

thread_local! {
    static G_FREEZE_BACKEND: RefCell<CgFreezeBackend> = const { RefCell::new(CgFreezeBackend::Unknown) };
    static G_FREEZE_BACKEND_REASON: RefCell<String> = const { RefCell::new(String::new()) };
    static G_FREEZE_BACKEND_V1_MOUNT: RefCell<String> = const { RefCell::new(String::new()) };
    static G_FREEZE_BACKEND_PROBE_MS: RefCell<i64> = const { RefCell::new(0) };
    static G_FREEZE_BACKEND_LOGGED: RefCell<bool> = const { RefCell::new(false) };
}

/// Faithful port of cgfb_v2_global_available().
fn cgfb_v2_global_available() -> (bool, String) {
    let root_c = c"/sys/fs/cgroup".to_owned();
    if unsafe { access(root_c.as_ptr(), R_OK) } != 0 {
        return (false, format!("v2_root_missing_errno_{}", errno_now()));
    }
    let c_c = c"/sys/fs/cgroup/cgroup.controllers".to_owned();
    if unsafe { access(c_c.as_ptr(), R_OK) } != 0 {
        return (
            false,
            format!("v2_controllers_missing_errno_{}", errno_now()),
        );
    }
    (true, "v2_controllers_readable".to_string())
}

/// Faithful port of cgfb_v2_pid_available().
fn cgfb_v2_pid_available(pid: i32) -> (bool, String, String) {
    let dir = match cg_v2_dir_for_pid_result(pid) {
        Ok(d) => d,
        Err(pr) => return (false, format!("v2_path_resolve_{}", pr), String::new()),
    };
    let path = dir.join("cgroup.freeze");
    let events_path = events_path_for_freeze(&path);
    let path_c = match CString::new(path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => return (false, "v2_path_resolve_-1".to_string(), String::new()),
    };
    if unsafe { access(path_c.as_ptr(), R_OK | W_OK) } != 0 {
        return (
            false,
            format!("v2_freeze_not_rw_errno_{}", errno_now()),
            String::new(),
        );
    }
    let events_c = match CString::new(events_path.as_os_str().as_bytes()) {
        Ok(c) => c,
        Err(_) => {
            return (
                false,
                "v2_events_not_readable_errno_-1".to_string(),
                String::new(),
            )
        }
    };
    if unsafe { access(events_c.as_ptr(), R_OK) } != 0 {
        return (
            false,
            format!("v2_events_not_readable_errno_{}", errno_now()),
            String::new(),
        );
    }
    (
        true,
        "v2_pid_cgroup_freeze_rw".to_string(),
        path.to_string_lossy().into_owned(),
    )
}

/// Faithful port of cgfb_v1_global_available(): also performs the
/// mkdir_p(speedbackup_frozen) side effect exactly like C, since the probe
/// itself is what causes the dedicated group to exist ahead of first freeze.
fn cgfb_v1_global_available() -> (bool, String, String) {
    let mount = match find_v1_freezer_mount() {
        Some(m) => m,
        None => return (false, "v1_mount_missing".to_string(), String::new()),
    };
    let group_dir = format!("{}/speedbackup_frozen", mount);
    if mkdir_freezer_group(&group_dir, 0o755).is_err() {
        return (
            false,
            format!("v1_group_mkdir_errno_{}", errno_now()),
            String::new(),
        );
    }
    let group_procs = format!("{}/cgroup.procs", group_dir);
    let group_state = format!("{}/freezer.state", group_dir);
    let gp_c = match CString::new(group_procs) {
        Ok(v) => v,
        Err(_) => return (false, "invalid_path".into(), String::new()),
    };
    if unsafe { access(gp_c.as_ptr(), W_OK) } != 0 {
        return (
            false,
            format!("v1_group_procs_not_writable_errno_{}", errno_now()),
            String::new(),
        );
    }
    let gs_c = match CString::new(group_state) {
        Ok(v) => v,
        Err(_) => return (false, "invalid_path".into(), String::new()),
    };
    if unsafe { access(gs_c.as_ptr(), W_OK | R_OK) } != 0 {
        return (
            false,
            format!("v1_group_state_not_rw_errno_{}", errno_now()),
            String::new(),
        );
    }
    (true, "v1_mount_group_rw".to_string(), mount)
}

/// Faithful port of cgfb_v1_pid_available().
fn cgfb_v1_pid_available(pid: i32) -> (bool, String, String) {
    let (ok, r1, mount) = cgfb_v1_global_available();
    if !ok {
        return (
            false,
            if r1.is_empty() {
                "v1_unavailable".to_string()
            } else {
                r1
            },
            String::new(),
        );
    }
    if parse_v1_freezer_relpath(pid).is_none() {
        return (
            false,
            "v1_pid_no_freezer_controller".to_string(),
            String::new(),
        );
    }
    (true, "v1_pid_freezer_controller_rw".to_string(), mount)
}

/// Faithful port of cgfb_detect_global(): v2 first, then v1, else none.
fn cgfb_detect_global() -> (CgFreezeBackend, String, String) {
    let (v2_ok, r2) = cgfb_v2_global_available();
    if v2_ok {
        return (CgFreezeBackend::V2, r2, String::new());
    }
    let (v1_ok, r1, v1_mount) = cgfb_v1_global_available();
    if v1_ok {
        return (
            CgFreezeBackend::V1,
            format!(
                "v2_unavailable_{}_v1_{}",
                if r2.is_empty() {
                    "unknown".to_string()
                } else {
                    r2
                },
                if r1.is_empty() { "ok".to_string() } else { r1 }
            ),
            v1_mount,
        );
    }
    (
        CgFreezeBackend::None,
        format!(
            "no_v2_{}_no_v1_{}",
            if r2.is_empty() {
                "unknown".to_string()
            } else {
                r2
            },
            if r1.is_empty() {
                "unknown".to_string()
            } else {
                r1
            }
        ),
        String::new(),
    )
}

/// Faithful port of cgfb_ensure_global(): detect once per process lifetime
/// (thread_local cache, matching C's static globals - safe because the
/// daemon is single-threaded), log CGFREEZER_BACKEND_SELECT exactly once.
fn cgfb_ensure_global(emit_log: bool) -> CgFreezeBackend {
    let cached = G_FREEZE_BACKEND.with(|c| *c.borrow());
    if cached != CgFreezeBackend::Unknown {
        return cached;
    }
    let start = Instant::now();
    let (b, reason, v1_mount) = cgfb_detect_global();
    G_FREEZE_BACKEND.with(|c| *c.borrow_mut() = b);
    G_FREEZE_BACKEND_REASON.with(|c| {
        *c.borrow_mut() = if reason.is_empty() {
            "unknown".to_string()
        } else {
            reason.clone()
        }
    });
    G_FREEZE_BACKEND_V1_MOUNT.with(|c| {
        *c.borrow_mut() = if v1_mount.is_empty() {
            "-".to_string()
        } else {
            v1_mount.clone()
        }
    });
    let elapsed = start.elapsed().as_millis() as i64;
    G_FREEZE_BACKEND_PROBE_MS.with(|c| *c.borrow_mut() = elapsed);
    let already_logged = G_FREEZE_BACKEND_LOGGED.with(|c| *c.borrow());
    if emit_log && !already_logged {
        let r = G_FREEZE_BACKEND_REASON.with(|c| c.borrow().clone());
        let vm = G_FREEZE_BACKEND_V1_MOUNT.with(|c| c.borrow().clone());
        println!("CGFREEZER_BACKEND_SELECT ok={} preferred={} reason={} v1Mount={} elapsedMs={} cache=true", b != CgFreezeBackend::None, b.name(), shell_sanitize(&r), shell_sanitize(&vm), elapsed);
        G_FREEZE_BACKEND_LOGGED.with(|c| *c.borrow_mut() = true);
    }
    b
}

/// Faithful port of cgfb_select_for_pid(): resolves the actual backend to
/// use for a specific pid, falling back v2->v1 (or logging a per-pid
/// unavailable event) rather than trusting the cached global preference
/// blindly for every pid.
fn cgfb_select_for_pid(pid: i32, emit_log: bool) -> CgFreezeBackend {
    let preferred = cgfb_ensure_global(emit_log);
    if preferred == CgFreezeBackend::V2 {
        let (v2_ok, v2_reason, _) = cgfb_v2_pid_available(pid);
        if v2_ok {
            return CgFreezeBackend::V2;
        }
        let (v1_ok, v1_reason, v1_mount) = cgfb_v1_pid_available(pid);
        if v1_ok {
            if emit_log {
                println!("CGFREEZER_BACKEND_SELECT ok=true preferred=v1 reason=v2_pid_unavailable_v1_fallback pid={} v2Reason={} v1Reason={} v1Mount={} cacheFallback=pid-local", pid, shell_sanitize(&v2_reason), shell_sanitize(&v1_reason), shell_sanitize(&v1_mount));
            }
            return CgFreezeBackend::V1;
        }
        if emit_log {
            println!("CGFREEZER_BACKEND_SELECT ok=false preferred=none reason=v2_pid_unavailable_no_v1 pid={} v2Reason={} v1Reason={}", pid, shell_sanitize(&v2_reason), shell_sanitize(&v1_reason));
        }
        return CgFreezeBackend::None;
    }
    if preferred == CgFreezeBackend::V1 {
        let (v1_ok, v1_reason, _) = cgfb_v1_pid_available(pid);
        if v1_ok {
            return CgFreezeBackend::V1;
        }
        if emit_log {
            println!("CGFREEZER_BACKEND_SELECT ok=false preferred=none reason=v1_pid_unavailable pid={} v1Reason={}", pid, shell_sanitize(&v1_reason));
        }
        return CgFreezeBackend::None;
    }
    CgFreezeBackend::None
}

#[cfg(target_os = "android")]
extern "C" {
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
}

fn prop_is_enabled(name: &str) -> bool {
    #[cfg(target_os = "android")]
    {
        let Ok(cname) = CString::new(name) else {
            return false;
        };
        let mut buf = [0u8; 92];
        let n = unsafe { __system_property_get(cname.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
        if n <= 0 {
            return false;
        }
        let len = (n as usize).min(buf.len());
        let val = String::from_utf8_lossy(&buf[..len]);
        let trimmed = val.trim();
        !trimmed.is_empty()
            && !matches!(
                trimmed,
                "0" | "false" | "False" | "FALSE" | "off" | "OFF" | "disabled"
            )
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = name;
        false
    }
}

fn path_exists_c(path: &str) -> bool {
    let Ok(cpath) = CString::new(path) else {
        return false;
    };
    unsafe { access(cpath.as_ptr(), 0) == 0 }
}

/// Detects active OEM tombstones and kernel/Xposed freezers (Millet/HyperOS,
/// Hans/ColorOS, Vivo Freezer, Samsung Freecess, ReKernel, NoActive) for
/// preflight diagnostics and premature-thaw attribution.
fn detect_external_freezers() -> (String, bool) {
    let mut found: Vec<&'static str> = Vec::new();
    let has_rekernel = path_exists_c("/proc/rekernel")
        || path_exists_c("/sys/module/rekernel")
        || path_exists_c("/sys/kernel/rekernel");
    if has_rekernel {
        found.push("rekernel");
    }
    if path_exists_c("/data/system/noactive") {
        found.push("noactive");
    }
    if prop_is_enabled("sys.millet.monitor")
        || prop_is_enabled("persist.sys.millet.handshake")
        || prop_is_enabled("persist.sys.gz.enable")
    {
        found.push("millet");
    }
    if prop_is_enabled("sys.hans.enable") || prop_is_enabled("persist.sys.hans.enable") {
        found.push("hans");
    }
    if prop_is_enabled("persist.vivo.freezer.enable") || prop_is_enabled("sys.vivo.freezer.enable")
    {
        found.push("vivo_freezer");
    }
    if prop_is_enabled("sys.config.freecess_model") || prop_is_enabled("persist.sys.freecess") {
        found.push("freecess");
    }
    let summary = if found.is_empty() {
        "none".to_string()
    } else {
        found.join(",")
    };
    (summary, has_rekernel)
}

/// Faithful port of cmd_backend_probe(): a one-shot, non-cached snapshot of
/// every backend-relevant fact, independent of the cgfb_ensure_global()
/// cache (which is why it recomputes preferred via cgfb_detect_global()
/// directly rather than reading the thread_local cache).
fn cmd_backend_probe() -> i32 {
    let st = Instant::now();
    let root_c = c"/sys/fs/cgroup".to_owned();
    let v2_root = unsafe { access(root_c.as_ptr(), R_OK) } == 0;
    let cc_c = c"/sys/fs/cgroup/cgroup.controllers".to_owned();
    let v2_controllers = unsafe { access(cc_c.as_ptr(), R_OK) } == 0;
    let controllers = if v2_controllers {
        read_file_c("/sys/fs/cgroup/cgroup.controllers", 4096).unwrap_or_default()
    } else {
        String::new()
    };
    let (v1_ok, _, v1_mount) = cgfb_v1_global_available();
    let (preferred, preferred_reason, _) = cgfb_detect_global();
    let (fd, binder_dev) = open_binder_device();
    let binder_ok = fd >= 0;
    if fd >= 0 {
        unsafe { close(fd) };
    }
    let ck_c = c"/sys/fs/cgroup/cgroup.kill".to_owned();
    let cgroup_kill_root = unsafe { access(ck_c.as_ptr(), W_OK) } == 0;
    let (ext_freezers, has_rekernel) = detect_external_freezers();
    println!(
        "CGFREEZER_BACKEND_PROBE ok=true preferred={} preferredReason={} v2Root={} v2ControllersReadable={} controllers={} v1Freezer={} v1Mount={} binderDevice={} binderPath={} cgroupKillRoot={} cgroupKillFastpath=exact-package-only externalFreezers={} rekernel={} elapsedMs={}",
        preferred.name(), shell_sanitize(&preferred_reason), v2_root, v2_controllers, shell_sanitize(&controllers),
        v1_ok, shell_sanitize(if v1_ok { &v1_mount } else { "-" }), binder_ok, shell_sanitize(binder_dev), cgroup_kill_root,
        shell_sanitize(&ext_freezers), has_rekernel,
        monotonic_ms(&st)
    );
    0
}

fn normalize_freeze(v: &str) -> char {
    let t = c_trim_start_ascii_space(v);
    match t.chars().next() {
        Some('0') => '0',
        Some('1') => '1',
        _ => '-',
    }
}

/// Faithful port of parse_events_value(): scans cgroup.events lines of the
/// form "key value" for the requested key.
fn parse_events_value(events: &str, key: &str) -> char {
    for line in events.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            if let Some(v) = rest.strip_prefix(' ') {
                match c_trim_start_ascii_space(v).chars().next() {
                    Some('0') => return '0',
                    Some('1') => return '1',
                    _ => return '-',
                }
            }
        }
    }
    '-'
}

fn events_path_for_freeze(freeze_path: &Path) -> PathBuf {
    freeze_path
        .parent()
        .map(|p| p.join("cgroup.events"))
        .unwrap_or_else(|| PathBuf::from("cgroup.events"))
}

/// Wait for the kernel notification and verify the state on the same cgroup file.
fn wait_frozen(freeze_path: &Path, expected: char, timeout_ms: i64) -> (bool, char, i64) {
    let events_path = events_path_for_freeze(freeze_path);
    let start = Instant::now();
    use std::io::{Read, Seek, SeekFrom};
    let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
    let Ok(mut events) = File::open(&events_path) else {
        return (false, '-', 0);
    };
    let mut last_frozen = '-';
    let mut buf = [0u8; 512];
    loop {
        match events
            .seek(SeekFrom::Start(0))
            .and_then(|_| events.read(&mut buf))
        {
            Ok(n) => {
                last_frozen =
                    parse_events_value(std::str::from_utf8(&buf[..n]).unwrap_or(""), "frozen")
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted && start.elapsed() < timeout => {
                continue
            }
            Err(_) => break,
        }
        if last_frozen == expected {
            return (true, last_frozen, start.elapsed().as_millis() as i64);
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        let mut fd = DaemonPollFd {
            fd: events.as_raw_fd(),
            events: 2,
            revents: 0,
        };
        // Kernfs signals POLLPRI. Bound the wait on kernels without notifications.
        let slice = remaining.min(Duration::from_millis(20));
        let rc = unsafe { poll(&mut fd, 1, slice.as_millis().max(1) as i32) };
        if rc < 0 && errno_now() == EINTR {
            continue;
        }
        // POLLHUP or POLLNVAL invalidates this open handle. Never confirm on a replacement path.
        if rc > 0 && fd.revents & (16 | 32) != 0 {
            break;
        }
        if rc < 0 || (rc > 0 && fd.revents & 2 == 0) {
            break;
        }
    }
    (false, last_frozen, start.elapsed().as_millis() as i64)
}

// Faithful port of cmd_freeze_pid_v2(): resolves the pid's live cgroup.freeze
// path, coordinates a binder freeze (BINDER_FREEZE ioctl) before the cgroup
// write - with rollback if the cgroup write subsequently fails - then
// verifies via cgroup.events "frozen" key, matching C's full safety
// sequence rather than the previous bare fs::write with no binder
// coordination and no events-file verification.
thread_local! { static FREEZE_PEER: std::cell::Cell<i32> = const { std::cell::Cell::new(-1) }; }
fn freeze_peer_closed() -> bool {
    FREEZE_PEER.with(|fd| {
        if fd.get() < 0 {
            return false;
        }
        let mut p = DaemonPollFd {
            fd: fd.get(),
            events: 0,
            revents: 0,
        };
        let rc = unsafe { poll(&mut p, 1, 0) };
        (rc < 0 && errno_now() != EINTR) || p.revents & (8 | 16 | 32) != 0
    })
}

fn freeze_lease_uncertain(pid: i32, path: &Path, legacy_rc: i32, restore_binder: bool) -> i32 {
    if !cgroup_lease::enabled() {
        return legacy_rc;
    }
    let birth = EXPECTED_FREEZE.with(|slot| {
        slot.borrow()
            .as_ref()
            .filter(|identity| identity.pid == pid)
            .map(|identity| identity.start_time)
    });
    if birth.is_some_and(|birth| {
        cgroup_lease::rollback_attempt(pid, birth, path, restore_binder).unwrap_or(false)
    }) {
        println!("CGFREEZER_FREEZE_ROLLBACK pid={pid} recoveryStateDeleted=true");
        return legacy_rc;
    }
    if restore_binder
        && EXPECTED_FREEZE.with(|slot| {
            slot.borrow().as_ref().is_some_and(|identity| {
                identity.pid == pid
                    && read_proc_start_time(pid) == Some(identity.start_time)
                    && parse_status_uid_c(pid) == identity.uid
            })
        })
    {
        let _ = binder_freeze_set(pid, false, 0);
    }
    let _ = cgroup_lease::begin_release(pid, &path.to_string_lossy());
    println!(
        "CGFREEZER_FREEZE_UNCERTAIN pid={pid} stageRc={legacy_rc} noRetry=true stateRetained=true"
    );
    74
}

// Never wake the diagnostic reader between a successful barrier and
// the cgroup write. Only timing samples are deferred. Integrity failures,
// journal writes and rollback decisions remain synchronous.
thread_local! {
    static LEAF_SAMPLES: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

fn leaf_sample(args: std::fmt::Arguments<'_>) {
    let queued = LEAF_SAMPLES.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(lines) = slot.as_mut().filter(|v| v.len() < 12) {
            lines.push(args.to_string());
            true
        } else {
            false
        }
    });
    if !queued {
        backup_scope::log_restart_boundary(args);
    }
}

// Keep stderr and logd off the path between validation, durable intent,
// Binder drain and kernel acknowledgement. The caller flushes on every
// return, including failures. Never defer the recovery journal itself.
fn leaf_stage<T>(pid: i32, stage: &str, action: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = action();
    let elapsed = start.elapsed();
    if elapsed >= Duration::from_millis(5) {
        leaf_sample(format_args!(
            "CGFREEZER_GUARD_STAGE_SLOW stage={stage} elapsedUs={} pid={pid}",
            elapsed.as_micros()
        ));
    }
    result
}

fn cmd_freeze_pid_v2(pid: i32, timeout_ms: i64, opening: Option<BinderRead>) -> i32 {
    let prior = LEAF_SAMPLES.with(|slot| slot.replace(Some(Vec::new())));
    let began = Instant::now();
    let rc = checked_v2_attempt(pid, timeout_ms, true, opening);
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    leaf_sample(format_args!(
        "CGFREEZER_TIMING pid={pid} backend=v2 rc={rc} attemptUs={} endBootUs={}",
        began.elapsed().as_micros(),
        task_rename_events::boot_us()
    ));
    // The mutator retains the journal lock protocol and thread-local
    // context. Only immutable diagnostics may overlap the directory barrier.
    let samples = LEAF_SAMPLES
        .with(|slot| slot.replace(prior))
        .unwrap_or_default();
    let slot = std::thread::scope(|scope| {
        let emit = || {
            for sample in &samples {
                backup_scope::log_restart_boundary(format_args!("{sample}"));
            }
        };
        let log = (!samples.is_empty())
            .then(|| {
                std::thread::Builder::new()
                    .name("cg-timing".into())
                    .spawn_scoped(scope, emit)
                    .ok()
            })
            .flatten();
        let result = cgroup_lease::finish_slot();
        if let Some(thread) = log {
            let _ = thread.join();
        } else {
            emit();
        }
        result
    });
    let warning = cgroup_lease::finish_warning(rc);
    if slot.is_err() {
        cgroup_lease::block("lease_publish_failed");
        return 74;
    }
    if warning.is_err() {
        cgroup_lease::block("warning_persist_failed_after_refreeze");
        return 74;
    }
    rc
}
fn member_departure(group: &Path, member: i32, uid: i32, remaining: Duration) -> bool {
    let absent = || {
        fs::read_to_string(group.join("cgroup.procs")).is_ok_and(|text| {
            !text
                .split_whitespace()
                .any(|p| p.parse::<i32>() == Ok(member))
        })
    };
    if absent() {
        return true;
    }
    if uid < 0 || parse_status_uid_c(member) != uid || remaining.is_zero() {
        return false;
    }
    let raw = unsafe { syscall(SYS_PIDFD_OPEN, member as c_ulong, 0u64) };
    if raw < 0 {
        return absent();
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw as c_int) };
    if absent() {
        return true;
    }
    if parse_status_uid_c(member) != uid {
        return false;
    }
    let mut fds = [
        DaemonPollFd {
            fd: fd.as_raw_fd(),
            events: 1,
            revents: 0,
        },
        DaemonPollFd {
            fd: FREEZE_PEER.with(|fd| fd.get()),
            events: 0,
            revents: 0,
        },
    ];
    let ms = remaining.as_millis().min(i32::MAX as u128) as i32;
    ms > 0
        && unsafe { poll(fds.as_mut_ptr(), fds.len(), ms) } > 0
        && fds[0].revents & 1 != 0
        && fds[1].revents == 0
        && absent()
}

// Do not let a read-only preflight outlive a failed validation or fork.
enum BinderRead {
    // An exact refresh needs only an fd, with no counter ioctl to overlap.
    // Open in the admitted child, never share a Binder fd across fork.
    Direct(Option<LeafBinder>),
    Query {
        worker: Option<std::thread::JoinHandle<()>>,
        result: std::sync::mpsc::Receiver<(LeafBinder, BinderStatus, Instant)>,
    },
}
impl BinderRead {
    fn query(pid: i32) -> Self {
        let (send, result) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::Builder::new()
            .name("cgfreezer".into())
            .spawn(move || {
                let Some(binder) = LeafBinder::open() else {
                    return;
                };
                let status = binder_status_on(binder.fd.as_raw_fd(), binder.dev, pid);
                let _ = send.send((binder, status, Instant::now()));
            })
            .ok();
        Self::Query { worker, result }
    }

    fn receive(&mut self, pid: i32) -> Option<(LeafBinder, Option<BinderStatus>)> {
        let result = match self {
            Self::Direct(fd) => return fd.take().map(|device| (device, None)),
            Self::Query { result, .. } => result,
        };
        let start = Instant::now();
        let (device, snapshot, ready) = result.recv().ok()?;
        let elapsed = start.elapsed().as_micros();
        if elapsed >= 1000 {
            leaf_sample(format_args!(
                "CGFREEZER_BINDER_HANDOFF pid={pid} waitUs={elapsed} readyAgeUs={}",
                ready.elapsed().as_micros()
            ));
        }
        Some((device, Some(snapshot)))
    }
}
impl Drop for BinderRead {
    fn drop(&mut self) {
        if let Self::Query { worker, .. } = self {
            if let Some(thread) = worker.take() {
                let _ = thread.join();
            }
        }
    }
}

// Both backends independently verify live UID, name and birth before
// and after mutation. Formatting diagnostics needs no remote memory read.
fn freeze_report_name(pid: i32, uid: i32) -> String {
    EXPECTED_FREEZE
        .with(|slot| {
            slot.borrow()
                .as_ref()
                .filter(|id| id.pid == pid && id.uid == uid)
                .map(|id| id.process.clone())
        })
        .unwrap_or_default()
}

fn checked_v2_attempt(
    pid: i32,
    timeout_ms: i64,
    retry_member: bool,
    opening: Option<BinderRead>,
) -> i32 {
    // The caller validated this exact process. Read counters concurrently
    // with cgroup discovery, membership checks and durable preparation.
    let st = Instant::now();
    let mut opening = opening.unwrap_or_else(|| BinderRead::query(pid));
    let uid = parse_status_uid_c(pid);
    let cmd = freeze_report_name(pid, uid);
    let path = match cg_v2_dir_for_pid_result(pid) {
        Ok(dir) => dir.join("cgroup.freeze"),
        Err(pr) => {
            println!(
                "CGFREEZER_FREEZE_DONE ok=false pid={} uid={} reason=path_resolve_{} elapsedMs={}",
                pid,
                uid,
                pr,
                monotonic_ms(&st)
            );
            return 3;
        }
    };
    // Freezing a parent/shared cgroup could suspend unrelated apps or services.
    let group = match path.parent() {
        Some(v) => v,
        None => return 1,
    };
    let budget = Duration::from_millis(timeout_ms.max(0) as u64);
    let mut changes = 0;
    loop {
        let members = fs::read_to_string(group.join("cgroup.procs")).unwrap_or_default();
        let mut invalid_member = None;
        for value in members.split_whitespace() {
            let Ok(member) = value.parse::<i32>() else {
                invalid_member = Some(("parse", -1));
                break;
            };
            if parse_status_uid_c(member) != uid {
                invalid_member = Some(("uid", member));
                break;
            }
            if !leaf_stage(pid, "leaf-member", || freeze_member_valid(member)) {
                invalid_member = Some(("identity", member));
                break;
            }
        }
        let rejection = if uid < 0 || uid % 100000 < 10000 {
            Some(("target_uid", pid))
        } else if members.trim().is_empty() {
            Some(("empty_or_unreadable", pid))
        } else if invalid_member.is_some() {
            invalid_member
        } else if fs::read_dir(group)
            .map(|mut rd| {
                rd.any(|e| {
                    e.and_then(|e| e.file_type())
                        .map(|t| t.is_dir())
                        .unwrap_or(true)
                })
            })
            .unwrap_or(true)
        {
            Some(("subgroup_or_unreadable", pid))
        } else {
            None
        };
        if let Some((check, member)) = rejection {
            // An app may fork a short-lived helper into its own leaf.
            // Wait only for a proven member exit, never freeze a mixed group.
            if member > 0
                && member != pid
                && matches!(check, "identity" | "uid")
                && changes < 4
                && freeze_identity_valid(pid)
                && !freeze_peer_closed()
                && member_departure(group, member, uid, budget.saturating_sub(st.elapsed()))
                && cg_v2_dir_for_pid(pid).as_deref() == Some(group)
                && freeze_identity_valid(pid)
                && !freeze_peer_closed()
                && st.elapsed() < budget
            {
                changes += 1;
                backup_scope::log_restart_boundary(format_args!(
                    "CGFREEZER_MEMBER_LEFT pid={pid} member={member} elapsedUs={}",
                    st.elapsed().as_micros()
                ));
                continue;
            }
            println!("CGFREEZER_FREEZE_DONE ok=false pid={pid} reason=shared_or_unverified_cgroup check={check} member={member} state={} members={}",
                if member > 0 { proc_state_char_rs(member) } else { '?' }, members.split_whitespace().count());
            return 4;
        }
        break;
    }
    let events_path = events_path_for_freeze(&path);
    let before_freeze =
        normalize_freeze(&read_file_c(&path.to_string_lossy(), 64).unwrap_or_default());
    let before_frozen = parse_events_value(
        &read_file_c(&events_path.to_string_lossy(), MAX_TEXT).unwrap_or_default(),
        "frozen",
    );
    let path_c = CString::new(path.as_os_str().as_bytes()).ok();
    let events_c = CString::new(events_path.as_os_str().as_bytes()).ok();
    let rw_ok = path_c
        .as_ref()
        .map(|c| unsafe { access(c.as_ptr(), R_OK | W_OK) == 0 })
        .unwrap_or(false);
    let events_r_ok = events_c
        .as_ref()
        .map(|c| unsafe { access(c.as_ptr(), R_OK) == 0 })
        .unwrap_or(false);
    if !rw_ok || !events_r_ok {
        println!("CGFREEZER_FREEZE_DONE ok=false pid={} uid={} path={} beforeFreeze={} beforeFrozen={} reason=not_rw_events elapsedMs={}",
            pid, uid, shell_sanitize(&path.to_string_lossy()), before_freeze, before_frozen, monotonic_ms(&st));
        return 4;
    }

    if before_freeze == '0'
        && before_frozen == '1'
        && (backup_scope::inherited(uid, &path) || parent_uid_is_frozen(&path))
    {
        if !freeze_identity_valid(pid) {
            return 4;
        }
        println!("CGFREEZER_FREEZE_DONE ok=true pid={} uid={} path={} cmdline={} beforeFreeze=0 beforeFrozen=1 frozen=1 mutation=false inheritedManaged=true binderAttempted=false elapsedMs={}",
                 pid,uid,shell_sanitize(&path.to_string_lossy()),shell_sanitize(&cmd),monotonic_ms(&st));
        return 0;
    }
    // Pin the control inode before the barrier. Rollback must never
    // operate on a replacement group at the same path.
    let Ok(mut control) = fs::OpenOptions::new().write(true).open(&path) else {
        println!("CGFREEZER_FREEZE_DONE ok=false pid={pid} reason=control_open_failed");
        return 4;
    };
    let Ok(original) = control.metadata() else {
        return 4;
    };
    let same_group = || {
        fs::metadata(&path)
            .is_ok_and(|current| current.ino() == original.ino() && current.dev() == original.dev())
    };
    // A frozen ancestor is not a leaf request owned by this session.
    if before_freeze != '1' && before_frozen == '1' {
        println!("CGFREEZER_FREEZE_DONE ok=false pid={pid} uid={uid} reason=ancestor_frozen mutation=false");
        return 4;
    }
    let already_frozen = before_freeze == '1';
    if !freeze_identity_valid(pid) {
        println!("CGFREEZER_FREEZE_DONE ok=false pid={pid} uid={uid} reason=identity_mismatch mutation=false");
        return 4;
    }
    let mut device = None;
    let mut binder_before = BinderStatus::default();
    let mut sampled_before = true;
    if !already_frozen {
        let journal = leaf_stage(pid, "leaf-journal", || {
            cgroup_lease::prepare(pid, uid, &path, &original)
        });
        if let Some((opened, snapshot)) = opening.receive(pid) {
            device = Some(opened);
            sampled_before = snapshot.is_some();
            binder_before = snapshot.unwrap_or_default();
        }
        if matches!(journal, Ok(false)) {
            println!(
                "CGFREEZER_FREEZE_DONE ok=false pid={pid} reason=identity_changed_before_journal"
            );
            return 4;
        }
        if journal.is_err() {
            println!(
                "CGFREEZER_FREEZE_DONE ok=false pid={} reason=lease_not_durable noRetry=true",
                pid
            );
            return 74;
        }
    }
    // Android can publish the main argv twice around specialization.
    // If a durable intent spans the transient name, observe the original
    // task directly instead of removing and recreating its journal.
    let mut ready =
        already_frozen || leaf_stage(pid, "leaf-identity", || freeze_identity_valid(pid));
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    let mut _rename_guard = None;
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    if !ready
        && !sampled_before
        && !freeze_peer_closed()
        && before_freeze == '0'
        && before_frozen == '0'
    {
        let target = EXPECTED_FREEZE.with(|slot| slot.borrow().clone());
        if let Some(target) = target.filter(|t| {
            t.pid == pid
                && t.uid == uid
                && !t.process.contains(':')
                && backup_scope::sole_idle_pid_owner(t)
                && read_proc_start_time(pid) == Some(t.start_time)
                && parse_status_uid_c(pid) == uid
                && same_group()
                && cg_v2_dir_for_pid(pid).as_deref() == Some(group)
                && read_cmdline_c(pid, 512)
                    .is_some_and(|v| v == "<pre-initialized>" || v == t.process)
        }) {
            if let Some(mut watch) = task_rename_events::LeaderRename::arm(pid) {
                let peer = FREEZE_PEER.with(|fd| fd.get());
                let changed = freeze_identity_valid(pid)
                    || watch.changed(pid, peer, budget.saturating_sub(st.elapsed()));
                _rename_guard = Some(watch);
                ready = changed
                    && st.elapsed() < budget
                    && !freeze_peer_closed()
                    && same_group()
                    && freeze_identity_valid(pid)
                    && cg_v2_dir_for_pid(pid).as_deref() == Some(group)
                    && fs::read_to_string(group.join("cgroup.procs"))
                        .is_ok_and(|s| s.trim() == pid.to_string())
                    && fs::read_dir(group).is_ok_and(|mut rd| {
                        rd.all(|e| e.and_then(|e| e.file_type()).is_ok_and(|t| !t.is_dir()))
                    })
                    && read_file_c(&path.to_string_lossy(), 64).as_deref() == Some("0")
                    && fs::read_to_string(&events_path)
                        .is_ok_and(|v| parse_events_value(&v, "frozen") == '0')
                    && cgroup_lease::same_intent(&target, &path, &original).unwrap_or(false)
                    && same_group()
                    && freeze_identity_valid(pid)
                    && !freeze_peer_closed();
                if ready {
                    leaf_sample(format_args!("CGFREEZER_RENAME_RESUMED pid={pid}"));
                } else {
                    backup_scope::log_restart_boundary(format_args!(
                        "CGFREEZER_RENAME_RECHECK_FAILED pid={pid} event={changed} identity={} sameControl={}",
                        freeze_identity_valid(pid), same_group()));
                }
            }
        }
    }
    if !already_frozen && (!ready || matches!(proc_state_char_rs(pid), 'Z' | 'X' | 'x')) {
        if cgroup_lease::released(pid, &path.to_string_lossy()).is_err() {
            return freeze_lease_uncertain(pid, &path, 4, false);
        }
        println!("CGFREEZER_FREEZE_DONE ok=false pid={pid} reason=identity_changed_before_binder");
        return 4;
    }
    let mut drain_hint = None;
    let binder_attempted = !already_frozen;
    let mut binder_freeze = if !already_frozen {
        leaf_stage(pid, "leaf-binder", || {
            binder_barrier(
                pid,
                true,
                timeout_ms.max(300),
                &mut drain_hint,
                Some(&mut binder_before),
                &mut device,
            )
        })
    } else {
        binder_before = opening
            .receive(pid)
            .map(|(binder, status)| {
                status.unwrap_or_else(|| binder_status_on(binder.fd.as_raw_fd(), binder.dev, pid))
            })
            .unwrap_or_else(|| binder_get_status(pid));
        binder_before.clone()
    };
    let before_fields = || {
        if sampled_before {
            binder_fields("before", &binder_before)
        } else {
            " beforebinderSampled=false".to_owned()
        }
    };
    let binder_should_restore = binder_attempted && binder_freeze.ok;
    let binder_barrier_ok = !binder_attempted || binder_freeze.ok || !binder_freeze.supported;
    if !binder_barrier_ok {
        if cgroup_lease::released(pid, &path.to_string_lossy()).is_err() {
            return freeze_lease_uncertain(pid, &path, 4, false);
        }
        println!("CGFREEZER_FREEZE_DONE ok=false pid={} uid={} reason=binder_barrier_failed binderErrno={} elapsedMs={}",
            pid, uid, binder_freeze.err, monotonic_ms(&st));
        return 4;
    }
    if freeze_peer_closed() {
        if binder_should_restore && !cgroup_lease::enabled() {
            let _ = binder_freeze_set(pid, false, 0);
        }
        return if !already_frozen {
            freeze_lease_uncertain(pid, &path, 75, binder_should_restore)
        } else {
            75
        };
    }

    if !same_group() || !freeze_identity_valid(pid) {
        if binder_should_restore && !cgroup_lease::enabled() {
            let _ = binder_freeze_set(pid, false, 0);
        }
        return if !already_frozen {
            freeze_lease_uncertain(pid, &path, 4, binder_should_restore)
        } else {
            4
        };
    }
    let write_result = control.write_all(b"1");
    if let Some(binder) = device.as_ref() {
        binder.status(pid, &mut binder_freeze);
    }
    if let Err(e) = write_result {
        if binder_should_restore && !cgroup_lease::enabled() {
            let _ = binder_freeze_set(pid, false, 0);
        }
        let write_err = e.raw_os_error().unwrap_or(-1);
        println!(
            "CGFREEZER_FREEZE_DONE ok=false pid={} uid={} path={} cmdline={} beforeFreeze={} beforeFrozen={} reason=write_errno_{} binderAttempted={} binderSkipped={}{}{}elapsedMs={}",
            pid, uid, shell_sanitize(&path.to_string_lossy()), shell_sanitize(&cmd), before_freeze, before_frozen, write_err,
            binder_attempted, if already_frozen { "already_frozen" } else { "false" },
            before_fields(), binder_fields("freeze", &binder_freeze), monotonic_ms(&st)
        );
        return if !already_frozen {
            freeze_lease_uncertain(pid, &path, 5, binder_should_restore)
        } else {
            5
        };
    }

    let rb = normalize_freeze(&read_file_c(&path.to_string_lossy(), 64).unwrap_or_default());
    let (event_ok, last_frozen, wait_elapsed) =
        leaf_stage(pid, "leaf-confirm", || wait_frozen(&path, '1', timeout_ms));
    // Zygote can replace argv between the final preflight and the
    // freezer write. A frozen runtime cannot finish specialization.
    // As on v1, reject the receipt and undo only our new request.
    let mut extra_member = None;
    let inode_ok = event_ok && same_group();
    let identity_ok = inode_ok && freeze_identity_valid(pid);
    let path_ok = identity_ok && cg_v2_dir_for_pid(pid).as_deref() == Some(group);
    let confirmed = path_ok
        && fs::read_to_string(group.join("cgroup.procs")).is_ok_and(|s| {
            let mut present = false;
            for item in s.split_whitespace() {
                let Ok(member) = item.parse::<i32>() else {
                    return false;
                };
                if member == pid {
                    present = true;
                } else if parse_status_uid_c(member) != uid || !freeze_member_valid(member) {
                    extra_member = Some(member);
                    return false;
                }
            }
            present
        });
    if event_ok && !confirmed {
        backup_scope::log_restart_boundary(format_args!(
            "CGFREEZER_V2_POST_FREEZE_IDENTITY_CHANGED pid={pid} uid={uid} member={extra_member:?} inodeOk={inode_ok} identityOk={identity_ok} pathOk={path_ok} state={}", proc_state_char_rs(pid)));
    }
    let ok = rb == '1' && confirmed && !freeze_peer_closed();
    let mut needs_binder_undo = binder_should_restore;
    if !ok && before_freeze == '0' {
        // A fork can add a helper after preflight. Do not release the
        // verified leader into userspace while Binder is still blocked.
        // Only undo our own successful barrier for this exact identity
        // on the original pinned group. Keep recovery armed on failure.
        if needs_binder_undo
            && extra_member.is_some()
            && path_ok
            && rb == '1'
            && same_group()
            && freeze_identity_valid(pid)
            && cg_v2_dir_for_pid(pid).as_deref() == Some(group)
        {
            let undo = binder_barrier(pid, false, 0, &mut None, None, &mut device);
            needs_binder_undo = !undo.ok;
            backup_scope::log_restart_boundary(format_args!(
                "CGFREEZER_MEMBER_ROLLBACK pid={pid} binderBeforeThaw={} errno={}",
                undo.ok, undo.err
            ));
        }
        // A failed barrier must not leave a newly frozen group behind.
        if same_group()
            && std::os::unix::fs::FileExt::write_at(&control, b"0", 0).is_ok_and(|n| n == 1)
        {
            let thawed = wait_frozen(&path, '0', timeout_ms).0;
            // A helper can fork after membership validation but before the
            // freeze. It cannot leave while suspended. Reconcile only after
            // undoing both barriers and confirming that exact member left.
            if let Some(member) = extra_member.filter(|&m| m > 0 && m != pid) {
                if retry_member
                    && thawed
                    && before_frozen == '0'
                    && same_group()
                    && freeze_identity_valid(pid)
                    && !freeze_peer_closed()
                    && (!needs_binder_undo || {
                        needs_binder_undo = !binder_freeze_set(pid, false, 0).ok;
                        !needs_binder_undo
                    })
                    && member_departure(group, member, uid, budget.saturating_sub(st.elapsed()))
                    && same_group()
                    && freeze_identity_valid(pid)
                    && !freeze_peer_closed()
                    && cg_v2_dir_for_pid(pid).as_deref() == Some(group)
                    && read_file_c(&path.to_string_lossy(), 64).as_deref() == Some("0")
                    && fs::read_to_string(&events_path)
                        .is_ok_and(|v| parse_events_value(&v, "frozen") == '0')
                {
                    let left = budget.saturating_sub(st.elapsed()).as_millis() as i64;
                    if left > 0 {
                        backup_scope::log_restart_boundary(format_args!(
                            "CGFREEZER_MEMBER_LEFT pid={pid} member={member} afterRollback=true"
                        ));
                        // Keep the durable intent through the retry. If it
                        // cannot be completed, use normal lease recovery.
                        let rc = checked_v2_attempt(pid, left, false, None);
                        return if rc == 0 || rc == 74 || !cgroup_lease::enabled() {
                            rc
                        } else {
                            freeze_lease_uncertain(pid, &path, rc, false)
                        };
                    }
                }
            }
        }
    }
    if !ok && needs_binder_undo && !cgroup_lease::enabled() {
        let _ = binder_freeze_set(pid, false, 0);
    }
    println!(
        "CGFREEZER_FREEZE_DONE ok={} pid={} uid={} path={} cmdline={} beforeFreeze={} beforeFrozen={} readback={} eventOk={} frozen={} waitMs={} reason={} binderAttempted={} binderSkipped={}{}{} binderBarrierOk={} elapsedMs={}",
        ok, pid, uid, shell_sanitize(&path.to_string_lossy()), shell_sanitize(&cmd), before_freeze, before_frozen, rb, event_ok, last_frozen, wait_elapsed,
        if ok { "ok" } else { "verify_failed" }, binder_attempted, if already_frozen { "already_frozen" } else { "false" },
        before_fields(), binder_fields("freeze", &binder_freeze), binder_barrier_ok, monotonic_ms(&st)
    );
    if ok {
        0
    } else {
        if !already_frozen {
            freeze_lease_uncertain(pid, &path, 6, needs_binder_undo)
        } else {
            6
        }
    }
}

// Faithful port of find_v1_freezer_mount(): parses /proc/mounts for a
// "cgroup" fstype mount whose options list contains "freezer"; falls back
// to probing a few well-known mount points for read/write access.
extern "C" {
    fn mkdir(path: *const std::os::raw::c_char, mode: u32) -> c_int;
}
const ANDROID_EEXIST: i32 = 17;

// Both callers create a single direct child of a discovered freezer
// mount. Never attempt mkdir on /sys, its ancestors or a vanished mount.
fn mkdir_freezer_group(path: &str, mode: u32) -> io::Result<bool> {
    // Existing, prepared groups need no cgroup creation lock.
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => return Ok(false),
        Ok(_) => return Err(io::Error::from_raw_os_error(ANDROID_EEXIST)),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let c = CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let rc = unsafe { mkdir(c.as_ptr(), mode) };
    if rc != 0 {
        let e = errno_now();
        if e != ANDROID_EEXIST || !fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
            return Err(io::Error::from_raw_os_error(e));
        }
    }
    Ok(rc == 0)
}

fn token_list_contains_c(list: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let b = list.as_bytes();
    let n = needle.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        while i < b.len() && matches!(b[i], b',' | b' ' | b'\t') {
            i += 1;
        }
        if i + n.len() <= b.len() && &b[i..i + n.len()] == n {
            let j = i + n.len();
            if j == b.len() || matches!(b[j], b',' | b' ' | b'\t' | b'\n' | b'\r') {
                return true;
            }
        }
        while i < b.len() && !matches!(b[i], b',' | b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
    }
    false
}

fn parse_v1_freezer_mount<R: io::BufRead>(reader: R) -> io::Result<Option<String>> {
    for line in reader.lines() {
        let line = line?;
        let mut fields = line.split_ascii_whitespace();
        let _source = fields.next();
        let mount = fields.next();
        let kind = fields.next();
        let options = fields.next();
        if kind == Some("cgroup") && options.is_some_and(|o| o.split(',').any(|v| v == "freezer")) {
            return Ok(mount.map(str::to_owned));
        }
    }
    Ok(None)
}

fn find_v1_freezer_mount() -> Option<String> {
    // Reuse only a verified mount in this thread. All per-PID membership,
    // access and state checks remain live. Never cache absence or a fallback.
    thread_local! {
        static MOUNT: std::cell::RefCell<Option<(String,u64,u64)>> = const { std::cell::RefCell::new(None) };
    }
    if let Some(path) = MOUNT.with(|slot| {
        let cache = slot.borrow();
        let (path, dev, ino) = cache.as_ref()?;
        let meta = fs::symlink_metadata(path).ok()?;
        (meta.is_dir() && meta.dev() == *dev && meta.ino() == *ino).then(|| path.clone())
    }) {
        return Some(path);
    }
    // Stream the kernel mount table: unrelated mounts must not hide v1 freezer.
    if let Ok(file) = fs::File::open("/proc/mounts") {
        if let Ok(Some(mount)) = parse_v1_freezer_mount(io::BufReader::new(file)) {
            if let Ok(meta) = fs::symlink_metadata(&mount) {
                MOUNT.with(|slot| {
                    *slot.borrow_mut() = Some((mount.clone(), meta.dev(), meta.ino()))
                });
            }
            return Some(mount);
        }
    }
    for fb in ["/sys/fs/cgroup/freezer", "/dev/freezer", "/acct/freezer"] {
        // p1/p2 are char[MAX_PATH_LEN], so snprintf truncates to 2047 bytes.
        let p1 = c_truncate_bytes(&format!("{}/cgroup.procs", fb), 2047);
        let p2 = c_truncate_bytes(&format!("{}/freezer.state", fb), 2047);
        let w_ok = CString::new(p1)
            .ok()
            .map(|c| unsafe { access(c.as_ptr(), W_OK) == 0 })
            .unwrap_or(false);
        let r_ok = CString::new(p2)
            .ok()
            .map(|c| unsafe { access(c.as_ptr(), R_OK) == 0 })
            .unwrap_or(false);
        if w_ok || r_ok {
            return Some(fb.to_string());
        }
    }
    None
}

fn parse_v1_freezer_relpath(pid: i32) -> Option<String> {
    let file = File::open(format!("/proc/{pid}/cgroup")).ok()?;
    with_controller_text(file, v1_relpath_from_body)?
}

fn v1_relpath_from_body(raw: &str) -> Option<String> {
    for line0 in raw.split('\n') {
        // C copies each logical line into tmp[2048] before parsing it.
        let line = bounded_text(line0, 2047);
        let c1 = match line.find(':') {
            Some(v) => v,
            None => continue,
        };
        let rest = &line[c1 + 1..];
        let c2rel = match rest.find(':') {
            Some(v) => v,
            None => continue,
        };
        let controllers = &rest[..c2rel];
        let rel = &rest[c2rel + 1..];
        if token_list_contains_c(controllers, "freezer") {
            let val = if rel.is_empty() {
                "/".to_string()
            } else if rel.starts_with('/') {
                rel.to_string()
            } else {
                format!("/{}", rel)
            };
            // Actual callers use rel[1024].
            return Some(if val.len() <= 1023 {
                val
            } else {
                c_truncate_bytes(&val, 1023)
            });
        }
    }
    None
}
fn join_v1_path(mount: &str, rel: &str, leaf: &str) -> String {
    if rel.is_empty() || rel == "/" {
        format!("{}/{}", mount, leaf)
    } else {
        format!("{}{}/{}", mount, rel, leaf)
    }
}

// The v1 hierarchy root has cgroup.procs but no freezer.state.
// Accept that layout only for the literal root and verified ENOENT.
fn valid_v1_origin(rel: &str, state: &str, value: char) -> bool {
    matches!(value, '0' | '1')
        || (value == '-'
            && rel == "/"
            && matches!(fs::symlink_metadata(state), Err(e) if e.kind() == io::ErrorKind::NotFound))
}

#[test]
fn v1_root_without_state_is_not_an_unknown_child() {
    let absent = "/proc/self/nonexistent-freezer-control";
    assert!(valid_v1_origin("/", absent, '-'));
    assert!(!valid_v1_origin("/child", absent, '-'));
    assert!(!valid_v1_origin("/", "/proc/self/status", '-'));
    assert!(!valid_v1_origin("/", absent, 'P'));
    assert!(valid_v1_origin("/child", absent, '1'));
    assert!(valid_v1_origin("/child", absent, '0'));
}

fn normalize_v1_state(v: &str) -> char {
    let t = c_trim_start_ascii_space(v);
    if t.len() >= 6 && t[..6].eq_ignore_ascii_case("FROZEN") {
        '1'
    } else if t.len() >= 6 && t[..6].eq_ignore_ascii_case("THAWED") {
        '0'
    } else if t.len() >= 8 && t[..8].eq_ignore_ascii_case("FREEZING") {
        'P'
    } else {
        '-'
    }
}

/// The v1 state is computed on read. Arm schedule-out hints only
/// when immediate readback has not already observed convergence.
fn wait_v1_state(state_path: &str, expected: char, timeout_ms: i64) -> (bool, char, i64) {
    let start = Instant::now();
    let deadline_ms = timeout_ms.max(1);
    let mut last;
    let mut immediate = 8;
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    let mut notification: Option<Option<task_rename_events::BinderProgress>> = None;
    loop {
        last = read_file_c(state_path, 4096).map_or('-', |v| normalize_v1_state(&v));
        if last == expected {
            return (true, last, start.elapsed().as_millis() as i64);
        }
        if last == '-' || start.elapsed().as_millis() >= deadline_ms as u128 {
            break;
        }
        if immediate > 0 {
            immediate -= 1;
            std::thread::yield_now();
            continue;
        }
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        if expected == '1' && last == 'P' {
            let progress = notification.get_or_insert_with(|| {
                task_rename_events::BinderProgress::freezer_tasks(state_path)
            });
            if let Some(signal) = progress {
                // Recheck after arming to close the registration race.
                if read_file_c(state_path, 4096).is_none_or(|v| normalize_v1_state(&v) != 'P') {
                    continue;
                }
                let left =
                    Duration::from_millis(deadline_ms as u64).saturating_sub(start.elapsed());
                if signal.wait(left) {
                    continue;
                }
                *progress = None;
            }
        }
        // Some v1 kernels expose neither pollable state nor perf events.
        // Yield to the target and re-read within the existing deadline.
        std::thread::yield_now();
    }
    (false, last, start.elapsed().as_millis() as i64)
}

fn write_pid_to_procs(procs_path: &str, pid: i32) -> io::Result<()> {
    write_file_c(procs_path, &format!("{}\n", pid))
}

/// Faithful port of cmd_freeze_pid_v1(): unlike v2 (which freezes the
/// process's existing cgroup in place), v1 MOVES the target pid into a
/// dedicated "speedbackup_frozen" cgroup under the v1 freezer mount, then
/// freezes that dedicated cgroup - matching C exactly. The previous
/// implementation wrote FROZEN directly into the pid's own existing v1
/// freezer group in place, which is a different mechanism (it would freeze
/// every other process sharing that same v1 group too, not just the
/// target pid) - this is the single most safety-relevant v1 divergence
/// found in this port.
fn cmd_freeze_pid_v1(
    pid: i32,
    timeout_ms: i64,
    mount: Option<String>,
    restore: Option<&(String, char)>,
) -> i32 {
    let st = Instant::now();
    let uid = parse_status_uid_c(pid);
    if uid < 0 || uid % 100000 < 10000 {
        println!(
            "CGFREEZER_FREEZE_V1_DONE ok=false pid={} uid={} reason=not_app_uid",
            pid, uid
        );
        return 4;
    }
    let cmd = freeze_report_name(pid, uid);
    let mount = match mount.or_else(find_v1_freezer_mount) {
        Some(m) => m,
        None => {
            println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={} uid={} backend=v1 reason=no_v1_mount elapsedMs={}", pid, uid, monotonic_ms(&st));
            return 10;
        }
    };
    let rel = match parse_v1_freezer_relpath(pid) {
        Some(r) => r,
        None => {
            println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={} uid={} backend=v1 mount={} reason=no_freezer_controller elapsedMs={}", pid, uid, shell_sanitize(&mount), monotonic_ms(&st));
            return 11;
        }
    };
    let orig_procs = join_v1_path(&mount, &rel, "cgroup.procs");
    let orig_state = join_v1_path(&mount, &rel, "freezer.state");
    let group_dir = format!("{}/speedbackup_frozen_{}", mount, pid);
    let group_procs = format!("{}/cgroup.procs", group_dir);
    let group_state = format!("{}/freezer.state", group_dir);
    // A second freeze cannot recover the original membership from /proc:
    // it now names our managed group. Preserve the first owner's journal and
    // never thaw/re-freeze that group or report it as a new baseline.
    if rel
        .split('/')
        .any(|part| part.starts_with("speedbackup_frozen_"))
    {
        println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={} uid={} backend=v1 reason=managed_membership_requires_original_owner stateRetained=true elapsedMs={}", pid, uid, monotonic_ms(&st));
        return 16;
    }
    let before_freeze = normalize_v1_state(&read_file_c(&orig_state, 128).unwrap_or_default());
    // A restored membership must match the immutable before-image in
    // the package receipt. Never move a PID that migrated since capture.
    if restore.is_some_and(|(path, state)| {
        *path != orig_procs
            || *state != before_freeze
            || !valid_v1_origin(&rel, &orig_state, before_freeze)
    }) {
        println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={pid} reason=original_membership_changed");
        return 4;
    }
    let created_here = match mkdir_freezer_group(&group_dir, 0o755) {
        Ok(created) => created,
        Err(e) => {
            println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={} uid={} backend=v1 mount={} reason=mkdir_errno_{} elapsedMs={}", pid, uid, shell_sanitize(&mount), e.raw_os_error().unwrap_or(-1), monotonic_ms(&st));
            return 12;
        }
    };
    // Arm an empty per-PID group. The v1 attach callback requests a freeze
    // as the threads enter it. Still require the kernel's FROZEN readback.
    let has_no_children = fs::read_dir(&group_dir).is_ok_and(|mut entries| {
        entries.all(|entry| {
            entry
                .and_then(|entry| entry.file_type())
                .is_ok_and(|kind| !kind.is_dir())
        })
    });
    if !has_no_children
        || !read_file_c(&group_procs, 4096).is_some_and(|members| members.is_empty())
    {
        println!(
            "CGFREEZER_FREEZE_V1_DONE ok=false pid={} reason=nonempty_target_group",
            pid
        );
        return 12;
    }
    // Pin the exact control we arm. A prepared leaf is reusable only
    // when it was empty and thawed before this attempt.
    let Ok(arm) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&group_state)
    else {
        return 14;
    };
    let Ok(pinned) = arm.metadata() else {
        return 14;
    };
    let same_control = || {
        fs::metadata(&group_state)
            .is_ok_and(|now| now.dev() == pinned.dev() && now.ino() == pinned.ino())
    };
    if !created_here
        && (!read_file_c(&group_state, 128).is_some_and(|v| normalize_v1_state(&v) == '0')
            || !same_control())
    {
        println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={pid} reason=unverified_prepared_leaf");
        return 14;
    }
    let release_empty = || {
        // The captured control may only be reset once empty. Preserve a
        // pre-created leaf for its original owner to reuse or dispose of.
        if !same_control() || !read_file_c(&group_procs, 4096).is_some_and(|v| v.is_empty()) {
            return;
        }
        if created_here
            || !std::os::unix::fs::FileExt::write_at(&arm, b"THAWED\n", 0).is_ok_and(|n| n == 7)
            || !read_file_c(&group_state, 128).is_some_and(|v| normalize_v1_state(&v) == '0')
        {
            if same_control() {
                cleanup_v1_group(&group_dir);
            }
        }
    };
    if let Err(e) = (&arm).write_all(b"FROZEN\n") {
        println!(
            "CGFREEZER_FREEZE_V1_DONE ok=false pid={} reason=arm_errno_{}",
            pid,
            e.raw_os_error().unwrap_or(-1)
        );
        release_empty();
        return 14;
    }
    if !same_control() {
        return 14;
    }
    if restore.is_some() && parse_v1_freezer_relpath(pid).as_ref() != Some(&rel) {
        release_empty();
        println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={pid} reason=original_membership_changed");
        return 4;
    }
    if !freeze_identity_valid(pid) {
        release_empty();
        backup_scope::log_restart_boundary(format_args!(
            "CGFREEZER_V1_PRE_ATTACH_IDENTITY_CHANGED pid={pid} elapsedUs={}",
            st.elapsed().as_micros()
        ));
        return 4;
    }
    if let Err(e) = write_pid_to_procs(&group_procs, pid) {
        println!("CGFREEZER_FREEZE_V1_DONE ok=false pid={} uid={} backend=v1 path={} groupProcs={} beforeFreeze={} beforeFrozen={} reason=move_errno_{} elapsedMs={}",
            pid, uid, shell_sanitize(&orig_procs), shell_sanitize(&group_procs), before_freeze, before_freeze, e.raw_os_error().unwrap_or(-1), monotonic_ms(&st));
        release_empty();
        return 13;
    }
    let (verified, last, wait_ms) = wait_v1_state(&group_state, '1', timeout_ms);
    // Zygote may rewrite argv[0] between the last preflight and attach.
    // A frozen specialization cannot publish its next rename until released.
    let confirmed = verified
        && same_control()
        && freeze_identity_valid(pid)
        && read_file_c(&group_procs, 4096).is_some_and(|s| s.trim() == pid.to_string());
    if verified && !confirmed {
        backup_scope::log_restart_boundary(format_args!(
            "CGFREEZER_V1_POST_ATTACH_IDENTITY_CHANGED pid={pid} uid={uid}"
        ));
    }
    let ok = confirmed && !freeze_peer_closed();
    println!(
        "CGFREEZER_FREEZE_DONE ok={} backend=v1 pid={} uid={} path={} groupState={} cmdline={} beforeFreeze={} beforeFrozen={} readback={} eventOk={} frozen={} waitMs={} reason={} binderAttempted=false binderSkipped=v1_no_binder binderBarrierOk=true elapsedMs={}",
        ok, pid, uid, shell_sanitize(&orig_procs), shell_sanitize(&group_state), shell_sanitize(&cmd),
        before_freeze, before_freeze, last, ok, last, wait_ms, if ok { "ok_v1" } else { "v1_verify_failed" }, monotonic_ms(&st)
    );
    if ok {
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        backup_scope::log_restart_boundary(format_args!(
            "CGFREEZER_TIMING pid={pid} backend=v1 rc=0 attemptUs={} endBootUs={}",
            st.elapsed().as_micros(),
            task_rename_events::boot_us()
        ));
        0
    } else {
        // Only roll back the member we actually attached, never a replacement
        // PID or a group acquired by another owner. Move before releasing so
        // there is no PID reuse window while the original task is running.
        let ours = EXPECTED_FREEZE.with(|slot| {
            slot.borrow().as_ref().is_some_and(|id| {
                id.pid == pid
                    && id.uid == uid
                    && parse_status_uid_c(pid) == uid
                    && parse_v1_freezer_relpath(pid).as_deref()
                        == Some(format!("/speedbackup_frozen_{pid}").as_str())
                    && read_file_c(&group_procs, 4096).is_some_and(|s| s.trim() == pid.to_string())
                    && read_proc_start_time(pid) == Some(id.start_time)
            })
        });
        if ours
            && same_control()
            && write_pid_to_procs(&orig_procs, pid).is_ok()
            && (parse_v1_freezer_relpath(pid).as_deref() == Some(rel.as_str())
                || departed_pid(
                    pid,
                    EXPECTED_FREEZE.with(|s| s.borrow().as_ref().map(|id| id.start_time)),
                ))
        {
            release_empty();
        } else if !departed_pid(
            pid,
            EXPECTED_FREEZE.with(|s| s.borrow().as_ref().map(|id| id.start_time)),
        ) {
            backup_scope::log_restart_boundary(format_args!(
                "CGFREEZER_V1_ROLLBACK_UNCERTAIN pid={pid} uid={uid}"
            ));
            return 74;
        } else {
            release_empty();
        }
        15
    }
}

/// Faithful port of cmd_thaw_pid_v1(): reverses the v1 "move to dedicated
/// cgroup" freeze by moving the pid back into its ORIGINAL cgroup.procs
/// (orig_procs), after first thawing the dedicated speedbackup_frozen group
/// so the move isn't blocked. If target=='1' (caller wants the pid to end
/// up frozen again after being moved back - used for a "restore original
/// membership but keep it frozen there" path), re-freezes the original
/// cgroup's freezer.state afterward. The previous implementation never
/// moved the pid anywhere - it just wrote THAWED in place, which does not
/// reverse the v1 freeze mechanism (the pid remains in the wrong,
/// unmanaged dedicated cgroup even after "thawing").
fn cleanup_v1_group(group_dir: &str) {
    if let Err(e) = fs::remove_dir(group_dir) {
        if e.kind() != io::ErrorKind::NotFound {
            cgfreezer_stderr(format_args!(
                "CGFREEZER_V1_CLEANUP ok=false path={} errno={}",
                shell_sanitize(group_dir),
                e.raw_os_error().unwrap_or(-1)
            ));
        }
    }
}

fn retire_gone_v1_group(pid: i32, group: &Path) -> Option<io::Result<()>> {
    if !matches!(fs::symlink_metadata(format!("/proc/{pid}")), Err(e) if e.kind() == io::ErrorKind::NotFound)
    {
        return None;
    }
    // The kernel rejects removal while this dedicated cgroup has any member.
    // A dead PID's original controller must not receive a state write or move.
    Some(match fs::remove_dir(group) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    })
}

fn cmd_thaw_pid_v1(pid: i32, orig_procs: &str, target: char, timeout_ms: i64) -> i32 {
    let st = Instant::now();
    if orig_procs.is_empty() || !orig_procs.contains("cgroup.procs") {
        println!(
            "CGFREEZER_THAW_V1_DONE ok=false pid={} backend=v1 reason=bad_path elapsedMs={}",
            pid,
            monotonic_ms(&st)
        );
        return 20;
    }
    let mount = match find_v1_freezer_mount() {
        Some(m) => m,
        None => {
            println!("CGFREEZER_THAW_V1_DONE ok=false pid={} backend=v1 path={} reason=no_v1_mount elapsedMs={}", pid, shell_sanitize(orig_procs), monotonic_ms(&st));
            return 21;
        }
    };
    let group_dir = format!("{}/speedbackup_frozen_{}", mount, pid);
    let group_state = format!("{}/freezer.state", group_dir);
    let report_departed = |cleanup: io::Result<()>| {
        let ok = cleanup.is_ok();
        println!("CGFREEZER_THAW_DONE ok={ok} backend=v1 pid={pid} reason={} mutation=false elapsedMs={}",
                 if ok { "original_process_gone" } else { "departed_group_not_empty_or_unavailable" },
                 monotonic_ms(&st));
        if ok {
            0
        } else {
            22
        }
    };
    if let Some(cleanup) = retire_gone_v1_group(pid, Path::new(&group_dir)) {
        return report_departed(cleanup);
    }
    let birth = read_proc_start_time(pid);
    let original_group = Path::new(orig_procs).parent();
    let in_original = || {
        birth.is_some()
            && read_proc_start_time(pid) == birth
            && parse_v1_freezer_relpath(pid)
                .is_some_and(|rel| join_v1_path(&mount, &rel, "cgroup.procs") == orig_procs)
    };
    if !in_original()
        && (birth.is_none()
            || parse_v1_freezer_relpath(pid).as_deref()
                != Some(format!("/speedbackup_frozen_{pid}").as_str()))
    {
        if let Some(cleanup) = retire_gone_v1_group(pid, Path::new(&group_dir)) {
            return report_departed(cleanup);
        }
        println!("CGFREEZER_THAW_DONE ok=false backend=v1 pid={pid} reason=membership_changed");
        return 22;
    }
    if target == '0' && !in_original() {
        if write_file_c(&group_state, "THAWED\n").is_err()
            || !wait_v1_state(&group_state, '0', timeout_ms).0
        {
            if let Some(cleanup) = retire_gone_v1_group(pid, Path::new(&group_dir)) {
                return report_departed(cleanup);
            }
            println!("CGFREEZER_THAW_DONE ok=false backend=v1 pid={pid} reason=thaw_not_confirmed");
            return 22;
        }
    }
    if read_proc_start_time(pid) != birth {
        if let Some(cleanup) = retire_gone_v1_group(pid, Path::new(&group_dir)) {
            return report_departed(cleanup);
        }
        return 22;
    }
    let move_result = write_pid_to_procs(orig_procs, pid);
    let move_err = move_result
        .as_ref()
        .err()
        .and_then(|e| e.raw_os_error())
        .unwrap_or(0);
    if move_err == ESRCH {
        if let Some(cleanup) = retire_gone_v1_group(pid, Path::new(&group_dir)) {
            return report_departed(cleanup);
        }
    }
    let mut readback = '-';
    if move_result.is_ok() && in_original() {
        if original_group == Some(Path::new(&mount)) {
            // v1 excludes the root from freezer.state and freezing.
            readback = '0';
        } else if let Some(dir) = original_group {
            let state = dir.join("freezer.state");
            if target != '1' || write_file_c(&state.to_string_lossy(), "FROZEN\n").is_ok() {
                readback = wait_v1_state(&state.to_string_lossy(), target, timeout_ms).1;
            }
        }
    }
    let ok = readback == target && in_original();
    if !ok {
        if let Some(cleanup) = retire_gone_v1_group(pid, Path::new(&group_dir)) {
            return report_departed(cleanup);
        }
    }
    if ok {
        cleanup_v1_group(&group_dir);
    }
    println!(
        "CGFREEZER_THAW_DONE ok={} backend=v1 pid={} path={} target={} readback={} eventOk={} frozen={} waitMs={} cgroupOk={} binderAttempted=false binderSkipped=v1_no_binder reason={} binderRestoreOk=true elapsedMs={}{}",
        ok, pid, shell_sanitize(orig_procs), target, readback, ok, readback, monotonic_ms(&st), ok,
        if ok { "ok_v1" } else if move_err != 0 { "move_errno" } else { "restore_not_confirmed" }, monotonic_ms(&st),
        if move_err != 0 { format!(" errno={}", move_err) } else { String::new() }
    );
    if ok {
        0
    } else {
        22
    }
}

/// Faithful port of cmd_thaw_path_internal(): dispatches to the v1 restore
/// path when the caller passed a pid AND the saved path is a v1
/// cgroup.procs file; otherwise writes target ('0'/'1') directly to a v2
/// cgroup.freeze-style path and verifies via cgroup.events, coordinating a
/// binder unfreeze when actually thawing (target=='0') with a known pid.
// One worker, original ordered per-entry thaw rules. Parse the entire bounded
// plan before mutation; recheck the live process identity immediately per row.
fn cmd_thaw_batch(pkg: &str, user: i32, timeout: i64, raw: &str) -> i32 {
    if !is_valid_pkg_name(pkg) || user < 0 || raw.len() > 3600 {
        return 64;
    }
    let mut rows = Vec::new();
    for row in raw.split(',') {
        let a: Vec<_> = row.split(':').collect();
        if a.len() != 4 || a[3].bytes().any(|b| b.is_ascii_whitespace()) {
            return 64;
        }
        let (Ok(pid), Ok(uid), Ok(start)) = (
            a[0].parse::<i32>(),
            a[1].parse::<i32>(),
            a[2].parse::<u64>(),
        ) else {
            return 64;
        };
        if pid <= 1
            || uid < 10000
            || start == 0
            || user_id_from_uid_rs(uid as u32) != user
            || !valid_thaw_control(a[3], true)
        {
            return 64;
        }
        rows.push((pid, uid, start, a[3]));
    }
    if rows.is_empty() || rows.len() > MAX_UID_PIDS {
        return 64;
    }
    let mut restored = 0;
    for (index, (pid, uid, start, path)) in rows.iter().enumerate() {
        let identity = snapshot_package_target(*pid, pkg, user);
        let ok = if identity.is_some_and(|p| p.uid == *uid && p.start_time == *start) {
            cmd_thaw_pid(*pid, path, "0", timeout) == 0
        } else {
            cgroup_lease::rollback_renamed_leaf(*pid, *uid, *start, path, pkg, timeout)
        };
        if ok {
            restored += 1;
        }
        println!(
            "CGFREEZER_THAW_BATCH_ENTRY index={} pid={} ok={}",
            index, pid, ok
        );
    }
    let failed = rows.len() - restored;
    println!(
        "CGFREEZER_THAW_BATCH_DONE ok={} checked={} restored={} failed={}",
        failed == 0,
        rows.len(),
        restored,
        failed
    );
    if failed == 0 {
        0
    } else {
        4
    }
}

fn cmd_thaw_path_internal(
    pid: i32,
    path: &str,
    target: char,
    timeout_ms: i64,
    have_pid: bool,
) -> i32 {
    let st = Instant::now();
    if path.is_empty() || (target != '0' && target != '1') || !valid_thaw_control(path, have_pid) {
        println!(
            "CGFREEZER_THAW_DONE ok=false reason=bad_args elapsedMs={}",
            monotonic_ms(&st)
        );
        return 2;
    }
    if target == '0' && backup_scope::owns_parent_path(Path::new(path)) {
        println!("CGFREEZER_THAW_DONE ok=false reason=backup_uid_guard_active");
        return 74;
    }
    if have_pid && path.contains("cgroup.procs") {
        return cmd_thaw_pid_v1(pid, path, target, timeout_ms);
    }
    let before_freeze = normalize_freeze(&read_file_c(path, 64).unwrap_or_default());
    let before_frozen = parse_events_value(
        &read_file_c(
            &events_path_for_freeze(Path::new(path)).to_string_lossy(),
            256,
        )
        .unwrap_or_default(),
        "frozen",
    );
    let external_thaw_detected = target == '0' && (before_freeze == '0' || before_frozen == '0');
    let external_thaw_suffix = if external_thaw_detected {
        let (ext_freezers, _) = detect_external_freezers();
        format!(
            " externalThawDetected=true externalFreezers={}",
            shell_sanitize(&ext_freezers)
        )
    } else {
        " externalThawDetected=false".to_string()
    };
    let value = format!("{}\n", target);
    if let Err(e) = write_file_c(path, &value) {
        if target == '0' {
            let _ = cgroup_lease::begin_release(pid, path);
        }
        println!("CGFREEZER_THAW_DONE ok=false pid={} path={} target={} reason=write_errno_{} elapsedMs={}",
            if have_pid { pid } else { -1 }, shell_sanitize(path), target, e.raw_os_error().unwrap_or(-1), monotonic_ms(&st));
        return 3;
    }
    let rb = normalize_freeze(&read_file_c(path, 64).unwrap_or_default());
    // Our lease controls the leaf only. Android may independently freeze its UID.
    let inherited = || target == '0' && rb == '0' && parent_uid_is_frozen(Path::new(path));
    let (event_ok, last_frozen, wait_elapsed) = wait_frozen(
        Path::new(path),
        target,
        if inherited() { 0 } else { timeout_ms },
    );
    let parent_frozen = !event_ok
        && last_frozen == '1'
        && inherited()
        && normalize_freeze(&read_file_c(path, 64).unwrap_or_default()) == '0';
    let cgroup_ok = rb == target && (event_ok || parent_frozen);
    let binder_attempted = have_pid && target == '0';
    let binder_skipped_originally_frozen = target == '1';
    let binder_thaw = if binder_attempted {
        binder_freeze_set(pid, false, 0)
    } else {
        BinderStatus::default()
    };
    let binder_ok = !binder_attempted
        || binder_thaw.ok
        || !binder_thaw.supported
        || matches!(binder_thaw.err, EINVAL | 2 | 3); // No live Binder target remains.
    let mut ok = cgroup_ok && binder_ok;
    if target == '0' {
        let result = if ok {
            cgroup_lease::complete_release(pid, path)
        } else {
            cgroup_lease::begin_release(pid, path)
        };
        if result.is_err() {
            ok = false;
        }
    }
    println!(
        "CGFREEZER_THAW_DONE ok={} pid={} path={} target={} readback={} eventOk={} frozen={} waitMs={} cgroupOk={} binderAttempted={} binderSkipped={} reason={}{} binderRestoreOk={}{} elapsedMs={}",
        ok, if have_pid { pid } else { -1 }, shell_sanitize(path), target, rb, event_ok, last_frozen, wait_elapsed, cgroup_ok,
        binder_attempted, if binder_skipped_originally_frozen { "originally_frozen" } else { "false" },
        if !cgroup_ok { "verify_failed" } else if !binder_ok { "binder_thaw_failed" } else if parent_frozen { "leaf_released_parent_frozen" } else { "ok" }, binder_fields("thaw", &binder_thaw),
        binder_ok, external_thaw_suffix, monotonic_ms(&st)
    );
    if ok {
        0
    } else {
        4
    }
}

// Only accept real control files on a kernel cgroup mount. A caller-supplied
// path must not turn thaw into an arbitrary root file write.
fn valid_thaw_control(raw: &str, have_pid: bool) -> bool {
    let path = Path::new(raw);
    let leaf = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if leaf != "cgroup.freeze" && !(have_pid && leaf == "cgroup.procs") {
        return false;
    }
    if fs::canonicalize(path).ok().as_deref() != Some(path) {
        return false;
    }
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };
    mounts.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 3 {
            return false;
        }
        let kind = if leaf == "cgroup.freeze" {
            "cgroup2"
        } else {
            "cgroup"
        };
        let mount = fields[1].replace("\\040", " ").replace("\\134", "\\");
        fields[2] == kind && path.starts_with(Path::new(&mount))
    })
}

fn parent_uid_freeze_candidate(control_path: &Path) -> Option<PathBuf> {
    if control_path.file_name().and_then(|s| s.to_str()) != Some("cgroup.freeze") {
        return None;
    }
    let pid_dir = control_path.parent()?;
    let pid_name = pid_dir.file_name().and_then(|s| s.to_str())?;
    if !pid_name.starts_with("pid_")
        || pid_name.len() <= 4
        || !pid_name[4..].bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let uid_dir = pid_dir.parent()?;
    let uid_name = uid_dir.file_name().and_then(|s| s.to_str())?;
    let uid: i32 = uid_name.strip_prefix("uid_")?.parse().ok()?;
    if !is_app_uid_value(uid) {
        return None;
    }
    Some(uid_dir.join("cgroup.freeze"))
}

fn parent_uid_is_frozen(control: &Path) -> bool {
    parent_uid_freeze_candidate(control).is_some_and(|p| {
        let path = p.to_string_lossy();
        valid_thaw_control(&path, false)
            && normalize_freeze(&read_file_c(&path, 64).unwrap_or_default()) == '1'
    })
}

fn is_app_uid_value(uid: i32) -> bool {
    if uid < 10000 {
        return false;
    }
    let appid = uid % 100000;
    (10000..99000).contains(&appid)
}

/// Faithful port of collect_uid_paths_and_pids(): a few guessed v2 uid
/// group paths, plus a full /proc scan collecting every pid with this
/// exact uid and its resolved cgroup.freeze path (deduplicated).
fn uid_path_add(paths: &mut Vec<String>, path: String) -> bool {
    if path.is_empty() || paths.len() >= MAX_UID_PATHS || paths.iter().any(|p| p == &path) {
        return false;
    }
    paths.push(path);
    true
}

fn uid_pid_add(pids: &mut Vec<i32>, pid: i32) -> bool {
    if pid <= 0 || pids.len() >= MAX_UID_PIDS || pids.contains(&pid) {
        return false;
    }
    pids.push(pid);
    true
}

fn collect_uid_paths_and_pids(
    uid: i32,
    package: Option<(&str, i32)>,
) -> (Vec<String>, Vec<i32>, bool) {
    let mut complete = true;
    let mut paths: Vec<String> = Vec::new();
    let mut pids: Vec<i32> = Vec::new();
    for root in [
        "/sys/fs/cgroup",
        "/sys/fs/cgroup/apps",
        "/sys/fs/cgroup/app",
        "/sys/fs/cgroup/system",
    ] {
        let p = format!("{}/uid_{}/cgroup.freeze", root, uid);
        if let Ok(c) = CString::new(p.clone()) {
            if package.is_none() && unsafe { access(c.as_ptr(), R_OK | W_OK) == 0 } {
                let _ = uid_path_add(&mut paths, p);
            }
        }
    }
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries {
            let ent = match entry {
                Ok(ent) => ent,
                Err(_) => {
                    complete = false;
                    continue;
                }
            };
            let name = ent.file_name().to_string_lossy().into_owned();
            if !name
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(false)
            {
                continue;
            }
            let pid: i32 = match name.parse() {
                Ok(v) if v > 0 => v,
                _ => continue,
            };
            let actual_uid = parse_status_uid_c(pid);
            let matches = if let Some((pkg, user)) = package {
                actual_uid >= 10000
                    && user_id_from_uid_rs(actual_uid as u32) == user
                    && package_process_identity(
                        pid,
                        actual_uid,
                        &read_cmdline_c(pid, 512).unwrap_or_default(),
                        pkg,
                    )
            } else {
                actual_uid == uid
            };
            if !matches {
                continue;
            }
            if !uid_pid_add(&mut pids, pid) {
                complete = false;
            }
            if let Some(dir) = cg_v2_dir_for_pid(pid) {
                let p = dir.join("cgroup.freeze");
                let p_s = p.to_string_lossy().into_owned();
                if let Ok(c) = CString::new(p_s.clone()) {
                    if unsafe { access(c.as_ptr(), R_OK | W_OK) == 0 } {
                        if !paths.contains(&p_s) && !uid_path_add(&mut paths, p_s) {
                            complete = false;
                        }
                    }
                }
            }
        }
    } else {
        complete = false;
    }
    (paths, pids, complete)
}

/// Faithful port of cmd_thaw_uid(): an "emergency, thaw everything we can
/// find for this uid" sweep - every v2 cgroup.freeze path found, the v1
/// dedicated speedbackup_frozen group if present, and a binder-unfreeze
/// pass over every matching pid. The previous implementation only thawed
/// the exact per-pid cgroup dirs it happened to resolve at call time (via
/// cg_v2_dir_for_pid/cg_v1_freezer_dir_for_pid on currently-alive pids),
/// with no binder coordination and no is_app_uid_value validation.
fn cmd_thaw_uid(uid_u: u32, timeout: i64) -> i32 {
    cmd_thaw_scope(uid_u, timeout, None)
}
fn cmd_thaw_package(pkg: &str, user: i32, timeout: i64) -> i32 {
    if !is_valid_pkg_name(pkg) || user < 0 {
        return 64;
    }
    let rc = cmd_thaw_scope(u32::MAX, timeout, Some((pkg, user)));
    println!(
        "CGFREEZER_THAW_PKG_DONE ok={} package={} user={}",
        rc == 0,
        shell_sanitize(pkg),
        user
    );
    rc
}
fn cmd_thaw_scope(uid_u: u32, timeout: i64, package: Option<(&str, i32)>) -> i32 {
    let st = Instant::now();
    let uid = uid_u as i32;
    if package.is_none() && !is_app_uid_value(uid) {
        println!(
            "CGFREEZER_THAW_UID_DONE ok=false uid={} reason=non_app_uid elapsedMs={}",
            uid,
            monotonic_ms(&st)
        );
        return 64;
    }
    let timeout_ms = if !(100..=5000).contains(&timeout) {
        1500
    } else {
        timeout
    };
    let (mut paths, mut pids, scan_complete) = collect_uid_paths_and_pids(uid, package);
    if backup_scope::restrict_sweep(uid, package) {
        // Normal restoration uses the recorded original state. An emergency
        // sweep may release remaining owned PID leases, never an external UID
        // parent or Binder endpoint. Read the entire plan before the first write.
        let mut selected_paths = Vec::new();
        for path in paths {
            match backup_scope::owns_sweep_member(-1, Some(&path)) {
                Ok(true) => selected_paths.push(path),
                Ok(false) => {}
                Err(_) => return 74,
            }
        }
        let mut selected_pids = Vec::new();
        for pid in pids {
            match backup_scope::owns_sweep_member(pid, None) {
                Ok(true) => selected_pids.push(pid),
                Ok(false) => {}
                Err(_) => return 74,
            }
        }
        paths = selected_paths;
        pids = selected_pids;
    }
    let mut v1_states = std::collections::HashSet::new();
    if let Some(mount) = find_v1_freezer_mount() {
        for pid in &pids {
            if let Some(rel) = parse_v1_freezer_relpath(*pid) {
                let procs = join_v1_path(&mount, &rel, "cgroup.procs");
                // Never thaw another app as a side effect of emergency cleanup.
                if fs::read_to_string(&procs)
                    .map(|text| {
                        !text.trim().is_empty()
                            && text.split_whitespace().all(|p| {
                                p.parse::<i32>()
                                    .ok()
                                    .map(|p| {
                                        if package.is_some() {
                                            pids.contains(&p)
                                        } else {
                                            parse_status_uid_c(p) == uid
                                        }
                                    })
                                    .unwrap_or(false)
                            })
                    })
                    .unwrap_or(false)
                {
                    v1_states.insert(join_v1_path(&mount, &rel, "freezer.state"));
                }
            }
        }
    }

    println!(
        "CGFREEZER_THAW_UID_BEGIN ok=true uid={} timeoutMs={} paths={} pids={} emergencyOnly=true",
        uid,
        timeout_ms,
        paths.len(),
        pids.len()
    );
    let mut ok_paths = 0u64;
    let mut fail_paths = 0u64;
    let mut thawed = std::collections::HashSet::new();
    for p in &paths {
        let wr = write_file_c(p, "0\n");
        let (mut ev, last, waited) = if wr.is_ok() {
            wait_frozen(Path::new(p), '0', timeout_ms)
        } else {
            (false, '-', 0)
        };
        // A verified group can disappear when its last process exits during thaw.
        // Only ENOENT for the parent counts as gone; permission/I/O errors stay failures.
        if !ev
            && Path::new(p).parent().is_some_and(|parent| {
                fs::metadata(parent).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
            })
        {
            ev = true;
        }
        if cgroup_lease::begin_release(-1, p).is_err() {
            ev = false;
        }
        if ev {
            thawed.insert(Path::new(p));
            ok_paths += 1;
        } else {
            fail_paths += 1;
        }
        println!(
            "CGFREEZER_THAW_UID_PATH ok={} uid={} path={} writeRc={} frozen={} waitMs={} errno={}",
            ev,
            uid,
            shell_sanitize(p),
            if wr.is_ok() { 0 } else { 1 },
            last,
            waited,
            wr.err().and_then(|e| e.raw_os_error()).unwrap_or(0)
        );
    }
    let mut v1_ok = 0i32;
    for v1s in &v1_states {
        let w_ok = CString::new(v1s.as_str())
            .ok()
            .map(|c| unsafe { access(c.as_ptr(), W_OK) == 0 })
            .unwrap_or(false);
        if w_ok {
            let wr = write_file_c(v1s, "THAWED\n");
            let (ev, last, waited) = if wr.is_ok() {
                wait_v1_state(v1s, '0', timeout_ms)
            } else {
                (false, '-', 0)
            };
            // Emergency thaw has no original v1 membership. Do not claim a
            // completed restore or retire its Java journal while the process
            // remains in our dedicated group; only thaw-pid with orig_procs can
            // safely relocate it. Never guess a root/original group here.
            let needs_journal = Path::new(v1s)
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("speedbackup_frozen_"));
            if !ev || needs_journal {
                v1_ok = -1;
            } else if v1_ok >= 0 {
                v1_ok += 1;
            }
            println!(
                "CGFREEZER_THAW_UID_V1 ok={} uid={} state={} readback={} waitMs={}",
                ev,
                uid,
                shell_sanitize(v1s),
                last,
                waited
            );
            if needs_journal {
                println!("CGFREEZER_THAW_UID_V1_RESTORE_PENDING state={} reason=original_membership_required stateRetained=true", shell_sanitize(v1s));
            }
        } else {
            v1_ok = -1;
            println!(
                "CGFREEZER_THAW_UID_V1 ok=false state={} reason=control_not_writable",
                shell_sanitize(v1s)
            );
        }
    }
    let (mut binder_ok, mut binder_fail, mut binder_unsupported) = (0u64, 0u64, 0u64);
    for pid in &pids {
        let bs = binder_freeze_set(*pid, false, 0);
        let binder_released = bs.ok || !bs.supported || matches!(bs.err, ENOTTY | EINVAL | 2 | 3);
        if binder_released {
            if let Some(path) = cg_v2_dir_for_pid(*pid).map(|p| p.join("cgroup.freeze")) {
                if thawed.contains(path.as_path())
                    && cgroup_lease::complete_release(*pid, &path.to_string_lossy()).is_err()
                {
                    binder_fail += 1;
                }
            }
        }
        if bs.ok {
            binder_ok += 1;
        } else if !bs.supported || bs.err == ENOTTY || bs.err == EINVAL || bs.err == 2 /*ENOENT*/ || bs.err == 3
        /*ESRCH*/
        {
            binder_unsupported += 1;
        } else {
            binder_fail += 1;
        }
    }
    let nothing_found = paths.is_empty() && v1_ok == 0 && pids.is_empty();
    let ok = scan_complete && fail_paths == 0 && binder_fail == 0 && v1_ok >= 0;
    println!(
        "CGFREEZER_THAW_UID_DONE ok={} uid={} paths={} okPaths={} failPaths={} pids={} binderOk={} binderUnsupported={} binderFail={} v1={} nothingFound={} emergencyOnly=true elapsedMs={}",
        ok, uid, paths.len(), ok_paths, fail_paths, pids.len(), binder_ok, binder_unsupported, binder_fail, v1_ok, nothing_found, monotonic_ms(&st)
    );
    if ok {
        0
    } else {
        12
    }
}

fn cmd_check_root() -> i32 {
    // Faithful port of cmd_check_root(): this checks whether the cgroup v2
    // unified hierarchy is mounted and readable, NOT whether the caller is
    // root (the previous implementation checked getuid()==0 - a completely
    // different, unrelated question - and printed uid=/gid=/version= fields
    // that don't exist in the C reference's output at all).
    let root = Path::new("/sys/fs/cgroup").is_dir();
    let controllers_path = "/sys/fs/cgroup/cgroup.controllers";
    let controllers_path_c = c"/sys/fs/cgroup/cgroup.controllers";
    let controllers_readable = unsafe { access(controllers_path_c.as_ptr(), R_OK) == 0 };
    let controllers = if controllers_readable {
        read_file_c(controllers_path, 4096).unwrap_or_default()
    } else {
        String::new()
    };
    println!(
        "CGFREEZER_CHECK_ROOT ok={} root={} controllersReadable={} controllers={}",
        root,
        root,
        controllers_readable,
        shell_sanitize(&controllers)
    );
    if root {
        0
    } else {
        2
    }
}

/// Compatibility wrapper for daemon parent-control status/probe commands
/// that only need the cached preferred backend + a human reason string,
/// without the full one-shot cmd_backend_probe() diagnostic snapshot.
fn preferred_backend() -> (&'static str, String) {
    let b = cgfb_ensure_global(false);
    let r = G_FREEZE_BACKEND_REASON.with(|c| c.borrow().clone());
    (
        b.name(),
        if r.is_empty() {
            "unknown".to_string()
        } else {
            r
        },
    )
}

fn v1_mount_hint() -> String {
    cgfb_ensure_global(false);
    G_FREEZE_BACKEND_V1_MOUNT.with(|c| c.borrow().clone())
}

/// Faithful port of scan_package()'s row format: pid=/uid=/process= only -
/// no state/wchan fields (those belong to proc-snapshot's different schema,
/// which the previous shared print_scan_rows() helper incorrectly merged
/// with this one).
#[derive(Clone, Default)]
struct ScanItem {
    pid: i32,
    uid: i32,
    process: String,
}

#[derive(Default)]
struct ScanPackageResult {
    rc: i32,
    count: i32,
    csv: String,
    identities: std::collections::HashMap<i32, KillTarget>,
}

fn is_package_process_name(cmd: &str, pkg: &str) -> bool {
    !cmd.is_empty()
        && !pkg.is_empty()
        && (cmd == pkg || (cmd.starts_with(pkg) && cmd.as_bytes().get(pkg.len()) == Some(&b':')))
}

// Android's app zygote is named by the OS outside the pkg:process convention.
// Require both the package data owner and the kernel-assigned app-zygote domain.
fn package_process_identity(pid: i32, uid: i32, cmd: &str, pkg: &str) -> bool {
    if is_package_process_name(cmd, pkg) {
        return true;
    }
    if !(10000..=19999).contains(&(uid % 100000)) || !is_valid_pkg_name(pkg) {
        return false;
    }
    let expected_domain = match cmd.strip_prefix(pkg) {
        Some("_zygote_native") => "native_app_zygote",
        Some("_zygote") => "app_zygote",
        _ => return false,
    };
    let user = user_id_from_uid_rs(uid as u32);
    let Ok(meta) = fs::symlink_metadata(format!("/data/user_de/{user}/{pkg}")) else {
        return false;
    };
    meta.is_dir()
        && meta.uid() == uid as u32
        && fs::read_to_string(format!("/proc/{pid}/attr/current"))
            .is_ok_and(|label| label.split(':').take(3).eq(["u", "r", expected_domain]))
}

fn scan_package_collect(pkg: &str, user_id: i32, print_lines: bool) -> ScanPackageResult {
    scan_package_checked(pkg, user_id, print_lines, None, false)
}
fn scan_package_checked(
    pkg: &str,
    user_id: i32,
    print_lines: bool,
    guard_uid: Option<i32>,
    exclusive: bool,
) -> ScanPackageResult {
    scan_package_rows(pkg, user_id, print_lines, guard_uid, exclusive, false)
}
fn proc_entry_pid(entry: fs::DirEntry) -> Option<i32> {
    let name = entry.file_name();
    let text = name.to_str()?;
    if !text.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    text.parse::<i32>().ok().filter(|pid| *pid > 0)
}

// Only the read-only, unguarded refresh scan may fan out. Iterate /proc
// once, retain matching rows only, and preserve kernel enumeration order.
// No child can be forked or cgroup changed until the helper has joined.
fn refresh_rows(
    entries: fs::ReadDir,
    pkg: &str,
    user: i32,
) -> io::Result<Vec<(usize, i32, i32, String, Option<KillTarget>)>> {
    let entries = std::sync::Mutex::new(entries.enumerate());
    let inspect = || -> io::Result<Vec<_>> {
        let mut rows = Vec::new();
        loop {
            let next = entries.lock().map_err(|_| io::ErrorKind::Other)?.next();
            let Some((index, entry)) = next else {
                break;
            };
            let Some(pid) = proc_entry_pid(entry?) else {
                continue;
            };
            let uid = parse_status_uid_c(pid);
            if uid >= 0 && user_id_from_uid_rs(uid as u32) != user {
                continue;
            }
            let cmd = read_cmdline_c(pid, 512).unwrap_or_default();
            if !package_process_identity(pid, uid, &cmd, pkg) {
                continue;
            }
            let identity = read_proc_start_time(pid).and_then(|birth| {
                snapshot_package_target(pid, pkg, user)
                    .filter(|t| t.uid == uid && t.process == cmd && t.start_time == birth)
            });
            rows.push((index, pid, uid, cmd, identity));
            if rows.len() > MAX_TEXT / 5 {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(rows)
    };
    std::thread::scope(|scope| {
        let worker = std::thread::Builder::new()
            .name("cgfreezer".into())
            .spawn_scoped(scope, &inspect);
        let mut rows = inspect()?;
        if let Ok(worker) = worker {
            rows.extend(worker.join().map_err(|_| io::ErrorKind::Other)??);
            rows.sort_unstable_by_key(|row| row.0);
        }
        Ok(rows)
    })
}

fn append_scan_row(
    out: &mut ScanPackageResult,
    pid: i32,
    uid: i32,
    cmd: &str,
    print_lines: bool,
) -> bool {
    out.count += 1;
    if print_lines {
        println!(
            "CGFREEZER_SCAN_PID pid={} uid={} process={}",
            pid,
            uid,
            shell_sanitize(cmd)
        );
    }
    // C scan_package(): append to csv only when strlen(csv)+64+strlen(cmd)<MAX_TEXT.
    if out.csv.len() + 64 + cmd.len() < MAX_TEXT {
        if !out.csv.is_empty() {
            out.csv.push(',');
        }
        out.csv.push_str(&format!("{}:{}:{}", pid, uid, cmd));
    } else {
        out.rc = -2;
        return false;
    }
    true
}

#[test]
fn refresh_scan_preserves_csv_limit_and_order() {
    let mut scan = ScanPackageResult::default();
    assert!(append_scan_row(&mut scan, 98, 10001, "a.b:x", false));
    assert!(append_scan_row(&mut scan, 12, 10001, "a.b", false));
    assert_eq!(scan.csv, "98:10001:a.b:x,12:10001:a.b");
    let room = MAX_TEXT - 64 - scan.csv.len();
    assert!(!append_scan_row(
        &mut scan,
        13,
        10001,
        &"x".repeat(room),
        false
    ));
    assert_eq!(scan.rc, -2);
    assert_eq!(scan.csv, "98:10001:a.b:x,12:10001:a.b");
}

fn scan_package_rows(
    pkg: &str,
    user_id: i32,
    print_lines: bool,
    guard_uid: Option<i32>,
    exclusive: bool,
    capture_birth: bool,
) -> ScanPackageResult {
    let mut out = ScanPackageResult::default();
    let mut sandbox_owners = Vec::new();
    let mut target_uids = Vec::new();
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => {
            out.rc = -1;
            return out;
        }
    };
    if capture_birth && guard_uid.is_none() && !exclusive && !print_lines {
        let Ok(rows) = refresh_rows(entries, pkg, user_id) else {
            out.rc = -1;
            return out;
        };
        for (_, pid, uid, cmd, identity) in rows {
            if let Some(identity) = identity {
                out.identities.insert(pid, identity);
            }
            if !append_scan_row(&mut out, pid, uid, &cmd, false) {
                break;
            }
        }
        return out;
    }
    for entry in entries {
        let ent = match entry {
            Ok(ent) => ent,
            Err(_) => {
                out.rc = -1;
                return out;
            }
        };
        let Some(pid) = proc_entry_pid(ent) else {
            continue;
        };
        let uid = parse_status_uid_c(pid);
        if uid >= 0 && user_id_from_uid_rs(uid as u32) != user_id {
            continue;
        }
        if guard_uid.is_some() && (20000..=29999).contains(&(uid % 100000)) {
            let owner = uid - 10000;
            if guard_uid == Some(owner) {
                out.rc = -3;
                return out;
            }
            sandbox_owners.push(owner);
        }
        let cmd = read_cmdline_c(pid, 512).unwrap_or_default();
        if !package_process_identity(pid, uid, &cmd, pkg) {
            // A custom process name on an exclusive app UID still has access
            // to this app's data. The package-name leaf scan cannot cover it.
            if exclusive
                && guard_uid == Some(uid)
                && !matches!(proc_state_char_rs(pid), 'Z' | 'X' | 'x')
            {
                out.rc = -4;
                return out;
            }
            continue;
        }
        if capture_birth {
            if let Some(birth) = read_proc_start_time(pid) {
                if let Some(identity) = snapshot_package_target(pid, pkg, user_id) {
                    if identity.uid == uid
                        && identity.process == cmd
                        && identity.start_time == birth
                    {
                        out.identities.insert(pid, identity);
                    }
                }
            }
        }
        if guard_uid == Some(-1) {
            target_uids.push(uid);
        }
        if !append_scan_row(&mut out, pid, uid, &cmd, print_lines) {
            return out;
        }
    }
    out.rc = if target_uids.iter().any(|u| sandbox_owners.contains(u)) {
        -3
    } else {
        0
    };
    out
}

fn atoi_prefix_i32(s: &str) -> i32 {
    let mut it = s
        .trim_start_matches([' ', '\t', '\r', '\n', '\u{000b}', '\u{000c}'])
        .chars()
        .peekable();
    let mut sign = 1i64;
    if let Some(&c) = it.peek() {
        if c == '-' {
            sign = -1;
            it.next();
        } else if c == '+' {
            it.next();
        }
    }
    let mut seen = false;
    let mut val = 0i64;
    while let Some(&c) = it.peek() {
        if !c.is_ascii_digit() {
            break;
        }
        seen = true;
        val = val
            .saturating_mul(10)
            .saturating_add((c as u8 - b'0') as i64);
        it.next();
    }
    if !seen {
        return 0;
    }
    let v = sign.saturating_mul(val);
    if v > i32::MAX as i64 {
        i32::MAX
    } else if v < i32::MIN as i64 {
        i32::MIN
    } else {
        v as i32
    }
}

fn parse_scan_csv_item_rs(item: &str) -> Option<ScanItem> {
    let c1 = item.find(':')?;
    let c2_rel = item[c1 + 1..].find(':')?;
    let c2 = c1 + 1 + c2_rel;
    let pid = atoi_prefix_i32(&item[..c1]);
    let uid = atoi_prefix_i32(&item[c1 + 1..c2]);
    if pid <= 0 || uid < 0 {
        return None;
    }
    Some(ScanItem {
        pid,
        uid,
        process: item[c2 + 1..].to_string(),
    })
}

// CSV is capped during collection; preserve all records on the wire.
fn scan_csv_token(csv: &str) -> String {
    if csv.is_empty() {
        return "-".into();
    }
    csv.bytes()
        .map(|b| {
            if (0x21..=0x7e).contains(&b) {
                b as char
            } else {
                '_'
            }
        })
        .collect()
}

fn cmd_scan_package(pkg: &str, user: i32) -> i32 {
    let st = Instant::now();
    if !is_valid_pkg_name(pkg) {
        println!(
            "CGFREEZER_SCAN_DONE ok=false package={} reason=bad_package elapsedMs={}",
            shell_sanitize(pkg),
            monotonic_ms(&st)
        );
        return 2;
    }
    let scan = scan_package_collect(pkg, user, true);
    println!(
        "CGFREEZER_SCAN_DONE ok={} package={} user={} count={} pids={} elapsedMs={}",
        scan.rc == 0,
        shell_sanitize(pkg),
        user,
        scan.count,
        scan_csv_token(&scan.csv),
        monotonic_ms(&st)
    );
    if scan.rc == 0 {
        0
    } else {
        3
    }
}

/// Faithful port of cmd_proc_snapshot(): a distinct row schema from
/// scan-package (CGFREEZER_PROC_SNAPSHOT_ENTRY with ppid/state/oomAdj/
/// frozen/cgroup fields), plus the is_valid_pkg_name + user<0 bad_args
/// gate the previous implementation didn't have at all.
fn cmd_proc_snapshot(pkg: &str, user: i32) -> i32 {
    let st = Instant::now();
    if !is_valid_pkg_name(pkg) || user < 0 {
        println!("CGFREEZER_PROC_SNAPSHOT_DONE ok=false package={} user={} rows=0 reason=bad_args elapsedMs={}", shell_sanitize(pkg), user, monotonic_ms(&st));
        return 64;
    }
    println!(
        "CGFREEZER_PROC_SNAPSHOT_BEGIN ok=true package={} user={}",
        shell_sanitize(pkg),
        user
    );
    let mut rows = 0u64;
    let mut errors = 0u64;
    let entries = match fs::read_dir("/proc") {
        Ok(r) => r,
        Err(e) => {
            println!("CGFREEZER_PROC_SNAPSHOT_DONE ok=false package={} user={} rows=0 reason=proc_open_errno_{} elapsedMs={}", shell_sanitize(pkg), user, e.raw_os_error().unwrap_or(-1), monotonic_ms(&st));
            return 3;
        }
    };
    for entry in entries {
        let ent = match entry {
            Ok(ent) => ent,
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        {
            continue;
        }
        let pid: i32 = match name.parse() {
            Ok(v) if v > 0 => v,
            _ => continue,
        };
        let uid = parse_status_uid_c(pid);
        if uid < 0 || user_id_from_uid_rs(uid as u32) != user {
            continue;
        }
        let process = match read_cmdline_c(pid, 512) {
            Some(v) => v,
            None => continue,
        };
        if !package_process_identity(pid, uid, &process, pkg) {
            continue;
        }
        let mut cg = match read_file_c(&format!("/proc/{}/cgroup", pid), 1024) {
            Some(v) => v,
            None => {
                errors += 1;
                "-".to_string()
            }
        };
        cg = cg
            .chars()
            .map(|c| {
                if c == '\n' || c == '\r' || c == '\t' || c == ' ' {
                    '|'
                } else {
                    c
                }
            })
            .collect();
        println!(
            "CGFREEZER_PROC_SNAPSHOT_ENTRY package={} user={} pid={} ppid=0 uid={} state={} oomAdj={} frozen=unknown process={} cgroup={}",
            shell_sanitize(pkg), user, pid, uid, proc_state_char_rs(pid), read_oom_score_adj_rs(pid), shell_sanitize(&process), shell_sanitize(&cg)
        );
        rows += 1;
    }
    println!("CGFREEZER_PROC_SNAPSHOT_DONE ok={} package={} user={} rows={} errors={} hash=0 elapsedMs={}", errors == 0, shell_sanitize(pkg), user, rows, errors, monotonic_ms(&st));
    if errors == 0 {
        0
    } else {
        3
    }
}

thread_local! {
    static EXPECTED_FREEZE: std::cell::RefCell<Option<KillTarget>> = const { std::cell::RefCell::new(None) };
}
fn freeze_identity_valid(pid: i32) -> bool {
    EXPECTED_FREEZE.with(|slot| {
        slot.borrow().as_ref().is_some_and(|expected| {
            let pkg = expected.process.split(':').next().unwrap_or("");
            expected.pid == pid
                && snapshot_package_target(pid, pkg, expected.uid / 100000)
                    .is_some_and(|now| expected.same_as(&now))
        })
    })
}
fn freeze_member_valid(pid: i32) -> bool {
    EXPECTED_FREEZE.with(|slot| {
        slot.borrow().as_ref().is_some_and(|expected| {
            let pkg = expected.process.split(':').next().unwrap_or("");
            snapshot_package_target(pid, pkg, expected.uid / 100000)
                .is_some_and(|member| member.uid == expected.uid)
        })
    })
}
fn cmd_freeze_pid_checked(pid: i32, timeout: i64, pkg: &str, user: i32) -> i32 {
    let Some(identity) = snapshot_package_target(pid, pkg, user) else {
        println!(
            "CGFREEZER_FREEZE_DONE ok=false pid={} reason=identity_unverified",
            pid
        );
        return 4;
    };
    EXPECTED_FREEZE.with(|slot| *slot.borrow_mut() = Some(identity.clone()));
    let rc = cmd_freeze_pid(pid, timeout);
    EXPECTED_FREEZE.with(|slot| *slot.borrow_mut() = None);
    if rc == 0 {
        println!("CGFREEZER_FREEZE_IDENTITY{}", identity.fields());
    }
    rc
}

/// Faithful port of cmd_freeze_pid()'s v2-then-v1 dispatch (via
/// cgfb_select_for_pid): tries v2 first (the modern default on current
/// Android), falls back to v1 if this specific pid's cgroup doesn't expose
/// a usable cgroup.freeze file, and reports no_freezer_backend if neither
/// resolves. The previous implementation always called the simpler
/// write_freeze() path with no binder coordination and guessed the backend
/// from the returned file name instead of actually selecting one.
fn cmd_freeze_pid(pid: i32, timeout: i64) -> i32 {
    freeze_pid_with_reader(pid, timeout, None, None)
}

fn freeze_pid_with_reader(
    pid: i32,
    timeout: i64,
    opening: Option<BinderRead>,
    restore: Option<&(String, char)>,
) -> i32 {
    if !freeze_identity_valid(pid) {
        println!(
            "CGFREEZER_FREEZE_DONE ok=false pid={} reason=identity_required",
            pid
        );
        return 64;
    }
    if freeze_peer_closed() {
        return 75;
    }
    // For v1 only, select and consume the mount in one operation. The
    // live controller path is required in cmd_freeze_pid_v1 before any move.
    if cgfb_ensure_global(true) == CgFreezeBackend::V1 {
        let (ok, _, mount) = cgfb_v1_global_available();
        if ok {
            return cmd_freeze_pid_v1(pid, timeout, Some(mount), restore);
        }
    }
    match cgfb_select_for_pid(pid, true) {
        CgFreezeBackend::V2 => cmd_freeze_pid_v2(pid, timeout, opening),
        CgFreezeBackend::V1 => cmd_freeze_pid_v1(pid, timeout, None, restore),
        _ => {
            let st = Instant::now();
            let uid = parse_status_uid_c(pid);
            let preferred = G_FREEZE_BACKEND.with(|c| (*c.borrow()).name());
            let global_reason = G_FREEZE_BACKEND_REASON.with(|c| {
                let r = c.borrow().clone();
                if r.is_empty() {
                    "unknown".to_string()
                } else {
                    r
                }
            });
            println!("CGFREEZER_FREEZE_DONE ok=false pid={} uid={} backend=none reason=no_freezer_backend preferred={} globalReason={} elapsedMs={}",
                pid, uid, preferred, shell_sanitize(&global_reason), monotonic_ms(&st));
            30
        }
    }
}

fn cmd_freeze_pid_list(user: i32, target: &str, timeout_in: i64) -> i32 {
    let st = Instant::now();
    if target.is_empty() {
        println!("CGFREEZER_FREEZE_PID_LIST_DONE ok=false user={} checked=0 frozen=0 failed=0 skipped=0 reason=empty elapsedMs={}", user, monotonic_ms(&st));
        return 64;
    }
    let pids = read_pid_targets(target);
    let timeout = if !(100..=5000).contains(&timeout_in) {
        1500
    } else {
        timeout_in
    };
    println!(
        "CGFREEZER_FREEZE_PID_LIST_BEGIN ok=true user={} timeoutMs={} pids={}",
        user,
        timeout,
        shell_sanitize(target)
    );
    let mut checked = 0u64;
    let mut frozen = 0u64;
    let mut failed = 0u64;
    let mut skipped = 0u64;
    for pid in pids {
        let uid = parse_status_uid_c(pid);
        if pid <= 0 || uid < 0 || (user >= 0 && user_id_from_uid_rs(uid as u32) != user) {
            skipped += 1;
            println!("CGFREEZER_FREEZE_PID_LIST_ENTRY ok=false pid={} uid={} reason=skip_bad_pid_or_user", pid, uid);
            continue;
        }
        checked += 1;
        // Route through cmd_freeze_pid so the full v1/v2 dispatch, binder
        // coordination, and detailed CGFREEZER_FREEZE_DONE line (matching
        // C's cmd_freeze_pid_list, which calls cmd_freeze_pid per item)
        // all happen here too - the previous implementation called the
        // bare write_freeze() with none of that.
        let cmd = read_cmdline_c(pid, 512).unwrap_or_default();
        let pkg = cmd.split(':').next().unwrap_or("");
        let rc = cmd_freeze_pid_checked(pid, timeout, pkg, user_id_from_uid_rs(uid as u32));
        if rc == 74 {
            return 74;
        }
        if rc == 0 {
            frozen += 1;
        } else {
            failed += 1;
        }
        println!(
            "CGFREEZER_FREEZE_PID_LIST_ENTRY ok={} pid={} uid={} rc={} process={}",
            rc == 0,
            pid,
            uid,
            rc,
            shell_sanitize(&cmd)
        );
    }
    let ok = frozen > 0 && failed == 0;
    println!("CGFREEZER_FREEZE_PID_LIST_DONE ok={} user={} checked={} frozen={} failed={} skipped={} reason={} batch=true elapsedMs={}", ok, user, checked, frozen, failed, skipped, if ok {"ok"} else if frozen > 0 {"partial"} else {"none"}, monotonic_ms(&st));
    if frozen > 0 {
        0
    } else {
        11
    }
}

/// Faithful port of capture_v1_restore_path(): resolves the pid's current
/// v1 cgroup.procs path (for later restoration) and its freezer.state
/// before-value, purely for freeze-package's before/after reporting -
/// independent of whether v1 or v2 ends up actually being used to freeze it.
fn capture_v1_restore_path(pid: i32) -> Option<(String, char)> {
    capture_v1_restore_rel(parse_v1_freezer_relpath(pid)?)
}

fn capture_v1_restore_rel(rel: String) -> Option<(String, char)> {
    let mount = find_v1_freezer_mount()?;
    let orig_procs = join_v1_path(&mount, &rel, "cgroup.procs");
    let state_path = join_v1_path(&mount, &rel, "freezer.state");
    let before = normalize_v1_state(&read_file_c(&state_path, 128).unwrap_or_default());
    Some((orig_procs, before))
}

/// Faithful port of cmd_freeze_package(): the previous implementation
/// printed a much shorter, differently-shaped BEGIN/ENTRY/DONE line set
/// (missing backend=/path=/beforeFreeze=/beforeFrozen=/alreadyFrozen=/
/// requestAtomic=/transactionalRollback= entirely) - this was never
/// actually diffed field-by-field against the C reference before, only
/// checked for "does it actually freeze the right pids", which it did, but
/// the log format itself was materially different.
fn cmd_freeze_package_mode(pkg: &str, user_id: i32, timeout_in: i64, refresh: bool) -> i32 {
    freeze_package_pass(
        pkg, user_id, timeout_in, refresh, refresh, None, None, false,
    )
}

fn departed_pid(pid: i32, birth: Option<u64>) -> bool {
    let process = format!("/proc/{pid}");
    if matches!(fs::metadata(&process), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        return true;
    }
    let Some((old, now)) = birth.zip(read_proc_start_time(pid)) else {
        return false;
    };
    if old != now {
        return true;
    }
    // A thread-group leader can be a zombie while other threads still run.
    matches!(proc_state_char_rs(pid), 'Z' | 'X' | 'x')
        && fs::read_dir(Path::new(&process).join("task")).is_ok_and(|mut tasks| {
            tasks.all(|entry| {
                entry
                    .ok()
                    .and_then(|t| t.file_name().to_str()?.parse::<i32>().ok())
                    == Some(pid)
            })
        })
        && read_proc_start_time(pid) == Some(old)
}

// During initial v2 discovery a sibling can synchronously call the
// main content provider between two Binder barriers. Process named
// clients first. Only reorder a complete, single-UID package scan.
// All rows still undergo independent birth, membership and barrier checks.
fn initial_v2_order(pkg: &str, scan: &mut ScanPackageResult) {
    if scan.rc != 0 || scan.count < 2 || scan.csv.len() >= MAX_TEXT {
        return;
    }
    let mut rows: Vec<_> = scan.csv.split(',').collect();
    if rows.len() != scan.count as usize {
        return;
    }
    let mut uid = None;
    let mut main = None;
    for (index, row) in rows.iter().enumerate() {
        let Some(entry) = parse_scan_csv_item_rs(row) else {
            return;
        };
        if !is_package_process_name(&entry.process, pkg)
            || uid.replace(entry.uid).is_some_and(|u| u != entry.uid)
        {
            return;
        }
        if entry.process == pkg && main.replace(index).is_some() {
            return;
        }
    }
    if let Some(index) = main.filter(|&i| i + 1 < rows.len()) {
        rows[index..].rotate_left(1);
        scan.csv = rows.join(",");
    }
}

#[test]
fn initial_v2_order_preserves_every_row() {
    for (input, expected) in [
        (
            "1:10001:a.b,2:10001:a.b:x,3:10001:a.b:y",
            "2:10001:a.b:x,3:10001:a.b:y,1:10001:a.b",
        ),
        ("1:10001:a.b,2:10002:a.b:x", "1:10001:a.b,2:10002:a.b:x"),
        ("1:10001:a.b,bad", "1:10001:a.b,bad"),
        ("1:10001:a.b,2:10001:a.b", "1:10001:a.b,2:10001:a.b"),
    ] {
        let mut scan = ScanPackageResult {
            csv: input.into(),
            count: input.split(',').count() as i32,
            ..Default::default()
        };
        initial_v2_order("a.b", &mut scan);
        assert_eq!(scan.csv, expected);
    }
}

// A forked observer can lose argv between daemon admission and the
// worker's independent snapshot. Only follow the transient Android
// specialization name of this exact birth. No lease or mutation exists
// yet. Subscribe before rereading, and never use a perf hint as proof.
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
fn resume_observer_discovery(
    old: &KillTarget,
    started: Instant,
    budget: Duration,
) -> Option<(KillTarget, Option<task_rename_events::LeaderRename>)> {
    let pid = old.pid;
    let user = old.uid / 100000;
    if old.process.contains(':')
        || !backup_scope::sole_idle_pid_owner(old)
        || freeze_peer_closed()
        || started.elapsed() >= budget
        || read_proc_start_time(pid) != Some(old.start_time)
        || parse_status_uid_c(pid) != old.uid
        || cgfb_select_for_pid(pid, false) != CgFreezeBackend::V2
    {
        return None;
    }
    let snapshot =
        || snapshot_package_target(pid, &old.process, user).filter(|now| old.same_as(now));
    let name = read_cmdline_c(pid, 512)?;
    if name == old.process {
        return Some((snapshot()?, None));
    }
    if name != "<pre-initialized>" {
        return None;
    }
    let mut watch = task_rename_events::LeaderRename::arm(pid)?;
    let peer = FREEZE_PEER.with(|fd| fd.get());
    if read_cmdline_c(pid, 512)?.as_str() == "<pre-initialized>"
        && !watch.changed(pid, peer, budget.saturating_sub(started.elapsed()))
    {
        return None;
    }
    if freeze_peer_closed()
        || started.elapsed() >= budget
        || cgfb_select_for_pid(pid, false) != CgFreezeBackend::V2
    {
        return None;
    }
    // Closing the perf fd can synchronize RCU. Keep the subscription
    // local to this call, but detach only after verification or rollback.
    Some((snapshot()?, Some(watch)))
}

fn freeze_package_pass(
    pkg: &str,
    user_id: i32,
    timeout_in: i64,
    refresh: bool,
    rescan: bool,
    target: Option<(i32, u64)>,
    admitted: Option<KillTarget>,
    inline_v1: bool,
) -> i32 {
    let start = Instant::now();
    if !is_valid_pkg_name(pkg) || user_id < 0 {
        println!(
            "CGFREEZER_FREEZE_PKG_DONE ok=false package={} user={} reason=bad_args elapsedMs={}",
            shell_sanitize(pkg),
            user_id,
            monotonic_ms(&start)
        );
        return 64;
    }
    let timeout_ms = if !(100..=5000).contains(&timeout_in) {
        1500
    } else {
        timeout_in
    };

    let scan_start = Instant::now();
    // Only an exact, admitted target can overlap a read-only Binder query
    // with the worker's second identity snapshot. Drop joins on early exit.
    let mut reader = None;
    let local_snapshot = inline_v1
        && admitted.is_some()
        && target.is_some()
        && cgfb_ensure_global(false) == CgFreezeBackend::V1;
    let scan = if let Some((pid, birth)) = target {
        // Both inline v1 and forked v2 events took a full snapshot
        // during admission. Use it as the scan baseline only. The pass
        // still resnapshots and compares it, selects the live backend, and
        // validates identity before and after the actual cgroup move.
        // Only targeted daemon requests reach this branch. Admission
        // already established UID and birth. Check birth again before
        // opening the device for the child's full rescan.
        if cgfb_ensure_global(false) == CgFreezeBackend::V2
            && birth > 0
            && read_proc_start_time(pid) == Some(birth)
        {
            // GET_FROZEN_INFO only supplies diagnostic counters. For
            // a single admitted event, open directly and leave the
            // global Binder lock to the mandatory freeze barrier. Keep
            // post-barrier diagnostics and full initial-scan counters.
            reader = Some(BinderRead::Direct(LeafBinder::open()));
        }
        let baseline = match admitted {
            Some(identity) => Some(identity).filter(|t| {
                t.pid == pid
                    && t.start_time == birth
                    && t.uid / 100000 == user_id
                    && package_process_identity(pid, t.uid, &t.process, pkg)
                    && (cgfb_ensure_global(false) != CgFreezeBackend::V2
                        || cgfb_select_for_pid(pid, false) == CgFreezeBackend::V2)
            }),
            None => snapshot_package_target(pid, pkg, user_id).filter(|t| {
                t.start_time == birth
                    && matches!(
                        cgfb_select_for_pid(pid, false),
                        CgFreezeBackend::V1 | CgFreezeBackend::V2
                    )
            }),
        };
        let Some(identity) = baseline else {
            println!("CGFREEZER_FREEZE_PKG_DONE ok=false reason=target_not_ready");
            return 10;
        };
        ScanPackageResult {
            rc: 0,
            count: 1,
            csv: format!("{}:{}:{}", pid, identity.uid, identity.process),
            identities: std::collections::HashMap::from([(pid, identity)]),
        }
    } else {
        let mut scan = scan_package_rows(pkg, user_id, false, None, false, refresh);
        if !refresh && scan.count > 1 && cgfb_ensure_global(false) == CgFreezeBackend::V2 {
            initial_v2_order(pkg, &mut scan);
        }
        scan
    };
    if scan_start.elapsed() >= Duration::from_millis(25) {
        backup_scope::log_restart_boundary(format_args!(
            "CGFREEZER_GUARD_STAGE_SLOW stage=freeze-scan target={} elapsedUs={}",
            target.is_some(),
            scan_start.elapsed().as_micros()
        ));
    }
    println!(
        "CGFREEZER_FREEZE_PKG_BEGIN ok={} package={} user={} timeoutMs={} scanned={} requestAtomic=true transactionalRollback=false pids={}",
        scan.rc == 0, shell_sanitize(pkg), user_id, timeout_ms, scan.count, scan_csv_token(&scan.csv)
    );
    if scan.rc != 0 {
        println!("CGFREEZER_FREEZE_PKG_DONE ok=false package={} user={} scanned=0 checked=0 frozen=0 failed=0 reason=scan_failed elapsedMs={}", shell_sanitize(pkg), user_id, monotonic_ms(&start));
        return 3;
    }
    if scan.count <= 0 {
        println!("CGFREEZER_FREEZE_PKG_DONE ok=false package={} user={} scanned=0 checked=0 frozen=0 failed=0 reason=no_alive_pid outcome=skipped elapsedMs={}", shell_sanitize(pkg), user_id, monotonic_ms(&start));
        return 10;
    }

    let (mut checked, mut frozen, mut failed, mut already) = (0i64, 0i64, 0i64, 0i64);
    // Consume the already validated target directly. For a bulk
    // scan, keep the original bounded wire format and parse lazily.
    let exact = target.and_then(|(pid, _)| scan.identities.get(&pid));
    let csv = if exact.is_some() {
        String::new()
    } else {
        c_truncate_bytes(&scan.csv, MAX_TEXT.saturating_sub(1))
    };
    let freeze_items = exact
        .into_iter()
        .map(|t| {
            (
                "",
                Some(ScanItem {
                    pid: t.pid,
                    uid: t.uid,
                    process: t.process.clone(),
                }),
            )
        })
        .chain(
            csv.split(',')
                .filter(|v| !v.is_empty())
                .map(|v| (v, parse_scan_csv_item_rs(v))),
        );
    let mut departed = 0;
    let mut owned: Vec<(KillTarget, String)> = Vec::new();
    for (item, parsed) in freeze_items {
        if freeze_peer_closed() {
            break;
        }
        let t = match parsed {
            Some(v) => v,
            _ => {
                failed += 1;
                println!("CGFREEZER_FREEZE_PKG_ENTRY ok=false package={} user={} reason=bad_scan_item item={}", shell_sanitize(pkg), user_id, shell_sanitize(item));
                continue;
            }
        };
        checked += 1;
        // Only inline v1 runs in the very same daemon call as admission.
        // Its scan already has the verified complete argv. Use that baseline
        // for read-only controller discovery. All receipts and mutations
        // below still require fresh, full snapshots (including before and
        // after attach). Forked workers cannot share this optimization.
        let discovery = if local_snapshot {
            scan.identities.get(&t.pid).cloned()
        } else {
            snapshot_package_target(t.pid, pkg, user_id)
        };
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        let mut discovery_watch = None;
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        let discovery = discovery.or_else(|| {
            let old = scan.identities.get(&t.pid)?;
            if !refresh
                || reader.is_none()
                || old.process != pkg
                || target != Some((t.pid, old.start_time))
            {
                return None;
            }
            let since = Instant::now();
            let (current, watch) =
                resume_observer_discovery(old, start, Duration::from_millis(timeout_ms as u64))?;
            discovery_watch = Some((since.elapsed(), watch));
            Some(current)
        });
        let identity = match discovery {
            Some(identity)
                if identity.uid == t.uid
                    && identity.process == t.process
                    && scan
                        .identities
                        .get(&t.pid)
                        .is_none_or(|old| identity.same_as(old)) =>
            {
                identity
            }
            _ if refresh
                && scan.identities.get(&t.pid).is_some_and(|old| {
                    old.uid == t.uid
                        && old.process == t.process
                        && departed_pid(t.pid, Some(old.start_time))
                }) =>
            {
                departed += 1;
                continue;
            }
            _ => {
                failed += 1;
                println!(
                    "CGFREEZER_FREEZE_PKG_ENTRY ok=false pid={} reason=identity_unverified",
                    t.pid
                );
                continue;
            }
        };
        // Capture "before" state for both backends prior to freezing, purely
        // for reporting - matches C's v2_before_freeze/v2_before_frozen and
        // v1_capture/v1_before snapshots taken ahead of cmd_freeze_pid().
        // Both report paths must describe the same instant, including on
        // hybrid kernels. Mutating code still reopens the live controller.
        let controllers = File::open(format!("/proc/{}/cgroup", t.pid))
            .ok()
            .and_then(|file| {
                with_controller_text(file, |text| {
                    (unified_dir_from_body(text).ok(), v1_relpath_from_body(text))
                })
            });
        let Some((unified, v1_rel)) = controllers else {
            if refresh && departed_pid(t.pid, Some(identity.start_time)) {
                departed += 1;
            } else {
                failed += 1;
                println!("CGFREEZER_FREEZE_PKG_ENTRY ok=false pid={} reason=controller_snapshot_unavailable", t.pid);
            }
            continue;
        };
        let v2_path = unified.map(|d| d.join("cgroup.freeze"));
        let (mut v2_before_freeze, mut v2_before_frozen) = ('-', '-');
        if let Some(p) = &v2_path {
            if let Some(rb) = read_file_c(&p.to_string_lossy(), 64) {
                v2_before_freeze = normalize_freeze(&rb);
            }
            if let Some(ev) = read_file_c(&events_path_for_freeze(p).to_string_lossy(), MAX_TEXT) {
                v2_before_frozen = parse_events_value(&ev, "frozen");
            }
        }
        let v1_capture = v1_rel.and_then(capture_v1_restore_rel);
        // The framework may clear a child's request while our UID ancestor
        // still holds it. This observation owns no per-PID thaw or Binder state.
        if refresh && v2_before_freeze == '0' && v2_before_frozen == '1' {
            if let Some(path) = v2_path.as_ref() {
                if let Some((token, parent)) = backup_scope::inherited_receipt(pkg, t.uid, path) {
                    let current = snapshot_package_target(t.pid, pkg, user_id);
                    let leaf = path.parent();
                    if current.is_some_and(|now| identity.same_as(&now))
                        && cg_v2_dir_for_pid(t.pid).as_deref() == leaf
                        && read_file_c(&events_path_for_freeze(path).to_string_lossy(), MAX_TEXT)
                            .is_some_and(|ev| parse_events_value(&ev, "frozen") == '1')
                    {
                        frozen += 1;
                        already += 1;
                        println!("CGFREEZER_FREEZE_PKG_ENTRY ok=true package={} user={}{} backend=v2 path={} beforeFreeze=0 beforeFrozen=1 inheritedManaged=true mutation=false scopeToken={} parent={} rc=0",
                                 shell_sanitize(pkg), user_id, identity.fields(), shell_sanitize(&path.to_string_lossy()), token, shell_sanitize(&parent.to_string_lossy()));
                    } else if departed_pid(t.pid, Some(identity.start_time)) {
                        departed += 1;
                    } else {
                        failed += 1;
                        println!("CGFREEZER_FREEZE_PKG_ENTRY ok=false pid={} reason=inherited_identity_changed", t.pid);
                    }
                    continue;
                }
            }
        }
        // Refresh may observe an existing owned v1 group, but must not mutate
        // it or manufacture an original restore path. Dex resolves this row
        // against the active owner's identity-checked journal.
        if refresh {
            if let Some((path, '1')) = &v1_capture {
                if path.ends_with(&format!("/speedbackup_frozen_{}/cgroup.procs", t.pid))
                    && snapshot_package_target(t.pid, pkg, user_id)
                        .is_some_and(|now| identity.same_as(&now))
                    && capture_v1_restore_path(t.pid).as_ref() == v1_capture.as_ref()
                {
                    frozen += 1;
                    already += 1;
                    println!("CGFREEZER_FREEZE_PKG_ENTRY ok=true package={} user={} pid={} uid={} process={} backend=v1 path={} beforeFreeze=1 beforeFrozen=1 startTime={} existingManaged=true mutation=false rc=0",
                        shell_sanitize(pkg), user_id, identity.pid, identity.uid, shell_sanitize(&identity.process), shell_sanitize(path), identity.start_time);
                    continue;
                }
            }
        }

        if local_snapshot && v1_capture.is_none() {
            failed += 1;
            println!(
                "CGFREEZER_FREEZE_PKG_ENTRY ok=false pid={} reason=original_controller_unavailable",
                t.pid
            );
            continue;
        }
        EXPECTED_FREEZE.with(|slot| *slot.borrow_mut() = Some(identity.clone()));
        let opening = if target == Some((t.pid, identity.start_time)) {
            reader.take()
        } else {
            None
        };
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        let leaf_timeout = if discovery_watch.is_some() {
            timeout_ms.saturating_sub(start.elapsed().as_millis() as i64)
        } else {
            timeout_ms
        };
        #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
        let leaf_timeout = timeout_ms;
        let rc = if leaf_timeout <= 0 {
            10
        } else {
            freeze_pid_with_reader(t.pid, leaf_timeout, opening, v1_capture.as_ref())
        };
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        if let Some((elapsed, _watch)) = discovery_watch {
            backup_scope::log_restart_boundary(format_args!(
                "CGFREEZER_RENAME_RESUMED stage=discovery pid={} waitUs={} rc={rc}",
                t.pid,
                elapsed.as_micros()
            ));
        }
        EXPECTED_FREEZE.with(|slot| *slot.borrow_mut() = None);
        if rc == 74 {
            return 74;
        }
        if rc != 0 && refresh && departed_pid(t.pid, Some(identity.start_time)) {
            departed += 1;
            continue;
        }
        if rc != 0 {
            failed += 1;
            println!("CGFREEZER_FREEZE_PKG_ENTRY ok=false package={} user={} pid={} uid={} process={} rc={} reason=freeze_failed", shell_sanitize(pkg), user_id, t.pid, t.uid, shell_sanitize(&t.process), rc);
            continue;
        }

        let mut backend = "unknown";
        let mut restore_path = "-".to_string();
        let (mut before_freeze, mut before_frozen) = ('-', '-');
        let mut v2_frozen = false;
        if let Some(p) = &v2_path {
            let rb = read_file_c(&p.to_string_lossy(), 64).unwrap_or_default();
            let ev = read_file_c(&events_path_for_freeze(p).to_string_lossy(), MAX_TEXT)
                .unwrap_or_default();
            v2_frozen = normalize_freeze(&rb) == '1' && parse_events_value(&ev, "frozen") == '1';
        }
        if v2_frozen {
            backend = "v2";
            restore_path = v2_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            before_freeze = v2_before_freeze;
            before_frozen = v2_before_frozen;
        } else if let Some((orig_procs, v1_before)) = &v1_capture {
            backend = "v1";
            restore_path = orig_procs.clone();
            before_freeze = *v1_before;
            before_frozen = *v1_before;
        }
        if before_freeze == '1' || before_frozen == '1' {
            already += 1;
        }
        if before_freeze != '1' && before_frozen != '1' {
            owned.push((identity.clone(), restore_path.clone()));
        }
        frozen += 1;
        println!(
            "CGFREEZER_FREEZE_PKG_ENTRY ok=true package={} user={} pid={} uid={} process={} backend={} path={} beforeFreeze={} beforeFrozen={} startTime={} rc=0",
            shell_sanitize(pkg), user_id, identity.pid, identity.uid, shell_sanitize(&identity.process), backend, shell_sanitize(&restore_path), before_freeze, before_frozen, identity.start_time
        );
    }
    if freeze_peer_closed() {
        // Restore only this request's changes, never a pre-existing freeze.
        for (identity, path) in owned.iter().rev() {
            if snapshot_package_target(identity.pid, pkg, user_id)
                .is_some_and(|now| identity.same_as(&now))
            {
                let _ = cmd_thaw_path_internal(identity.pid, path, '0', timeout_ms, true);
            }
        }
        return 75;
    }
    if departed != 0 {
        if backup_scope::invalidate_departure(pkg, user_id).is_err() {
            return 74;
        }
        println!(
            "CGFREEZER_REFRESH_DEPARTED package={} count={}",
            shell_sanitize(pkg),
            departed
        );
        if rescan && failed == 0 && frozen == 0 {
            return freeze_package_pass(
                pkg, user_id, timeout_ms, refresh, false, None, None, false,
            );
        }
        checked -= departed;
    }
    let ok = frozen > 0;
    println!(
        "CGFREEZER_FREEZE_PKG_DONE ok={} package={} user={} scanned={} checked={} frozen={} alreadyFrozen={} failed={} reason={} requestAtomic=true transactionalRollback=false elapsedMs={}",
        ok, shell_sanitize(pkg), user_id, scan.count, checked, frozen, already, failed,
        if ok { if failed > 0 { "partial" } else { "ok" } } else { "all_failed" },
        monotonic_ms(&start)
    );
    if ok {
        0
    } else {
        11
    }
}

const ESTALE: i32 = 116;

#[derive(Clone, Default)]
struct KillTarget {
    pid: i32,
    uid: i32,
    start_time: u64,
    process: String,
}

impl KillTarget {
    fn same_as(&self, other: &KillTarget) -> bool {
        self.pid == other.pid
            && self.uid == other.uid
            && self.start_time == other.start_time
            && self.process == other.process
    }
    fn fields(&self) -> String {
        format!(
            " pid={} uid={} process={} startTime={}",
            self.pid,
            self.uid,
            shell_sanitize(&self.process),
            self.start_time
        )
    }
}

/// Faithful port of read_proc_start_time(): field 22 of /proc/PID/stat
/// (starttime), counted from after the last ')' to survive process names
/// containing spaces/parens.
fn read_proc_start_time(pid: i32) -> Option<u64> {
    if pid <= 0 {
        return None;
    }
    let mut storage = [0u8; 4096];
    let buf = read_proc_bounded(File::open(format!("/proc/{pid}/stat")).ok()?, &mut storage)?;
    speedbackup_native_rs::proc_stat::starttime(&String::from_utf8_lossy(buf))?
        .parse::<u64>()
        .ok()
        .filter(|v| *v > 0)
}

/// Validate the Android user and package identity, then record the process
/// start time so subsequent checks can detect PID reuse.
fn snapshot_package_target_rc(pid: i32, pkg: &str, user_id: i32) -> Result<KillTarget, i32> {
    snapshot_for_uid(pid, pkg, user_id, None)
}

// Reject a still-specializing zygote or a reused PID before touching its
// address space. The exact name, user and birth checks remain mandatory.
fn snapshot_for_uid(
    pid: i32,
    pkg: &str,
    user_id: i32,
    expected_uid: Option<i32>,
) -> Result<KillTarget, i32> {
    snapshot_observed(pid, pkg, user_id, expected_uid, |_| {})
}

// Classify only the bytes already read for this decision. Never emit argv.
fn snapshot_observed(
    pid: i32,
    pkg: &str,
    user_id: i32,
    expected_uid: Option<i32>,
    rejected: impl FnOnce(&str),
) -> Result<KillTarget, i32> {
    if pid <= 0 || !is_valid_pkg_name(pkg) || user_id < 0 {
        return Err(-1);
    }
    let uid = {
        let u = parse_status_uid_c(pid);
        if u < 0 {
            return Err(-2);
        }
        u
    };
    if user_id_from_uid_rs(uid as u32) != user_id
        || expected_uid.is_some_and(|wanted| wanted != uid)
    {
        return Err(-3);
    }
    let process = read_cmdline_c(pid, 512).unwrap_or_default();
    if !package_process_identity(pid, uid, &process, pkg) {
        rejected(&process);
        return Err(-4);
    }
    let start_time = read_proc_start_time(pid).filter(|v| *v > 0).ok_or(-5)?;
    Ok(KillTarget {
        pid,
        uid,
        start_time,
        process,
    })
}

#[test]
fn rejected_argv_observation_cannot_authorize_a_target() {
    let pid = std::process::id() as i32;
    let uid = parse_status_uid_c(pid);
    assert!(uid >= 0);
    let user = user_id_from_uid_rs(uid as u32);
    let mut observations = 0;
    for (expected, error) in [(uid ^ 1, -3), (uid, -4)] {
        let result = snapshot_observed(pid, "com.fixture", user, Some(expected), |_| {
            observations += 1
        });
        assert_eq!(result.err(), Some(error));
        assert_eq!(observations, if expected == uid { 1 } else { 0 });
    }
}

#[test]
fn direct_binder_fd_is_consumed_once_without_a_counter_snapshot() {
    let file = File::open("/dev/null").unwrap();
    let mut opening = BinderRead::Direct(Some(LeafBinder {
        fd: file.into(),
        dev: "/dev/null",
    }));
    let (_, counters) = opening.receive(1).unwrap();
    assert!(counters.is_none());
    assert!(opening.receive(1).is_none());
    assert!(BinderRead::Direct(None).receive(1).is_none());
}

#[test]
fn reject_other_uid_before_argv() {
    let pid = std::process::id() as i32;
    let uid = parse_status_uid_c(pid);
    assert!(uid >= 0);
    let user = user_id_from_uid_rs(uid as u32);
    assert!(matches!(
        snapshot_for_uid(pid, "com.fixture", user, Some(uid ^ 1)),
        Err(-3)
    ));
    assert!(matches!(
        snapshot_for_uid(pid, "com.fixture", user, Some(uid)),
        Err(-4)
    ));
}

fn snapshot_package_target(pid: i32, pkg: &str, user_id: i32) -> Option<KillTarget> {
    snapshot_package_target_rc(pid, pkg, user_id).ok()
}

#[path = "../guard/guard_pause.rs"]
pub(crate) mod guard_pause;

#[derive(Clone, Default)]
struct TargetScan {
    targets: Vec<KillTarget>,
    overflow: i32,
    rc: i32,
}

/// Faithful port of collect_package_targets(): scans /proc once, captures at
/// most MAX_KILL_TARGETS exact package/user KillTarget rows, and records the
/// C overflow counter instead of letting the Vec grow without a bound. A
/// /proc open/read failure is represented as rc=-1 so kill-package can print
/// scan_failed exactly like c/cgfreezer.c.
fn collect_package_targets(pkg: &str, user_id: i32) -> TargetScan {
    let mut out = TargetScan::default();
    if !is_valid_pkg_name(pkg) || user_id < 0 {
        out.rc = -1;
        return out;
    }
    let entries = match fs::read_dir("/proc") {
        Ok(e) => e,
        Err(_) => {
            out.rc = -1;
            return out;
        }
    };
    for entry in entries {
        let ent = match entry {
            Ok(ent) => ent,
            Err(_) => {
                out.rc = -1;
                return out;
            }
        };
        let name = ent.file_name().to_string_lossy().into_owned();
        if !name
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        {
            continue;
        }
        let pid: i32 = match name.parse() {
            Ok(v) if v > 0 => v,
            _ => continue,
        };
        if let Some(t) = snapshot_package_target(pid, pkg, user_id) {
            if out.targets.len() < MAX_KILL_TARGETS {
                out.targets.push(t);
            } else {
                out.overflow += 1;
            }
        }
    }
    out.rc = 0;
    out
}

#[derive(Default)]
struct CgroupKillProbe {
    checked: i32,
    accepted: i32,
    rejected: i32,
    errors: i32,
    dirs: i32,
    contains_expected: bool,
    overflow: bool,
    reject_pid: i32,
    reject_uid: i32,
    reject_rc: i32,
    reason: String,
    reject_process: String,
}
impl CgroupKillProbe {
    fn new() -> Self {
        CgroupKillProbe {
            reject_pid: -1,
            reject_uid: -1,
            ..Default::default()
        }
    }
    fn note_reason(&mut self, reason: &str) {
        if self.reason.is_empty() {
            self.reason = reason.to_string();
        }
    }
}

/// Faithful port of safe_unified_cgroup_relpath(): the relative cgroup path
/// parsed from /proc/PID/cgroup must be an absolute-looking path with no
/// ".." traversal and no embedded control characters, before it's used to
/// build a real filesystem path we're about to recurse into and write to.
fn safe_unified_cgroup_relpath(cg: &str) -> bool {
    if cg.is_empty() || !cg.starts_with('/') {
        return false;
    }
    if cg.contains("..") {
        return false;
    }
    if cg.contains('\n') || cg.contains('\r') || cg.contains('\t') {
        return false;
    }
    true
}

/// Faithful port of build_cgroup_dir_from_pid(): like cg_v2_dir_for_pid()
/// but additionally rejects an unsafe-looking relative path before
/// building the directory string - used only by the cgroup.kill fastpath,
/// which is about to recurse into and write to this path, so the extra
/// validation (absent from the plain freeze/thaw path resolution) matters
/// here specifically.
fn build_cgroup_dir_from_pid(pid: i32) -> Option<PathBuf> {
    if pid <= 0 {
        return None;
    }
    let body = read_file_c(&format!("/proc/{}/cgroup", pid), MAX_TEXT)?;
    let rel = parse_unified_path_rs(&body, 1024)?;
    if !safe_unified_cgroup_relpath(&rel) {
        return None;
    }
    let dir_s = if rel == "/" {
        "/sys/fs/cgroup".to_string()
    } else {
        format!("/sys/fs/cgroup{}", rel)
    };
    if dir_s.len() >= MAX_PATH_LEN {
        return None;
    }
    Some(PathBuf::from(dir_s))
}

/// Faithful port of validate_cgroup_procs_exact(): every numeric token in
/// this cgroup's own cgroup.procs file must resolve (via
/// snapshot_package_target) to a live process that is exactly this
/// package+user - a single foreign or stale pid anywhere aborts the whole
/// fastpath attempt.
fn validate_cgroup_procs_exact(
    dir: &str,
    pkg: &str,
    user_id: i32,
    expected_pid: i32,
    probe: &mut CgroupKillProbe,
) -> bool {
    let procs_path = format!("{}/cgroup.procs", dir);
    let buf = match read_file_c(&procs_path, MAX_TEXT) {
        Some(b) => b,
        None => {
            probe.errors += 1;
            probe.note_reason("read_procs_failed");
            return false;
        }
    };
    if buf.len() >= MAX_TEXT - 2 {
        probe.overflow = true;
        probe.note_reason("procs_too_large");
        return false;
    }
    for tok in buf.split([' ', '\t', '\r', '\n']) {
        if tok.is_empty() {
            continue;
        }
        let pid: i64 = match tok.parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if pid <= 0 || pid > 4_194_304 {
            continue;
        }
        let pid = pid as i32;
        probe.checked += 1;
        if pid == expected_pid {
            probe.contains_expected = true;
        }
        match snapshot_package_target_rc(pid, pkg, user_id) {
            Ok(_) => {
                probe.accepted += 1;
            }
            Err(rc) => {
                probe.rejected += 1;
                probe.reject_pid = pid;
                probe.reject_uid = parse_status_uid_c(pid);
                probe.reject_rc = rc;
                probe.reject_process = read_cmdline_c(pid, 512).unwrap_or_default();
                probe.note_reason("foreign_or_stale_pid");
                return false;
            }
        }
        if probe.checked > MAX_KILL_TARGETS as i32 {
            probe.overflow = true;
            probe.note_reason("too_many_pids");
            return false;
        }
    }
    true
}

/// Faithful port of validate_cgroup_tree_exact_recursive(): walks every
/// subdirectory of `dir` (skipping cgroup.* control files), depth-limited
/// to 16 and directory-count-limited to 256, requiring
/// validate_cgroup_procs_exact() to pass at every level - the whole
/// subtree, not just the target's own leaf cgroup, must contain nothing
/// but processes belonging to this exact package+user before the atomic
/// cgroup.kill write is considered safe.
fn validate_cgroup_tree_exact_recursive(
    dir: &str,
    pkg: &str,
    user_id: i32,
    expected_pid: i32,
    depth: i32,
    probe: &mut CgroupKillProbe,
) -> bool {
    if dir.is_empty() {
        return false;
    }
    if depth > 16 {
        probe.errors += 1;
        probe.note_reason("tree_too_deep");
        return false;
    }
    probe.dirs += 1;
    if probe.dirs > 256 {
        probe.overflow = true;
        probe.note_reason("too_many_cgroups");
        return false;
    }
    if !validate_cgroup_procs_exact(dir, pkg, user_id, expected_pid, probe) {
        return false;
    }

    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => {
            probe.errors += 1;
            probe.note_reason("opendir_failed");
            return false;
        }
    };
    for entry in entries {
        let ent = match entry {
            Ok(ent) => ent,
            Err(_) => {
                probe.errors += 1;
                probe.note_reason("readdir_failed");
                return false;
            }
        };
        let name = ent.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." || name.starts_with("cgroup.") {
            continue;
        }
        let child = format!("{}/{}", dir, name);
        let is_dir = fs::metadata(&child).map(|m| m.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        if !validate_cgroup_tree_exact_recursive(
            &child,
            pkg,
            user_id,
            expected_pid,
            depth + 1,
            probe,
        ) {
            return false;
        }
    }
    true
}

/// Faithful port of try_cgroup_kill_fastpath(): only used when every single
/// process anywhere in the target's whole cgroup v2 subtree is exactly
/// this package+user (verified above), the target's identity still matches
/// right before the write, and the cgroup.kill file itself is writable.
/// Returns the "cgroup.kill" method string on success; any failure at any
/// gate silently returns None so the caller falls through to the per-pid
/// pidfd path, which is already safe on its own.
fn try_cgroup_kill_fastpath(
    expected: &KillTarget,
    pkg: &str,
    user_id: i32,
) -> Option<&'static str> {
    if expected.pid <= 0 {
        return None;
    }
    let dir = build_cgroup_dir_from_pid(expected.pid)?;
    let dir_s = dir.to_string_lossy().into_owned();
    if dir_s.len() + "/cgroup.kill".len() >= MAX_PATH_LEN {
        return None;
    }
    let kill_path = format!("{}/cgroup.kill", dir_s);
    let kill_c = CString::new(kill_path.clone()).ok()?;
    if unsafe { access(kill_c.as_ptr(), W_OK) } != 0 {
        return None;
    }

    let mut probe = CgroupKillProbe::new();
    if !validate_cgroup_tree_exact_recursive(&dir_s, pkg, user_id, expected.pid, 0, &mut probe) {
        return None;
    }
    if !probe.contains_expected
        || probe.checked <= 0
        || probe.rejected > 0
        || probe.errors > 0
        || probe.overflow
    {
        return None;
    }

    let before_write = snapshot_package_target(expected.pid, pkg, user_id)?;
    if !before_write.same_as(expected) {
        return None;
    }

    if write_file_c(&kill_path, "1\n").is_err() {
        return None;
    }
    Some("cgroup.kill")
}

struct KillSignalResult {
    signaled: bool,
    disappeared: bool,
    identity_mismatch: bool,
    err: i32,
    method: &'static str,
}

/// Faithful port of signal_kill_target(): tries the cgroup.kill fastpath
/// first (only viable when every process anywhere in the target's whole
/// cgroup v2 subtree is exactly this package+user), falling back to the
/// per-pid pidfd path - which is already race-safe on its own - when the
/// fastpath's exhaustive validation doesn't pass. Re-snapshots the target
/// immediately before opening the pidfd and again before the kill()
/// fallback, rejecting as identity_mismatch if start_time/process changed
/// (pid was reused) rather than signaling a process that merely happens to
/// have the same pid number now.
fn cmd_resume_pids(pkg: &str, user: i32, csv: &str) -> i32 {
    if !is_valid_pkg_name(pkg) || user < 0 {
        return 64;
    }
    let mut ok = true;
    for item in csv.split(',') {
        let pid = match item.parse::<i32>() {
            Ok(pid) if pid > 0 => pid,
            _ => return 64,
        };
        let Some(expected) = snapshot_package_target(pid, pkg, user) else {
            if pid_alive(pid) {
                ok = false;
            }
            continue;
        };
        let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_ulong, 0u64) };
        if fd < 0 {
            ok = false;
            continue;
        }
        if snapshot_package_target(pid, pkg, user).is_some_and(|now| expected.same_as(&now)) {
            if unsafe { syscall(SYS_PIDFD_SEND_SIGNAL as i64, fd as i64, 18i64, 0i64, 0i64) } != 0
                && errno_now() != ESRCH
            {
                ok = false;
            }
        } else {
            ok = false;
        }
        unsafe {
            close(fd as c_int);
        }
    }
    println!("CGFREEZER_RESUME_DONE ok={} pidfdRequired=true", ok);
    if ok {
        0
    } else {
        3
    }
}

fn signal_kill_target(expected: &KillTarget, pkg: &str, user_id: i32) -> KillSignalResult {
    if expected.pid <= 0 {
        return KillSignalResult {
            signaled: false,
            disappeared: false,
            identity_mismatch: false,
            err: EINVAL,
            method: "none",
        };
    }
    let current = snapshot_package_target(expected.pid, pkg, user_id);
    match &current {
        None => {
            let disappeared = !pid_alive(expected.pid);
            return KillSignalResult {
                signaled: false,
                disappeared,
                identity_mismatch: !disappeared,
                err: if disappeared { ESRCH } else { ESTALE },
                method: "none",
            };
        }
        Some(c) if !c.same_as(expected) => {
            return KillSignalResult {
                signaled: false,
                disappeared: false,
                identity_mismatch: true,
                err: ESTALE,
                method: "none",
            };
        }
        _ => {}
    }

    if let Some(method) = try_cgroup_kill_fastpath(expected, pkg, user_id) {
        return KillSignalResult {
            signaled: true,
            disappeared: false,
            identity_mismatch: false,
            err: 0,
            method,
        };
    }

    let pidfd = unsafe { syscall(SYS_PIDFD_OPEN, expected.pid as c_ulong, 0u64) };
    if pidfd >= 0 {
        let pidfd = pidfd as c_int;
        let after_open = snapshot_package_target(expected.pid, pkg, user_id);
        if after_open
            .as_ref()
            .map(|c| !c.same_as(expected))
            .unwrap_or(true)
        {
            unsafe { close(pidfd) };
            let disappeared = !pid_alive(expected.pid);
            return KillSignalResult {
                signaled: false,
                disappeared,
                identity_mismatch: !disappeared,
                err: if disappeared { ESRCH } else { ESTALE },
                method: "none",
            };
        }
        let prc = unsafe {
            syscall(
                SYS_PIDFD_SEND_SIGNAL as i64,
                pidfd as i64,
                9i64, /*SIGKILL*/
                0i64,
                0i64,
            )
        };
        let e = errno_now();
        unsafe { close(pidfd) };
        if prc == 0 {
            return KillSignalResult {
                signaled: true,
                disappeared: false,
                identity_mismatch: false,
                err: 0,
                method: "pidfd",
            };
        }
        if e != ENOSYS && e != EINVAL && e != ENOTTY {
            return KillSignalResult {
                signaled: false,
                disappeared: e == ESRCH,
                identity_mismatch: false,
                err: e,
                method: "pidfd",
            };
        }
    }

    let before_kill = snapshot_package_target(expected.pid, pkg, user_id);
    match &before_kill {
        None => {
            let disappeared = !pid_alive(expected.pid);
            return KillSignalResult {
                signaled: false,
                disappeared,
                identity_mismatch: !disappeared,
                err: if disappeared { ESRCH } else { ESTALE },
                method: "kill",
            };
        }
        Some(c) if !c.same_as(expected) => {
            return KillSignalResult {
                signaled: false,
                disappeared: false,
                identity_mismatch: true,
                err: ESTALE,
                method: "kill",
            };
        }
        _ => {}
    }
    let rc = unsafe {
        kill(expected.pid as c_int, 9 /*SIGKILL*/)
    };
    if rc == 0 {
        KillSignalResult {
            signaled: true,
            disappeared: false,
            identity_mismatch: false,
            err: 0,
            method: "kill",
        }
    } else {
        let e = errno_now();
        KillSignalResult {
            signaled: false,
            disappeared: e == ESRCH,
            identity_mismatch: false,
            err: e,
            method: "kill",
        }
    }
}

fn render_kill_target_pids(targets: &[KillTarget]) -> String {
    targets
        .iter()
        .map(|t| t.pid.to_string())
        .collect::<Vec<_>>()
        .join(",")
}
/// Faithful port of cmd_kill_package(): an event-pid-first optimization
/// (immediately signal a specific triggering pid, e.g. from a death
/// notification, before the general sweep), then up to max_passes rounds
/// of collect_package_targets()+signal_kill_target() - re-scanning /proc
/// each pass so respawned children get caught - stopping early once a pass
/// finds nothing left, and a final post-loop rescan to confirm nothing
/// survived. The previous implementation did a single kill() pass with no
/// starttime identity check and no re-scanning, so it could miss processes
/// that respawned during the kill window or accidentally signal a reused
/// pid.
pub(crate) fn cmd_kill_package(pkg: &str, user: i32, event_pid: i32, timeout_in: i64) -> i32 {
    let st = Instant::now();
    if !is_valid_pkg_name(pkg) || user < 0 || event_pid < -1 {
        println!("CGFREEZER_KILL_PKG_DONE ok=false package={} user={} eventPid={} reason=bad_args elapsedMs={}", shell_sanitize(pkg), user, event_pid, monotonic_ms(&st));
        return 64;
    }
    let timeout_ms = if !(100..=5000).contains(&timeout_in) {
        800
    } else {
        timeout_in
    };
    let deadline = st + Duration::from_millis(timeout_ms as u64);
    let mut max_passes = 1 + timeout_ms / 80;
    max_passes = max_passes.clamp(2, 8); // MAX_KILL_PASSES

    let (mut scanned_total, mut checked, mut signaled, mut disappeared) = (0i64, 0i64, 0i64, 0i64);
    let (mut mismatched, mut failed, mut overflow_total, mut passes) = (0i64, 0i64, 0i64, 0i64);
    let mut event_valid = false;
    let mut event_signaled = false;
    let mut event_target = KillTarget::default();

    println!("CGFREEZER_KILL_PKG_BEGIN ok=true package={} user={} eventPid={} timeoutMs={} maxPasses={} liveRescan=true uidWideKill=false signal=9", shell_sanitize(pkg), user, event_pid, timeout_ms, max_passes);

    if event_pid > 0 {
        match snapshot_package_target_rc(event_pid, pkg, user) {
            Ok(t) => {
                event_target = t.clone();
                event_valid = true;
                checked += 1;
                let sr = signal_kill_target(&t, pkg, user);
                if sr.signaled {
                    signaled += 1;
                    event_signaled = true;
                } else if sr.disappeared {
                    disappeared += 1;
                } else if sr.identity_mismatch {
                    mismatched += 1;
                } else {
                    failed += 1;
                }
                println!(
                    "CGFREEZER_KILL_PKG_ENTRY ok={} package={} user={} pass=0 source=event{} signal=9 method={} signaled={} disappeared={} identityMismatch={} errno={}",
                    sr.signaled || sr.disappeared, shell_sanitize(pkg), user, t.fields(), sr.method, sr.signaled, sr.disappeared, sr.identity_mismatch, sr.err
                );
                if sr.signaled {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            Err(snapshot_rc) => {
                println!("CGFREEZER_KILL_PKG_EVENT_SKIP ok=true package={} user={} eventPid={} reason=not_exact_target snapshotRc={}", shell_sanitize(pkg), user, event_pid, snapshot_rc);
            }
        }
    }

    for pass in 1..=max_passes {
        if Instant::now() > deadline {
            break;
        }
        let scan = collect_package_targets(pkg, user);
        let targets = scan.targets;
        if scan.rc != 0 {
            failed += 1;
            println!("CGFREEZER_KILL_PKG_PASS ok=false package={} user={} pass={} reason=scan_failed rc={}", shell_sanitize(pkg), user, pass, scan.rc);
            break;
        }
        passes = pass;
        scanned_total += targets.len() as i64;
        overflow_total += scan.overflow as i64;
        println!("CGFREEZER_KILL_PKG_PASS ok=true package={} user={} pass={} count={} overflow={} pids={}", shell_sanitize(pkg), user, pass, targets.len(), scan.overflow, shell_sanitize(&render_kill_target_pids(&targets)));
        if targets.is_empty() && scan.overflow == 0 {
            break;
        }
        for t in &targets {
            if pass == 1 && event_valid && event_signaled && t.same_as(&event_target) {
                println!("CGFREEZER_KILL_PKG_ENTRY ok=true package={} user={} pass={} source=event-pending{} signal=9 method=event-first signaled=true disappeared=false identityMismatch=false errno=0", shell_sanitize(pkg), user, pass, t.fields());
                continue;
            }
            checked += 1;
            let sr = signal_kill_target(t, pkg, user);
            if sr.signaled {
                signaled += 1;
            } else if sr.disappeared {
                disappeared += 1;
            } else if sr.identity_mismatch {
                mismatched += 1;
            } else {
                failed += 1;
            }
            println!(
                "CGFREEZER_KILL_PKG_ENTRY ok={} package={} user={} pass={} source=scan{} signal=9 method={} signaled={} disappeared={} identityMismatch={} errno={}",
                sr.signaled || sr.disappeared, shell_sanitize(pkg), user, pass, t.fields(), sr.method, sr.signaled, sr.disappeared, sr.identity_mismatch, sr.err
            );
        }
        if Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    let final_scan = collect_package_targets(pkg, user);
    let remain = final_scan.targets;
    let remain_overflow = final_scan.overflow;
    let ok = final_scan.rc == 0 && remain.is_empty() && remain_overflow == 0;
    let reason = if ok {
        if scanned_total == 0 && !event_valid {
            "no_alive_pid"
        } else {
            "ok"
        }
    } else if final_scan.rc != 0 {
        "final_scan_failed"
    } else {
        "remain_alive"
    };
    println!(
        "CGFREEZER_KILL_PKG_DONE ok={} package={} user={} eventPid={} eventValid={} eventSignaled={} scanned={} checked={} signaled={} disappeared={} mismatched={} failed={} overflow={} remain={} remainOverflow={} remainPids={} passes={} liveRescan=true uidWideKill=false pidIdentity=starttime reason={} elapsedMs={}",
        ok, shell_sanitize(pkg), user, event_pid, event_valid, event_signaled,
        scanned_total, checked, signaled, disappeared, mismatched, failed, overflow_total,
        remain.len(), remain_overflow, shell_sanitize(&render_kill_target_pids(&remain)), passes, reason, monotonic_ms(&st)
    );
    if ok {
        0
    } else {
        12
    }
}

const SYS_PIDFD_SEND_SIGNAL: c_ulong = 424;
const ESRCH: i32 = 3;
const ENOSYS: i32 = 38;

/// Faithful port of signal_pid_user_checked(): tries pidfd-based signaling
/// first, with identity checked again after opening. Fail closed when pidfd
/// signaling is unavailable: this PID-only entry cannot safely use kill(pid).
/// Returns (rc, method, uid, errno). errno is captured explicitly at each
/// failure point rather than read from process-global errno afterward,
/// since intervening safe Rust calls (fs::read, etc.) can silently
/// overwrite the C-style errno the caller would otherwise try to inspect.
fn signal_pid_user_checked(
    pid: i32,
    user_id: i32,
    sig: i32,
    expected: Option<(u64, i32)>,
) -> (i32, &'static str, i32, i32) {
    if pid <= 0 {
        return (-1, "none", -1, EINVAL);
    }
    let start = match read_proc_start_time(pid) {
        Some(v) if v > 0 => v,
        _ => return (-1, "none", -1, ESRCH),
    };
    let uid = parse_status_uid_c(pid);
    if uid < 0 {
        return (-1, "none", -1, ESRCH);
    }
    if expected.is_some_and(|identity| (start, uid) != identity) {
        return (-1, "none", uid, ESTALE);
    }
    if user_id >= 0 && user_id_from_uid_rs(uid as u32) != user_id {
        return (-1, "none", uid, 1 /*EPERM*/);
    };
    let pidfd = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_ulong, 0u64) };
    if pidfd >= 0 {
        let pidfd = pidfd as c_int;
        if read_proc_start_time(pid) != Some(start) || parse_status_uid_c(pid) != uid {
            unsafe { close(pidfd) };
            return (-1, "pidfd", uid, ESTALE);
        }
        let prc = unsafe {
            syscall(
                SYS_PIDFD_SEND_SIGNAL as i64,
                pidfd as i64,
                sig as i64,
                0i64,
                0i64,
            )
        };
        let e = errno_now();
        unsafe { close(pidfd) };
        if prc == 0 {
            return (0, "pidfd", uid, 0);
        }
        if e != ENOSYS && e != EINVAL && e != ENOTTY {
            return (-1, "pidfd", uid, e);
        }
    }
    // This entry accepts only PID/user, not a package identity. Numeric kill
    // cannot safely close the reuse window; callers must handle unsupported.
    (-1, "pidfd-required", uid, ENOSYS)
}

pub(crate) fn cmd_kill_pid_list(user: i32, target: &str, sig: i32) -> i32 {
    let st = Instant::now();
    if user < 0 || target.is_empty() {
        println!("CGFREEZER_KILL_PID_LIST_DONE ok=false user={} checked=0 killed=0 failed=0 skipped=0 reason=empty elapsedMs={}", user, monotonic_ms(&st));
        return 64;
    }
    let pids = if target.contains(':') {
        let parsed: Option<Vec<_>> = target
            .split(',')
            .map(|entry| {
                let (pid, rest) = entry.split_once(':')?;
                let (birth, uid) = rest.split_once(':')?;
                let pid: i32 = pid.parse().ok()?;
                let birth: u64 = birth.parse().ok()?;
                let uid: i32 = uid.parse().ok()?;
                (pid > 0 && birth > 0 && uid >= 0 && user_id_from_uid_rs(uid as u32) == user)
                    .then_some((pid, Some((birth, uid))))
            })
            .collect();
        let Some(mut parsed) = parsed else { return 64 };
        parsed.sort_unstable();
        parsed.dedup();
        parsed
    } else {
        read_pid_targets(target)
            .into_iter()
            .map(|pid| (pid, None))
            .collect()
    };
    let sig = if sig <= 0 || sig > 64 {
        9 /* SIGKILL */
    } else {
        sig
    };
    println!(
        "CGFREEZER_KILL_PID_LIST_BEGIN ok=true user={} signal={} pids={}",
        user,
        sig,
        shell_sanitize(target)
    );
    let mut checked = 0u64;
    let mut killed = 0u64;
    let mut failed = 0u64;
    let mut skipped = 0u64;
    for (pid, birth) in pids {
        let cmd = if pid > 0 {
            read_cmdline_c(pid, 512).unwrap_or_default()
        } else {
            String::new()
        };
        if pid <= 0 {
            skipped += 1;
            println!(
                "CGFREEZER_KILL_PID_LIST_ENTRY ok=false pid={} uid=-1 method=none reason=bad_pid",
                pid
            );
            continue;
        }
        checked += 1;
        let (rc, method, uid, e) = signal_pid_user_checked(pid, user, sig, birth);
        let ok = rc == 0 || e == ESRCH || (birth.is_some() && e == ESTALE);
        if ok {
            killed += 1;
        } else {
            failed += 1;
        }
        println!("CGFREEZER_KILL_PID_LIST_ENTRY ok={} pid={} uid={} signal={} method={} errno={} process={}", ok, pid, uid, sig, method, e, shell_sanitize(&cmd));
    }
    let ok = killed > 0 && failed == 0;
    println!("CGFREEZER_KILL_PID_LIST_DONE ok={} user={} checked={} killed={} failed={} skipped={} reason={} pidfdRequired=true batch=true elapsedMs={}", ok, user, checked, killed, failed, skipped, if ok { "ok" } else if killed > 0 { "partial" } else { "none" }, monotonic_ms(&st));
    if ok {
        0
    } else {
        12
    }
}

fn uid_pids(uid: u32) -> io::Result<Vec<i32>> {
    Ok(list_pids()?
        .into_iter()
        .filter(|p| parse_status_uid_c(*p) == uid as i32)
        .collect())
}

fn cmd_thaw_path(path: &str, target: &str, timeout: i64) -> i32 {
    let t = target.chars().next().unwrap_or('\0');
    cmd_thaw_path_internal(-1, path, t, timeout, false)
}

fn cmd_thaw_pid(pid: i32, orig: &str, target: &str, timeout: i64) -> i32 {
    let t = target.chars().next().unwrap_or('\0');
    cmd_thaw_path_internal(pid, orig, t, timeout, true)
}

fn parse_int_arg_rs(s: &str, fallback: i32) -> i32 {
    if s.is_empty() {
        return fallback;
    }
    // Match C parse_int_arg(): strtol accepts leading ASCII whitespace but
    // requires the remaining suffix to be empty. Rust parse() is stricter on
    // leading whitespace, so trim only the leading side and then require the
    // original trailing bytes to have no junk by parsing the left-trimmed token.
    let left = s.trim_start_matches([' ', '\t', '\r', '\n', '\u{000b}', '\u{000c}']);
    if left.is_empty() {
        return fallback;
    }
    match left.parse::<i64>() {
        Ok(v) if (-2147483647..=2147483647).contains(&v) => v as i32,
        _ => fallback,
    }
}

fn read_pid_targets(target: &str) -> Vec<i32> {
    // C parity: callers copy pid_csv into char tmp[MAX_TEXT] with snprintf()
    // and iterate strtok_r(tmp, ","). Empty comma fields are skipped by
    // strtok_r; malformed non-empty fields are kept as -1 so caller emits
    // skip_bad_pid_or_user / bad_pid. No path/file fallback and no special
    // treatment for "-" or "none" in this generic parser.
    if target.is_empty() {
        return Vec::new();
    }
    if target.len() >= MAX_TEXT {
        return vec![-1];
    }
    let tmp = target;
    tmp.split(',')
        .filter(|v| !v.is_empty())
        .map(|v| parse_int_arg_rs(v, -1))
        .collect()
}

#[derive(Default)]
struct WchanStats {
    checked: i32,
    frozen: i32,
    sigstop: i32,
    unknown: i32,
    mismatch: i32,
    skipped: i32,
}

fn user_id_from_uid_rs(uid: u32) -> i32 {
    if uid >= 100000 {
        (uid / 100000) as i32
    } else {
        0
    }
}

fn read_oom_score_adj_rs(pid: i32) -> i32 {
    read_file_c(&format!("/proc/{}/oom_score_adj", pid), 64)
        .map(|s| parse_int_arg_rs(&s, 9999))
        .unwrap_or(9999)
}

fn proc_state_char_rs(pid: i32) -> char {
    let buf = match read_file_c(&format!("/proc/{}/stat", pid), 4096) {
        Some(v) => v,
        None => return '-',
    };
    speedbackup_native_rs::proc_stat::field(&buf, 0)
        .and_then(|s| s.chars().next())
        .unwrap_or('-')
}

fn read_proc_wchan_c(pid: i32) -> String {
    match read_file_c(&format!("/proc/{}/wchan", pid), 256) {
        Some(v) if !v.is_empty() => v,
        Some(_) => "-".to_string(),
        None => "-".to_string(),
    }
}

fn classify_wchan_freeze_kind(wchan: &str) -> &'static str {
    let w = wchan;
    if w.is_empty() || w == "-" || w == "0" {
        return "unknown";
    }
    if w.contains("__refrigerator") || w.contains("refrigerator") {
        return "v1";
    }
    if w.contains("do_freezer_trap") || w.contains("get_signal") {
        return "v2";
    }
    if w.contains("do_signal_stop") {
        return "sigstop";
    }
    "not-frozen"
}

fn wchan_kind_is_frozen(kind: &str) -> bool {
    kind == "v1" || kind == "v2"
}
fn wchan_kind_is_stopped(kind: &str) -> bool {
    kind == "sigstop"
}

fn normalize_wchan_expect(expect: &str) -> &'static str {
    match expect {
        "frozen" => "frozen",
        "thawed" => "thawed",
        "not-frozen" => "not-frozen",
        "any" | "-" | "" => "any",
        _ => "any",
    }
}

fn wchan_expect_ok(expect: &str, kind: &str) -> bool {
    match normalize_wchan_expect(expect) {
        "any" => true,
        "frozen" => wchan_kind_is_frozen(kind),
        "thawed" | "not-frozen" => !wchan_kind_is_frozen(kind) && !wchan_kind_is_stopped(kind),
        _ => true,
    }
}

struct WriteWchanEntryArgs<'a, W: Write> {
    out: &'a mut W,
    origin: &'a str,
    user_id: i32,
    pid: i32,
    uid: i32,
    expect: &'a str,
    process: &'a str,
    stats: &'a mut WchanStats,
}

fn write_wchan_entry<W: Write>(args: WriteWchanEntryArgs<'_, W>) {
    let WriteWchanEntryArgs {
        out,
        origin,
        user_id,
        pid,
        uid,
        expect,
        process,
        stats,
    } = args;
    let wchan_raw = read_proc_wchan_c(pid);
    let wchan = if wchan_raw.is_empty() {
        "-".to_string()
    } else {
        wchan_raw
    };
    let kind = classify_wchan_freeze_kind(&wchan);
    stats.checked += 1;
    if wchan_kind_is_frozen(kind) {
        stats.frozen += 1;
    }
    if wchan_kind_is_stopped(kind) {
        stats.sigstop += 1;
    }
    if kind == "unknown" {
        stats.unknown += 1;
    }
    let matched = wchan_expect_ok(expect, kind);
    if !matched {
        stats.mismatch += 1;
    }
    let process_s = if process.is_empty() { "-" } else { process };
    let _ = writeln!(out,
        "CGFREEZER_WCHAN_ENTRY ok={} origin={} user={} pid={} uid={} state={} oomAdj={} expect={} match={} freezeKind={} wchan={} process={}",
        if matched { "true" } else { "false" },
        origin,
        user_id,
        pid,
        uid,
        proc_state_char_rs(pid),
        read_oom_score_adj_rs(pid),
        shell_sanitize(expect),
        if matched { "true" } else { "false" },
        kind,
        shell_sanitize(&wchan),
        shell_sanitize(process_s));
}

// Diagnostic-only receipt for the parent after a worker exits. CLI return codes
// and socket payload/barrier flags retain their existing meaning.
thread_local! { static WCHAN_NO_TARGET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
fn deliver_leaf_receipt(out: &mut impl Write, receipt: &[u8], result: i32) -> i32 {
    // A lost receipt must never be reaped as a clean mutation. The
    // parent recovers leases by worker PID and start time on failure.
    if (receipt.is_empty() || out.write_all(receipt).and_then(|_| out.flush()).is_err())
        && result == 0
    {
        return 74;
    }
    result
}

#[test]
fn checked_leaf_receipt_keeps_wire_bytes_and_detects_disconnect() {
    let mut sent = Vec::new();
    let receipt = b"BEGIN\nENTRY\nDONE\n";
    assert_eq!(deliver_leaf_receipt(&mut sent, receipt, 0), 0);
    assert_eq!(sent, receipt);
    assert_eq!(deliver_leaf_receipt(&mut sent, b"", 0), 74);
    let mut partial = [0; 4];
    assert_eq!(deliver_leaf_receipt(&mut &mut partial[..], receipt, 0), 74);
    assert_eq!(deliver_leaf_receipt(&mut &mut partial[..], receipt, 4), 4);
}

fn worker_exit_status(command: &str, rc: i32) -> i32 {
    if matches!(command, "WCHAN_PID_LIST" | "WCHAN_UID") && WCHAN_NO_TARGET.with(|v| v.get()) {
        10
    } else {
        rc
    }
}

fn run_wchan_pid_list<W: Write>(
    out: &mut W,
    user: i32,
    target: &str,
    expect_arg: &str,
    st: &Instant,
) -> i32 {
    WCHAN_NO_TARGET.with(|v| v.set(false));
    let expect = normalize_wchan_expect(expect_arg);
    if target.is_empty() || target == "-" || target == "none" {
        WCHAN_NO_TARGET.with(|v| v.set(true));
        let ok = expect == "thawed" || expect == "not-frozen" || expect == "any";
        let _ = writeln!(out,
            "CGFREEZER_WCHAN_DONE ok={} origin=pid-list user={} checked=0 frozen=0 sigstop=0 unknown=0 mismatch=0 skipped=0 expect={} reason=no_pids outcome=skipped elapsedMs={}",
            if ok { "true" } else { "false" }, user, expect, monotonic_ms(st));
        return 0; // A successful empty query is a no-op, not a failed freeze.
    }
    let _ = writeln!(
        out,
        "CGFREEZER_WCHAN_BEGIN ok=true origin=pid-list user={} expect={} pids={}",
        user,
        expect,
        shell_sanitize(target)
    );
    let mut stats = WchanStats::default();
    for pid in read_pid_targets(target) {
        let uid = if pid > 0 { parse_status_uid_c(pid) } else { -1 };
        let process = if pid > 0 {
            read_cmdline_c(pid, 512).unwrap_or_default()
        } else {
            String::new()
        };
        if pid <= 0 || uid < 0 || (user >= 0 && user_id_from_uid_rs(uid as u32) != user) {
            stats.skipped += 1;
            let _ = writeln!(out,
                "CGFREEZER_WCHAN_ENTRY ok=false origin=pid-list user={} pid={} uid={} expect={} match=false freezeKind=unknown wchan=- process=- reason=skip_bad_pid_or_user",
                user, pid, uid, expect);
            continue;
        }
        write_wchan_entry(WriteWchanEntryArgs {
            out,
            origin: "pid-list",
            user_id: user,
            pid,
            uid,
            expect,
            process: &process,
            stats: &mut stats,
        });
    }
    let ok = if expect == "frozen" {
        stats.checked > 0 && stats.frozen > 0 && stats.mismatch == 0
    } else if expect == "thawed" || expect == "not-frozen" {
        stats.mismatch == 0
    } else {
        true
    };
    let _ = writeln!(out,
        "CGFREEZER_WCHAN_DONE ok={} origin=pid-list user={} checked={} frozen={} sigstop={} unknown={} mismatch={} skipped={} expect={} reason={} elapsedMs={}",
        if ok { "true" } else { "false" }, user, stats.checked, stats.frozen, stats.sigstop, stats.unknown, stats.mismatch, stats.skipped, expect, if ok { "ok" } else { "expect_mismatch" }, monotonic_ms(st));
    if ok {
        0
    } else {
        12
    }
}

fn run_wchan_uid<W: Write>(out: &mut W, uid_filter: i32, expect_arg: &str, st: &Instant) -> i32 {
    WCHAN_NO_TARGET.with(|v| v.set(false));
    let expect = normalize_wchan_expect(expect_arg);
    if uid_filter < 0 {
        let _ = writeln!(out, "CGFREEZER_WCHAN_UID_DONE ok=false uid={} checked=0 frozen=0 sigstop=0 unknown=0 mismatch=0 skipped=0 expect={} reason=bad_uid elapsedMs={}", uid_filter, expect, monotonic_ms(st));
        return 64;
    }
    let uid_u = uid_filter as u32;
    let user_id = user_id_from_uid_rs(uid_u);
    let _ = writeln!(
        out,
        "CGFREEZER_WCHAN_BEGIN ok=true origin=uid uid={} user={} expect={}",
        uid_filter, user_id, expect
    );
    let mut stats = WchanStats::default();
    let pids = match uid_pids(uid_u) {
        Ok(pids) => pids,
        Err(e) => {
            let _ = writeln!(
                out,
                "CGFREEZER_WCHAN_UID_DONE ok=false uid={} reason=proc_scan_failed errno={}",
                uid_filter,
                e.raw_os_error().unwrap_or(-1)
            );
            return 12;
        }
    };
    let no_targets = pids.is_empty();
    WCHAN_NO_TARGET.with(|v| v.set(no_targets));
    for pid in pids {
        let process = read_cmdline_c(pid, 512).unwrap_or_default();
        write_wchan_entry(WriteWchanEntryArgs {
            out,
            origin: "uid",
            user_id,
            pid,
            uid: uid_filter,
            expect,
            process: &process,
            stats: &mut stats,
        });
    }
    let ok = if expect == "frozen" {
        stats.checked > 0 && stats.frozen > 0 && stats.mismatch == 0
    } else if expect == "thawed" || expect == "not-frozen" {
        stats.mismatch == 0
    } else {
        true
    };
    let _ = writeln!(out,
        "CGFREEZER_WCHAN_UID_DONE ok={} uid={} user={} checked={} frozen={} sigstop={} unknown={} mismatch={} skipped={} expect={} reason={} outcome={} elapsedMs={}",
        if ok { "true" } else { "false" }, uid_filter, user_id, stats.checked, stats.frozen, stats.sigstop, stats.unknown, stats.mismatch, stats.skipped, expect, if no_targets { "no_pids" } else if ok { "ok" } else { "expect_mismatch" }, if no_targets { "skipped" } else if ok { "ok" } else { "failed" }, monotonic_ms(st));
    if no_targets {
        return 0;
    }
    if ok {
        0
    } else {
        12
    }
}

fn cmd_proc_wchan(user: i32, target: &str, expect: &str) -> i32 {
    let st = Instant::now();
    let mut out = io::stdout();
    run_wchan_pid_list(&mut out, user, target, expect, &st)
}

fn cmd_uid_wchan(uid: i32, expect: &str) -> i32 {
    let st = Instant::now();
    let mut out = io::stdout();
    run_wchan_uid(&mut out, uid, expect, &st)
}

fn cmd_binder_info(pid: i32) -> i32 {
    let st = Instant::now();
    let bs = binder_get_status(pid);
    println!(
        "CGFREEZER_BINDER_INFO ok={} pid={}{} elapsedMs={}",
        bs.ok,
        pid,
        binder_fields("", &bs),
        monotonic_ms(&st)
    );
    if bs.ok {
        0
    } else if bs.supported {
        3
    } else {
        2
    }
}

const RTLD_NOW: c_int = 2;
const SIGTERM_LOGD: c_int = 15;
const SIGINT_LOGD: c_int = 2;

static G_RUNNING: AtomicBool = AtomicBool::new(true);
extern "C" fn on_signal_logd(_sig: c_int) {
    G_RUNNING.store(false, Ordering::Relaxed);
}

#[repr(C)]
struct DaemonPollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}
extern "C" {
    fn poll(fds: *mut DaemonPollFd, n: usize, timeout: c_int) -> c_int;
    fn dlopen(filename: *const std::os::raw::c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const std::os::raw::c_char) -> *mut c_void;
    fn dlclose(handle: *mut c_void) -> c_int;
    fn dlerror() -> *mut std::os::raw::c_char;
    fn signal(signum: c_int, handler: usize) -> usize;
}

const LOGGER_ENTRY_MAX_LEN: usize = 5120;
const LOG_ID_EVENTS: c_int = 2;
const MAX_CACHE_PIDS: usize = 256;

#[derive(Default)]
struct PidCache {
    pids: Vec<i32>,
    uid: i32,
}
impl PidCache {
    fn new() -> Self {
        PidCache {
            pids: Vec::new(),
            uid: -1,
        }
    }
    fn contains(&self, pid: i32) -> bool {
        pid > 0 && self.pids.contains(&pid)
    }
    fn add(&mut self, pid: i32, uid: i32) {
        if pid <= 0 {
            return;
        }
        if !self.contains(pid) && self.pids.len() < MAX_CACHE_PIDS {
            self.pids.push(pid);
        }
        if uid > 0 {
            self.uid = uid;
        }
    }
    fn remove(&mut self, pid: i32) {
        if pid <= 0 {
            return;
        }
        if let Some(i) = self.pids.iter().position(|&p| p == pid) {
            self.pids.swap_remove(i);
        }
    }
}

#[derive(Default)]
struct ParsedEvent {
    tag: u32,
    ints: Vec<u32>,
    strings: Vec<String>,
}

/// Faithful port of decode_event_element(): Android's binary EventLog TLV
/// encoding. type 0=u32 int, 1=8-byte long (skipped, not needed here),
/// 2=4-byte-length-prefixed string, 3=1-byte count + nested elements,
/// 4=4-byte float (skipped). Depth-limited to 8 to match the C recursion
/// guard.
fn decode_event_element(p: &[u8], off: &mut usize, depth: i32, ev: &mut ParsedEvent) -> bool {
    if depth > 8 || *off >= p.len() {
        return false;
    }
    let ty = p[*off];
    *off += 1;
    match ty {
        0 => {
            if *off + 4 > p.len() {
                return false;
            }
            let v = u32::from_le_bytes({
                let bytes = &p[*off..*off + 4];
                std::array::from_fn(|index| bytes[index])
            });
            *off += 4;
            if ev.ints.len() < 16 {
                ev.ints.push(v);
            }
            true
        }
        1 => {
            if *off + 8 > p.len() {
                return false;
            }
            *off += 8;
            true
        }
        2 => {
            if *off + 4 > p.len() {
                return false;
            }
            let len = u32::from_le_bytes({
                let bytes = &p[*off..*off + 4];
                std::array::from_fn(|index| bytes[index])
            }) as usize;
            *off += 4;
            if *off + len > p.len() {
                return false;
            }
            if ev.strings.len() < 8 {
                let copy = len.min(511);
                ev.strings
                    .push(String::from_utf8_lossy(&p[*off..*off + copy]).into_owned());
            }
            *off += len;
            true
        }
        3 => {
            if *off >= p.len() {
                return false;
            }
            let count = p[*off];
            *off += 1;
            for _ in 0..count {
                if !decode_event_element(p, off, depth + 1, ev) {
                    return false;
                }
            }
            true
        }
        4 => {
            if *off + 4 > p.len() {
                return false;
            }
            *off += 4;
            true
        }
        _ => false,
    }
}

/// Faithful port of parse_event_payload(): tag(u32 LE) + one top-level
/// TLV element (almost always type 3 = list for am_proc_start/am_proc_died).
fn parse_event_payload(data: &[u8]) -> Option<ParsedEvent> {
    if data.len() < 5 {
        return None;
    }
    let tag = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let mut ev = ParsedEvent {
        tag,
        ..Default::default()
    };
    let mut off = 4usize;
    if !decode_event_element(data, &mut off, 0, &mut ev) {
        return None;
    }
    Some(ev)
}

struct EmitLogdEventArgs<'a> {
    event_type: &'a str,
    tag: u32,
    user: i32,
    pid: i32,
    uid: i32,
    proc: &'a str,
    cache: &'a PidCache,
    reason: &'a str,
}

fn emit_logd_event(args: EmitLogdEventArgs<'_>) {
    let EmitLogdEventArgs {
        event_type,
        tag,
        user,
        pid,
        uid,
        proc,
        cache,
        reason,
    } = args;
    println!("CGFREEZER_LOGD_EVENT type={} tag={} user={} pid={} uid={} process={} cachePids={} cacheUid={} reason={}",
        shell_sanitize(event_type), tag, user, pid, uid, shell_sanitize(proc), cache.pids.len(), cache.uid, shell_sanitize(reason));
}

/// Faithful port of cmd_watch_logd(): watches the Android EventLog
/// (LOG_ID_EVENTS) via liblog.so's private android_logger_list_open/_read/
/// _free ABI (accessed through dlopen/dlsym since there is no public C
/// header for it), looking for am_proc_start (tag 30014) and am_proc_died
/// (tag 30011) entries matching this package+user, to track the live pid
/// set without polling /proc. This entire feature is Android-liblog
/// specific and CANNOT be exercised on a non-Android host - there is no
/// liblog.so, no logd, and no real EventLog here. Only the dlopen-failure
/// graceful-exit path (reason=dlopen_liblog_failed) has actually been run;
/// the binary TLV parsing and the tag 30014/30011 field-matching logic
/// were translated field-for-field from c/cgfreezer.c and must be verified
/// on a real device before being trusted.
fn cmd_watch_logd(pkg: &str, user_id: i32, duration_ms: i64) -> i32 {
    watch_logd_cursor(pkg, user_id, duration_ms, false)
}
#[test]
#[ignore = "requires test app event injection"]
fn legacy_logd_android() {
    assert_eq!(
        watch_logd_cursor("local.speedbackup.picker1580", 0, 5000, true),
        0
    );
}
fn watch_logd_cursor(pkg: &str, user_id: i32, duration_ms: i64, legacy: bool) -> i32 {
    let start = Instant::now();
    let mut live_since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    if !is_valid_pkg_name(pkg) {
        println!(
            "CGFREEZER_LOGD_WATCH_DONE ok=false reason=bad_package package={} elapsedMs=0",
            shell_sanitize(pkg)
        );
        return 2;
    }

    let mut cache = PidCache::new();
    let initial = scan_package_collect(pkg, user_id, false);
    let initial_csv = initial.csv.clone();
    let initial_count = initial.count.max(0) as usize;
    for item in initial_csv.split(',').filter(|v| !v.is_empty()) {
        let mut parts = item.splitn(3, ':');
        let pid = parts.next().map(atoi_prefix_i32).unwrap_or(-1);
        let uid = parts.next().map(atoi_prefix_i32).unwrap_or(-1);
        if pid > 0 {
            cache.add(pid, uid);
        }
    }

    let liblog_name = c"liblog.so".to_owned();
    let liblog = unsafe { dlopen(liblog_name.as_ptr(), RTLD_NOW) };
    if liblog.is_null() {
        let err = unsafe {
            let p = dlerror();
            if p.is_null() {
                "unknown".to_string()
            } else {
                std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        };
        println!(
            "CGFREEZER_LOGD_WATCH_DONE ok=false reason=dlopen_liblog_failed error={} elapsedMs={}",
            shell_sanitize(&err),
            monotonic_ms(&start)
        );
        return 3;
    }

    type FnLoggerListOpen = unsafe extern "C" fn(c_int, c_int, u32, i32) -> *mut c_void;
    // AOSP liblog's log_time is a packed pair of u32 passed by value.
    #[repr(C, packed)]
    struct LogTime {
        sec: u32,
        nsec: u32,
    }
    type FnLoggerAllocTime = unsafe extern "C" fn(c_int, LogTime, i32) -> *mut c_void;
    type FnLoggerOpen = unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void;
    type FnLoggerListRead = unsafe extern "C" fn(*mut c_void, *mut u8) -> c_int;
    type FnLoggerListFree = unsafe extern "C" fn(*mut c_void);

    let open_sym = c"android_logger_list_open".to_owned();
    let read_sym = c"android_logger_list_read".to_owned();
    let free_sym = c"android_logger_list_free".to_owned();
    let logger_open_ptr = unsafe { dlsym(liblog, open_sym.as_ptr()) };
    let logger_read_ptr = unsafe { dlsym(liblog, read_sym.as_ptr()) };
    let logger_free_ptr = unsafe { dlsym(liblog, free_sym.as_ptr()) };
    if logger_open_ptr.is_null() || logger_read_ptr.is_null() || logger_free_ptr.is_null() {
        println!(
            "CGFREEZER_LOGD_WATCH_DONE ok=false reason=dlsym_failed elapsedMs={}",
            monotonic_ms(&start)
        );
        unsafe { dlclose(liblog) };
        return 4;
    }
    let logger_open: FnLoggerListOpen = unsafe { std::mem::transmute(logger_open_ptr) };
    let logger_read: FnLoggerListRead = unsafe { std::mem::transmute(logger_read_ptr) };
    let logger_free: FnLoggerListFree = unsafe { std::mem::transmute(logger_free_ptr) };

    let alloc_time_sym = c"android_logger_list_alloc_time".to_owned();
    let logger_id_sym = c"android_logger_open".to_owned();
    let alloc_time_ptr = unsafe { dlsym(liblog, alloc_time_sym.as_ptr()) };
    let logger_id_ptr = unsafe { dlsym(liblog, logger_id_sym.as_ptr()) };
    let open_since = |since: Duration| {
        if !legacy && !alloc_time_ptr.is_null() && !logger_id_ptr.is_null() {
            if let Ok(sec) = u32::try_from(since.as_secs()) {
                let alloc_time: FnLoggerAllocTime = unsafe { std::mem::transmute(alloc_time_ptr) };
                let open_id: FnLoggerOpen = unsafe { std::mem::transmute(logger_id_ptr) };
                let when = LogTime {
                    sec,
                    nsec: since.subsec_nanos(),
                };
                let list = unsafe { alloc_time(0x800, when, 0) };
                if !list.is_null() {
                    if !unsafe { open_id(list, LOG_ID_EVENTS) }.is_null() {
                        return (list, "timestamp");
                    }
                    unsafe {
                        logger_free(list);
                    }
                }
            }
        }
        (
            unsafe { logger_open(LOG_ID_EVENTS, 0x800, 2048, 0) },
            "legacy-filter",
        )
    };

    unsafe {
        signal(SIGTERM_LOGD, on_signal_logd as *const () as usize);
        signal(SIGINT_LOGD, on_signal_logd as *const () as usize);
    }

    let (mut list, mut cursor) = open_since(live_since);
    if list.is_null() {
        println!(
            "CGFREEZER_LOGD_WATCH_DONE ok=false reason=open_events_failed elapsedMs={}",
            monotonic_ms(&start)
        );
        unsafe { dlclose(liblog) };
        return 5;
    }

    println!("CGFREEZER_LOGD_WATCH_START ok=true package={} user={} durationMs={} initialPids={} cursor={} pids={}",
        shell_sanitize(pkg), user_id, duration_ms, initial_count, cursor, shell_sanitize(&initial_csv));

    let deadline = if duration_ms > 0 {
        Some(start + Duration::from_millis(duration_ms as u64))
    } else {
        None
    };
    let (mut events, mut matches, mut starts, mut deaths, mut reconnects) =
        (0i64, 0i64, 0i64, 0i64, 0i64);
    let mut recovery_failed = false;
    let mut reconnect_pending = false;
    let launch = live_since;
    let mut seen = std::collections::HashMap::<(Duration, Vec<u8>), (usize, usize)>::new();
    let mut buf = vec![0u8; LOGGER_ENTRY_MAX_LEN + 1];

    while G_RUNNING.load(Ordering::Relaxed) {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                break;
            }
        }
        buf.fill(0);
        let ret = unsafe { logger_read(list, buf.as_mut_ptr()) };
        if ret == -EINTR {
            continue;
        }
        // NONBLOCK uses dumpAndClose. Each completed dump needs a fresh reader.
        if ret == -EAGAIN || ret == 0 {
            unsafe {
                logger_free(list);
            }
            std::thread::sleep(Duration::from_millis(if cursor == "timestamp" {
                50
            } else {
                250
            }));
            (list, cursor) = open_since(live_since);
            if list.is_null() {
                recovery_failed = true;
                break;
            }
            seen.retain(|(time, _), (_, count)| {
                *count = 0;
                *time >= live_since
            });
            continue;
        }
        if ret <= 0 {
            unsafe {
                logger_free(list);
            }
            list = std::ptr::null_mut();
            reconnects += 1;
            println!(
                "CGFREEZER_LOGD_DISCONNECTED error={} reconnects={}",
                ret, reconnects
            );
            if reconnects > 4 {
                recovery_failed = true;
                break;
            }
            for wait_ms in [100u64, 250, 500, 1000] {
                if !G_RUNNING.load(Ordering::Relaxed)
                    || deadline.is_some_and(|d| Instant::now() >= d)
                {
                    break;
                }
                let wait = deadline
                    .map(|d| {
                        d.saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(wait_ms))
                    })
                    .unwrap_or(Duration::from_millis(wait_ms));
                std::thread::sleep(wait);
                if !G_RUNNING.load(Ordering::Relaxed)
                    || deadline.is_some_and(|d| Instant::now() >= d)
                {
                    break;
                }
                seen.retain(|(time, _), (_, count)| {
                    *count = 0;
                    *time >= live_since
                });
                (list, cursor) = open_since(live_since);
                if !list.is_null() {
                    break;
                }
            }
            if list.is_null() {
                recovery_failed = G_RUNNING.load(Ordering::Relaxed)
                    && deadline.is_none_or(|d| Instant::now() < d);
                break;
            }
            reconnect_pending = true;
            continue;
        }
        if reconnect_pending {
            reconnect_pending = false;
            // A successful read confirms reconnection; logger_open may be lazy.
            cache = PidCache::new();
            let current = scan_package_collect(pkg, user_id, false);
            for item in current.csv.split(',').filter(|v| !v.is_empty()) {
                let mut parts = item.splitn(3, ':');
                let pid = parts.next().map(atoi_prefix_i32).unwrap_or(-1);
                let uid = parts.next().map(atoi_prefix_i32).unwrap_or(-1);
                if pid > 0 {
                    cache.add(pid, uid);
                }
            }
            println!("CGFREEZER_LOGD_RECONNECTED ok=true reconnects={} currentPids={} cursor={} historicalReplay=false", reconnects, cache.pids.len(), cursor);
        }
        // struct logger_entry header: len(u16) hdr_size(u16) pid(i32) tid(u32)
        // sec(u32) nsec(u32) lid(u32) uid(u32) = 28 bytes on the ABI this
        // targets; payload begins at hdr_size (or the struct size if the
        // kernel reports something smaller, matching log_msg_payload()).
        if buf.len() < 4 {
            continue;
        }
        let mut hdr_size = u16::from_ne_bytes({
            let bytes = &buf[2..4];
            std::array::from_fn(|index| bytes[index])
        }) as usize;
        if hdr_size < 28 {
            hdr_size = 28;
        }
        if hdr_size >= buf.len() {
            continue;
        }
        let entry_len = u16::from_ne_bytes({
            let bytes = &buf[0..2];
            std::array::from_fn(|index| bytes[index])
        }) as usize;
        let payload_end = (hdr_size + entry_len).min(buf.len());
        if payload_end <= hdr_size {
            continue;
        }
        // The legacy cursor can return retained records. Reject them on every transport.
        let sec = u32::from_ne_bytes({
            let bytes = &buf[12..16];
            std::array::from_fn(|index| bytes[index])
        }) as u64;
        let nsec = u32::from_ne_bytes({
            let bytes = &buf[16..20];
            std::array::from_fn(|index| bytes[index])
        });
        if (sec, nsec) < (live_since.as_secs(), live_since.subsec_nanos()) {
            continue;
        }
        if nsec >= 1_000_000_000 {
            continue;
        }
        let stamp = Duration::new(sec, nsec);
        // Allow delayed writes from other logd producers. Retain multiplicity
        // within a dump, suppressing only records already seen on prior reads.
        live_since = live_since.max(stamp.saturating_sub(Duration::from_secs(1)).max(launch));
        let payload = &buf[hdr_size..payload_end];
        if payload.len() < 4
            || !matches!(
                i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]),
                30010 | 30011 | 30014
            )
        {
            continue;
        }
        let (previous, count) = seen
            .entry((stamp, buf[4..payload_end].to_vec()))
            .or_default();
        *count += 1;
        if *count <= *previous {
            continue;
        }
        *previous = *count;
        let ev = match parse_event_payload(payload) {
            Some(e) => e,
            None => continue,
        };
        events += 1;
        if matches!(ev.tag, 30010 | 30014) && !ev.strings.is_empty() && ev.ints.len() >= 2 {
            let event_user = ev.ints[0] as i32;
            let pid = ev.ints[1] as i32;
            let proc = &ev.strings[0];
            if event_user == user_id && pid > 0 && is_package_process_name(proc, pkg) {
                let bound = ev.tag == 30010;
                let uid = if bound {
                    let Some(start) = read_proc_start_time(pid) else {
                        continue;
                    };
                    let uid = parse_status_uid_c(pid);
                    if uid <= 0
                        || uid / 100000 != event_user
                        || read_proc_start_time(pid) != Some(start)
                    {
                        continue;
                    }
                    uid
                } else {
                    let Some(&uid) = ev.ints.get(2) else { continue };
                    uid as i32
                };
                cache.add(pid, uid);
                matches += 1;
                if !bound {
                    starts += 1;
                }
                emit_logd_event(EmitLogdEventArgs {
                    event_type: if bound {
                        "am_proc_bound"
                    } else {
                        "am_proc_start"
                    },
                    tag: ev.tag,
                    user: event_user,
                    pid,
                    uid,
                    proc,
                    cache: &cache,
                    reason: "ok",
                });
            }
            continue;
        }
        if ev.tag == 30011 && ev.ints.len() >= 2 {
            let pid = ev.ints[1] as i32;
            if cache.contains(pid) {
                cache.remove(pid);
                matches += 1;
                deaths += 1;
                emit_logd_event(EmitLogdEventArgs {
                    event_type: "am_proc_died",
                    tag: ev.tag,
                    user: user_id,
                    pid,
                    uid: -1,
                    proc: pkg,
                    cache: &cache,
                    reason: "known-pid",
                });
            }
            continue;
        }
    }

    if !list.is_null() {
        unsafe { logger_free(list) };
    }
    unsafe { dlclose(liblog) };
    println!(
        "CGFREEZER_LOGD_WATCH_DONE ok={} package={} user={} events={} matches={} starts={} deaths={} cachePids={} cacheUid={} reconnects={} elapsedMs={}",
        !recovery_failed, shell_sanitize(pkg), user_id, events, matches, starts, deaths, cache.pids.len(), cache.uid, reconnects, monotonic_ms(&start)
    );
    if recovery_failed {
        6
    } else {
        0
    }
}

// Faithful port of the C daemon's per-class stat buckets: other/freeze/
// freezePkg/kill/thaw/scan/direct/control, matching g_stat_class_names[]
// and the daemon_note_command()/daemon_stat_note_start/done bookkeeping.
const CGSTAT_CLASSES: usize = 8;
const CGSTAT_NAMES: [&str; CGSTAT_CLASSES] = [
    "other",
    "freeze",
    "freezePkg",
    "kill",
    "thaw",
    "scan",
    "direct",
    "control",
];

#[derive(Clone, Default)]
struct StatClass {
    count: u64,
    completed: u64,
    failed: u64,
    skipped: u64,
    min_ms: i64,
    max_ms: i64,
    last_ms: i64,
    total_ms: i64,
}

struct DaemonChild {
    pid: i32,
    exit_watch: Option<OwnedFd>,
    identity_start: u64,
    class: usize,
    start: Instant,
    command: String,
    release_paths: Vec<String>,
    event_scope: Option<(i32, String)>,
}

struct DaemonStats {
    started: Instant,
    requests: u64,
    direct: u64,
    worker: u64,
    last_command: String,
    last_error: String,
    last_failed_command: String,
    last_worker_pid: i32,
    last_worker_exit: i32,
    last_worker_signal: i32,
    stat_freeze: u64,
    stat_freeze_pkg: u64,
    stat_kill_pkg: u64,
    stat_thaw: u64,
    stat_scan: u64,
    classes: [StatClass; CGSTAT_CLASSES],
    children: Vec<DaemonChild>,
}

impl DaemonStats {
    fn active_mutators(&self) -> usize {
        self.children
            .iter()
            .filter(|c| c.command != "SUBSCRIBE")
            .count()
    }
    fn scope_mutating(&self, scope: Option<(i32, &str)>) -> bool {
        self.children.iter().any(|worker| {
            (worker.command.starts_with("FREEZE") || worker.command.starts_with("THAW"))
                && scope.is_none_or(|(user, package)| {
                    worker
                        .event_scope
                        .as_ref()
                        .is_none_or(|(worker_user, worker_package)| {
                            *worker_user == user && worker_package == package
                        })
                })
        })
    }

    fn active_children(&self) -> usize {
        self.children.len()
    }
}

impl Default for DaemonStats {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            requests: 0,
            direct: 0,
            worker: 0,
            last_command: "none".into(),
            last_error: "none".into(),
            last_failed_command: "none".into(),
            last_worker_pid: 0,
            last_worker_exit: -1,
            last_worker_signal: 0,
            stat_freeze: 0,
            stat_freeze_pkg: 0,
            stat_thaw: 0,
            stat_scan: 0,
            stat_kill_pkg: 0,
            classes: Default::default(),
            children: Vec::new(),
        }
    }
}

/// Faithful port of daemon_cmd_class(): maps a worker OR parent-direct
/// command name to one of the 8 stat buckets. Parent commands
/// (HELLO/CAPS/PING/STATUS/STATS/STATS_DETAIL/LAST_ERROR/BACKEND_PROBE) map
/// to class 7 "control" - the previous implementation only classified
/// worker commands and left every parent-direct command uncounted in
/// STATS_DETAIL's "control" row entirely.
// Dex refresh uses the same non-thawing package freeze operation. Keep its wire
// name for error diagnostics while sharing dispatch and stats classification.
fn canonical_daemon_command(cmd: &str) -> &str {
    match cmd {
        "FREEZE_PKG_REFRESH" => "FREEZE_PKG",
        _ => cmd,
    }
}

fn daemon_cmd_class(cmd: &str) -> usize {
    match canonical_daemon_command(cmd) {
        "FREEZE" | "FREEZE_PID_LIST" => 1,
        "FREEZE_PKG" => 2,
        "KILL_PKG" | "KILL_PID_LIST" => 3,
        "RESUME_PIDS" => 4,
        c if c.starts_with("THAW") => 4,
        "SCAN" | "PROC_SNAPSHOT" | "WCHAN_PID_LIST" | "WCHAN_UID" | "SUBSCRIBE" => 5,
        "HELLO" | "CAPS" | "PING" | "STATUS" | "STATS" | "STATS_DETAIL" | "LAST_ERROR"
        | "DIAGNOSTICS" | "BACKEND_PROBE" => 7,
        _ => 0,
    }
}

fn daemon_note_command(stats: &mut DaemonStats, cmd: &str) {
    match canonical_daemon_command(cmd) {
        "FREEZE" | "FREEZE_PID_LIST" => stats.stat_freeze += 1,
        "FREEZE_PKG" => stats.stat_freeze_pkg += 1,
        "KILL_PKG" | "KILL_PID_LIST" => stats.stat_kill_pkg += 1,
        "RESUME_PIDS" => stats.stat_thaw += 1,
        c if c.starts_with("THAW") => stats.stat_thaw += 1,
        "SCAN" | "PROC_SNAPSHOT" | "WCHAN_PID_LIST" | "WCHAN_UID" => stats.stat_scan += 1,
        _ => {}
    }
}

/// Faithful port of daemon_stat_note_start(): increments the class's
/// request count at the moment a command begins processing, separate from
/// daemon_stat_note_done()'s completed/failed/timing bookkeeping recorded
/// afterward. This two-phase split matters: a command that queries its own
/// stats (e.g. STATS_DETAIL) will see itself counted in `count` but not yet
/// in `completed`, since its own completion is recorded only after its
/// response body has already been built.
fn daemon_stat_note_start(stats: &mut DaemonStats, class: usize) {
    stats.classes[class].count += 1;
}

fn daemon_stat_note_done(stats: &mut DaemonStats, class: usize, elapsed_ms: i64, failed: bool) {
    let c = &mut stats.classes[class];
    let elapsed_ms = elapsed_ms.max(0);
    c.completed += 1;
    if failed {
        c.failed += 1;
    }
    c.total_ms += elapsed_ms;
    c.last_ms = elapsed_ms;
    if c.completed == 1 || elapsed_ms < c.min_ms {
        c.min_ms = elapsed_ms;
    }
    if elapsed_ms > c.max_ms {
        c.max_ms = elapsed_ms;
    }
}

fn daemon_child_add(
    stats: &mut DaemonStats,
    pid: i32,
    class: usize,
    start: Instant,
    command: &str,
) {
    // Admission is checked before fork. Never silently lose a successfully forked PID.
    if pid <= 0 {
        return;
    }
    // The daemon cannot reap this child until it returns to the event loop.
    // Older kernels can leave the watch absent and still use waitpid.
    let exit_watch = if command != "SUBSCRIBE" {
        let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_ulong, 0u64) };
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as c_int) })
    } else {
        None
    };
    let command = command
        .chars()
        .take(63)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    stats.children.push(DaemonChild {
        pid,
        exit_watch,
        identity_start: read_proc_start_time(pid).unwrap_or(0),
        class,
        start,
        command,
        release_paths: Vec::new(),
        event_scope: None,
    });
}

fn wifexited(status: c_int) -> bool {
    (status & 0x7f) == 0
}
fn wexitstatus(status: c_int) -> c_int {
    (status >> 8) & 0xff
}

fn daemon_child_remove(stats: &mut DaemonStats, pid: i32, status: c_int) {
    if pid <= 0 {
        return;
    }
    if let Some(pos) = stats.children.iter().position(|c| c.pid == pid) {
        let child = stats.children.remove(pos);
        let failed = !(wifexited(status) && wexitstatus(status) == 0);
        // Exit 10 belongs to no_alive_pid only at the package-command boundary.
        // Keep raw exit handling (lease recovery and caller fallback) unchanged.
        let skipped = matches!(
            canonical_daemon_command(&child.command),
            "FREEZE_PKG" | "WCHAN_PID_LIST" | "WCHAN_UID"
        ) && wifexited(status)
            && wexitstatus(status) == 10;
        if !failed && !child.release_paths.is_empty() {
            // Successful scoped release has durably disarmed the whole group.
            // Other groups did not change; keep their existing event descriptors.
            for path in &child.release_paths {
                cgroup_lease::released_watch(path);
            }
        } else if child.command.starts_with("FREEZE") || child.command.starts_with("THAW") {
            cgroup_lease::dirty();
        }
        daemon_stat_note_done(
            stats,
            child.class,
            child.start.elapsed().as_millis() as i64,
            failed && !skipped,
        );
        if skipped {
            stats.classes[child.class].skipped += 1;
        }
        if failed {
            if child.command.starts_with("FREEZE") || child.command.starts_with("THAW") {
                if child.release_paths.is_empty() {
                    cgroup_lease::queue_recovery(pid, child.identity_start);
                } else {
                    cgroup_lease::queue_release_recovery(child.release_paths.clone());
                }
            }
            if skipped {
                return;
            }
            stats.last_failed_command = child.command;
            stats.last_worker_pid = pid;
            stats.last_worker_exit = if wifexited(status) {
                wexitstatus(status)
            } else {
                -1
            };
            stats.last_worker_signal = if wifexited(status) { 0 } else { status & 0x7f };
            stats.last_error = format!(
                "worker_failed_{}_exit_{}_signal_{}",
                stats.last_failed_command, stats.last_worker_exit, stats.last_worker_signal
            );
        }
    }
}

fn reap_children_nonblock(stats: &mut DaemonStats) {
    loop {
        let mut status: c_int = 0;
        let pid = unsafe { waitpid(-1, &mut status as *mut c_int, WNOHANG) };
        if pid <= 0 {
            break;
        }
        daemon_child_remove(stats, pid, status);
    }
}

fn daemon_stop_children_bounded(stats: &mut DaemonStats) {
    reap_children_nonblock(stats);
    for child in &stats.children {
        unsafe {
            kill(child.pid, SIGTERM_DAEMON);
        }
    }
    let deadline = Instant::now() + Duration::from_millis(500);
    while stats.active_children() > 0 && Instant::now() < deadline {
        reap_children_nonblock(stats);
        std::thread::sleep(Duration::from_millis(10));
    }
    for child in &stats.children {
        unsafe {
            kill(child.pid, SIGKILL);
        }
    }
    let deadline = Instant::now() + Duration::from_millis(200);
    while stats.active_children() > 0 && Instant::now() < deadline {
        reap_children_nonblock(stats);
        std::thread::sleep(Duration::from_millis(10));
    }
    reap_children_nonblock(stats);
}

fn daemon_stop_receipt(stats: &DaemonStats, before: usize, elapsed: u128) -> String {
    let remaining = stats.active_children();
    format!("CGFREEZER_DAEMON_EXIT ok={} pid={} protocol={} parentDirect=true activeChildren={} childrenBefore={} childrenReaped={} cleanupVerified={} cleanupMs={}\n",
        remaining == 0, std::process::id(), PROTOCOL, remaining,
        before, before.saturating_sub(remaining), remaining == 0, elapsed)
}

// daemon worker commands share the same CLI cmd_* logic through
// with_cgfreezer_output(), an in-process writer sink. This deliberately avoids
// the rejected stdout-capture/dup2 pipe design while removing the previous
// daemon-vs-CLI split for FREEZE/THAW/KILL/CHECK/SCAN.

fn handle_worker_to<W: Write>(args: &[String], out: &mut W, admitted: Option<KillTarget>) -> i32 {
    with_cgfreezer_output(out, || {
        if args.is_empty() {
            println!("CGFREEZER_DAEMON_RESULT ok=false reason=empty");
            return 64;
        }
        match args.first().map(|s| canonical_daemon_command(s)) {
            Some("HELLO") => {
                println!(
                    "CGFREEZER_DAEMON_HELLO ok=true pid={} protocol={} parentDirect=false",
                    std::process::id(),
                    PROTOCOL
                );
                0
            }
            Some("CAPS") => {
                println!(
                    "CGFREEZER_DAEMON_CAPS ok=true protocol={} caps={}",
                    PROTOCOL, CAPS
                );
                0
            }
            Some("BACKEND_PROBE") => cmd_backend_probe(),
            Some("CHECK") | Some("CHECK_ROOT") => cmd_check_root(),
            Some("SCAN") => {
                if args.len() < 3 {
                    println!("CGFREEZER_SCAN_DONE ok=false reason=bad_args");
                    64
                } else {
                    cmd_scan_package(
                        args.get(1).map(String::as_str).unwrap_or(""),
                        parse_i(args.get(2), 0),
                    )
                }
            }
            // Keep daemon worker dispatch strict to C handle_daemon_command_line().
            // FREEZE_PID_LIST/KILL_PID_LIST/PROC_SNAPSHOT are socket-client
            // helper command strings or stats classification names, not real
            // daemon parent-dispatched worker commands; unknown tokens must fall
            // through to C-compatible unknown_command handling.
            Some("RESUME_PIDS") => {
                if args.len() != 4 {
                    64
                } else {
                    cmd_resume_pids(args[1].as_str(), parse_i(args.get(2), -1), args[3].as_str())
                }
            }
            Some("FREEZE") => {
                if args.len() < 3 {
                    println!("CGFREEZER_FREEZE_DONE ok=false reason=bad_args");
                    64
                } else {
                    let pid = parse_i(args.get(1), -1);
                    let mut timeout = parse_ms(args.get(2), 1500);
                    if pid <= 0 {
                        println!("CGFREEZER_FREEZE_DONE ok=false reason=bad_pid pid={}", pid);
                        64
                    } else {
                        if !(100..=5000).contains(&timeout) {
                            timeout = 1500;
                        }
                        if args.len() >= 5 {
                            cmd_freeze_pid_checked(
                                pid,
                                timeout,
                                args[3].as_str(),
                                parse_i(args.get(4), -1),
                            )
                        } else {
                            cmd_freeze_pid(pid, timeout)
                        }
                    }
                }
            }
            Some("FREEZE_PKG") => {
                if args.len() < 4 {
                    println!("CGFREEZER_FREEZE_PKG_DONE ok=false reason=bad_args");
                    64
                } else {
                    let user = parse_i(args.get(2), 0);
                    let mut timeout = parse_ms(args.get(3), 1500);
                    if !(100..=5000).contains(&timeout) {
                        timeout = 1500;
                    }
                    if args[0] == "FREEZE_PKG_REFRESH" && args.len() >= 7 {
                        let target = (
                            parse_i(args.get(4), -1),
                            args[5].parse::<u64>().unwrap_or(0),
                        );
                        freeze_package_pass(
                            &args[1],
                            user,
                            timeout,
                            true,
                            false,
                            Some(target),
                            admitted,
                            false,
                        )
                    } else {
                        cmd_freeze_package_mode(
                            &args[1],
                            user,
                            timeout,
                            args[0] == "FREEZE_PKG_REFRESH",
                        )
                    }
                }
            }
            Some("KILL_PKG") => {
                if args.len() < 5 {
                    println!("CGFREEZER_KILL_PKG_DONE ok=false reason=bad_args");
                    64
                } else {
                    let user = parse_i(args.get(2), 0);
                    let event_pid = parse_i(args.get(3), -1);
                    let mut timeout = parse_ms(args.get(4), 800);
                    if !(100..=5000).contains(&timeout) {
                        timeout = 800;
                    }
                    cmd_kill_package(
                        args.get(1).map(String::as_str).unwrap_or(""),
                        user,
                        event_pid,
                        timeout,
                    )
                }
            }
            Some("THAW") => {
                if args.len() < 4 {
                    println!("CGFREEZER_THAW_DONE ok=false reason=bad_args");
                    64
                } else {
                    let mut timeout = parse_ms(args.get(3), 1500);
                    if !(100..=5000).contains(&timeout) {
                        timeout = 1500;
                    }
                    cmd_thaw_path(
                        args.get(1).map(String::as_str).unwrap_or("-"),
                        args.get(2).map(String::as_str).unwrap_or("0"),
                        timeout,
                    )
                }
            }
            Some("THAW_PID") => {
                if args.len() < 5 {
                    println!("CGFREEZER_THAW_DONE ok=false reason=bad_args");
                    64
                } else {
                    let pid = parse_i(args.get(1), -1);
                    let mut timeout = parse_ms(args.get(4), 1500);
                    if pid <= 0 {
                        println!("CGFREEZER_THAW_DONE ok=false reason=bad_pid pid={}", pid);
                        64
                    } else {
                        if !(100..=5000).contains(&timeout) {
                            timeout = 1500;
                        }
                        cmd_thaw_pid(
                            pid,
                            args.get(2).map(String::as_str).unwrap_or("-"),
                            args.get(3).map(String::as_str).unwrap_or("0"),
                            timeout,
                        )
                    }
                }
            }
            Some("THAW_BATCH") => {
                if args.len() != 5 {
                    64
                } else {
                    cmd_thaw_batch(
                        &args[1],
                        parse_i(args.get(2), -1),
                        bounded_timeout_ms(parse_ms(args.get(3), 1500), 1500),
                        &args[4],
                    )
                }
            }
            Some("THAW_PKG") => {
                if args.len() < 4 {
                    64
                } else {
                    cmd_thaw_package(
                        &args[1],
                        parse_i(args.get(2), -1),
                        bounded_timeout_ms(parse_ms(args.get(3), 700), 700),
                    )
                }
            }
            Some("THAW_UID") => {
                if args.len() < 3 {
                    println!("CGFREEZER_THAW_UID_DONE ok=false reason=bad_args");
                    64
                } else {
                    let uid = parse_i(args.get(1), -1);
                    let mut timeout = parse_ms(args.get(2), 1500);
                    if !(100..=5000).contains(&timeout) {
                        timeout = 1500;
                    }
                    cmd_thaw_uid(uid as u32, timeout)
                }
            }
            Some("WCHAN_PID_LIST") => {
                if args.len() < 3 {
                    println!("CGFREEZER_WCHAN_DONE ok=false origin=pid-list reason=bad_args");
                    64
                } else {
                    let user = parse_i(args.get(1), -1);
                    let target = args.get(2).map(String::as_str).unwrap_or("-");
                    let expect = args.get(3).map(String::as_str).unwrap_or("any");
                    let st = Instant::now();
                    let mut out = CgfreezerCurrentOutput;
                    run_wchan_pid_list(&mut out, user, target, expect, &st)
                }
            }
            Some("WCHAN_UID") => {
                if args.len() < 2 {
                    println!("CGFREEZER_WCHAN_UID_DONE ok=false reason=bad_args");
                    64
                } else {
                    let uid = parse_i(args.get(1), -1);
                    let expect = args.get(2).map(String::as_str).unwrap_or("any");
                    let st = Instant::now();
                    let mut out = CgfreezerCurrentOutput;
                    run_wchan_uid(&mut out, uid, expect, &st)
                }
            }
            Some("BINDER_INFO") => {
                if args.len() < 2 {
                    println!("CGFREEZER_BINDER_INFO ok=false reason=bad_args");
                    64
                } else {
                    let pid = parse_i(args.get(1), -1);
                    if pid <= 0 {
                        println!("CGFREEZER_BINDER_INFO ok=false reason=bad_pid pid={}", pid);
                        64
                    } else {
                        cmd_binder_info(pid)
                    }
                }
            }
            Some("SUBSCRIBE") => {
                if args.len() < 4 {
                    println!("CGFREEZER_LOGD_WATCH_DONE ok=false reason=bad_args");
                    64
                } else {
                    let mut duration = parse_ms(args.get(3), 0);
                    if duration < 0 {
                        duration = 0;
                    }
                    cmd_watch_logd(
                        args.get(1).map(String::as_str).unwrap_or(""),
                        parse_i(args.get(2), 0),
                        duration,
                    )
                }
            }
            Some("EXIT") | Some("STOP") => {
                println!("CGFREEZER_DAEMON_EXIT ok=true pid={}", std::process::id());
                G_RUNNING.store(false, Ordering::Relaxed);
                0
            }
            _ => {
                println!(
                    "CGFREEZER_DAEMON_RESULT ok=false reason=unknown_command command={}",
                    shell_sanitize(args.first().map(String::as_str).unwrap_or(""))
                );
                64
            }
        }
    })
}

fn daemon_ascii_fields(line: &str, max_fields: usize) -> Vec<&str> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() && out.len() < max_fields {
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let st = i;
        while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        match std::str::from_utf8(&b[st..i]) {
            Ok(v) => out.push(v),
            Err(_) => break,
        }
    }
    out
}

fn guard_stage<T>(stage: &str, action: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = action();
    let elapsed = start.elapsed();
    if elapsed
        >= Duration::from_millis(if stage == "SCOPE_OBSERVER_EVENT" {
            4
        } else {
            25
        })
    {
        backup_scope::log_restart_boundary(format_args!(
            "CGFREEZER_GUARD_STAGE_SLOW stage={stage} elapsedUs={}",
            elapsed.as_micros()
        ));
    }
    result
}

fn handle_parent(line: &str, stats: &DaemonStats, socket: &str) -> Option<(bool, String)> {
    let uptime = stats.started.elapsed().as_millis() as i64;
    // C handle_daemon_parent_command() tokenizes the line and matches only
    // argv[0]; trailing tokens do not force the command into worker dispatch.
    let cmd = daemon_ascii_fields(line, 1).into_iter().next()?;
    match cmd {
        "SCOPE_OBSERVER_EVENT"|"SCOPE_PID_COVERED"|"SCOPE_PROCESS_DIED"|"SCOPE_BEGIN"|"SCOPE_END"|"ATTEMPT_STATUS"|"ATTEMPT_WRITER"|"ATTEMPT_BEGIN"|"ATTEMPT_FINISH"|"ATTEMPT_ABORT"=>{
            // Only exact observer events may run alongside a checked worker
            // for a different exclusive scope. Reader and cleanup barriers
            // still see all mutations, including unscoped recovery.
            let mut fields = line.split_ascii_whitespace();
            let _ = fields.next();
            let scope = if cmd == "SCOPE_OBSERVER_EVENT" {
                fields.next().and_then(|user| user.parse::<i32>().ok()).zip(fields.next())
            } else {
                None
            };
            Some((false, guard_stage(cmd, || backup_scope::request(line, stats.scope_mutating(scope)))))
        }
        "THAW_UID"|"THAW_PKG" if backup_scope::conflicts(line)=>{
            Some((false,"CGFREEZER_COMMAND_UNCERTAIN noRetry=true reason=backup_scope_active\n".to_owned()))
        }
        "RECOVER_LEASES" => {
            if backup_scope::active(){return Some((false,"CGFREEZER_LEASE_RECOVERY_DONE ok=false reason=backup_scope_active\n".to_owned()))}
            let ok=stats.active_mutators()==0 && backup_scope::recover_previous().is_ok() && cgroup_lease::recover(None,false).is_ok();
            if !ok { cgroup_lease::block("recover_command_failed"); }
            cgroup_lease::dirty();
            Some((false,format!("CGFREEZER_LEASE_RECOVERY_DONE ok={} activeChildren={}\n",ok,stats.active_children())))
        }
        "HELLO" => Some((false, format!("CGFREEZER_DAEMON_HELLO ok=true pid={} protocol={} parentDirect=true\n", std::process::id(), PROTOCOL))),
        "CAPS" => Some((false, format!("CGFREEZER_DAEMON_CAPS ok=true protocol={} caps={} parentDirect=true\n", PROTOCOL, CAPS))),
        "PING" => Some((false, format!("CGFREEZER_DAEMON_PONG ok=true pid={} uptimeMs={} activeChildren={}\n", std::process::id(), uptime, stats.active_children()))),
        "DIAGNOSTICS" => {
            let mut body = String::new();
            // One parent-direct request; all four sections use the same stats snapshot.
            // Render through the existing handlers, without inventing extra requests.
            for section in ["STATUS", "STATS", "STATS_DETAIL", "LAST_ERROR"] {
                let (_, response) = handle_parent(section, stats, socket)?;
                body.push_str(&format!("CGFREEZER_DAEMON_DIAGNOSTICS_BEGIN section={}\n", section));
                body.push_str(&response);
                body.push_str(&format!("CGFREEZER_DAEMON_DIAGNOSTICS_END section={}\n", section));
            }
            Some((false, body))
        }
        "STATUS" => {
            let (pb, pr) = preferred_backend();
            let mut body = format!(
                "CGFREEZER_DAEMON_STATUS ok=true pid={} protocol={LEGACY_PROTOCOL} lineProtocol={} uptimeMs={} requests={} directRequests={} workerRequests={} activeChildren={} socket={} running=1 freeze={} freezePkg={} killPkg={} thaw={} scan={} lastCommand={} lastError={} backendPreferred={} backendReason={} backendProbeMs={} backendV1Mount={} hash=0 policy=facts-only\n",
                std::process::id(), PROTOCOL, uptime, stats.requests, stats.direct, stats.worker, stats.active_children(),
                socket, stats.stat_freeze, stats.stat_freeze_pkg, stats.stat_kill_pkg, stats.stat_thaw, stats.stat_scan,
                stats.last_command, stats.last_error,
                pb, pr, G_FREEZE_BACKEND_PROBE_MS.with(|c| *c.borrow()), v1_mount_hint()
            );
            body.push_str("CGFREEZER_DAEMON_STATUS_END ok=true rows=1\n");
            Some((false, body))
        }
        "STATS" => {
            let mut body = format!("CGFREEZER_DAEMON_STATS ok=true pid={} uptimeMs={} protocol={LEGACY_PROTOCOL} hash=0 policy=facts-only\n", std::process::id(), uptime);
            body.push_str(&format!(
                "CGFREEZER_DAEMON_STATS_ROW class=summary requests={} directRequests={} workerRequests={} activeChildren={} freeze={} freezePkg={} killPkg={} thaw={} scan={} lastCommand={}\n",
                stats.requests, stats.direct, stats.worker, stats.active_children(), stats.stat_freeze, stats.stat_freeze_pkg, stats.stat_kill_pkg, stats.stat_thaw, stats.stat_scan, stats.last_command
            ));
            body.push_str("CGFREEZER_DAEMON_STATS_END ok=true rows=1\n");
            Some((false, body))
        }
        "STATS_DETAIL" => {
            let mut body = format!("CGFREEZER_DAEMON_STATS_DETAIL ok=true pid={} uptimeMs={} protocol={LEGACY_PROTOCOL} hash=0 policy=facts-only timingScope=parent-reap p95Semantics=legacy-max\n", std::process::id(), uptime);
            for (i, name) in CGSTAT_NAMES.iter().enumerate() {
                let c = &stats.classes[i];
                let avg = if c.completed > 0 { c.total_ms / c.completed as i64 } else { 0 };
                // Faithful port: C's p95Ms field is literally maxMs duplicated
                // (see the dprintf call - both %ld args are g_stat_detail_max_ms[i]),
                // not a real percentile - kept identical rather than "improved".
                body.push_str(&format!(
                    "CGFREEZER_DAEMON_STATS_DETAIL_ROW class={} count={} completed={} failed={} minMs={} avgMs={} p95Ms={} maxMs={} lastMs={} skipped={}\n",
                    name, c.count, c.completed, c.failed, c.min_ms, avg, c.max_ms, c.max_ms, c.last_ms, c.skipped
                ));
            }
            body.push_str(&format!("CGFREEZER_DAEMON_STATS_DETAIL_END ok=true rows={}\n", CGSTAT_CLASSES));
            Some((false, body))
        }
        "LAST_ERROR" => {
            let mut body = format!("CGFREEZER_DAEMON_LAST_ERROR ok=true pid={} protocol={LEGACY_PROTOCOL} lastError={} lastCommand={} hash=0 policy=facts-only\n", std::process::id(), stats.last_error, stats.last_command);
            body.push_str(&format!("CGFREEZER_DAEMON_LAST_WORKER_ERROR command={} pid={} exitCode={} signal={} scope=last-failed-worker\n",
                stats.last_failed_command, stats.last_worker_pid, stats.last_worker_exit, stats.last_worker_signal));
            body.push_str("CGFREEZER_DAEMON_LAST_ERROR_END ok=true rows=2\n");
            Some((false, body))
        }
        "BACKEND_PROBE" => {
            let (p, r) = preferred_backend();
            let probe_ms = G_FREEZE_BACKEND_PROBE_MS.with(|c| *c.borrow());
            let (ext_freezers, has_rekernel) = detect_external_freezers();
            Some((false, format!("CGFREEZER_BACKEND_PROBE ok=true preferred={} preferredReason={} v1Mount={} externalFreezers={} rekernel={} cache=true elapsedMs={}\n", p, r, v1_mount_hint(), shell_sanitize(&ext_freezers), has_rekernel, probe_ms)))
        }
        "EXIT" | "STOP" => Some((true, format!("CGFREEZER_DAEMON_EXIT ok=true pid={} protocol={} parentDirect=true activeChildren={}\n", std::process::id(), PROTOCOL, stats.active_children()))),
        _ => None,
    }
}

// Lifetime lock is never unlinked: replacing the inode would permit two owners.
// A crashed owner releases flock in the kernel; forked workers close their copy.
fn daemon_owner_lock(socket_path: &str) -> io::Result<File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NATIVE | 0o4000)
        .open(format!("{}.lock", socket_path))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid owner lock",
        ));
    }
    if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 {
        // LOCK_EX | LOCK_NB
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

// Do not replace a live socket from an older daemon that predates owner locks.
fn daemon_socket_available(socket_path: &str) -> io::Result<bool> {
    match fs::symlink_metadata(socket_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
        Ok(m) if !m.file_type().is_socket() => {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not socket"))
        }
        Ok(_) => {}
    }
    let fd = unsafe { socket(C_AF_UNIX, C_SOCK_STREAM | C_SOCK_CLOEXEC | 0o4000, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addr = SockAddrUn {
        sun_family: C_AF_UNIX as u16,
        sun_path: [0; UNIX_SUN_PATH_MAX],
    };
    for (i, &b) in socket_path.as_bytes().iter().enumerate() {
        addr.sun_path[i] = b as c_char;
    }
    let rc = unsafe {
        connect(
            fd,
            &addr as *const SockAddrUn as *const c_void,
            std::mem::size_of::<SockAddrUn>() as u32,
        )
    };
    let error = io::Error::last_os_error();
    unsafe {
        close(fd);
    }
    if rc == 0 {
        return Ok(false);
    }
    match error.raw_os_error() {
        Some(2) | Some(111) => Ok(true), // ENOENT / ECONNREFUSED: stale inode
        Some(11) | Some(115) | Some(114) => Ok(false), // backlog full / pending
        _ => Err(error),
    }
}

fn cmd_daemon(socket_path: &str) -> i32 {
    if socket_path.is_empty() || socket_path.len() >= UNIX_SUN_PATH_MAX {
        println!("CGFREEZER_DAEMON_START ok=false reason=bad_socket_path");
        return 2;
    }
    let daemon_lock = match daemon_owner_lock(socket_path) {
        Ok(lock) => lock,
        Err(e) => {
            println!(
                "CGFREEZER_DAEMON_START ok=false reason=owner_lock errno={}",
                e.raw_os_error().unwrap_or(0)
            );
            return 6;
        }
    };
    match daemon_socket_available(socket_path) {
        Ok(true) => {}
        Ok(false) => {
            println!("CGFREEZER_DAEMON_START ok=false reason=already_running");
            return 6;
        }
        Err(e) => {
            println!(
                "CGFREEZER_DAEMON_START ok=false reason=socket_check errno={}",
                e.raw_os_error().unwrap_or(0)
            );
            return 6;
        }
    }
    if let Err(e) = cgroup_lease::configure(socket_path) {
        cgroup_lease::block("configure_failed");
        cgfreezer_stderr(format_args!(
            "CGFREEZER_DAEMON_START ok=false reason=lease_recovery error={e}"
        ));
        return 74;
    }
    G_RUNNING.store(true, Ordering::Relaxed);
    unsafe {
        signal(SIGTERM_LOGD, on_signal_logd as *const () as usize);
        signal(SIGINT_LOGD, on_signal_logd as *const () as usize);
        signal(13 /* SIGPIPE */, 1usize /* SIG_IGN */);
    }

    // Match C cmd_daemon() exactly enough to preserve its public rc/reason
    // contract: socket() => rc 3, bind() => rc 4, listen() => rc 5, backlog 8.
    let listen_fd = unsafe {
        socket(
            C_AF_UNIX,
            C_SOCK_STREAM | C_SOCK_CLOEXEC | 0o4000, /* NONBLOCK */
            0,
        )
    };
    if listen_fd < 0 {
        println!(
            "CGFREEZER_DAEMON_START ok=false reason=socket_errno_{}",
            errno_now()
        );
        return 3;
    }
    let _ = fs::remove_file(socket_path); // Only stale sockets, under the lifetime owner lock.
    let mut addr = SockAddrUn {
        sun_family: C_AF_UNIX as u16,
        sun_path: [0; UNIX_SUN_PATH_MAX],
    };
    for (i, &b) in socket_path.as_bytes().iter().enumerate() {
        addr.sun_path[i] = b as c_char;
    }
    // This daemon is single-threaded at startup. Restrict creation permissions
    // before publishing the socket, then restore the caller's umask.
    let previous_umask = unsafe { umask(0o177) };
    let bind_rc = unsafe {
        bind(
            listen_fd,
            &addr as *const SockAddrUn as *const c_void,
            std::mem::size_of::<SockAddrUn>() as u32,
        )
    };
    unsafe {
        umask(previous_umask);
    }
    if bind_rc != 0 {
        let e = errno_now();
        unsafe {
            close(listen_fd);
        }
        println!(
            "CGFREEZER_DAEMON_START ok=false reason=bind_errno_{} socket={}",
            e,
            shell_sanitize(socket_path)
        );
        return 4;
    }
    if let Err(e) = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600)) {
        unsafe {
            close(listen_fd);
        }
        let _ = fs::remove_file(socket_path);
        cgfreezer_stderr(format_args!(
            "CGFREEZER_DAEMON_START ok=false reason=socket_permissions error={e}"
        ));
        return 4;
    }
    if unsafe { listen(listen_fd, 8) } != 0 {
        let e = errno_now();
        unsafe {
            close(listen_fd);
        }
        let _ = fs::remove_file(socket_path);
        println!(
            "CGFREEZER_DAEMON_START ok=false reason=listen_errno_{} socket={}",
            e,
            shell_sanitize(socket_path)
        );
        return 5;
    }

    let mut stats = DaemonStats::default();
    cgfb_ensure_global(true);
    let backend_probe_ms = G_FREEZE_BACKEND_PROBE_MS.with(|c| *c.borrow());
    let (backend_preferred, backend_reason) = preferred_backend();
    println!("CGFREEZER_DAEMON_START ok=true pid={} socket={} protocol={} parentControl=true backendPreferred={} backendReason={} backendProbeMs={}",
        std::process::id(), shell_sanitize(socket_path), PROTOCOL, backend_preferred, shell_sanitize(&backend_reason), backend_probe_ms);

    // Publish readiness through IN_ATTRIB after listen and backend initialization.
    let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600));
    // The prior worker can close its reply socket just before it becomes
    // waitable. Retain one exact event across that gap. The existing pidfd
    // wakes the loop, leaving the listener available for stop and recovery.
    let mut deferred: Option<(i32, UnixStream, String, Instant)> = None;
    let mut lease_owner_check = Instant::now();
    while G_RUNNING.load(Ordering::Relaxed) {
        reap_children_nonblock(&mut stats);
        if !cgroup_lease::blocked() {
            if let Err(e) = guard_stage("scope-service", || {
                backup_scope::service(stats.active_mutators() == 0)
            }) {
                backup_scope::log_restart_boundary(format_args!(
                    "CGFREEZER_UID_GUARD_SERVICE_FAILED error={e}"
                ));
                cgroup_lease::block(&format!(
                    "uid_guard_failed_service_{:?}_errno{}",
                    e.kind(),
                    e.raw_os_error().unwrap_or(0)
                ));
            }
        }
        if cgroup_lease::blocked() {
            if let Err(e) = backup_scope::abort_writers() {
                cgfreezer_stderr(format_args!(
                    "CGFREEZER_RESTORE_WRITER_ABORT_FAILED error={e}"
                ));
            }
        }
        if lease_owner_check.elapsed() >= Duration::from_secs(1) {
            lease_owner_check = Instant::now();
            if cgroup_lease::owner_gone() {
                // A prewarmed daemon can outlive a replaceable Root DEX JVM.
                // Preserve the hard fence for a pinned or possibly active guard.
                if cgroup_lease::owner_loss_requires_taint(stats.active_mutators() != 0) {
                    cgroup_lease::block("owner_gone");
                } else {
                    cgfreezer_stderr(format_args!(
                        "CGFREEZER_IDLE_OWNER_EXIT action=retire_unpinned_prewarmer"
                    ));
                }
                daemon_stop_children_bounded(&mut stats);
                if stats.active_mutators() == 0 {
                    if let Err(e) = cgroup_lease::recover(None, false) {
                        cgfreezer_stderr(format_args!("CGFREEZER_OWNER_RECOVERY_FAILED error={e}"));
                    }
                }
                break;
            }
        }
        if stats.active_mutators() == 0 {
            if let Err(e) = guard_stage("drain-recovery", cgroup_lease::drain_recovery) {
                cgroup_lease::block("worker_recovery_failed");
                cgfreezer_stderr(format_args!("CGFREEZER_LEASE_RECOVERY_FAILED error={e}"));
            }
            if let Err(e) = guard_stage("service-watches", cgroup_lease::service_watches) {
                cgroup_lease::block("watch_failed");
                cgfreezer_stderr(format_args!("CGFREEZER_SCOPE_WATCH_FAILED error={e}"));
            }
        }
        let resume = deferred.as_ref().is_some_and(|(pid, _, _, since)| {
            !stats.children.iter().any(|child| child.pid == *pid)
                || since.elapsed() >= Duration::from_secs(1)
        });
        let (mut stream, line, resumed) = if resume {
            let (_, stream, line, since) = match deferred.take() {
                Some(v) => v,
                None => continue,
            };
            let mut peer = DaemonPollFd {
                fd: stream.as_raw_fd(),
                events: 0,
                revents: 0,
            };
            if since.elapsed() >= Duration::from_secs(1) || unsafe { poll(&mut peer, 1, 0) } != 0 {
                continue;
            }
            (stream, line, true)
        } else {
            let mut ready = vec![DaemonPollFd {
                fd: listen_fd,
                events: 1,
                revents: 0,
            }];
            if stats.active_mutators() == 0 && !cgroup_lease::blocked() {
                ready.extend(cgroup_lease::watch_pollfds());
            }
            if !cgroup_lease::blocked() {
                ready.extend(backup_scope::poll_fds());
            }
            let child_events = ready.len();
            ready.extend(
                stats
                    .children
                    .iter()
                    .filter_map(|child| child.exit_watch.as_ref())
                    .map(|watch| DaemonPollFd {
                        fd: watch.as_raw_fd(),
                        events: 1,
                        revents: 0,
                    }),
            );
            let count = unsafe { poll(ready.as_mut_ptr(), ready.len(), 100) };
            if count <= 0 {
                continue;
            }
            // Reap the finished workers and service pending UID scopes before
            // accepting another command that would otherwise see them as busy.
            if ready[child_events..].iter().any(|fd| fd.revents != 0) || ready[0].revents & 1 == 0 {
                continue;
            }
            let cfd = unsafe {
                accept4(
                    listen_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    C_SOCK_CLOEXEC,
                )
            };
            if cfd < 0 {
                if errno_now() == EINTR {
                    continue;
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            if !daemon_peer_is_root(cfd) {
                unsafe {
                    close(cfd);
                }
                continue;
            }
            let mut stream = unsafe { UnixStream::from_raw_fd(cfd) };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
            // C daemon framing is one raw read per accepted connection, capped at
            // sizeof(line)-1 == 4095 bytes. It does not wait for a newline.
            let mut raw = [0u8; 4095];
            let n = stream.read(&mut raw).unwrap_or_default();
            if n == 0 {
                continue;
            }
            let used = raw[..n].iter().position(|&b| b == 0).unwrap_or(n);
            let line = String::from_utf8_lossy(&raw[..used]).into_owned();
            (stream, line, false)
        };
        // Children may have exited while accept/read was blocked.
        reap_children_nonblock(&mut stats);
        if stats.active_mutators() == 0 {
            if guard_stage("drain-recovery", cgroup_lease::drain_recovery).is_err()
                || guard_stage("service-watches", cgroup_lease::service_watches).is_err()
            {
                cgroup_lease::block("request_boundary_recovery_or_watch_failed");
            }
        }
        if !resumed && deferred.is_none() && line.starts_with("FREEZE_PKG_REFRESH ") {
            let fields = daemon_ascii_fields(&line, 9);
            if fields.len() == 8
                && matches!(
                    fields[7],
                    "observer-v1"
                        | "observer-main-v1"
                        | "observer-reconcile-v1"
                        | "observer-v2"
                        | "observer-main-v2"
                )
            {
                if let Some(child) = stats.children.iter().find(|c| {
                    c.exit_watch.is_some()
                        && c.command == "FREEZE_PKG_REFRESH"
                        && c.event_scope.as_ref().is_some_and(|(user, pkg)| {
                            fields[2].parse::<i32>().ok() == Some(*user) && fields[1] == pkg
                        })
                }) {
                    // No authorization is carried across the boundary.
                    // Replay through normal token, birth and lease checks.
                    backup_scope::log_restart_boundary(format_args!(
                        "CGFREEZER_REFRESH_DEFERRED pid={} worker={}",
                        fields[4], child.pid
                    ));
                    deferred = Some((child.pid, stream, line, Instant::now()));
                    continue;
                }
            }
        }
        stats.requests += 1;
        let cmd_name = daemon_ascii_fields(&line, 1)
            .into_iter()
            .next()
            .unwrap_or("")
            .to_string();
        if !cmd_name.is_empty() {
            stats.last_command = c_truncate_bytes(&cmd_name, 63).replace(char::is_control, "_");
        }
        let class = daemon_cmd_class(&cmd_name);
        if cmd_name.starts_with("FREEZE")
            && (cgroup_lease::blocked() || cgroup_lease::recovery_pending())
        {
            let _ = stream.write_all(
                b"CGFREEZER_COMMAND_UNCERTAIN noRetry=true reason=lease_recovery_failed\n",
            );
            continue;
        }
        daemon_stat_note_start(&mut stats, class);
        let cmd_start = Instant::now();
        if !cmd_name.is_empty() {
            daemon_note_command(&mut stats, &cmd_name);
        }
        if let Some((stop, mut resp)) = handle_parent(&line, &stats, socket_path) {
            stats.direct += 1;
            if stop {
                let before = stats.active_children();
                let started = Instant::now();
                daemon_stop_children_bounded(&mut stats);
                resp = daemon_stop_receipt(&stats, before, started.elapsed().as_millis());
            }
            let stop_failed = stop && stats.active_children() != 0;
            daemon_stat_note_done(
                &mut stats,
                class,
                monotonic_ms(&cmd_start) as i64,
                stop_failed,
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            let _ = stream.shutdown(Shutdown::Write);
            if stop {
                G_RUNNING.store(false, Ordering::Relaxed);
            }
            continue;
        }
        let args: Vec<String> = daemon_ascii_fields(&line, 8)
            .into_iter()
            .map(str::to_owned)
            .collect();
        // Keep the resource bound without ever forking an untracked worker.
        let subscribers = stats
            .children
            .iter()
            .filter(|c| c.command == "SUBSCRIBE")
            .count();
        if cmd_name == "SUBSCRIBE" && subscribers >= 16 {
            stats.last_error = "subscription_limit".into();
            daemon_stat_note_done(&mut stats, class, monotonic_ms(&cmd_start) as i64, true);
            let _ = writeln!(stream, "CGFREEZER_DAEMON_RESULT ok=false reason=subscription_limit activeSubscribers={} reservedTransientSlots={}", subscribers, MAX_DAEMON_CHILDREN - 16);
            continue;
        }
        if stats.active_children() >= MAX_DAEMON_CHILDREN {
            stats.last_error = "worker_limit".into();
            daemon_stat_note_done(&mut stats, class, monotonic_ms(&cmd_start) as i64, true);
            let _ = writeln!(
                stream,
                "CGFREEZER_DAEMON_RESULT ok=false reason=worker_limit activeChildren={}",
                stats.active_children()
            );
            continue;
        }
        let mut admitted = None;
        if cmd_name == "FREEZE_PKG_REFRESH" {
            let user = args.get(2).and_then(|arg| arg.parse::<i32>().ok());
            if !matches!(args.len(), 4 | 7 | 8)
                || !is_valid_pkg_name(&args[1])
                || !matches!(user, Some(0..))
            {
                let _ = writeln!(stream, "CGFREEZER_DAEMON_RESULT ok=false reason=bad_args");
                daemon_stat_note_done(&mut stats, class, monotonic_ms(&cmd_start) as i64, true);
                continue;
            }
            let Some(user) = user else { continue };
            if args.len() >= 7 {
                let pid = parse_i(args.get(4), -1);
                let birth = args[5].parse::<u64>().unwrap_or(0);
                let token = parse_i(args.get(6), -1);
                let accepted = match args.get(7).map(String::as_str) {
                    None => backup_scope::admits_event_refresh(&args[1], user, token, pid, birth),
                    Some(
                        mode @ ("observer-v1"
                        | "observer-main-v1"
                        | "observer-reconcile-v1"
                        | "observer-v2"
                        | "observer-main-v2"),
                    ) => {
                        let backend = if matches!(
                            mode,
                            "observer-v1" | "observer-main-v1" | "observer-reconcile-v1"
                        ) {
                            CgFreezeBackend::V1
                        } else {
                            CgFreezeBackend::V2
                        };
                        let busy = stats.scope_mutating(Some((user, &args[1])));
                        // After an explicit no-mutation reply, reconcile this birth
                        // and re-admit it on the same connection. Neither scope
                        // confirmation nor a prior hint can authorize a mutation.
                        let reconcile = mode == "observer-reconcile-v1";
                        let allowed = !reconcile
                            || (!busy
                                && pid > 0
                                && birth > 0
                                && read_proc_start_time(pid) == Some(birth)
                                && {
                                    let uid = parse_status_uid_c(pid);
                                    let event = format!("SCOPE_OBSERVER_EVENT {user} {} {uid} {token} {pid} refresh", args[1]);
                                    let response = guard_stage("SCOPE_OBSERVER_EVENT", || {
                                        backup_scope::request(&event, busy)
                                    });
                                    matches!(
                                        response.trim(),
                                        "CGFREEZER_SCOPE result=TARGET"
                                            | "CGFREEZER_SCOPE result=RESCAN"
                                    )
                                });
                        if !busy && allowed {
                            admitted = backup_scope::admit_observer_refresh(
                                &args[1],
                                user,
                                token,
                                pid,
                                birth,
                                backend,
                                reconcile
                                    || matches!(mode, "observer-main-v1" | "observer-main-v2"),
                            );
                        }
                        admitted.is_some()
                    }
                    _ => false,
                };
                if !accepted {
                    let _ = writeln!(
                        stream,
                        "CGFREEZER_FREEZE_PKG_DONE ok=false reason=target_not_ready"
                    );
                    daemon_stat_note_done(&mut stats, class, monotonic_ms(&cmd_start) as i64, true);
                    continue;
                }
            }
            if let Err(e) = guard_stage("refresh-renew", || {
                backup_scope::renew_on_refresh(&args[1], user, stats.active_mutators() != 0)
            }) {
                cgroup_lease::block(&format!(
                    "uid_guard_failed_refresh_{:?}_errno{}",
                    e.kind(),
                    e.raw_os_error().unwrap_or(0)
                ));
                let _ = writeln!(
                    stream,
                    "CGFREEZER_DAEMON_RESULT ok=false reason=uid_guard_failed noRetry=true"
                );
                daemon_stat_note_done(&mut stats, class, monotonic_ms(&cmd_start) as i64, true);
                continue;
            }
            // An exact v1 request needs neither Binder nor a v2 lease
            // writer. Avoid fork and reap only after all normal admission
            // checks. Serialize against every other mutation and bound the
            // one-leaf reply in memory so a slow reader cannot interrupt
            // verification or rollback.
            if args.get(7).is_some_and(|mode| {
                matches!(
                    mode.as_str(),
                    "observer-v1" | "observer-main-v1" | "observer-reconcile-v1"
                )
            }) && stats.active_mutators() == 0
                && cgfb_ensure_global(false) == CgFreezeBackend::V1
                && parse_ms(args.get(3), 0) == 1000
                && backup_scope::sole_idle_leaf_owner(&args[1], user, parse_i(args.get(6), -1))
            {
                let mut reply = Vec::with_capacity(2048);
                FREEZE_PEER.with(|fd| fd.set(stream.as_raw_fd()));
                let target = (
                    parse_i(args.get(4), -1),
                    args[5].parse::<u64>().unwrap_or(0),
                );
                let rc = with_cgfreezer_output(&mut reply, || {
                    freeze_package_pass(
                        &args[1],
                        user,
                        1000,
                        true,
                        false,
                        Some(target),
                        admitted,
                        true,
                    )
                });
                FREEZE_PEER.with(|fd| fd.set(-1));
                if rc == 74 {
                    cgroup_lease::block("v1_inline_rollback_uncertain");
                }
                cgroup_lease::dirty();
                stats.direct += 1;
                daemon_stat_note_done(&mut stats, class, monotonic_ms(&cmd_start) as i64, rc != 0);
                if stream.write_all(&reply).is_err() && rc == 0 {
                    cgroup_lease::block("v1_inline_receipt_lost");
                }
                continue;
            }
        }
        let child = unsafe { fork() };
        if child == 0 {
            drop(deferred.take());
            for record in &mut stats.children {
                drop(record.exit_watch.take());
            }
            // Closing a duplicate fd does not unlock the parent's flock.
            drop(daemon_lock);
            unsafe {
                close(listen_fd);
            }
            let _subscription_watch = if cmd_name == "SUBSCRIBE" {
                let duration = parse_ms(args.get(3), 0).max(0) as u64;
                match subscription_watch::SubscriptionWatch::start(&stream, &G_RUNNING, duration) {
                    Ok(watch) => Some(watch),
                    Err(e) => {
                        let _ = writeln!(stream, "CGFREEZER_LOGD_WATCH_DONE ok=false reason=cancel_monitor_failed error={}", shell_sanitize(&e.to_string()));
                        unsafe {
                            _exit(74);
                        }
                    }
                }
            } else {
                None
            };
            FREEZE_PEER.with(|fd| fd.set(stream.as_raw_fd()));
            // One admitted leaf produces a bounded receipt. Streaming
            // BEGIN and each formatting fragment wakes the Java reader
            // before the barrier and can preempt this worker mid-check.
            // Keep the actual peer fd live for all cancellation checks.
            let rc = if cmd_name == "FREEZE_PKG_REFRESH" && admitted.is_some() {
                let mut receipt = Vec::with_capacity(2048);
                let result = handle_worker_to(&args, &mut receipt, admitted);
                deliver_leaf_receipt(&mut stream, &receipt, result)
            } else {
                let result = handle_worker_to(&args, &mut stream, admitted);
                let _ = stream.flush();
                result
            };
            unsafe {
                _exit(worker_exit_status(&cmd_name, rc) & 0xff);
            }
        } else if child > 0 {
            stats.worker += 1;
            daemon_child_add(&mut stats, child, class, cmd_start, &cmd_name);
            if cmd_name == "THAW_PID" && args.get(3).map(String::as_str) == Some("0") {
                if let Some(record) = stats.children.last_mut().filter(|r| r.pid == child) {
                    record.release_paths = args.get(2).cloned().into_iter().collect();
                }
            }
            if cmd_name == "FREEZE_PKG_REFRESH" && args.len() >= 7 {
                if let Some(record) = stats
                    .children
                    .last_mut()
                    .filter(|record| record.pid == child)
                {
                    // Admission above authenticated the exact process birth,
                    // token and package under the exclusive UID scope.
                    record.event_scope = Some((parse_i(args.get(2), -1), args[1].clone()));
                }
            }
            if cmd_name == "THAW_BATCH" {
                if let Some(record) = stats.children.last_mut().filter(|r| r.pid == child) {
                    record.release_paths = args
                        .get(4)
                        .into_iter()
                        .flat_map(|rows| rows.split(','))
                        .filter_map(|row| row.split(':').nth(3).map(str::to_owned))
                        .collect();
                }
            }
            // Faithful port of the C daemon's unconditional close(cfd) at the
            // end of the accept loop body: after forking, the PARENT must
            // drop its own copy of the connection fd immediately, not wait
            // for the next loop iteration's `stream` rebinding to drop it.
            // Without this, both parent and child hold the same underlying
            // socket open; the kernel does not consider the connection
            // closed/EOF until *all* references are gone, so a client doing
            // a single recv() can get back a truncated read of whatever the
            // child had flushed by that point instead of the full response
            // followed by a clean EOF - this was reproduced with a real
            // FREEZE call over the daemon socket (client received only
            // "CGFREEZER_FREEZE_DONE ok=" with everything after it missing).
            drop(stream);
        } else {
            let e = errno_now();
            stats.last_error = format!("fork_errno_{} cmd={}", e, stats.last_command);
            daemon_stat_note_done(&mut stats, class, monotonic_ms(&cmd_start) as i64, true);
            let _ = writeln!(
                stream,
                "CGFREEZER_DAEMON_RESULT ok=false reason=fork_errno_{}",
                e
            );
            let _ = stream.flush();
            drop(stream);
        }
    }
    unsafe {
        close(listen_fd);
    }
    let _ = fs::remove_file(socket_path);
    daemon_stop_children_bounded(&mut stats);
    let parent_clean = backup_scope::abort_writers().is_ok() && backup_scope::release_all().is_ok();
    let clean =
        stats.active_children() == 0 && cgroup_lease::recover(None, false).is_ok() && parent_clean;
    let _ = writeln!(std::io::stdout().lock(), "CGFREEZER_DAEMON_DONE ok={} socket={} requests={} directRequests={} workerRequests={} activeChildren={} cleanupVerified={}", clean, shell_sanitize(socket_path), stats.requests, stats.direct, stats.worker, stats.active_children(), clean);
    if clean {
        0
    } else {
        1
    }
}

fn main_rc(args: &[String]) -> i32 {
    if args.len() < 2 {
        return usage();
    }
    if args.len() == 2 && (args[1] == "--version" || args[1] == "version") {
        println!("cgfreezer {VERSION} build={BUILD_VERSION}");
        return 0;
    }
    match args[1].as_str() {
        "attempt-wait-quiet" => attempt_stage::wait_quiet(&args[2..]),
        "attempt-stage" => attempt_stage::run(&args[2..]),
        "backup-uid-watch" => {
            if backup_scope::guardian(&args[2..]).is_ok() {
                0
            } else {
                74
            }
        }
        "capabilities" => {
            println!("{}", CAPS);
            0
        }
        "check-root" => cmd_check_root(),
        "backend-probe" => cmd_backend_probe(),
        "scan-package" => {
            if args.len() < 4 {
                return 64;
            }
            cmd_scan_package(args[2].as_str(), parse_i(args.get(3), 0))
        }
        "resume-pids" => {
            if args.len() != 5 {
                return 64;
            }
            cmd_resume_pids(args[2].as_str(), parse_i(args.get(3), -1), args[4].as_str())
        }
        "freeze-pid" => {
            if args.len() < 4 {
                return 64;
            }
            let pid = parse_i(args.get(2), -1);
            if pid <= 0 {
                return 64;
            }
            let timeout = bounded_timeout_ms(parse_ms(args.get(3), 1500), 1500);
            if args.len() >= 6 {
                cmd_freeze_pid_checked(pid, timeout, args[4].as_str(), parse_i(args.get(5), -1))
            } else {
                cmd_freeze_pid(pid, timeout)
            }
        }
        "freeze-package" | "refresh-package" => {
            if args.len() < 5 {
                return 64;
            }
            let rc = cmd_freeze_package_mode(
                args[2].as_str(),
                parse_i(args.get(3), 0),
                parse_ms(args.get(4), 1500),
                args[1] == "refresh-package",
            );
            if rc == 10 {
                0
            } else {
                rc
            } // no_alive_pid is a completed no-op on the CLI
        }
        "freeze-pid-list" => {
            if args.len() < 5 {
                return 64;
            }
            cmd_freeze_pid_list(
                parse_i(args.get(2), 0),
                args[3].as_str(),
                parse_ms(args.get(4), 1500),
            )
        }
        "kill-package" => {
            if args.len() < 6 {
                return 64;
            }
            cmd_kill_package(
                args[2].as_str(),
                parse_i(args.get(3), 0),
                parse_i(args.get(4), -1),
                parse_ms(args.get(5), 800),
            )
        }
        "kill-pid-list" => {
            if args.len() < 5 {
                return 64;
            }
            cmd_kill_pid_list(
                parse_i(args.get(2), 0),
                args[3].as_str(),
                parse_i(args.get(4), SIGKILL),
            )
        }
        "proc-snapshot" => {
            if args.len() < 4 {
                return 64;
            }
            cmd_proc_snapshot(args[2].as_str(), parse_i(args.get(3), 0))
        }
        "proc-wchan" => {
            if args.len() < 4 {
                return 64;
            }
            cmd_proc_wchan(
                parse_i(args.get(2), -1),
                args[3].as_str(),
                args.get(4).map(String::as_str).unwrap_or("any"),
            )
        }
        "uid-wchan" => {
            if args.len() < 3 {
                return 64;
            }
            cmd_uid_wchan(
                parse_i(args.get(2), -1),
                args.get(3).map(String::as_str).unwrap_or("any"),
            )
        }
        "thaw-path" => {
            if args.len() < 5 {
                return 64;
            }
            cmd_thaw_path(
                args[2].as_str(),
                args[3].as_str(),
                bounded_timeout_ms(parse_ms(args.get(4), 1500), 1500),
            )
        }
        "thaw-pid" => {
            if args.len() < 6 {
                return 64;
            }
            let pid = parse_i(args.get(2), -1);
            if pid <= 0 {
                return 64;
            }
            cmd_thaw_pid(
                pid,
                args[3].as_str(),
                args[4].as_str(),
                bounded_timeout_ms(parse_ms(args.get(5), 1500), 1500),
            )
        }
        "thaw-package" => {
            if args.len() < 5 {
                return 64;
            }
            cmd_thaw_package(
                &args[2],
                parse_i(args.get(3), -1),
                bounded_timeout_ms(parse_ms(args.get(4), 700), 700),
            )
        }
        "thaw-uid" => {
            if args.len() < 4 {
                return 64;
            }
            let uid = parse_i(args.get(2), -1);
            cmd_thaw_uid(uid as u32, parse_ms(args.get(3), 1500))
        }
        "binder-info" => {
            if args.len() < 3 {
                return 64;
            }
            let pid = parse_i(args.get(2), -1);
            if pid <= 0 {
                return 64;
            }
            cmd_binder_info(pid)
        }
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        "watch-rename" => {
            if !matches!(args.len(), 5 | 6) {
                return 64;
            }
            match task_rename_events::watch(
                &args[2],
                parse_i(args.get(3), -1),
                parse_i(args.get(4), -1),
                parse_i(args.get(5), -1),
            ) {
                Ok(()) => 0,
                Err(error) => {
                    println!(
                        "CGFREEZER_RENAME_UNAVAILABLE reason={}",
                        shell_sanitize(&error.to_string())
                    );
                    3
                }
            }
        }
        "watch-logd" => {
            if args.len() < 5 {
                return 64;
            }
            let duration = parse_ms(args.get(4), 0).max(0);
            cmd_watch_logd(args[2].as_str(), parse_i(args.get(3), 0), duration)
        }
        "daemon" => {
            if args.len() < 3 {
                return 64;
            }
            cmd_daemon(args[2].as_str())
        }
        other => unknown_usage(other),
    }
}

pub(crate) fn run() {
    std::process::exit(crate::output_status(main_rc(
        &crate::multicall::args().collect::<Vec<_>>(),
    )));
}

#[cfg(test)]
mod daemon_control_tests {
    use super::*;
    #[test]
    fn controller_snapshot_matches_both_hierarchies() {
        assert_eq!(bounded_text("a\u{e9}z", 2), "a");
        assert_eq!(bounded_text("a\u{e9}z", 3), "a\u{e9}");
        assert_eq!(bounded_text("abc", 0), "");
        let raw = "8:cpu,freezer:/foreground\n0::/uid_10001/pid_123";
        assert_eq!(v1_relpath_from_body(raw).as_deref(), Some("/foreground"));
        assert_eq!(
            unified_dir_from_body(raw).unwrap(),
            PathBuf::from("/sys/fs/cgroup/uid_10001/pid_123")
        );
        assert!(unified_dir_from_body("8:freezer:/").is_err());
        assert!(v1_relpath_from_body("0::/uid_10001").is_none());
    }

    #[test]
    fn deleted_events_stop_wait_but_live_events_keep_deadline() {
        let dir = std::env::temp_dir().join(format!("sb-freeze-wait-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let control = dir.join("cgroup.freeze");
        let (ok, _, ms) = wait_frozen(&control, '1', 1000);
        assert!(!ok && ms < 250, "deleted events waited {ms}ms");
        fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 0\n").unwrap();
        let (ok, _, ms) = wait_frozen(&control, '1', 60);
        assert!(!ok && ms >= 60, "live group returned early: {ms}ms");
        fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        assert!(wait_frozen(&control, '1', 1000).0);
        fs::remove_file(dir.join("cgroup.events")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn bounded_proc_reader_collects_short_reads_and_rejects_truncation() {
        let path = std::env::temp_dir().join(format!("sb-cg-read-{}", std::process::id()));
        std::fs::write(&path, b"123456789").unwrap();
        assert_eq!(
            read_file_c_bytes(path.to_str().unwrap(), 10).unwrap(),
            b"123456789"
        );
        assert!(read_file_c_bytes(path.to_str().unwrap(), 9).is_none());
        assert!(read_file_c_bytes(path.to_str().unwrap(), 4).is_none());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn batch_is_one_parent_control_request_and_never_stops() {
        let mut stats = DaemonStats {
            requests: 9,
            direct: 8,
            worker: 1,
            last_command: "DIAGNOSTICS".into(),
            last_error: "test_error".into(),
            ..Default::default()
        };
        stats.classes[7].count = 8;
        stats.classes[7].completed = 7;
        let (stop, response) = handle_parent("DIAGNOSTICS ignored", &stats, "/socket").unwrap();
        assert!(!stop);
        assert_eq!(daemon_cmd_class("DIAGNOSTICS"), 7);
        assert_eq!(stats.requests, 9);
        assert_eq!(stats.direct, 8);
        assert_eq!(
            response
                .matches("requests=9 directRequests=8 workerRequests=1")
                .count(),
            2
        );
        assert!(response.contains("class=control count=8 completed=7"));
        assert!(response.contains("lastError=test_error lastCommand=DIAGNOSTICS"));
        let mut previous = 0;
        for section in ["STATUS", "STATS", "STATS_DETAIL", "LAST_ERROR"] {
            let begin = format!("CGFREEZER_DAEMON_DIAGNOSTICS_BEGIN section={}\n", section);
            let end = format!("CGFREEZER_DAEMON_DIAGNOSTICS_END section={}\n", section);
            let index = response.find(&begin).unwrap();
            assert!(index >= previous);
            previous = response.find(&end).unwrap() + end.len();
            let content = &response[index + begin.len()..previous - end.len()];
            assert!(content.starts_with(&format!("CGFREEZER_DAEMON_{} ", section)));
            assert!(content.contains(&format!("CGFREEZER_DAEMON_{}_END ok=true", section)));
        }
        assert_eq!(previous, response.len());
    }
    #[test]
    fn capability_contract_and_unknown_command() {
        assert!(CAPS.split(',').any(|s| s == "daemon-diagnostics-batch-v1"));
        let stats = DaemonStats::default();
        assert!(handle_parent("DIAGNOSTICS_BAD", &stats, "socket").is_none());
        assert!(handle_parent("", &stats, "socket").is_none());
        assert!(handle_parent("CAPS", &stats, "socket")
            .unwrap()
            .1
            .contains("daemon-diagnostics-batch-v1"));
    }
}

#[cfg(test)]
mod subscription_cleanup_tests {
    use super::*;
    #[test]
    fn every_spawned_pid_is_tracked_even_at_the_admission_boundary() {
        let mut stats = DaemonStats::default();
        for pid in 1..=65 {
            daemon_child_add(&mut stats, pid, 5, Instant::now(), "SUBSCRIBE");
        }
        assert_eq!(stats.active_children(), 65);
        for pid in 1..=65 {
            daemon_child_remove(&mut stats, pid, 0);
        }
        assert_eq!(stats.active_children(), 0);
        assert_eq!(stats.classes[5].completed, 65);
        assert_eq!(stats.classes[5].failed, 0);
    }
    #[test]
    fn stop_receipt_cannot_claim_cleanup_with_children_remaining() {
        let mut stats = DaemonStats::default();
        daemon_child_add(&mut stats, 1234, 5, Instant::now(), "SUBSCRIBE");
        let incomplete = daemon_stop_receipt(&stats, 2, 700);
        assert!(incomplete.contains("ok=false"));
        assert!(incomplete.contains("activeChildren=1"));
        assert!(incomplete.contains("cleanupVerified=false"));
        daemon_child_remove(&mut stats, 1234, 0);
        let complete = daemon_stop_receipt(&stats, 2, 701);
        assert!(complete.contains("ok=true"));
        assert!(complete.contains("childrenReaped=2"));
        assert!(complete.contains("cleanupVerified=true"));
    }
}

#[cfg(test)]
mod freeze_skip_stats_tests {
    use super::*;
    fn finish(stats: &mut DaemonStats, command: &str, status: i32) {
        let class = daemon_cmd_class(command);
        daemon_stat_note_start(stats, class);
        daemon_child_add(stats, 2_000_000_001, class, Instant::now(), command);
        daemon_child_remove(stats, 2_000_000_001, status);
        assert_eq!(stats.active_children(), 0);
    }
    #[test]
    fn no_alive_counts_as_completed_skip_for_both_package_commands() {
        let mut stats = DaemonStats::default();
        for cmd in ["FREEZE_PKG", "FREEZE_PKG_REFRESH"] {
            finish(&mut stats, cmd, 10 << 8);
        }
        let c = &stats.classes[2];
        assert_eq!((c.count, c.completed, c.failed, c.skipped), (2, 2, 0, 2));
        assert_eq!(stats.last_error, "none");
        assert_eq!(stats.last_failed_command, "none");
    }
    #[test]
    fn skip_preserves_previous_real_failure_and_success_is_not_skip() {
        let mut stats = DaemonStats::default();
        finish(&mut stats, "FREEZE_PKG", 11 << 8);
        let error = stats.last_error.clone();
        finish(&mut stats, "FREEZE_PKG_REFRESH", 10 << 8);
        finish(&mut stats, "FREEZE_PKG", 0);
        let c = &stats.classes[2];
        assert_eq!((c.completed, c.failed, c.skipped), (3, 1, 1));
        assert_eq!(stats.last_error, error);
        assert_eq!(stats.last_worker_exit, 11);
    }
    #[test]
    fn other_errors_signals_and_other_commands_exit_ten_remain_failures() {
        for (cmd, status) in [
            ("FREEZE_PKG", 2 << 8),
            ("FREEZE_PKG", 75 << 8),
            ("FREEZE_PKG", 9),
            ("FREEZE_PKG_REFRESH", 11 << 8),
            ("FREEZE", 10 << 8),
            ("THAW", 10 << 8),
            ("SCAN", 10 << 8),
        ] {
            let mut stats = DaemonStats::default();
            finish(&mut stats, cmd, status);
            let c = &stats.classes[daemon_cmd_class(cmd)];
            assert_eq!((c.failed, c.skipped), (1, 0), "{} {}", cmd, status);
            assert!(stats.last_error.starts_with("worker_failed_"));
        }
    }
}

#[cfg(test)]
mod noalive_audit_tests {
    use super::*;
    #[test]
    fn empty_wchan_preserves_cli_barrier_but_skips_daemon_failure() {
        for (expect, code) in [("frozen", 0), ("any", 0), ("thawed", 0)] {
            let mut out = Vec::new();
            assert_eq!(
                run_wchan_pid_list(&mut out, 0, "none", expect, &Instant::now()),
                code
            );
            assert!(String::from_utf8(out).unwrap().contains("outcome=skipped"));
            assert_eq!(worker_exit_status("WCHAN_PID_LIST", code), 10);
            let mut stats = DaemonStats::default();
            daemon_child_add(
                &mut stats,
                2_000_000_002,
                5,
                Instant::now(),
                "WCHAN_PID_LIST",
            );
            daemon_child_remove(&mut stats, 2_000_000_002, 10 << 8);
            assert_eq!((stats.classes[5].failed, stats.classes[5].skipped), (0, 1));
            assert_eq!(stats.last_error, "none");
        }
    }
    #[test]
    fn invalid_uid_and_unknown_pid_do_not_inherit_skip() {
        let mut out = Vec::new();
        run_wchan_pid_list(&mut out, 0, "none", "frozen", &Instant::now());
        assert_eq!(run_wchan_uid(&mut out, -1, "frozen", &Instant::now()), 64);
        assert_eq!(worker_exit_status("WCHAN_UID", 64), 64);
        run_wchan_pid_list(&mut out, 0, "none", "frozen", &Instant::now());
        let rc = run_wchan_pid_list(&mut out, 0, "bad", "frozen", &Instant::now());
        assert_eq!(rc, 12);
        assert_eq!(worker_exit_status("WCHAN_PID_LIST", rc), 12);
        assert_eq!(worker_exit_status("FREEZE", 11), 11);
    }
}

#[cfg(test)]
mod diagnostic_pipe_tests {
    use super::*;
    struct ClosedPipe;
    impl Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn real_closed_stderr_child() {
        if std::env::var_os("SB_TEST_CLOSED_STDERR").is_none() {
            return;
        }
        let mut ready = [0];
        io::stdin().read_exact(&mut ready).unwrap();
        cgfreezer_stderr(format_args!(
            "CGFREEZER_OWNER_RECOVERY_FAILED error=fixture"
        ));
    }
    #[test]
    fn real_closed_stderr_does_not_abort() {
        use std::process::{Command, Stdio};
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "cgfreezer::diagnostic_pipe_tests::real_closed_stderr_child",
                "--nocapture",
            ])
            .env("SB_TEST_CLOSED_STDERR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stderr.take()); // Real pipe: no readers remain before the diagnostic.
        child.stdin.take().unwrap().write_all(b"1").unwrap();
        assert!(child.wait().unwrap().success());
    }
    #[test]
    fn closed_stderr_does_not_interrupt_recovery() {
        diagnostic_to(
            &mut ClosedPipe,
            format_args!("CGFREEZER_OWNER_RECOVERY_FAILED error={}", "fixture"),
        );
        // Reaching the next recovery step is essential even when diagnostics cannot be written.
        let mut open = Vec::new();
        diagnostic_to(&mut open, format_args!("cleanup continues"));
        assert_eq!(open, b"cleanup continues\n");
    }
    #[test]
    fn parent_uid_freeze_candidate_accepts_only_app_uid_pid_paths() {
        assert_eq!(
            parent_uid_freeze_candidate(Path::new(
                "/sys/fs/cgroup/apps/uid_10395/pid_1445/cgroup.freeze"
            )),
            Some(PathBuf::from("/sys/fs/cgroup/apps/uid_10395/cgroup.freeze"))
        );
        assert_eq!(
            parent_uid_freeze_candidate(Path::new(
                "/sys/fs/cgroup/apps/uid_0/pid_1445/cgroup.freeze"
            )),
            None
        );
        assert_eq!(
            parent_uid_freeze_candidate(Path::new(
                "/sys/fs/cgroup/apps/uid_1000/pid_1445/cgroup.freeze"
            )),
            None
        );
        assert_eq!(
            parent_uid_freeze_candidate(Path::new("/sys/fs/cgroup/apps/uid_10395/cgroup.freeze")),
            None
        );
        assert_eq!(
            parent_uid_freeze_candidate(Path::new(
                "/sys/fs/cgroup/apps/uid_10395/other/cgroup.freeze"
            )),
            None
        );
    }
}

//! Read-only task rename hints via private, filtered perf event descriptors.

use super::{c_int, c_void, ioctl, is_valid_pkg_name, poll, snapshot_package_target, DaemonPollFd};
use std::ffi::c_long;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

const PERF_EVENT_OPEN: c_long = 241; // arm64 only
const PERF_SET_FILTER: std::ffi::c_ulong = 0x40082406;
const PERF_ENABLE: std::ffi::c_ulong = 0x2400;

unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn getpagesize() -> c_int;
    fn getppid() -> c_int;
    fn prctl(option: c_int, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> c_int;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> c_int;
}

// PERF_ATTR_SIZE_VER0, with PERF_SAMPLE_TID and one wake-up per sample.
#[repr(C)]
struct PerfAttr {
    kind: u32,
    size: u32,
    config: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    breakpoint_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
}

struct Ring {
    fd: OwnedFd,
    mapping: *mut u8,
    page: usize,
    tail: u64,
    clock: i32,
}

impl Drop for Ring {
    fn drop(&mut self) {
        unsafe {
            munmap(self.mapping.cast(), self.page * 2);
        }
    }
}

impl Ring {
    fn open(id: u64, cpu: c_int, filter: &std::ffi::CStr) -> io::Result<Self> {
        Self::open_for(id, -1, cpu, Some(filter))
    }

    fn open_for(
        id: u64,
        task: c_int,
        cpu: c_int,
        filter: Option<&std::ffi::CStr>,
    ) -> io::Result<Self> {
        let mut attrs = PerfAttr {
            kind: 2,  // PERF_TYPE_TRACEPOINT
            size: 64, // PERF_ATTR_SIZE_VER0
            config: id,
            sample_period: 1,
            sample_type: 2, // PERF_SAMPLE_TID
            read_format: 0,
            flags: 1, // disabled
            wakeup_events: 1,
            breakpoint_type: 0,
            config1: 0,
            config2: 0,
            branch_sample_type: 0,
            sample_regs_user: 0,
            sample_stack_user: 0,
            clockid: 0,
        };
        if !cfg!(target_arch = "aarch64") {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let open = |a: &PerfAttr| unsafe {
            syscall(
                PERF_EVENT_OPEN,
                a as *const PerfAttr,
                task,
                cpu,
                -1i32,
                8u64,
            )
        };
        // Ask for CLOCK_BOOTTIME on CPU-wide tracepoints. If unavailable
        // keep the original TID-only ABI and never invent a timestamp.
        let mut fd = -1;
        if task == -1 && filter.is_some() {
            attrs.size = 96;
            attrs.flags |= 1 << 25;
            attrs.clockid = 7;
            attrs.sample_type |= 4;
            fd = open(&attrs);
            // Some perf implementations require an NMI-safe clock.
            if fd < 0 {
                attrs.clockid = 1;
                fd = open(&attrs);
            }
        }
        if fd < 0 {
            attrs.size = 64;
            attrs.flags = 1;
            attrs.clockid = 0;
            attrs.sample_type = 2;
            fd = open(&attrs);
        }
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd as c_int) };
        if filter.is_some_and(
            |f| unsafe { ioctl(fd.as_raw_fd(), PERF_SET_FILTER, f.as_ptr().cast_mut().cast()) } < 0,
        ) {
            return Err(io::Error::last_os_error());
        }
        let page = unsafe { getpagesize() } as usize;
        if !(4096..=65536).contains(&page) || !page.is_power_of_two() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mapping = unsafe { mmap(ptr::null_mut(), page * 2, 3, 1, fd.as_raw_fd(), 0) };
        if mapping as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        let ring = Self {
            fd,
            mapping: mapping.cast(),
            page,
            tail: 0,
            clock: attrs.clockid,
        };
        // These offsets are fixed by perf_event_mmap_page. Verify the kernel's
        // actual data layout before reading the ring.
        let data_offset = unsafe { ptr::read_volatile(ring.mapping.add(1040).cast::<u64>()) };
        let data_size = unsafe { ptr::read_volatile(ring.mapping.add(1048).cast::<u64>()) };
        if data_offset != page as u64 || data_size != page as u64 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if unsafe { ioctl(ring.fd.as_raw_fd(), PERF_ENABLE, ptr::null_mut()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(ring)
    }

    fn read<const N: usize>(&self, offset: u64) -> [u8; N] {
        std::array::from_fn(|index| {
            let pos = (offset as usize).wrapping_add(index) & (self.page - 1);
            unsafe { ptr::read_volatile(self.mapping.add(self.page + pos)) }
        })
    }

    fn drain(&mut self, mut event: impl FnMut(i32) -> io::Result<()>) -> io::Result<()> {
        self.drain_timed(|pid, _| event(pid))
    }

    fn drain_timed(&mut self, mut event: impl FnMut(i32, u64) -> io::Result<()>) -> io::Result<()> {
        let head = unsafe { &*self.mapping.add(1024).cast::<AtomicU64>() }.load(Ordering::Acquire);
        if head.wrapping_sub(self.tail) > self.page as u64 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        while self.tail != head {
            if head.wrapping_sub(self.tail) < 8 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let header = self.read::<8>(self.tail);
            let kind = u32::from_ne_bytes(
                header[..4]
                    .try_into()
                    .map_err(|_| std::io::ErrorKind::InvalidData)?,
            );
            let size = u16::from_ne_bytes(
                header[6..8]
                    .try_into()
                    .map_err(|_| std::io::ErrorKind::InvalidData)?,
            ) as u64;
            if size < 8 || size > head.wrapping_sub(self.tail) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if kind == 9 && matches!(size, 16 | 24) {
                // PERF_RECORD_SAMPLE
                let ids = self.read::<8>(self.tail.wrapping_add(8));
                let pid = i32::from_ne_bytes(
                    ids[..4]
                        .try_into()
                        .map_err(|_| std::io::ErrorKind::InvalidData)?,
                );
                let tid = i32::from_ne_bytes(
                    ids[4..]
                        .try_into()
                        .map_err(|_| std::io::ErrorKind::InvalidData)?,
                );
                if pid > 0 && tid == pid {
                    let ts = if size == 24 {
                        u64::from_ne_bytes(self.read::<8>(self.tail.wrapping_add(16))) / 1000
                    } else {
                        0
                    };
                    event(pid, ts)?;
                }
            }
            self.tail = self.tail.wrapping_add(size);
        }
        unsafe { &*self.mapping.add(1032).cast::<AtomicU64>() }.store(self.tail, Ordering::Release);
        Ok(())
    }
}

fn online_cpus() -> io::Result<Vec<c_int>> {
    let text = fs::read_to_string("/sys/devices/system/cpu/online")?;
    let mut cpus = Vec::new();
    for range in text.trim().split(',') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let parse = |n: &str| n.parse::<c_int>().map_err(|_| io::ErrorKind::InvalidData);
        let (first, last) = (parse(first)?, parse(last)?);
        if first < 0 || first > last || last >= 64 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        cpus.extend(first..=last);
    }
    Ok(cpus)
}

// Detaching a per-task perf event can wait for expedited RCU on
// Android 9. Only move already-retired descriptors; never share a hot
// cursor or move the live observer. The bounded queue falls back to
// local Drop on saturation or thread startup failure.
struct RetiredRing(Ring);

// SAFETY: Ring exclusively owns its perf fd and mmap. No aliases remain
// after removal from the poll set. Closing and munmap are thread independent.
unsafe impl Send for RetiredRing {}

struct RingReaper {
    send: Option<std::sync::mpsc::SyncSender<RetiredRing>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RingReaper {
    fn new() -> Self {
        let (send, recv) = std::sync::mpsc::sync_channel::<RetiredRing>(4);
        let thread = std::thread::Builder::new()
            .name("cg-perf-close".into())
            .spawn(move || {
                while let Ok(RetiredRing(retired)) = recv.recv() {
                    drop(retired);
                }
            })
            .ok();
        Self {
            send: Some(send),
            thread,
        }
    }

    fn retire(&self, ring: Ring) {
        if let Some(tx) = &self.send {
            let _ = tx.try_send(RetiredRing(ring));
        }
    }
}

impl Drop for RingReaper {
    fn drop(&mut self) {
        drop(self.send.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// Independent app births must not displace an earlier subscription.
// The descriptor set is rebuilt only between poll calls. Events from a
// retired descriptor are consumed before a new descriptor can reuse its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchState {
    Dirty,
    Armed,
    Delivered,
    Retired,
}

struct PendingLeader {
    ring: Option<Ring>,
    exit: Option<OwnedFd>,
    pid: i32,
    birth: u64,
    expected_uid: i32,
    end: std::time::Instant,
    state: WatchState,
    reported_rejections: u8,
}
const MAX_PENDING: usize = 8;
fn matches_birth(
    pid: i32,
    birth: u64,
    uid: i32,
    expected: i32,
    now: &super::KillTarget,
    user: i32,
    pkg: &str,
) -> bool {
    pid > 0
        && birth > 0
        && now.pid == pid
        && now.start_time == birth
        && now.process == pkg
        && now.uid == uid
        && uid / 100000 == user
        && uid % 100000 >= 10000
        && expected == uid
}

fn subscribe(
    pending: &mut Vec<PendingLeader>,
    switch: Option<u64>,
    pid: i32,
    birth: u64,
    expected_uid: i32,
) {
    if let Some(old) = pending
        .iter_mut()
        .find(|p| p.pid == pid && p.birth == birth && p.state != WatchState::Retired)
    {
        if old.expected_uid != expected_uid {
            return;
        }
        // Reuse the registered switch descriptor across the speculative
        // and verified deliveries. Retiring it between them can force an
        // expedited RCU barrier right inside the specialization window.
        old.state = WatchState::Dirty;
        return;
    }
    if pending.len() >= MAX_PENDING {
        return;
    }
    // Even without perf permissions, process each framework or directory
    // hint once. No polling or repeated lookup without a fresh event.
    let ring = switch.and_then(|id| Ring::open_for(id, pid, -1, None).ok());
    let raw = unsafe { syscall(super::SYS_PIDFD_OPEN, pid as u64, 0u64) };
    let exit = (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as c_int) });
    if super::read_proc_start_time(pid) != Some(birth) {
        return;
    }
    pending.push(PendingLeader {
        ring,
        exit,
        pid,
        birth,
        expected_uid,
        end: std::time::Instant::now() + std::time::Duration::from_millis(500),
        state: WatchState::Dirty,
        reported_rejections: 0,
    });
}

#[test]
fn missing_perf_preserves_exact_birth_hints() {
    let pid = std::process::id() as i32;
    let birth = super::read_proc_start_time(pid).unwrap();
    let mut pending = Vec::new();
    subscribe(&mut pending, None, pid, birth + 1, 10010);
    assert!(pending.is_empty());
    subscribe(&mut pending, None, pid, birth, 10010);
    assert_eq!(pending.len(), 1);
    assert!(pending[0].state == WatchState::Dirty && pending[0].ring.is_none());
    pending[0].state = WatchState::Delivered;
    subscribe(&mut pending, None, pid, birth, 10011);
    assert_eq!(pending[0].state, WatchState::Delivered);
    subscribe(&mut pending, None, pid, birth, 10010);
    assert_eq!(pending[0].state, WatchState::Dirty);
    assert_eq!(pending.len(), 1);
}

#[test]
fn framework_hint_never_certifies_a_different_birth_or_name() {
    let mut now = super::KillTarget {
        pid: 23,
        uid: 10123,
        start_time: 42,
        process: "zygote64".into(),
    };
    let valid = |t: &super::KillTarget| matches_birth(23, 42, 10123, 10123, t, 0, "a.b");
    assert!(!valid(&now));
    now.process = "a.b".into();
    assert!(valid(&now));
    assert!(!matches_birth(23, 42, 10123, 10124, &now, 0, "a.b"));
    now.start_time = 43;
    assert!(!valid(&now));
    now.start_time = 42;
    now.uid = 110123;
    assert!(!valid(&now));
    now.uid = 10123;
    now.process = "a.b:push".into();
    assert!(!valid(&now));
}

// One read-only job per lane. A blocked /proc/<pid>/cmdline must
// never hold the perf reader or another leader's identity check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Birth {
    pid: i32,
    uid: i32,
    start: u64,
}

struct Lookup {
    tx: std::sync::mpsc::SyncSender<Birth>,
    result: std::os::unix::net::UnixStream,
    active: Option<(Birth, std::time::Instant)>,
}
impl Lookup {
    fn start(pkg: &str, user: i32) -> io::Result<Self> {
        let (result, mut worker) = std::os::unix::net::UnixStream::pair()?;
        let (tx, rx) = std::sync::mpsc::sync_channel::<Birth>(1);
        let pkg = pkg.to_owned();
        std::thread::Builder::new()
            .name("cg-identity".into())
            .spawn(move || {
                while let Ok(key) = rx.recv() {
                    let decision = verify_main(key, &pkg, user);
                    if worker.write_all(&[decision]).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            tx,
            result,
            active: None,
        })
    }
    fn finish(&mut self) -> io::Result<(Birth, u8, u128)> {
        use std::io::Read;
        let mut b = [0u8];
        self.result.read_exact(&mut b)?;
        let (key, start) = self.active.take().ok_or(io::ErrorKind::InvalidData)?;
        Ok((key, b[0], start.elapsed().as_micros()))
    }
}
const VERIFIED: u8 = 1;
const ZYGOTE: u8 = 2;
const SPECIALIZING: u8 = 3;
const OTHER_NAME: u8 = 4;
const UNREADABLE: u8 = 5;
const IDENTITY_CHANGED: u8 = 6;

fn verify_main(key: Birth, pkg: &str, user: i32) -> u8 {
    let mut reason = IDENTITY_CHANGED;
    let snapshot = super::snapshot_observed(key.pid, pkg, user, Some(key.uid), |name| {
        reason = match name {
            "zygote" | "zygote64" => ZYGOTE,
            "<pre-initialized>" => SPECIALIZING,
            "" => UNREADABLE,
            _ => OTHER_NAME,
        };
    });
    if snapshot.is_ok_and(|identity| {
        let uid = super::parse_status_uid_c(key.pid);
        matches_birth(key.pid, key.start, uid, key.uid, &identity, user, pkg)
            && super::read_proc_start_time(key.pid) == Some(key.start)
    }) {
        VERIFIED
    } else {
        reason
    }
}
fn available_lane(active: impl Iterator<Item = Option<Birth>>, key: Birth) -> Option<usize> {
    let mut free = None;
    for (i, current) in active.enumerate() {
        if current == Some(key) {
            return None;
        }
        if current.is_none() && free.is_none() {
            free = Some(i);
        }
    }
    free
}
#[test]
fn parallel_identity_keeps_duplicate_dirty_until_completion() {
    let a = Birth {
        pid: 11,
        uid: 10010,
        start: 42,
    };
    let b = Birth { pid: 12, ..a };
    let first = [Some(a), None];
    assert_eq!(available_lane(first.into_iter(), a), None);
    assert_eq!(available_lane(first.into_iter(), b), Some(1));
    assert_eq!(
        available_lane([Some(a), Some(b)].into_iter(), Birth { start: 43, ..a }),
        None
    );
    assert_eq!(available_lane([None, Some(b)].into_iter(), a), Some(0));
    assert_ne!(a, Birth { start: 43, ..a });
    assert_ne!(a, Birth { uid: 110010, ..a });
}

pub(super) fn boot_us() -> u64 {
    clock_us(7)
}

fn clock_us(clock: i32) -> u64 {
    unsafe extern "C" {
        fn clock_gettime(id: i32, ts: *mut i64) -> i32;
    }
    let mut time = [0i64; 2];
    if unsafe { clock_gettime(clock, time.as_mut_ptr()) } != 0 {
        return 0;
    }
    (time[0] as u64) * 1_000_000 + (time[1] as u64) / 1000
}

// cgroup names are hints only. An Android UID can be reused, a leaf can
// outlive its task and a PID can be attached before specialization.
struct GroupSource {
    events: fs::File,
    uid: i32,
    roots: Vec<(i32, String)>,
    groups: Vec<i32>,
}
impl GroupSource {
    fn add(&self, path: &str) -> Option<i32> {
        let path = std::ffi::CString::new(path).ok()?;
        // IN_CREATE | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW
        let wd = unsafe {
            speedbackup_native_rs::inotify_add_watch(
                self.events.as_raw_fd(),
                path.as_ptr(),
                0x03000180,
            )
        };
        (wd >= 0).then_some(wd)
    }
    fn new(uid: i32, user: i32) -> Option<Self> {
        use speedbackup_native_rs::{inotify_init1, IN_CLOEXEC, IN_NONBLOCK};
        if uid / 100000 != user || uid % 100000 < 10000 {
            return None;
        }
        let fd = unsafe { inotify_init1(IN_CLOEXEC | IN_NONBLOCK) };
        if fd < 0 {
            return None;
        }
        let mut source = Self {
            events: unsafe { fs::File::from_raw_fd(fd) },
            uid,
            roots: Vec::new(),
            groups: Vec::new(),
        };
        for base in [
            "/acct",
            "/sys/fs/cgroup/apps",
            "/sys/fs/cgroup/app",
            "/sys/fs/cgroup",
        ] {
            if let Some(wd) = source.add(base) {
                source.roots.push((wd, format!("{base}/uid_{uid}")));
            }
        }
        source.rearm(false, &mut Vec::new());
        (!source.roots.is_empty()).then_some(source)
    }
    fn rearm(&mut self, scan: bool, pids: &mut Vec<i32>) {
        self.groups.clear();
        for (_, dir) in &self.roots {
            if let Some(wd) = self.add(dir) {
                self.groups.push(wd);
                if scan {
                    if let Ok(entries) = fs::read_dir(dir) {
                        for entry in entries.flatten() {
                            if let Some(pid) = leaf_pid(&entry.file_name().to_string_lossy()) {
                                if !pids.contains(&pid) {
                                    pids.push(pid);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    fn read(&mut self) -> io::Result<Vec<i32>> {
        use std::io::Read;
        let mut buf = [0u8; 4096];
        let bytes = self.events.read(&mut buf)?;
        let mut pos = 0;
        let mut pids = Vec::new();
        let mut rearm = false;
        while pos + 16 <= bytes {
            let word = |i| u32::from_ne_bytes(std::array::from_fn(|n| buf[i + n]));
            let wd = word(pos) as i32;
            let mask = word(pos + 4);
            let len = word(pos + 12) as usize;
            pos += 16;
            if len > bytes - pos {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let name = std::str::from_utf8(&buf[pos..pos + len])
                .unwrap_or("")
                .trim_end_matches('\0');
            pos += len;
            if mask & 0xc000 != 0
                || (self.roots.iter().any(|(n, _)| *n == wd) && name == format!("uid_{}", self.uid))
            {
                rearm = true;
            }
            if mask & 0x40000000 != 0 && self.groups.contains(&wd) {
                if let Some(pid) = leaf_pid(name) {
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
            }
        }
        if rearm {
            self.rearm(true, &mut pids);
        }
        Ok(pids)
    }
}
fn leaf_pid(name: &str) -> Option<i32> {
    let digits = name.strip_prefix("pid_")?;
    if !digits.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    digits.parse::<i32>().ok().filter(|&pid| pid > 1)
}
#[test]
fn group_event_is_only_a_numeric_pid_hint() {
    assert_eq!(leaf_pid("pid_246"), Some(246));
    for bad in [
        "pid_1",
        "uid_12345",
        "pid_-5",
        "pid_+22",
        "pid_12/sub",
        "pid_4294967295",
        "pid_",
    ] {
        assert_eq!(leaf_pid(bad), None);
    }
}

pub(super) fn watch(pkg: &str, user: i32, owner: i32, target_uid: i32) -> io::Result<()> {
    if !is_valid_pkg_name(pkg) || user < 0 || owner <= 1 || unsafe { getppid() } != owner {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The child is owned by the Dex process and exits if that owner dies.
    if unsafe { prctl(1, 15, 0, 0, 0) } < 0 || unsafe { getppid() } != owner {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let id = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .into_iter()
        .find_map(|root| fs::read_to_string(format!("{root}/events/task/task_rename/id")).ok())
        .and_then(|text| text.trim().parse::<u64>().ok());
    if !pkg.is_ascii() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Android's process leader uses the tail of argv[0] for TASK_COMM_LEN.
    // A colliding short name is only a hint. Recheck full cmdline and UID.
    let suffix = &pkg[pkg.len().saturating_sub(15)..];
    let filter = std::ffi::CString::new(format!("newcomm == \"{suffix}\""))
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    // A CPU can go offline between discovery and perf_event_open. Retain
    // usable CPUs and keep the independent Android event sources live.
    let mut rings = online_cpus()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|cpu| Ring::open(id?, cpu, &filter).ok())
        .collect::<Vec<_>>();
    let mut fds: Vec<_> = rings
        .iter()
        .map(|ring| DaemonPollFd {
            fd: ring.fd.as_raw_fd(),
            events: 1,
            revents: 0,
        })
        .collect();
    // A bound callback can race the final argv rewrite. Use a private
    // scheduling event on that one task as a second wakeup source.
    let switch = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .into_iter()
        .find_map(|root| fs::read_to_string(format!("{root}/events/sched/sched_switch/id")).ok())
        .and_then(|text| text.trim().parse::<u64>().ok());
    let mut groups = GroupSource::new(target_uid, user);
    let mut lanes: Vec<Lookup> = (0..2)
        .filter_map(|_| Lookup::start(pkg, user).ok())
        .collect();
    let reaper = RingReaper::new();
    let mut pending: Vec<PendingLeader> = Vec::with_capacity(MAX_PENDING);
    // Sibling processes can publish accounting leaves before the main
    // process renames. Keep a bounded set of hints, never authorization.
    // Eviction falls through to the full identity lookup.
    let mut births = BirthHints::default();
    let mut first = 0usize;
    // stdin().lock() may read ahead across several atomic pipe frames.
    // Polling the fd would then miss a buffered request until another
    // event arrives. Read exactly one frame from the unbuffered pipe.
    let mut requests = unsafe { std::fs::File::from_raw_fd(0) };
    let mut input = requests.as_raw_fd();
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "CGFREEZER_CAPS renameCpus={} switchTrace={} identityLanes={} groupRoots={} perfClock={}",
        rings.len(),
        switch.is_some(),
        lanes.len(),
        groups.as_ref().map_or(0, |g| g.roots.len()),
        rings.first().map_or(0, |r| r.clock)
    )?;
    if rings.is_empty() {
        writeln!(out, "CGFREEZER_HINT_READY")?;
    } else {
        writeln!(out, "CGFREEZER_RENAME_READY")?;
    }
    out.flush()?;
    loop {
        fds.truncate(rings.len());
        fds.push(DaemonPollFd {
            fd: input,
            events: 1,
            revents: 0,
        });
        let now = std::time::Instant::now();
        let mut parked = 0;
        for i in (0..pending.len()).rev() {
            if pending[i].state == WatchState::Delivered {
                parked += 1;
                if parked > 2 || pending[i].ring.is_none() {
                    pending[i].state = WatchState::Retired;
                }
            }
            if pending[i].state == WatchState::Retired || pending[i].end <= now {
                if let Some(ring) = pending.swap_remove(i).ring {
                    reaper.retire(ring);
                }
            }
        }
        let timeout = pending
            .iter()
            .map(|p| p.end.saturating_duration_since(now).as_millis().max(1) as i32)
            .min()
            .unwrap_or(-1);
        for p in &pending {
            fds.push(DaemonPollFd {
                fd: if p.state == WatchState::Delivered {
                    -1
                } else {
                    p.ring.as_ref().map_or(-1, |r| r.fd.as_raw_fd())
                },
                events: 1,
                revents: 0,
            });
        }
        let exit_base = fds.len();
        for p in &pending {
            fds.push(DaemonPollFd {
                fd: p.exit.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: 1,
                revents: 0,
            });
        }
        let group_fd = fds.len();
        fds.push(DaemonPollFd {
            fd: groups.as_ref().map_or(-1, |g| g.events.as_raw_fd()),
            events: 1,
            revents: 0,
        });
        let lane_base = fds.len();
        for lane in &lanes {
            fds.push(DaemonPollFd {
                fd: lane.result.as_raw_fd(),
                events: 1,
                revents: 0,
            });
        }
        if unsafe { poll(fds.as_mut_ptr(), fds.len(), timeout) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        let request = fds[rings.len()].revents;
        for (p, fd) in pending.iter_mut().zip(&fds[rings.len() + 1..]) {
            if fd.revents == 0 {
                continue;
            }
            if fd.revents == 1 && p.ring.as_mut().is_some_and(|r| r.drain(|_| Ok(())).is_ok()) {
                p.state = WatchState::Dirty;
            } else {
                p.state = WatchState::Retired;
            }
        }
        for (p, fd) in pending.iter_mut().zip(&fds[exit_base..group_fd]) {
            if fd.revents & (1 | 16) != 0 {
                p.state = WatchState::Retired;
            } else if fd.revents != 0 {
                p.exit = None;
            }
        }
        if fds[group_fd].revents != 0 {
            if let Some(source) = groups.as_mut() {
                match source.read() {
                    Ok(ids) => {
                        for pid in ids {
                            if let Some(start) = super::read_proc_start_time(pid).filter(|&b| b > 0)
                            {
                                let uid = super::parse_status_uid_c(pid);
                                if uid == 0 || uid == target_uid {
                                    births.note(pid, start);
                                    subscribe(&mut pending, switch, pid, start, target_uid);
                                }
                            }
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                        ) => {}
                    Err(_) => groups = None,
                }
            }
        }
        if request & 1 != 0 {
            // One atomic pipe write per request. A broken frame disables
            // only the supplementary source, never the rename reader.
            let mut frame = [0u8; 12];
            if io::Read::read_exact(&mut requests, &mut frame).is_err() {
                input = -1;
            } else {
                let pid = i32::from_be_bytes(
                    frame[..4]
                        .try_into()
                        .map_err(|_| std::io::ErrorKind::InvalidData)?,
                );
                let supplied = u64::from_be_bytes(
                    frame[4..]
                        .try_into()
                        .map_err(|_| std::io::ErrorKind::InvalidData)?,
                );
                let uid = if pid > 0 {
                    super::parse_status_uid_c(pid)
                } else {
                    -1
                };
                let birth = if pid > 0 {
                    super::read_proc_start_time(pid).unwrap_or(0)
                } else {
                    0
                };
                let app = uid / 100000 == user
                    && uid % 100000 >= 10000
                    && (target_uid < 0 || uid == target_uid);
                // Negative values carry an Android main-start UID. This is
                // only a hint to subscribe, never a freeze instruction.
                if let Some(expected) = (supplied as i64)
                    .checked_neg()
                    .and_then(|v| i32::try_from(v).ok())
                    .filter(|&v| v > 0)
                {
                    if birth > 0
                        && expected / 100000 == user
                        && expected % 100000 >= 10000
                        && (target_uid < 0 || expected == target_uid)
                        && (uid == 0 || uid == expected)
                    {
                        births.note(pid, birth);
                        subscribe(&mut pending, switch, pid, birth, expected);
                    }
                } else if birth > 0 && supplied == 0 && (uid == 0 || app) {
                    births.note(pid, birth);
                } else if birth > 0 && app && supplied == birth {
                    subscribe(&mut pending, switch, pid, birth, uid);
                }
            }
        } else if request != 0 {
            input = -1;
        }
        if input < 0 && groups.is_none() && rings.is_empty() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut verified = Vec::new();
        let mut candidates = Vec::new();
        for (lane, fd) in lanes.iter_mut().zip(&fds[lane_base..]) {
            if fd.revents == 0 {
                continue;
            }
            let (key, decision, lookup_us) = lane.finish()?;
            // A late completion cannot retire a different birth or
            // supersede a newer rename. A failed lookup leaves any
            // mid-flight scheduling hint armed for immediate dispatch.
            if decision != VERIFIED {
                if let Some(p) = pending.iter_mut().find(|p| {
                    p.pid == key.pid
                        && p.birth == key.start
                        && p.expected_uid == key.uid
                        && p.state != WatchState::Retired
                }) {
                    let bit = 1u8.checked_shl(decision.into()).unwrap_or(0);
                    if p.reported_rejections & bit == 0 {
                        p.reported_rejections |= bit;
                        let phase = match decision {
                            ZYGOTE => "zygote",
                            SPECIALIZING => "specializing",
                            OTHER_NAME => "other",
                            UNREADABLE => "unreadable",
                            _ => "identity",
                        };
                        writeln!(out, "CGFREEZER_TIMING pid={} birth={} rejectedBootUs={} phase={phase} lookupUs={lookup_us}",
                            key.pid, key.start, boot_us())?;
                    }
                    if p.ring.is_none() && p.state == WatchState::Armed {
                        p.state = WatchState::Retired;
                    }
                }
                continue;
            }
            if let Some(p) = pending.iter().find(|p| {
                p.state != WatchState::Retired
                    && p.pid == key.pid
                    && p.birth == key.start
                    && p.expected_uid == key.uid
            }) {
                if super::read_proc_start_time(p.pid) == Some(key.start)
                    && super::parse_status_uid_c(p.pid) == key.uid
                {
                    writeln!(
                        out,
                        "CGFREEZER_RENAME_PID {} {} {}",
                        key.pid, key.uid, key.start
                    )?;
                    out.flush()?;
                    verified.push((key.pid, key.start));
                    writeln!(
                        out,
                        "CGFREEZER_TIMING pid={} birth={} verifiedBootUs={} lookupUs={lookup_us}",
                        key.pid,
                        key.start,
                        boot_us()
                    )?;
                }
            }
        }
        for (fd, ring) in fds.iter().zip(&mut rings) {
            if fd.revents & (8 | 16 | 32) != 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if fd.revents & 1 == 0 {
                continue;
            }
            let clock = ring.clock;
            let mut timing = Vec::new();
            ring.drain_timed(|pid, kernel_us| {
                if kernel_us > 0 && clock != 0 {
                    let received = clock_us(clock);
                    if received >= kernel_us {
                        timing.push((pid, kernel_us, received));
                    }
                }
                // Begin Android audio and session checks concurrently
                // with the authoritative full argv lookup in the daemon.
                // Only a matching kernel rename + /acct birth may use
                // this route. The daemon rejects suffix collisions.
                if let Some(birth) = births.get(pid) {
                    let uid = super::parse_status_uid_c(pid);
                    if uid / 100000 == user
                        && uid % 100000 >= 10000
                        && (target_uid < 0 || target_uid == uid)
                        && super::read_proc_start_time(pid) == Some(birth)
                    {
                        if verified.contains(&(pid, birth)) || candidates.contains(&(pid, birth)) {
                            return Ok(());
                        }
                        candidates.push((pid, birth));
                        writeln!(out, "CGFREEZER_RENAME_CANDIDATE {pid} {uid} {birth}")?;
                        out.flush()?;
                        // A comm hint can still have zygote argv. Keep the
                        // birth armed across the Java/daemon round trip. A
                        // failed candidate must not lose the switch at which
                        // the real argv becomes readable. Only a verified
                        // main identity may retire this subscription.
                        subscribe(&mut pending, switch, pid, birth, uid);
                        return Ok(());
                    }
                }
                // Subscribe before the first potentially blocking argv read.
                // A saturated or unavailable pool uses the checked inline path.
                if !lanes.is_empty() {
                    let uid = super::parse_status_uid_c(pid);
                    if target_uid >= 0 && uid > 0 && uid != target_uid {
                        return Ok(());
                    }
                    if uid / 100000 == user && uid % 100000 >= 10000 {
                        if let Some(birth) = super::read_proc_start_time(pid).filter(|&v| v > 0) {
                            subscribe(&mut pending, switch, pid, birth, uid);
                            if pending.iter().any(|p| {
                                p.state != WatchState::Retired
                                    && p.pid == pid
                                    && p.birth == birth
                                    && p.expected_uid == uid
                            }) {
                                return Ok(());
                            }
                        }
                    }
                }
                if let Some(identity) =
                    snapshot_package_target(pid, pkg, user).filter(|target| target.process == pkg)
                {
                    writeln!(
                        out,
                        "CGFREEZER_RENAME_PID {} {} {}",
                        pid, identity.uid, identity.start_time
                    )?;
                    out.flush()?;
                    verified.push((pid, identity.start_time));
                } else if pending.len() < MAX_PENDING {
                    // task_rename can precede publication of argv. Arm the
                    // exact leader now, then re-read after subscription and
                    // scheduling events, without waiting for another rename.
                    let uid = super::parse_status_uid_c(pid);
                    if uid / 100000 == user && uid % 100000 >= 10000 {
                        if let Some(birth) = super::read_proc_start_time(pid).filter(|&b| b > 0) {
                            subscribe(&mut pending, switch, pid, birth, uid);
                        }
                    }
                }
                Ok(())
            })?;
            for (pid, kernel, received) in timing {
                writeln!(out,"CGFREEZER_TIMING pid={pid} clock={clock} kernelUs={kernel} rustUs={received} ingressUs={}",received-kernel)?;
            }
        }
        // Dispatch from the last grant so noisy leaders cannot indefinitely
        // consume both lookup lanes. Poll fd indices remain stable.
        let count = pending.len();
        let begin = first;
        for offset in 0..count {
            let index = (begin + offset) % count;
            let p = &mut pending[index];
            let (pid, birth) = (p.pid, p.birth);
            if p.state == WatchState::Retired {
                continue;
            }
            if verified.contains(&(pid, birth)) {
                p.state = WatchState::Delivered;
            }
            if p.state != WatchState::Dirty {
                continue;
            }
            if !lanes.is_empty() {
                let uid = p.expected_uid;
                let key = Birth {
                    pid,
                    uid,
                    start: birth,
                };
                if let Some(index) =
                    available_lane(lanes.iter().map(|lane| lane.active.map(|(k, _)| k)), key)
                {
                    first = (begin + offset + 1) % count;
                    let lane = &mut lanes[index];
                    let began = std::time::Instant::now();
                    lane.tx
                        .try_send(key)
                        .map_err(|_| io::ErrorKind::BrokenPipe)?;
                    lane.active = Some((key, began));
                    p.state = WatchState::Armed;
                }
                continue;
            }
            p.state = WatchState::Armed;
            let uid = p.expected_uid;
            if verify_main(
                Birth {
                    pid,
                    uid,
                    start: birth,
                },
                pkg,
                user,
            ) == VERIFIED
            {
                writeln!(out, "CGFREEZER_RENAME_PID {pid} {uid} {birth}")?;
                out.flush()?;
                p.state = WatchState::Delivered;
            } else if p.ring.is_none() {
                p.state = WatchState::Retired;
            }
        }
    }
}

// A Binder transaction may finish on a pool thread while the main
// thread sleeps. Notifications only trigger another checked ioctl.
struct ReplyRegistration {
    wake: std::os::unix::net::UnixStream,
    builder: Option<std::thread::JoinHandle<Vec<RetiredRing>>>,
}

impl Drop for ReplyRegistration {
    fn drop(&mut self) {
        if let Some(builder) = self.builder.take() {
            let _ = builder.join();
        }
    }
}

pub(super) struct BinderProgress(Vec<Ring>, Option<OwnedFd>, Option<ReplyRegistration>);
// SAFETY: this type exclusively owns the perf fds and mmap regions.
// Neither the mappings nor their cursors have thread affinity. Ownership
// moves only after joining the builder. No shared access or Sync impl.
unsafe impl Send for BinderProgress {}

impl BinderProgress {
    pub(super) fn new(pid: i32) -> Option<Self> {
        if pid <= 0 {
            return None;
        }
        let id = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
            .into_iter()
            .find_map(|root| {
                fs::read_to_string(format!("{root}/events/binder/binder_ioctl_done/id")).ok()
            })?
            .trim()
            .parse()
            .ok()?;
        // A Binder pool thread can deliver its reply and immediately
        // block in the read portion of the same ioctl. ioctl_done alone
        // would then defer verification until the next incoming call.
        // Arm these sources before polling. The caller retries after arming.
        let switch = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
            .into_iter()
            .find_map(|root| {
                fs::read_to_string(format!("{root}/events/sched/sched_switch/id")).ok()
            })
            .and_then(|text| text.trim().parse::<u64>().ok());
        let mut rings = vec![Ring::open_for(id, pid, -1, None).ok()?];
        let mut tids = vec![pid];
        let mut clients = Vec::new();
        if let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) {
            for task in tasks.flatten().take(128) {
                let Some(tid) = task
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<i32>().ok())
                else {
                    continue;
                };
                if tid <= 0 || tid == pid {
                    continue;
                }
                let Ok(name) = fs::read_to_string(task.path().join("comm")) else {
                    continue;
                };
                if !name.to_ascii_lowercase().starts_with("binder:") {
                    if clients.len() < 16 {
                        clients.push(tid);
                    }
                } else if tids.len() < 9 {
                    if let Ok(ring) = Ring::open_for(id, tid, -1, None) {
                        rings.push(ring);
                        tids.push(tid);
                    }
                }
                if tids.len() == 9 && clients.len() == 16 {
                    break;
                }
            }
        }
        // A thread can receive its reply and continue working in the
        // same time slice. Use delivery as another hint without waiting
        // for a context switch or ioctl return. No transaction data is
        // sampled. The same checked BINDER_FREEZE remains mandatory.
        let delivery = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
            .into_iter()
            .find_map(|root| {
                fs::read_to_string(format!(
                    "{root}/events/binder/binder_transaction_received/id"
                ))
                .ok()
            })
            .and_then(|text| text.trim().parse::<u64>().ok());
        for event in [switch, delivery].into_iter().flatten() {
            for &tid in &tids {
                if let Ok(ring) = Ring::open_for(event, tid, -1, None) {
                    rings.push(ring);
                }
            }
        }
        // A synchronous call may be issued by an ordinary app thread.
        // Returning from that ioctl need not wake the leader or pool.
        // Observe only ioctl completion for these clients, never their
        // scheduler traffic. As with replies, this is a recheck hint only.
        for tid in clients {
            if let Ok(ring) = Ring::open_for(id, tid, -1, None) {
                rings.push(ring);
            }
        }
        let raw = unsafe { syscall(super::SYS_PIDFD_OPEN, pid as u64, 0u64) };
        let exit = (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as c_int) });
        Some(Self(rings, exit, None))
    }

    // A reply to a worker (including one created after the thread
    // snapshot) can make progress without waking the leader or Binder
    // pool. Only after two quick EAGAINs, arm a PID-filtered reply probe.
    // No transaction payload is sampled. The caller retries immediately
    // after registration to close the subscription race.
    pub(super) fn arm_replies(&mut self, pid: i32, parallel: bool) {
        if parallel {
            if let Ok((wake, done)) = std::os::unix::net::UnixStream::pair() {
                // EOF announces completion even on unwind. Keep polling
                // the existing per-thread sources while CPU filters attach.
                let builder =
                    std::thread::Builder::new()
                        .name("cg-replies".into())
                        .spawn(move || {
                            let rings = Self::reply_rings(pid)
                                .into_iter()
                                .map(RetiredRing)
                                .collect();
                            drop(done);
                            rings
                        });
                if let Ok(builder) = builder {
                    self.2 = Some(ReplyRegistration {
                        wake,
                        builder: Some(builder),
                    });
                    return;
                }
            }
        }
        self.0.extend(Self::reply_rings(pid));
    }

    fn reply_rings(pid: i32) -> Vec<Ring> {
        if pid <= 0 {
            return Vec::new();
        }
        let Some(id) = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
            .into_iter()
            .find_map(|root| {
                fs::read_to_string(format!("{root}/events/binder/binder_transaction/id")).ok()
            })
            .and_then(|value| value.trim().parse::<u64>().ok())
        else {
            return Vec::new();
        };
        let Ok(cpus) = online_cpus() else {
            return Vec::new();
        };
        let Ok(filter) = std::ffi::CString::new(format!("to_proc == {pid} && reply == 1")) else {
            return Vec::new();
        };
        let mut rings = Vec::new();
        for cpu in cpus.into_iter().take(16) {
            if let Ok(ring) = Ring::open(id, cpu, &filter) {
                rings.push(ring);
            }
        }
        rings
    }

    // Legacy freezer.state recomputes completion when read. A target
    // scheduling out is a hint to re-read, never a completion receipt.
    pub(super) fn freezer_tasks(state: &str) -> Option<Self> {
        let group = std::path::Path::new(state).parent()?;
        let id = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
            .into_iter()
            .find_map(|root| {
                fs::read_to_string(format!("{root}/events/sched/sched_switch/id")).ok()
            })?
            .trim()
            .parse()
            .ok()?;
        let mut rings = Vec::new();
        for row in fs::read_to_string(group.join("tasks")).ok()?.lines() {
            if rings.len() == 32 {
                return None;
            }
            let tid = row.parse::<i32>().ok()?;
            if tid <= 0 {
                return None;
            }
            rings.push(Ring::open_for(id, tid, -1, None).ok()?);
        }
        (!rings.is_empty()).then_some(Self(rings, None, None))
    }

    pub(super) fn wait(&mut self, remaining: std::time::Duration) -> bool {
        let mut fds: Vec<_> = self
            .0
            .iter()
            .map(|ring| DaemonPollFd {
                fd: ring.fd.as_raw_fd(),
                events: 1,
                revents: 0,
            })
            .collect();
        if let Some(exit) = &self.1 {
            fds.push(DaemonPollFd {
                fd: exit.as_raw_fd(),
                events: 1,
                revents: 0,
            });
        }
        let registration = fds.len();
        if let Some(reply) = &self.2 {
            fds.push(DaemonPollFd {
                fd: reply.wake.as_raw_fd(),
                events: 1,
                revents: 0,
            });
        }
        let ms = remaining.as_millis().min(i32::MAX as u128) as i32;
        if ms == 0 || unsafe { poll(fds.as_mut_ptr(), fds.len(), ms) } <= 0 {
            return false;
        }
        if self.1.is_some() && fds[self.0.len()].revents != 0 {
            return false;
        }
        if fds.get(registration).is_some_and(|fd| fd.revents != 0) {
            let Some(mut reply) = self.2.take() else {
                return false;
            };
            if let Some(builder) = reply.builder.take() {
                if let Ok(extra) = builder.join() {
                    self.0.extend(extra.into_iter().map(|r| r.0));
                }
            }
            // Neither completion nor descriptor readiness proves a freeze.
            // Exit poll and force the caller through its verified barrier.
            return true;
        }
        let mut progress = false;
        for (fd, ring) in fds.iter().zip(&mut self.0) {
            if fd.revents & (8 | 16 | 32) != 0 {
                return false;
            }
            if fd.revents & 1 != 0 {
                if ring.drain(|_| Ok(())).is_err() {
                    return false;
                }
                progress = true;
            }
        }
        progress
    }
}

#[test]
fn reply_setup_wakes_poll_without_certifying_a_barrier() {
    let (wake, done) = std::os::unix::net::UnixStream::pair().unwrap();
    let builder = std::thread::spawn(move || {
        drop(done);
        Vec::new()
    });
    let mut hint = BinderProgress(
        Vec::new(),
        None,
        Some(ReplyRegistration {
            wake,
            builder: Some(builder),
        }),
    );
    assert!(hint.wait(std::time::Duration::from_secs(1)));
    assert!(hint.2.is_none() && hint.0.is_empty());
    assert!(!hint.wait(std::time::Duration::ZERO));
}

// Keep descriptors alive until the receipt. Releasing a perf ring can
// itself wait for RCU. Only the original leader supplies rename events.
pub(super) struct LeaderRename(Ring, OwnedFd);
impl LeaderRename {
    pub(super) fn arm(pid: i32) -> Option<Self> {
        let id = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
            .into_iter()
            .find_map(|root| fs::read_to_string(format!("{root}/events/task/task_rename/id")).ok())?
            .trim()
            .parse()
            .ok()?;
        let raw = unsafe { syscall(super::SYS_PIDFD_OPEN, pid as u64, 0u64) };
        if raw < 0 {
            return None;
        }
        let exit = unsafe { OwnedFd::from_raw_fd(raw as c_int) };
        Some(Self(Ring::open_for(id, pid, -1, None).ok()?, exit))
    }

    pub(super) fn changed(&mut self, pid: i32, peer: i32, remaining: std::time::Duration) -> bool {
        let mut fds = [
            DaemonPollFd {
                fd: self.0.fd.as_raw_fd(),
                events: 1,
                revents: 0,
            },
            DaemonPollFd {
                fd: self.1.as_raw_fd(),
                events: 1,
                revents: 0,
            },
            DaemonPollFd {
                fd: peer,
                events: 0,
                revents: 0,
            },
        ];
        let ms = remaining.as_millis().min(i32::MAX as u128) as i32;
        if peer < 0
            || ms == 0
            || unsafe { poll(fds.as_mut_ptr(), fds.len(), ms) } != 1
            || fds[0].revents != 1
        {
            return false;
        }
        let mut leader = false;
        self.0
            .drain(|seen| {
                leader |= seen == pid;
                Ok(())
            })
            .is_ok()
            && leader
    }
}

#[derive(Default)]
struct BirthHints(std::collections::VecDeque<(i32, u64)>);

impl BirthHints {
    fn note(&mut self, pid: i32, birth: u64) {
        self.0.retain(|entry| entry.0 != pid);
        if self.0.len() == 32 {
            self.0.pop_front();
        }
        self.0.push_back((pid, birth));
    }

    // A transient argv can invalidate the first admission. Keep the
    // accounting hint for subsequent kernel renames, so the reader
    // need not fault in remote argv before waking the daemon. Every
    // dispatch rechecks birth and UID and requires full daemon admission.
    fn get(&self, pid: i32) -> Option<u64> {
        self.0
            .iter()
            .rev()
            .find(|entry| entry.0 == pid)
            .map(|entry| entry.1)
    }
}

#[test]
fn overlapping_birth_hints_are_reusable_and_bounded() {
    let mut hints = BirthHints::default();
    hints.note(1, 10);
    hints.note(2, 12);
    assert_eq!(hints.get(1), Some(10));
    assert_eq!(hints.get(1), Some(10));
    hints.note(2, 20);
    assert_eq!(hints.get(2), Some(20));
    assert_eq!(hints.get(2), Some(20));
    for pid in 1..=33 {
        hints.note(pid, pid as u64);
    }
    assert_eq!(hints.get(1), None);
    assert_eq!(hints.get(2), Some(2));
}

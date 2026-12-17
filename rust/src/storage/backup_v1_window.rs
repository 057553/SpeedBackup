//! Read-only freezer evidence for an exclusive Android 9 app. V1 lacks the
//! v2 event fd, so a state snapshot alone must never authorize publication.
use super::*;
use speedbackup_native_rs::{inotify_add_watch, inotify_init1, syscall, IN_CLOEXEC, IN_NONBLOCK};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;

#[path = "backup_v1_credentials.rs"]
mod credentials;

const TRACE_ROOTS: [&str; 2] = [
    "/sys/kernel/tracing/events",
    "/sys/kernel/debug/tracing/events",
];
const PERF_EVENT_OPEN_ARM64: i64 = 241;
const PERF_SET_FILTER: c_ulong = 0x4008_2406;
const PERF_ENABLE: c_ulong = 0x2400;
const PERF_CLOEXEC: i64 = 8;
const STATE_CHANGES: u32 = 0x0000_0c06; // MODIFY, ATTRIB, DELETE_SELF, MOVE_SELF
const NETLINK_KOBJECT_UEVENT: i32 = 15;
const TRACE_FILTER_LIMIT: usize = 4096;

#[repr(C)]
struct UeventAddress {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

unsafe extern "C" {
    fn recvfrom(
        fd: i32,
        buf: *mut c_void,
        size: usize,
        flags: i32,
        addr: *mut c_void,
        len: *mut u32,
    ) -> isize;
}

fn watch_cpu_hotplug() -> io::Result<File> {
    let af_netlink = 16;
    let fd = unsafe {
        socket(
            af_netlink,
            2 | IN_CLOEXEC | IN_NONBLOCK,
            NETLINK_KOBJECT_UEVENT,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let addr = UeventAddress {
        family: af_netlink as u16,
        pad: 0,
        pid: 0,
        groups: 1,
    };
    if unsafe {
        bind(
            fd,
            std::ptr::addr_of!(addr).cast(),
            std::mem::size_of::<UeventAddress>() as u32,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn verify_cpu_events(file: &File) -> io::Result<()> {
    let mut packet = [0u8; 8192];
    for _ in 0..1024 {
        let mut origin = UeventAddress {
            family: 0,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        let mut size = std::mem::size_of::<UeventAddress>() as u32;
        let n = unsafe {
            recvfrom(
                file.as_raw_fd(),
                packet.as_mut_ptr().cast(),
                packet.len(),
                0x20,
                std::ptr::addr_of_mut!(origin).cast(),
                &mut size,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock {
                Ok(())
            } else {
                Err(e)
            };
        }
        if size != std::mem::size_of::<UeventAddress>() as u32 || origin.family != 16 {
            return Err(invalid());
        }
        if origin.pid != 0 {
            continue;
        }
        let msg = packet.get(..n as usize).ok_or_else(invalid)?;
        if msg.last() != Some(&0) {
            return Err(invalid());
        }
        let field = |name: &[u8]| msg.split(|&byte| byte == 0).any(|part| part == name);
        if field(b"SUBSYSTEM=cpu") && (field(b"ACTION=offline") || field(b"ACTION=online")) {
            return Err(io::Error::other("v1_cpu_hotplug"));
        }
    }
    Err(io::Error::other("v1_cpu_event_backlog"))
}

// Native arm64 and compat ARM credential syscalls.
const CREDENTIAL_SYSCALLS: [i32; 12] = [23, 70, 138, 145, 146, 147, 151, 164, 203, 208, 213, 215];
const SYS_ENTER: &str = "raw_syscalls/sys_enter";
const SYS_EXIT: &str = "raw_syscalls/sys_exit";

#[repr(C)]
struct PerfAttr {
    kind: u32,
    size: u32,
    event_id: u64,
    sample_period: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup: u32,
    lower: u32,
    config1: u64,
}

struct Counter {
    file: File,
    baseline: u64,
    source: &'static str,
}

impl Counter {
    fn open(event: u64, cpu: i32, filter: &CString, source: &'static str) -> io::Result<Self> {
        let attr = PerfAttr {
            kind: 2, // PERF_TYPE_TRACEPOINT
            size: std::mem::size_of::<PerfAttr>() as u32,
            event_id: event,
            sample_period: 0,
            sample_type: 0,
            read_format: 3, // enabled and running time
            flags: 5,       // disabled and pinned
            wakeup: 0,
            lower: 0,
            config1: 0,
        };
        let fd = unsafe {
            syscall(
                PERF_EVENT_OPEN_ARM64,
                &attr,
                -1i64,
                i64::from(cpu),
                -1i64,
                PERF_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd as i32) };
        if unsafe {
            ioctl(
                file.as_raw_fd(),
                PERF_SET_FILTER,
                filter.as_ptr().cast_mut().cast(),
            )
        } != 0
            || unsafe { ioctl(file.as_raw_fd(), PERF_ENABLE, std::ptr::null_mut()) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            baseline: 0,
            source,
        })
    }

    fn count(&mut self) -> io::Result<u64> {
        let mut bytes = [0u8; 24];
        self.file.read_exact(&mut bytes)?;
        let word = |offset| {
            u64::from_ne_bytes({
                let bytes = &bytes[offset..offset + 8];
                std::array::from_fn(|index| bytes[index])
            })
        };
        if word(8) == 0 || word(8) != word(16) {
            return Err(invalid());
        }
        Ok(word(0))
    }
}

fn online_cpus() -> io::Result<Vec<i32>> {
    let root = Path::new("/sys/devices/system/cpu");
    let online = parse_cpu_list(&fs::read_to_string(root.join("online"))?)?;
    if online != parse_cpu_list(&fs::read_to_string(root.join("present"))?)? {
        return Err(invalid());
    }
    Ok(online)
}

fn parse_cpu_list(text: &str) -> io::Result<Vec<i32>> {
    let mut cpus = Vec::new();
    for span in text.trim().split(',') {
        let (first, last) = span.split_once('-').unwrap_or((span, span));
        let first = first.parse::<i32>().map_err(|_| invalid())?;
        let last = last.parse::<i32>().map_err(|_| invalid())?;
        if !(0..64).contains(&first)
            || !(first..64).contains(&last)
            || cpus.last().is_some_and(|cpu| *cpu >= first)
        {
            return Err(invalid());
        }
        cpus.extend(first..=last);
    }
    Ok(cpus)
}

fn zygote_threads() -> io::Result<Vec<(i32, u64, Vec<i32>)>> {
    let mut roots = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let uid = parse_status_uid_c(pid);
        if !matches!(uid, 0 | 1053)
            || !zygote_command(pid).is_some_and(|name| {
                matches!(
                    (uid, name.as_str()),
                    (0, "zygote" | "zygote64") | (1053, "webview_zygote")
                )
            })
        {
            continue;
        }
        let birth = read_proc_start_time(pid).ok_or_else(invalid)?;
        roots.push((pid, birth, threads(pid)?));
    }
    roots.sort_unstable();
    if roots.is_empty() {
        return Err(invalid());
    }
    Ok(roots)
}

fn zygote_command(pid: i32) -> Option<String> {
    // Android pads argv after setArgV0. Only read through its first NUL.
    let mut buf = [0u8; 32];
    let count = File::open(format!("/proc/{pid}/cmdline"))
        .ok()?
        .read(&mut buf)
        .ok()?;
    let end = buf[..count].iter().position(|&b| b == 0)?;
    String::from_utf8(buf[..end].to_vec()).ok()
}

fn threads(pid: i32) -> io::Result<Vec<i32>> {
    let mut tids = Vec::new();
    for entry in fs::read_dir(format!("/proc/{pid}/task"))? {
        tids.push(
            entry?
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<i32>().ok())
                .ok_or_else(invalid)?,
        );
    }
    tids.sort_unstable();
    if !tids.contains(&pid) {
        return Err(invalid());
    }
    Ok(tids)
}

fn freezer_hierarchy() -> io::Result<u32> {
    fs::read_to_string("/proc/self/cgroup")?
        .lines()
        .find_map(|line| {
            let mut fields = line.splitn(3, ':');
            let number = fields.next()?.parse::<u32>().ok()?;
            (number > 0 && fields.next()?.split(',').any(|name| name == "freezer"))
                .then_some(number)
        })
        .ok_or_else(invalid)
}

fn trace_spec(event: &str) -> io::Result<(u64, PathBuf)> {
    TRACE_ROOTS
        .iter()
        .find_map(|root| {
            let dir = Path::new(root).join(event);
            let id = fs::read_to_string(dir.join("id"))
                .ok()?
                .trim()
                .parse()
                .ok()?;
            Some((id, dir))
        })
        .ok_or_else(invalid)
}

fn verify_credentials_layout(format: &str, enter: bool) -> io::Result<()> {
    let field = |name, offset, size| {
        format.lines().any(|line| {
            let mut parts = line.split(';').map(str::trim);
            parts.next() == Some(name) && parts.next() == Some(offset) && parts.next() == Some(size)
        })
    };
    if field("field:long id", "offset:8", "size:8")
        && (!enter || field("field:unsigned long args[6]", "offset:16", "size:48"))
    {
        Ok(())
    } else {
        Err(invalid())
    }
}

struct Leaf {
    pid: i32,
    start: u64,
    group: PathBuf,
    state: File,
}

impl Leaf {
    fn open(pid: i32, mount: &str) -> io::Result<Self> {
        let group = Path::new(mount).join(format!("speedbackup_frozen_{pid}"));
        if group.canonicalize()? != group || fs::metadata(&group)?.uid() != 0 {
            return Err(invalid());
        }
        let state = fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW_NATIVE)
            .open(group.join("freezer.state"))?;
        Ok(Self {
            pid,
            start: read_proc_start_time(pid).ok_or_else(invalid)?,
            group,
            state,
        })
    }

    fn covered(&self, uid: i32) -> io::Result<bool> {
        let membership = format!("/speedbackup_frozen_{}", self.pid);
        if parse_status_uid_c(self.pid) != uid
            || !same_process(self.pid, self.start)
            || parse_v1_freezer_relpath(self.pid).as_deref() != Some(membership.as_str())
            || fs::read_to_string(self.group.join("cgroup.procs"))?.trim() != self.pid.to_string()
        {
            return Ok(false);
        }
        let mut tasks = fs::read_to_string(self.group.join("tasks"))?
            .split_whitespace()
            .map(|tid| tid.parse::<i32>().map_err(|_| invalid()))
            .collect::<io::Result<Vec<_>>>()?;
        tasks.sort_unstable();
        if tasks != threads(self.pid)? {
            return Ok(false);
        }
        let meta = fs::metadata(self.group.join("freezer.state"))?;
        let expected = self.state.metadata()?;
        let mut value = [0u8; 16];
        let size = self.state.read_at(&mut value, 0)?;
        Ok(meta.dev() == expected.dev()
            && meta.ino() == expected.ino()
            && value[..size].trim_ascii() == b"FROZEN"
            && same_process(self.pid, self.start))
    }
}

pub(super) struct Window {
    cpus: Vec<i32>,
    zygotes: Vec<(i32, u64, Vec<i32>)>,
    counters: Vec<Counter>,
    changes: File,
    hotplug: File,
    leaves: Vec<Leaf>,
    credentials: credentials::CredentialEvents,
    credentials_baseline: u64,
}

impl Window {
    pub(super) fn open(uid: i32, pids: &[i32]) -> io::Result<Self> {
        // Android Pie arm64 has no pre-specialized app pool. Other releases
        // must provide an independently verified lifecycle source.
        if !cfg!(target_arch = "aarch64")
            || read_file_c("/system/build.prop", 65536)
                .is_none_or(|prop| !prop.lines().any(|line| line == "ro.build.version.sdk=28"))
        {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let hotplug = watch_cpu_hotplug()?;
        let cpus = online_cpus()?;
        let zygotes = zygote_threads()?;
        let mount = find_v1_freezer_mount().ok_or_else(invalid)?;
        let freezer = format!("dst_root == {}", freezer_hierarchy()?);
        let fork = zygotes
            .iter()
            .flat_map(|root| &root.2)
            .map(|tid| format!("parent_pid == {tid}"))
            .collect::<Vec<_>>()
            .join(" || ");
        if fork.len() >= TRACE_FILTER_LIMIT {
            return Err(io::Error::other("v1_zygote_filter_exceeds_trace_limit"));
        }
        let credential_filter = CREDENTIAL_SYSCALLS
            .iter()
            .map(|id| format!("id == {id}"))
            .collect::<Vec<_>>()
            .join(" || ");
        let sources = [
            ("cgroup/cgroup_attach_task", freezer.as_str()),
            ("cgroup/cgroup_transfer_tasks", freezer.as_str()),
            ("sched/sched_process_fork", fork.as_str()),
            (SYS_ENTER, credential_filter.as_str()),
            (SYS_EXIT, credential_filter.as_str()),
        ];
        let credentials = credentials::CredentialEvents::new()?;
        let mut counters = Vec::new();
        for (event, filter) in sources {
            let (id, trace_dir) = trace_spec(event)?;
            let filter = CString::new(filter).map_err(|_| invalid())?;
            if matches!(event, SYS_ENTER | SYS_EXIT) {
                verify_credentials_layout(
                    &fs::read_to_string(trace_dir.join("format"))?,
                    event == SYS_ENTER,
                )?;
            }
            for &cpu in &cpus {
                let counter = Counter::open(id, cpu, &filter, event)?;
                // These older kernels allow one program per tracepoint. Keep
                // its owner fd open and check the counters run on every CPU.
                if cpu == cpus[0] && matches!(event, SYS_ENTER | SYS_EXIT) {
                    credentials.attach(&counter.file, uid, event == SYS_EXIT)?;
                }
                counters.push(counter);
            }
        }
        let fd = unsafe { inotify_init1(IN_CLOEXEC | IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let changes = unsafe { File::from_raw_fd(fd) };
        let leaves = pids
            .iter()
            .map(|&pid| Leaf::open(pid, &mount))
            .collect::<io::Result<Vec<_>>>()?;
        for leaf in &leaves {
            let path = CString::new(leaf.group.join("freezer.state").as_os_str().as_bytes())
                .map_err(|_| invalid())?;
            if unsafe { inotify_add_watch(fd, path.as_ptr(), STATE_CHANGES) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for counter in &mut counters {
            counter.baseline = counter.count()?;
        }
        let credentials_baseline = credentials.count()?;
        Ok(Self {
            cpus,
            zygotes,
            counters,
            changes,
            hotplug,
            leaves,
            credentials,
            credentials_baseline,
        })
    }

    pub(super) fn covers_pid(&self, pid: i32, start: u64) -> bool {
        self.leaves
            .iter()
            .any(|leaf| leaf.pid == pid && leaf.start == start)
    }

    pub(super) fn intact(&mut self, uid: i32, pids: &[i32]) -> io::Result<bool> {
        if self.cpus != online_cpus()?
            || self.zygotes != zygote_threads()?
            || self.leaves.len() != pids.len()
        {
            return Err(io::Error::other("v1_tasks_or_cpus_changed"));
        }
        for leaf in &self.leaves {
            if !pids.contains(&leaf.pid) || !leaf.covered(uid)? {
                return Err(io::Error::other("v1_leaf_identity_or_state_changed"));
            }
        }
        // Any notification, including a coalesced write or queue overflow,
        // disproves uninterrupted coverage. Leave it queued until this window closes.
        if wait_ready(&mut [poll_fd(&self.changes, 1)], 0)? != 0 {
            return Err(io::Error::other("v1_freezer_state_notification"));
        }
        for counter in &mut self.counters {
            let count = counter.count()?;
            if !matches!(counter.source, SYS_ENTER | SYS_EXIT) && count != counter.baseline {
                return Err(io::Error::other(counter.source));
            }
        }
        if self.credentials.count()? != self.credentials_baseline {
            return Err(io::Error::other("v1_credentials_changed"));
        }
        verify_cpu_events(&self.hotplug)?;
        Ok(true)
    }
}

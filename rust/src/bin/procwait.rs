use crate::speedscan::terminal_text;
// procwait.rs - faithful Rust port of c/procwait.c
// waitpid/pidfd based process waiter. Output markers, exit codes, and the
// "pidfd only, never fall back to polling for the `pid` subcommand" design
// are reproduced exactly against c/procwait.c.

use speedbackup_native_rs::{c_strerror, poll, syscall, PollFd, POLLIN, SYS_PIDFD_OPEN};
use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::time::Instant;

const VERSION: &str = speedbackup_native_rs::versions::PROCWAIT;
use speedbackup_native_rs::BUILD_VERSION;
const EINTR: i32 = 4;
const ESRCH: i32 = 3;
const ENOSYS: i32 = 38;
const EINVAL: i32 = 22;

extern "C" {
    fn fork() -> i32;
    fn execvp(file: *const c_char, argv: *const *const c_char) -> i32;
    fn waitpid(pid: i32, status: *mut c_int, options: c_int) -> i32;
    fn close(fd: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

fn errno_now() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Faithful port of wait_child(): fork+execvp+waitpid, printing the same
/// EXIT/SIGNAL/STATE markers and returning the same exit codes as C.
fn wait_child(command: &[String]) -> i32 {
    let cstrings: Vec<CString> = command
        .iter()
        .map(|a| CString::new(a.as_str()).unwrap_or_else(|_| CString::default()))
        .collect();
    let mut argv: Vec<*const c_char> = cstrings.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());

    let child = unsafe { fork() };
    if child < 0 {
        eprintln!(
            "procwait: fork: {}",
            c_strerror(&std::io::Error::last_os_error())
        );
        return 1;
    }
    if child == 0 {
        unsafe {
            execvp(cstrings[0].as_ptr(), argv.as_ptr());
        }
        eprintln!(
            "procwait: execvp: {}",
            c_strerror(&std::io::Error::last_os_error())
        );
        unsafe { _exit(127) }
    }

    let mut status: c_int = 0;
    loop {
        let result = unsafe { waitpid(child, &mut status as *mut c_int, 0) };
        if result == child {
            break;
        }
        if result < 0 && errno_now() == EINTR {
            continue;
        }
        eprintln!(
            "procwait: waitpid: {}",
            c_strerror(&std::io::Error::last_os_error())
        );
        return 1;
    }

    // Linux wait status encoding: matches <sys/wait.h> WIFEXITED/WEXITSTATUS/
    // WIFSIGNALED/WTERMSIG bit layout exactly (stable kernel ABI).
    if status & 0x7f == 0 {
        let code = (status >> 8) & 0xff;
        println!("EXIT pid={} code={}", child, code);
        return code;
    }
    if ((status & 0x7f) + 1) as i8 >> 1 > 0 {
        let signo = status & 0x7f;
        println!("SIGNAL pid={} signal={}", child, signo);
        return 128 + signo;
    }
    println!("STATE pid={} status=0x{:x}", child, status);
    1
}

/// Faithful port of pidfd_open_compat()+wait_pidfd(): pidfd_open()+poll(),
/// with NO fallback to sleep/poll(/proc) style waiting on ENOSYS/EINVAL -
/// the C version deliberately errors out instead (exit 3), and this must
/// not silently degrade to polling.
fn wait_pidfd(pid: i32) -> i32 {
    if pid <= 0 {
        eprintln!("{}", terminal_text("procwait: PID 必須大於 0"));
        return 2;
    }
    let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid, 0) } as i32;
    if fd < 0 {
        let e = errno_now();
        if e == ESRCH {
            println!("EXIT pid={} already-gone=1", pid);
            return 0;
        }
        if e == ENOSYS || e == EINVAL {
            eprintln!(
                "{}",
                terminal_text("procwait: 此核心不支援 pidfd_open；不使用輪詢 fallback")
            );
            return 3;
        }
        eprintln!(
            "procwait: pidfd_open: {}",
            c_strerror(&std::io::Error::last_os_error())
        );
        return 1;
    }

    let mut pfd = PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    };
    loop {
        let result = unsafe { poll(&mut pfd as *mut PollFd, 1, -1) };
        if result > 0 {
            break;
        }
        if result < 0 && errno_now() == EINTR {
            continue;
        }
        eprintln!(
            "procwait: poll: {}",
            c_strerror(&std::io::Error::last_os_error())
        );
        unsafe { close(fd) };
        return 1;
    }
    println!("EXIT pid={} pidfd=1 revents=0x{:x}", pid, pfd.revents);
    unsafe { close(fd) };
    0
}

// A zombie leader can retain live threads. On unreadable task state,
// conservatively keep the group in the scan.
fn live_sibling(pid: &str) -> bool {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return true;
    };
    for task in tasks {
        let Ok(task) = task else { return true };
        if task.file_name() == pid {
            continue;
        }
        match std::fs::read_to_string(task.path().join("stat")) {
            Ok(s)
                if matches!(
                    s.rsplit_once(')')
                        .and_then(|(_, t)| t.split_whitespace().next()),
                    Some("Z" | "X")
                ) => {}
            Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => {}
            _ => return true,
        }
    }
    false
}
fn numeric_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Faithful port of read_cmdline_first(): reads /proc/PID/cmdline and returns
/// only the first NUL-terminated argv[0] field (matches C's early-break loop).
fn read_cmdline_first(pid: i32) -> std::io::Result<Option<String>> {
    use std::io::Read as _;
    let mut f = std::fs::File::open(format!("/proc/{}/cmdline", pid))?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = match f.read(&mut chunk) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        let end = chunk[..n].iter().position(|&b| b == 0);
        raw.extend_from_slice(&chunk[..end.unwrap_or(n)]);
        if raw.len() > 65536 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "argv0 exceeds limit",
            ));
        }
        if end.is_some() || n == 0 {
            break;
        }
    }
    if raw.is_empty() {
        return Ok(None);
    }
    Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
}

fn append_pid_capped(out: &mut String, token: &str) {
    const CAP: usize = 2048;
    let used = out.len();
    if CAP <= used + 2 {
        return;
    }
    let frag = if used == 0 {
        token.to_string()
    } else {
        format!(",{}", token)
    };
    let room = CAP - used;
    if frag.len() >= room {
        return; // Diagnostics may omit whole PIDs, never emit a truncated PID.
    } else {
        out.push_str(&frag);
    }
}

/// Faithful port of cmdline_matches_package(): cmd == pkg, or cmd starts with
/// "pkg:" (multi-process package convention, e.g. com.app:remote).
fn cmdline_matches_package(cmd: &str, pkg: &str) -> bool {
    if cmd.is_empty() || pkg.is_empty() {
        return false;
    }
    if let Some(rest) = cmd.strip_prefix(pkg) {
        rest.is_empty() || rest.starts_with(':')
    } else {
        false
    }
}

/// Faithful port of scan_package_pids(): walk /proc, match each numeric PID's
/// cmdline[0] against the package name. Returns (pids, count); pids is a
/// comma-joined list capped the same way the C 2048-byte buffer effectively is.
fn scan_package_pids(pkg: &str, user: u32) -> Result<(String, usize), i32> {
    let mut out = String::new();
    let mut count = 0usize;
    let entries = match std::fs::read_dir("/proc") {
        Ok(v) => v,
        Err(e) => return Err(e.raw_os_error().unwrap_or(-1)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| e.raw_os_error().unwrap_or(-1))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !numeric_name(&name) {
            continue;
        }
        let pid: i64 = match name.parse() {
            Ok(v) if v > 0 && v <= i32::MAX as i64 => v,
            _ => continue,
        };
        use std::os::unix::fs::MetadataExt;
        let meta = match std::fs::symlink_metadata(format!("/proc/{pid}")) {
            Ok(m) => m,
            Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue,
            Err(e) => return Err(e.raw_os_error().unwrap_or(-1)),
        };
        if meta.uid() / 100000 != user {
            continue;
        }
        let cmd = match read_cmdline_first(pid as i32) {
            Ok(Some(v)) => v,
            Ok(None) => {
                // A dead leader can share its original argv with live sibling threads.
                if !live_sibling(&name) {
                    continue;
                }
                let tasks = match std::fs::read_dir(format!("/proc/{name}/task")) {
                    Ok(v) => v,
                    Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => continue,
                    Err(e) => return Err(e.raw_os_error().unwrap_or(-1)),
                };
                let mut found = None;
                for task in tasks {
                    let task = task.map_err(|e| e.raw_os_error().unwrap_or(-1))?;
                    if task.file_name() == name.as_str() {
                        continue;
                    }
                    if let Ok(tid) = task.file_name().to_string_lossy().parse::<i32>() {
                        match read_cmdline_first(tid) {
                            Ok(Some(cmd)) if cmdline_matches_package(&cmd, pkg) => {
                                found = Some(cmd);
                                break;
                            }
                            Err(e) if !matches!(e.raw_os_error(), Some(2 | 3)) => {
                                return Err(e.raw_os_error().unwrap_or(-1))
                            }
                            _ => {}
                        }
                    }
                }
                let Some(cmd) = found else { continue };
                cmd
            }
            Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue,
            Err(e) => return Err(e.raw_os_error().unwrap_or(-1)),
        };
        if !cmdline_matches_package(&cmd, pkg) {
            continue;
        }
        count += 1;
        append_pid_capped(&mut out, &pid.to_string());
    }
    Ok((out, count))
}

/// Faithful port of scan_uid_pids(): walk /proc, lstat each numeric PID entry
/// and match st_uid. Uses symlink_metadata (lstat), matching C's lstat() call
/// (the /proc/PID entries are directories, not symlinks, but this mirrors the
/// exact syscall C uses rather than substituting a following stat()).
fn scan_uid_pids(uid: u32) -> Result<(String, usize), i32> {
    use std::os::unix::fs::MetadataExt;
    let mut out = String::new();
    let mut count = 0usize;
    let entries = match std::fs::read_dir("/proc") {
        Ok(v) => v,
        Err(e) => return Err(e.raw_os_error().unwrap_or(-1)),
    };
    for entry in entries {
        let entry = entry.map_err(|e| e.raw_os_error().unwrap_or(-1))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !numeric_name(&name) {
            continue;
        }
        let meta = match std::fs::symlink_metadata(format!("/proc/{}", name)) {
            Ok(v) => v,
            Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue,
            Err(e) => return Err(e.raw_os_error().unwrap_or(-1)),
        };
        if meta.uid() != uid {
            continue;
        }
        let stat = match std::fs::read_to_string(format!("/proc/{}/stat", name)) {
            Ok(v) => v,
            Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue,
            Err(e) => return Err(e.raw_os_error().unwrap_or(-1)),
        };
        let state = stat
            .rsplit_once(')')
            .and_then(|(_, s)| s.split_whitespace().next())
            .ok_or(5)?;
        if matches!(state, "Z" | "X") && !live_sibling(&name) {
            continue;
        }
        count += 1;
        append_pid_capped(&mut out, &name);
    }
    Ok((out, count))
}

// Keep package/UID re-scans: pidfds observe existing processes, not new ones.
// Schedule scan starts on a bounded cadence; scanning itself must not add a
// fresh 20ms sleep. The last scan still occurs after the full quiet interval.
#[derive(Default)]
struct ScanWaitStats {
    enabled: bool,
    scans: u64,
    scan_us: u128,
    wait_us: u128,
    pidfds: u64,
    wakes: u64,
    fallback: u64,
}
impl Drop for ScanWaitStats {
    fn drop(&mut self) {
        if self.enabled {
            use std::io::Write;
            let _ = writeln!(std::io::stderr().lock(),"PROCWAIT_WAIT_STATS scans={} scanUs={} waitUs={} pidfdOpens={} eventWakes={} timerWaits={}",
            self.scans,self.scan_us,self.wait_us,self.pidfds,self.wakes,self.fallback);
        }
    }
}
struct ScanPidFd(i32);
impl Drop for ScanPidFd {
    fn drop(&mut self) {
        unsafe {
            close(self.0);
        }
    }
}
fn scan_wait_until(pids: &str, deadline: Instant, stats: &mut ScanWaitStats) {
    let mut owned = Vec::new();
    for pid in pids
        .split(',')
        .filter_map(|s| s.parse::<i32>().ok())
        .filter(|p| *p > 0)
    {
        let fd = unsafe { syscall(SYS_PIDFD_OPEN, pid, 0) } as i32;
        if fd >= 0 {
            owned.push(ScanPidFd(fd));
            stats.pidfds += 1;
        } else if errno_now() == ESRCH {
            return;
        } // Re-scan now, never infer empty.
    }
    let mut fds: Vec<PollFd> = owned
        .iter()
        .map(|f| PollFd {
            fd: f.0,
            events: POLLIN,
            revents: 0,
        })
        .collect();
    if fds.is_empty() {
        stats.fallback += 1;
    }
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        let ms = ((remaining.as_micros() + 999) / 1000).min(i32::MAX as u128) as i32;
        let rc = unsafe { poll(fds.as_mut_ptr(), fds.len() as _, ms) };
        if rc > 0 {
            stats.wakes += 1;
            return;
        } // Exit/error/hangup all require re-scan.
        if rc == 0 {
            return;
        }
        if errno_now() != EINTR {
            // Kernel restrictions must never turn an observer failure into GONE.
            // Bounded timer fallback retains the same mandatory /proc re-scan.
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            stats.fallback += 1;
            return;
        }
    }
}

pub(crate) const LIVE_BEFORE_MUTATION: i32 = 75;

fn find_v1_freezer_mount() -> Option<String> {
    let body = std::fs::read_to_string("/proc/mounts").ok()?;
    for line in body.lines() {
        let mut parts = line.split_whitespace();
        let (Some(_dev), Some(mount), Some(fstype), Some(opts)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if fstype == "cgroup" && opts.split(',').any(|o| o == "freezer") {
            return Some(mount.to_string());
        }
    }
    None
}

fn cgroup_v2_dir_frozen(rel: &str) -> bool {
    let trimmed = rel.trim();
    let events_path = if trimmed.is_empty() || trimmed == "/" {
        std::path::PathBuf::from("/sys/fs/cgroup/cgroup.events")
    } else {
        std::path::Path::new("/sys/fs/cgroup")
            .join(trimmed.trim_start_matches('/'))
            .join("cgroup.events")
    };
    let Ok(body) = std::fs::read_to_string(&events_path) else {
        return false;
    };
    body.lines().any(|line| line.trim() == "frozen 1")
}

fn cgroup_v1_dir_frozen(mount: &str, rel: &str) -> bool {
    let trimmed = rel.trim();
    let state_path = if trimmed.is_empty() || trimmed == "/" {
        std::path::Path::new(mount).join("freezer.state")
    } else {
        std::path::Path::new(mount)
            .join(trimmed.trim_start_matches('/'))
            .join("freezer.state")
    };
    std::fs::read_to_string(&state_path)
        .map(|s| s.trim() == "FROZEN")
        .unwrap_or(false)
}

fn pid_cgroup_frozen(pid_str: &str, v1_mount: &mut Option<Option<String>>) -> Result<bool, i32> {
    let cg_body = match std::fs::read_to_string(format!("/proc/{}/cgroup", pid_str)) {
        Ok(v) => v,
        Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => return Err(ESRCH),
        Err(e) => return Err(e.raw_os_error().unwrap_or(1)),
    };
    for line in cg_body.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            if cgroup_v2_dir_frozen(rel) {
                return Ok(true);
            }
        }
    }
    for line in cg_body.lines() {
        let mut parts = line.splitn(3, ':');
        let _id = parts.next();
        let ctrls = parts.next().unwrap_or("");
        let rel = parts.next().unwrap_or("");
        if ctrls.split(',').any(|c| c == "freezer") {
            let mount_opt = v1_mount.get_or_insert_with(find_v1_freezer_mount);
            if let Some(mount) = mount_opt.as_deref() {
                if cgroup_v1_dir_frozen(mount, rel) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// Scans all live (non-zombie) processes of `uid`, verifies every one is frozen in
/// cgroup v2 or v1, and returns a sorted list of `(pid, starttime, utime)` tuples.
fn verify_uid_frozen_entries(uid: u32) -> Result<Vec<(u32, u64, u64)>, String> {
    use std::os::unix::fs::MetadataExt;
    if uid == 0 {
        return Err("invalid_uid_0".to_string());
    }
    let entries = std::fs::read_dir("/proc")
        .map_err(|e| format!("proc_read_errno_{}", e.raw_os_error().unwrap_or(-1)))?;
    let mut v1_mount: Option<Option<String>> = None;
    let mut out = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("proc_entry_errno_{}", e.raw_os_error().unwrap_or(-1)))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !numeric_name(&name) {
            continue;
        }
        let pid_num: u32 = match name.parse() {
            Ok(v) if v > 0 => v,
            _ => continue,
        };
        let meta = match std::fs::symlink_metadata(format!("/proc/{}", name)) {
            Ok(v) => v,
            Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue,
            Err(e) => return Err(format!("stat_errno_{}", e.raw_os_error().unwrap_or(-1))),
        };
        if meta.uid() != uid {
            continue;
        }
        let stat = match std::fs::read_to_string(format!("/proc/{}/stat", name)) {
            Ok(v) => v,
            Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue,
            Err(e) => {
                return Err(format!(
                    "proc_stat_errno_{}",
                    e.raw_os_error().unwrap_or(-1)
                ))
            }
        };
        let tail = stat
            .rsplit_once(") ")
            .map(|(_, s)| s)
            .ok_or_else(|| format!("bad_stat_pid={name}"))?;
        let fields: Vec<&str> = tail.split_whitespace().collect();
        let state = *fields
            .first()
            .ok_or_else(|| format!("bad_stat_pid={name}"))?;
        if matches!(state, "Z" | "X") && !live_sibling(&name) {
            continue;
        }
        let utime: u64 = fields
            .get(11)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("bad_utime_pid={name}"))?;
        let starttime: u64 = fields
            .get(19)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("bad_starttime_pid={name}"))?;
        match pid_cgroup_frozen(&name, &mut v1_mount) {
            Ok(true) => out.push((pid_num, starttime, utime)),
            Ok(false) => {
                // Guard against PID exit + Zygote reuse by another UID between stat and cgroup read.
                match std::fs::symlink_metadata(format!("/proc/{}", name)) {
                    Ok(recheck) if recheck.uid() != uid => continue,
                    Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue,
                    _ => return Err(format!("unfrozen_pid={name}")),
                }
            }
            Err(e) if e == ESRCH => match std::fs::symlink_metadata(format!("/proc/{}", name)) {
                Ok(m) if m.uid() != uid => {}
                Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => {}
                _ => return Err(format!("cgroup_unreadable_pid={name}")),
            },
            Err(e) => return Err(format!("cgroup_errno_{e}_pid={name}")),
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// Verifies that every live (non-zombie) process owned by `uid` is confirmed frozen
/// in cgroup v2 (`cgroup.events` `frozen 1`) or cgroup v1 (`freezer.state == FROZEN`).
/// Returns `Ok(frozen_live_pid_count)` when safe (0 live PIDs is also safe), or
/// `Err(reason)` if any live PID of `uid` is unfrozen or cannot be verified.
pub(crate) fn verify_uid_frozen(uid: u32) -> Result<usize, String> {
    verify_uid_frozen_entries(uid).map(|v| v.len())
}

fn valid_snapshot_path(path: &str) -> bool {
    path.starts_with('/') && !path.contains("..") && path.ends_with(".frozen-snap")
}

/// Verifies whole target UID is frozen and writes sorted `pid:starttime:utime` lines
/// to `args[1]` for post-write continuous-freeze verification.
pub(crate) fn snapshot_uid_frozen_command(args: &[String]) -> i32 {
    if args.len() != 2 || !valid_snapshot_path(&args[1]) {
        return 64;
    }
    let uid = match args[0].parse::<u32>() {
        Ok(v) if v > 0 => v,
        _ => return 64,
    };
    let entries = match verify_uid_frozen_entries(uid) {
        Ok(v) => v,
        Err(reason) => {
            eprintln!("UID_FROZEN_SNAPSHOT_FAILED uid={uid} reason={reason}");
            return LIVE_BEFORE_MUTATION;
        }
    };
    let mut body = String::new();
    for (pid, st, ut) in &entries {
        body.push_str(&format!("{pid}:{st}:{ut}:{uid}\n"));
    }
    if let Err(e) = std::fs::write(&args[1], body) {
        eprintln!("UID_FROZEN_SNAPSHOT_WRITE_FAILED uid={uid} err={e}");
        return 1;
    }
    println!("UID_FROZEN_SNAPSHOT_OK uid={uid} pids={}", entries.len());
    0
}

/// Verifies that every currently live PID of `uid` is STILL frozen, was already present
/// in the pre-write snapshot (`args[1]`) with identical `starttime`, and executed ZERO
/// additional userspace CPU ticks (`utime` unchanged) during the write window.
pub(crate) fn verify_uid_frozen_continuity_command(args: &[String]) -> i32 {
    if args.len() != 2 || !valid_snapshot_path(&args[1]) {
        return 64;
    }
    let uid = match args[0].parse::<u32>() {
        Ok(v) if v > 0 => v,
        _ => return 64,
    };
    let raw = match std::fs::read_to_string(&args[1]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("UID_FROZEN_CONTINUITY_FAILED uid={uid} reason=snapshot_read_{e}");
            return LIVE_BEFORE_MUTATION;
        }
    };
    let mut expected = std::collections::HashMap::<(u32, u64), u64>::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split(':');
        let (Some(p), Some(s), Some(u), Some(owner), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            eprintln!("UID_FROZEN_CONTINUITY_FAILED uid={uid} reason=bad_snapshot_line");
            return LIVE_BEFORE_MUTATION;
        };
        let (Ok(pid), Ok(st), Ok(ut)) = (p.parse::<u32>(), s.parse::<u64>(), u.parse::<u64>())
        else {
            eprintln!("UID_FROZEN_CONTINUITY_FAILED uid={uid} reason=bad_snapshot_num");
            return LIVE_BEFORE_MUTATION;
        };
        if owner.parse::<u32>() != Ok(uid) || expected.insert((pid, st), ut).is_some() {
            return LIVE_BEFORE_MUTATION;
        }
    }
    let current = match verify_uid_frozen_entries(uid) {
        Ok(v) => v,
        Err(reason) => {
            eprintln!("UID_FROZEN_CONTINUITY_FAILED uid={uid} reason={reason}");
            return LIVE_BEFORE_MUTATION;
        }
    };
    for (pid, st, ut) in &current {
        match expected.get(&(*pid, *st)) {
            None => {
                eprintln!(
                    "UID_FROZEN_CONTINUITY_FAILED uid={uid} reason=new_pid_during_write_{pid}"
                );
                return LIVE_BEFORE_MUTATION;
            }
            Some(&prev_ut) if *ut > prev_ut => {
                eprintln!(
                    "UID_FROZEN_CONTINUITY_FAILED uid={uid} reason=utime_advanced_pid_{pid}_{prev_ut}_to_{ut}"
                );
                return LIVE_BEFORE_MUTATION;
            }
            _ => {}
        }
    }
    println!("UID_FROZEN_CONTINUITY_OK uid={uid} pids={}", current.len());
    0
}

pub(crate) fn verify_uid_frozen_command(args: &[String]) -> i32 {
    if args.len() != 1 {
        return 64;
    }
    let uid = match args[0].parse::<u32>() {
        Ok(v) if v > 0 => v,
        _ => return 64,
    };
    match verify_uid_frozen(uid) {
        Ok(count) => {
            println!("UID_FROZEN_OK uid={uid} pids={count}");
            0
        }
        Err(reason) => {
            eprintln!("UID_FROZEN_FAILED uid={uid} reason={reason}");
            LIVE_BEFORE_MUTATION
        }
    }
}

/// Checks that `pkg` under `user` has no live processes.
/// When `if_gone` is true, does an instant admission check (0ms stable wait) and returns
/// `LIVE_BEFORE_MUTATION` (75) immediately if any live process is found so the caller can stop it.
/// When `if_gone` is false, waits up to 1000ms for a 120ms stable-gone window.
pub(crate) fn verify_pkg_gone_command(args: &[String], if_gone: bool) -> i32 {
    if args.len() != 2 {
        return 64;
    }
    let user = match args[0].parse::<u32>() {
        Ok(v) => v,
        Err(_) => return 64,
    };
    let pkg = &args[1];
    if pkg.is_empty()
        || !pkg.contains('.')
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
    {
        return 64;
    }
    let stable_ms = if if_gone { 0 } else { 120 };
    let rc = wait_scan_gone_with_admission("pkg", pkg, 1000, stable_ms, user, if_gone);
    if if_gone && rc == LIVE_BEFORE_MUTATION {
        eprintln!("PKG_GONE_LIVE_BEFORE_MUTATION");
    }
    rc
}

pub(crate) fn wait_scan_gone(
    kind: &str,
    target: &str,
    timeout_ms: i64,
    stable_ms: i64,
    user: u32,
) -> i32 {
    wait_scan_gone_with_admission(kind, target, timeout_ms, stable_ms, user, false)
}

pub(crate) fn wait_scan_gone_with_admission(
    kind: &str,
    target: &str,
    timeout_ms: i64,
    stable_ms: i64,
    user: u32,
    require_empty_first: bool,
) -> i32 {
    wait_scan_into(
        kind,
        target,
        timeout_ms,
        stable_ms,
        user,
        require_empty_first,
        &mut std::io::stdout(),
    )
}
pub(crate) fn wait_scan_into(
    kind: &str,
    target: &str,
    timeout_ms: i64,
    stable_ms: i64,
    user: u32,
    require_empty_first: bool,
    output: &mut dyn std::io::Write,
) -> i32 {
    let timeout_ms = timeout_ms.max(0);
    let stable_ms = stable_ms.max(0);
    let start = Instant::now();
    let uid: u32 = if kind == "uid" {
        match parse_uid_strtoul_like(target) {
            Some(v) => v,
            None => return 2,
        }
    } else {
        0
    };
    let mut first_empty: Option<Instant> = None;
    let mut stats = ScanWaitStats {
        enabled: stable_ms > 0 && std::env::var("SPEEDBACKUP_PROCWAIT_STATS").as_deref() == Ok("1"),
        ..Default::default()
    };
    loop {
        let scan_start = Instant::now();
        let (pids, count) = if kind == "uid" {
            match scan_uid_pids(uid) {
                Ok(v) => v,
                Err(e) => {
                    let _ = writeln!(
                        output,
                        "PROCWAIT_SCAN_FAIL kind={} target={} errno={}",
                        kind, target, e
                    );
                    return 1;
                }
            }
        } else {
            match scan_package_pids(target, user) {
                Ok(v) => v,
                Err(e) => {
                    let _ = writeln!(
                        output,
                        "PROCWAIT_SCAN_FAIL kind={} target={} errno={}",
                        kind, target, e
                    );
                    return 1;
                }
            }
        };
        stats.scans += 1;
        stats.scan_us += scan_start.elapsed().as_micros();
        // The entire quiet window precedes mutation. A process can start
        // after the first scan (for example just after package installation).
        if require_empty_first && count > 0 {
            return LIVE_BEFORE_MUTATION;
        }
        if count == 0 {
            let fe = *first_empty.get_or_insert_with(Instant::now);
            if fe.elapsed().as_millis() as i64 >= stable_ms {
                let _ = writeln!(
                    output,
                    "GONE kind={} target={} stableMs={} elapsedMs={}",
                    kind,
                    target,
                    stable_ms,
                    start.elapsed().as_millis()
                );
                return 0;
            }
        } else {
            first_empty = None;
        }
        if start.elapsed().as_millis() as i64 >= timeout_ms {
            let _ =
                writeln!(output,
                "TIMEOUT kind={} target={} count={} pids={} timeoutMs={} stableMs={} elapsedMs={}",
                kind,
                target,
                count,
                pids,
                timeout_ms,
                stable_ms,
                start.elapsed().as_millis()
            );
            return 124;
        }
        let mut deadline = (scan_start + std::time::Duration::from_millis(20))
            .min(start + std::time::Duration::from_millis(timeout_ms as u64));
        if let Some(fe) = first_empty {
            deadline = deadline.min(fe + std::time::Duration::from_millis(stable_ms as u64));
        }
        let waiting = Instant::now();
        // Even exit/error events or scans slower than 20ms must yield. Never
        // extend this floor beyond the operation timeout. Slow scans regain the
        // old 20ms rest instead of consuming almost the entire CPU slice. This changes only
        // re-scan scheduling, never the empty-process or stable-window test.
        let backoff_ms = if scan_start.elapsed() >= std::time::Duration::from_millis(20) {
            20
        } else {
            2
        };
        let floor = (waiting + std::time::Duration::from_millis(backoff_ms))
            .min(start + std::time::Duration::from_millis(timeout_ms as u64));
        deadline = deadline.max(floor);
        scan_wait_until(&pids, deadline, &mut stats);
        std::thread::sleep(floor.saturating_duration_since(Instant::now()));
        stats.wait_us += waiting.elapsed().as_micros();
    }
}

fn trim_c_strtol_prefix(s: &str) -> &str {
    s.trim_start_matches([' ', '\t', '\r', '\n', '\u{000b}', '\u{000c}'])
}

fn parse_long_arg(text: Option<&String>, min_v: i64, max_v: i64, fallback: i64) -> i64 {
    let raw = match text {
        Some(v) if !v.is_empty() => v.as_str(),
        _ => return fallback,
    };
    let left = trim_c_strtol_prefix(raw);
    if left.is_empty() {
        return fallback;
    }
    match left.parse::<i64>() {
        Ok(v) if v >= min_v && v <= max_v => v,
        _ => fallback,
    }
}

fn parse_pid_main_arg(s: &str) -> Option<i32> {
    let left = trim_c_strtol_prefix(s);
    if left.is_empty() {
        return None;
    }
    match left.parse::<i64>() {
        Ok(v) if v > 0 && v <= i32::MAX as i64 => Some(v as i32),
        _ => None,
    }
}

fn parse_uid_strtoul_like(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
        i += 1;
    }
    if i >= b.len() {
        return None;
    }
    let neg = if b[i] == b'+' {
        i += 1;
        false
    } else if b[i] == b'-' {
        i += 1;
        true
    } else {
        false
    };
    let start = i;
    let mut v: u128 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add((b[i] - b'0') as u128);
        if v > u64::MAX as u128 {
            return None;
        }
        i += 1;
    }
    if i == start || i != b.len() {
        return None;
    }
    let u = v as u64;
    let final_u = if neg { 0u64.wrapping_sub(u) } else { u };
    u32::try_from(final_u).ok()
}

fn print_help(program: &str) {
    println!(
        "{}\n  {} run COMMAND [ARG...]\n  {} pid PID\n  {} pkg-gone USER_ID PACKAGE [TIMEOUT_MS] [STABLE_MS]\n  {} pkg-stable USER_ID PACKAGE [TIMEOUT_MS] [STABLE_MS]\n  {} uid-gone UID [TIMEOUT_MS] [STABLE_MS]\n",
        terminal_text("用法:"), program, program, program, program, program
    );
    println!(
        "{}",
        terminal_text("run：啟動自己的子程序並以 waitpid() 阻塞等待。")
    );
    println!(
        "{}",
        terminal_text("pid：以 pidfd_open()+poll() 等待任意 PID；核心不支援就報錯，")
    );
    println!("{}", terminal_text("     不回退成 sleep/pidof 輪詢。"));
    println!(
        "{}",
        terminal_text(
            "pkg-gone/pkg-stable：掃 /proc/cmdline 未指定冒號時包含主程序與所有子程序，指定 package:process 時只匹配該程序。"
        )
    );
    println!(
        "{}",
        terminal_text("uid-gone：掃 /proc/<pid> owner uid 消失並穩定。")
    );
}

pub(crate) fn run() {
    let args: Vec<String> = crate::multicall::args().collect();
    let argv0 = args.first().map(|s| s.as_str()).unwrap_or("procwait");

    let rc = if args.len() == 2 && args[1] == "--version" {
        println!("procwait {VERSION} build={BUILD_VERSION}");
        0
    } else if args.len() == 2 && (args[1] == "--help" || args[1] == "-h") {
        print_help(argv0);
        0
    } else if args.len() >= 3 && args[1] == "run" {
        wait_child(&args[2..])
    } else if args.len() == 3 && args[1] == "pid" {
        match parse_pid_main_arg(&args[2]) {
            Some(v) => wait_pidfd(v),
            None => {
                eprintln!("{}", terminal_text("procwait: 無效 PID"));
                2
            }
        }
    } else if args.len() >= 4 && (args[1] == "pkg-gone" || args[1] == "pkg-stable") {
        let (pkg, suffix) = args[3]
            .split_once(':')
            .map_or((args[3].as_str(), None), |(p, s)| (p, Some(s)));
        let valid = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        };
        if !pkg.contains('.') || !valid(pkg) || suffix.is_some_and(|s| !valid(s)) {
            std::process::exit(2);
        }
        let user = match args[2].parse::<u32>() {
            Ok(n) => n,
            Err(_) => std::process::exit(2),
        };
        let timeout_ms = parse_long_arg(args.get(4), 0, 600000, 700);
        let stable_ms = parse_long_arg(args.get(5), 0, 600000, 120);
        wait_scan_gone("pkg", &args[3], timeout_ms, stable_ms, user)
    } else if args.len() >= 3 && args[1] == "uid-gone" {
        let timeout_ms = parse_long_arg(args.get(3), 0, 600000, 700);
        let stable_ms = parse_long_arg(args.get(4), 0, 600000, 120);
        wait_scan_gone("uid", &args[2], timeout_ms, stable_ms, 0)
    } else {
        print_help(argv0);
        2
    };
    std::process::exit(crate::output_status(rc));
}

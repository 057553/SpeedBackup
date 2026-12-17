//! Watch an owned job. Only its parent can reap it and obtain the real exit status.
use super::*;

fn number(value: &str, default: i64) -> i64 {
    value
        .parse::<i64>()
        .ok()
        .filter(|v| *v >= 0)
        .unwrap_or(default)
}
fn idle_limit(input: &str, webdav: &str, progress: &str) -> i64 {
    if input.is_empty() || input.eq_ignore_ascii_case("auto") {
        if progress.starts_with('/') {
            number(webdav, 180000)
        } else {
            0
        }
    } else {
        number(input, 0)
    }
}

fn snapshot(pid: i32) -> Result<Option<(u64, char)>, i32> {
    parse_snapshot(fs::read(format!("/proc/{pid}/stat")))
}

fn parse_snapshot(stat: std::io::Result<Vec<u8>>) -> Result<Option<(u64, char)>, i32> {
    match stat {
        Ok(bytes) => fifo_process_stat(&String::from_utf8_lossy(&bytes))
            .map(Some)
            .ok_or(75),
        // procfs can return ESRCH on read if the task was reaped after open.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
            Ok(None)
        }
        Err(_) => Err(75),
    }
}

#[test]
fn reaped_during_proc_read_is_gone_but_unreadable_is_unknown() {
    for errno in [2, 3] {
        assert_eq!(
            parse_snapshot(Err(std::io::Error::from_raw_os_error(errno))),
            Ok(None)
        );
    }
    for errno in [1, 5, 13] {
        assert_eq!(
            parse_snapshot(Err(std::io::Error::from_raw_os_error(errno))),
            Err(75)
        );
    }
    assert_eq!(parse_snapshot(Ok(Vec::new())), Err(75));
}

pub(super) fn refresh(p: &mut PipelinePid, stamp: u64) -> Result<(), i32> {
    if !p.exited {
        match fifo_worker(Some(stamp), snapshot(p.pid)?) {
            FifoWorker::Alive => (),
            FifoWorker::Reused => return Err(73),
            FifoWorker::Gone => p.exited = true,
        }
    }
    Ok(())
}

pub(super) fn wait_exit(p: &mut PipelinePid, stamp: u64, ms: i64) -> Result<bool, i32> {
    let start = Instant::now();
    let mut fds = Vec::new();
    loop {
        refresh(p, stamp)?;
        if p.exited {
            return Ok(true);
        }
        let left = ms - start.elapsed().as_millis() as i64;
        if left <= 0 {
            return Ok(false);
        }
        wait_pipeline_exit(std::slice::from_mut(p), &mut fds, left.min(100));
    }
}

pub(super) fn stop(p: &mut PipelinePid, stamp: u64) -> Result<(), i32> {
    for sig in [SIGTERM, SIGKILL] {
        refresh(p, stamp)?;
        if p.exited {
            return Ok(());
        }
        // pidfd_send_signal on Android arm64. Never retry a failed pidfd signal by PID.
        let result = match &p.exit_fd {
            Some(fd) => unsafe { syscall(424, fd.as_raw_fd(), sig, 0usize, 0u32) as i32 },
            None => unsafe { kill(p.pid, sig) },
        };
        if result != 0 && std::io::Error::last_os_error().raw_os_error() != Some(3) {
            return Err(75);
        }
        if wait_exit(p, stamp, 1000)? {
            return Ok(());
        }
    }
    Err(75)
}

// Android kernels may omit task/<pid>/children. On cancellation only,
// collect parent edges once, then recheck both endpoints before binding.
fn edges(pid: i32) -> Option<(i32, u64)> {
    let data = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let text = String::from_utf8_lossy(&data);
    let parent = proc_stat::field(&text, 1)?.parse().ok()?;
    Some((parent, fifo_process_stat(&text)?.0))
}

fn children(root: &mut PipelinePid, stamp: u64) -> Result<Vec<(PipelinePid, u64)>, i32> {
    let mut tree = std::collections::HashMap::<i32, Vec<(i32, u64)>>::new();
    refresh(root, stamp)?;
    if root.exited {
        return Ok(Vec::new());
    }
    for entry in fs::read_dir("/proc").map_err(|_| 75)?.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(parse_pid_arg_strict)
            .filter(|id| *id > 1 && *id != std::process::id() as i32)
        else {
            continue;
        };
        if let Some((parent, start)) = edges(pid) {
            tree.entry(parent).or_default().push((pid, start));
        }
    }
    let mut queue = std::collections::VecDeque::from([(root.pid, stamp)]);
    let mut list = Vec::new();
    while let Some((parent, birth)) = queue.pop_front() {
        for (pid, start) in tree.remove(&parent).unwrap_or_default() {
            let worker = PipelinePid::new(pid);
            if edges(pid) != Some((parent, start)) || edges(parent).map(|v| v.1) != Some(birth) {
                continue;
            }
            queue.push_back((pid, start));
            list.push((worker, start));
        }
    }
    Ok(list)
}

fn cancel(root: &mut PipelinePid, stamp: u64, grace: i64) -> Result<(), i32> {
    let mut list = children(root, stamp)?;
    let mut failed = false;
    for (p, start) in list.iter_mut().rev() {
        if stop(p, *start).is_err() {
            failed = true
        }
    }
    if !wait_exit(root, stamp, grace)? {
        stop(root, stamp)?
    }
    if failed {
        Err(75)
    } else {
        Ok(())
    }
}

fn monitor(args: &[String], emit: fn(EmitPipelineEventArgs<'_>)) -> Result<i32, i32> {
    let [mode, id, identity, rest @ ..] = args else {
        return Err(2);
    };
    let pid = parse_pid_arg_strict(id)
        .filter(|v| *v > 1 && *v != std::process::id() as i32)
        .ok_or(2)?;
    let mut root = PipelinePid::new(pid);
    let Some((stamp, state)) = snapshot(pid)? else {
        return Ok(0);
    };
    if matches!(state, 'Z' | 'X') {
        return Ok(0);
    }
    match mode.as_str() {
        "terminate-job" => {
            if !identity.is_empty() {
                let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| 75)?;
                if boot.trim().is_empty() || *identity != format!("{}:{stamp}", boot.trim()) {
                    return Err(73);
                }
            }
            stop(&mut root, stamp)?;
            Ok(0)
        }
        "volume-stop" => {
            if identity.parse::<u64>().ok() != Some(stamp) {
                return Err(73);
            }
            let [path] = rest else { return Err(2) };
            let cmd = fs::read(format!("/proc/{pid}/cmdline")).map_err(|_| 75)?;
            if !cmd
                .split(|b| *b == 0)
                .collect::<Vec<_>>()
                .windows(2)
                .any(|w| w[0] == b"volume-watch" && w[1] == path.as_bytes())
            {
                return Err(73);
            }
            cancel(&mut root, stamp, 400)?;
            Ok(0)
        }
        "bounded-job" => {
            let ms = identity
                .parse::<i64>()
                .ok()
                .filter(|v| *v > 0)
                .and_then(|v| v.checked_mul(1000))
                .ok_or(2)?;
            if wait_exit(&mut root, stamp, ms)? {
                return Ok(0);
            }
            cancel(&mut root, stamp, 0)?;
            Ok(124)
        }
        "stream-job" => {
            if identity == "-" {
                // A transient shell /proc read failure is recoverable only if
                // the live worker is still a direct child of this caller.
                extern "C" {
                    fn getppid() -> i32;
                }
                let raw = fs::read(format!("/proc/{pid}/stat")).map_err(|_| 75)?;
                let text = String::from_utf8_lossy(&raw);
                if proc_stat::field(&text, 1).and_then(|s| s.parse().ok())
                    != Some(unsafe { getppid() })
                    || fifo_process_stat(&text).map(|v| v.0) != Some(stamp)
                {
                    return Err(73);
                }
            } else if identity.parse::<u64>().ok() != Some(stamp) {
                return Err(73);
            }
            let [fatal, kind, tag, path, idle, auto, deadline, min, window] = rest else {
                return Err(2);
            };
            let upload = match kind.as_str() {
                "upload" => true,
                "extract" => false,
                _ => return Err(2),
            };
            let progress = if upload && !path.is_empty() {
                path.as_str()
            } else {
                "-"
            };
            let mut pids = vec![root];
            let rc = watch_rate(
                PipelineRateWatchArgs {
                    pid_file: "",
                    fatal_file: fatal,
                    progress_file: progress,
                    idle_ms: idle_limit(idle, auto, progress),
                    timeout_ms: number(deadline, 0),
                    min_bps: number(min, 0),
                    window_ms_in: number(window, 30000),
                    tag,
                    json: false,
                },
                &mut pids,
                Some((stamp, upload)),
                emit,
            );
            if matches!(rc, 124..=126) {
                cancel(&mut pids[0], stamp, 0)?
            }
            Ok(rc)
        }
        _ => Err(2),
    }
}

fn freezer_argv(raw: &[u8], socket: &str) -> bool {
    let Some(raw) = raw.strip_suffix(&[0]) else {
        return false;
    };
    let fields = raw.split(|v| *v == 0).collect::<Vec<_>>();
    let [exe, verb, path] = fields.as_slice() else {
        return false;
    };
    exe.rsplit(|b| *b == b'/').next() == Some(b"cgfreezer".as_slice())
        && *verb == b"daemon"
        && *path == socket.as_bytes()
}

pub(crate) fn sweep_freezer(socket: &str, limit: &str) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let path = Path::new(socket);
    if !path.is_absolute()
        || path.file_name() != Some(std::ffi::OsStr::new("cg.sock"))
        || !path
            .parent()
            .and_then(Path::file_name)
            .and_then(|v| v.to_str())
            .is_some_and(|v| v.starts_with(".run_"))
    {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let this = fs::metadata("/proc/self/exe")?;
    let begin = Instant::now();
    let max = Duration::from_millis(limit.parse::<u64>().ok().filter(|v| *v > 0).unwrap_or(5000));
    let mut failed = false;
    let mut targets = Vec::new();
    for entry in fs::read_dir("/proc")? {
        if begin.elapsed() >= max {
            failed = true;
            break;
        }
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(parse_pid_arg_strict)
            .filter(|p| *p > 1 && *p != std::process::id() as i32)
        else {
            continue;
        };
        let cmd = entry.path().join("cmdline");
        if !fs::read(&cmd).is_ok_and(|v| freezer_argv(&v, socket)) {
            continue;
        }
        let worker = PipelinePid::new(pid);
        let Ok(Some((birth, _))) = snapshot(pid) else {
            continue;
        };
        if !fs::metadata(entry.path().join("exe"))
            .is_ok_and(|m| m.dev() == this.dev() && m.ino() == this.ino())
            || worker.exit_fd.is_none()
        {
            failed = true;
            continue;
        }
        if fs::read(cmd).is_ok_and(|v| freezer_argv(&v, socket)) {
            targets.push((worker, birth));
        }
    }
    for (mut worker, birth) in targets {
        if stop(&mut worker, birth).is_err() {
            failed = true
        }
    }
    if failed {
        Err(std::io::Error::other("freezer sweep incomplete"))
    } else {
        Ok(())
    }
}

pub(crate) fn wait_service(pid: u32, socket: &str) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    let start = Instant::now();
    let mut worker = PipelinePid::new(pid);
    match snapshot(pid) {
        Ok(Some((birth, _))) => {
            if !matches!(wait_exit(&mut worker, birth, 2000), Ok(true)) {
                return false;
            }
        }
        Ok(None) => (),
        Err(_) => return false,
    }
    loop {
        match fs::symlink_metadata(socket) {
            Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
            Ok(m) if !m.file_type().is_socket() => return false,
            _ => (),
        }
        if start.elapsed() >= Duration::from_secs(2) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn freezer_sweep_requires_exact_arguments() {
    let socket = "/a/.run_1/cg.sock";
    assert!(freezer_argv(
        b"/bin/cgfreezer\0daemon\0/a/.run_1/cg.sock\0",
        socket
    ));
    for bad in [
        b"/bin/othercgfreezer\0daemon\0/a/.run_1/cg.sock\0".as_slice(),
        b"cgfreezer\0daemon\0/a/.run_1/cg.sock\0other\0",
        b"cgfreezer\0daemon\0/a/.run_2/cg.sock\0",
        b"sh\0cgfreezer daemon /a/.run_1/cg.sock\0",
    ] {
        assert!(!freezer_argv(bad, socket))
    }
}

// The parent holds the child unreaped until this returns, so its PID cannot
// be recycled between the initial snapshot and cancellation.
pub(crate) fn watch_extract(pid: u32, fatal: &str, tag: &str) -> i32 {
    let Ok(id) = i32::try_from(pid) else {
        return 75;
    };
    let stamp = match snapshot(id) {
        Ok(Some((stamp, _))) => stamp,
        Ok(None) => return 0,
        Err(rc) => return rc,
    };
    let setting = |name: &str| std::env::var(name).unwrap_or_default();
    let args = [
        "stream-job".into(),
        pid.to_string(),
        stamp.to_string(),
        fatal.into(),
        "extract".into(),
        tag.into(),
        "-".into(),
        setting("SPEEDBACKUP_STREAM_PIPELINE_IDLE_MS"),
        setting("SPEEDBACKUP_STREAM_PIPELINE_WEBDAV_IDLE_MS"),
        setting("SPEEDBACKUP_REMOTE_STREAM_EVENTWAIT_TIMEOUT_MS"),
        setting("SPEEDBACKUP_STREAM_PIPELINE_MIN_BPS"),
        setting("SPEEDBACKUP_STREAM_PIPELINE_RATE_WINDOW_MS"),
    ];
    monitor(&args, |_| {}).unwrap_or_else(|rc| rc)
}

pub(crate) fn run(args: &[String]) -> i32 {
    monitor(args, emit_pipeline_event).unwrap_or_else(|rc| rc)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auto_idle_only_with_webdav_log() {
        assert_eq!(idle_limit("auto", "900", "-"), 0);
        assert_eq!(idle_limit("AUTO", "", "/log"), 180000);
        assert_eq!(idle_limit("auto", "900", "/log"), 900);
        assert_eq!(idle_limit("0", "900", "/log"), 0);
        assert_eq!(idle_limit("-1", "900", "/log"), 0);
    }
    #[test]
    fn reject_reserved_pids() {
        for pid in [
            "0".to_owned(),
            "1".to_owned(),
            std::process::id().to_string(),
        ] {
            assert_eq!(run(&["terminate-job".into(), pid, String::new()]), 2);
        }
    }
}

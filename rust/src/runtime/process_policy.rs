//! Bind health receipts and OOM writes to the same open proc directory.
use std::{
    fs,
    io::{self, Write},
    os::fd::AsRawFd,
    path::Path,
};
unsafe extern "C" {
    fn setpriority(which: i32, who: u32, prio: i32) -> i32;
}
fn identity(stat: &str) -> Option<(i32, u64)> {
    let mut fields = stat.rsplit_once(") ")?.1.split_ascii_whitespace();
    let nice = fields.nth(16)?.parse::<i32>().ok()?;
    let birth = fields.nth(2)?.parse::<u64>().ok()?;
    ((-20..=19).contains(&nice) && birth != 0).then_some((nice, birth))
}
fn service(tag: &str) -> bool {
    matches!(
        tag,
        "ui_relay"
            | "netwatch_native"
            | "netwatch_reader"
            | "smbclient_publisher"
            | "webdav_daemon"
            | "rootdex_watchdog"
            | "webdav_watchdog"
    )
}
fn display(value: Option<i32>) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| "unknown".into())
}
pub(super) fn protect(pid: u32, tag: &str, root: &Path) -> io::Result<String> {
    if !(2..=i32::MAX as u32).contains(&pid) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let handle = fs::File::open(format!("/proc/{pid}"))?;
    let dir = Path::new("/proc/self/fd").join(handle.as_raw_fd().to_string());
    let read = || {
        fs::read_to_string(dir.join("stat"))
            .ok()
            .and_then(|s| identity(&s))
    };
    let (nice, start) = read().ok_or(io::ErrorKind::NotFound)?;
    if service(tag) && root.is_dir() {
        let _ = super::super::daemon_health::register_identity(root, tag, pid, &start.to_string());
    }
    let file = dir.join("oom_score_adj");
    let score = || {
        fs::read_to_string(&file)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
    };
    let before = score();
    if before.is_some_and(|v| v > -900) {
        let _ = fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .and_then(|mut f| f.write_all(b"-900\n"));
    }
    let after = score();
    // Linux nice is per thread. Bind each readback to the open task directory.
    let mut changed = 0usize;
    let mut failed = 0usize;
    let mut seen = 0usize;
    let mut visited = std::collections::HashSet::new();
    for pass in 0..3 {
        if !matches!(read(),Some((_,birth)) if birth==start) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let prior = visited.len();
        for entry in fs::read_dir(dir.join("task"))? {
            let apply = || -> io::Result<Option<bool>> {
                let entry = entry?;
                let tid = entry
                    .file_name()
                    .to_string_lossy()
                    .parse::<u32>()
                    .map_err(io::Error::other)?;
                if !(2..=i32::MAX as u32).contains(&tid) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let task = fs::File::open(entry.path())?;
                let stat = format!("/proc/self/fd/{}/stat", task.as_raw_fd());
                let info = || -> io::Result<(i32, u64)> {
                    identity(&fs::read_to_string(&stat)?).ok_or(io::ErrorKind::InvalidData.into())
                };
                let (old, birth) = info()?;
                if !visited.insert((tid, birth)) {
                    return Ok(None);
                }
                if old <= -5 {
                    return Ok(Some(false));
                }
                // Recheck the pinned task immediately before the numeric TID syscall.
                if info()? != (old, birth) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if unsafe { setpriority(0, tid, -5) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                let (now, check) = info()?;
                if check != birth || now > -5 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok(Some(true))
            };
            match apply() {
                Ok(None) => (),
                Ok(Some(applied)) => {
                    seen += 1;
                    changed += usize::from(applied);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => (),
                Err(_) => failed += 1,
            }
        }
        if prior == visited.len() {
            break;
        }
        if pass == 2 {
            failed += 1;
        }
    }
    let last = read()
        .filter(|v| v.1 == start)
        .map(|v| v.0)
        .ok_or(io::ErrorKind::NotFound)?;
    let (action, rc, result) = if failed > 0 || seen == 0 || last > -5 {
        ("set", "1", "not_applied")
    } else if changed > 0 {
        ("set", "0", "applied")
    } else {
        ("preserve", "not_run", "preserved")
    };
    Ok(format!("OOM_PROTECT tag={tag} pid={pid} before={} score={} policy=preserve_stronger niceBefore={nice} niceAfter={} niceTarget=-5 niceAction={action} niceRc={rc} niceResult={result} niceVerified={seen} niceFailed={failed}",display(before),display(after),last))
}
pub(super) fn run(args: &[String]) -> i32 {
    match args {
        [value, tag, root] => match value.parse::<u32>() {
            Ok(pid @ 2..=2147483647) => match protect(pid, tag, Path::new(root)) {
                Ok(report) => {
                    println!("{report}");
                    0
                }
                Err(_) => 1,
            },
            _ => 1,
        },
        _ => 2,
    }
}
#[test]
fn nested_comm_and_birth() {
    assert_eq!(
        identity("22 (nested ) name) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 -7 3 0 111 99"),
        Some((-7, 111))
    );
    assert_eq!(identity("22 (bad) S 3"), None);
    assert!(!service("../ui_relay"));
    for pid in [0, 1, u32::MAX] {
        assert!(protect(pid, "webdav_daemon", Path::new("")).is_err());
    }
}

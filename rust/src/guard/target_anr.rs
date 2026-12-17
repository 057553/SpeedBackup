//! One filtered events-buffer read concurrent with the end-of-run crash snapshot.
//! Correlate package guard markers, not kernel state or presumed ANR causation.
use super::*;
use serde_json::json;
use std::io::{BufRead, BufReader};

fn start(name: &str) -> Option<String> {
    let s = name.strip_prefix("run_")?.get(..15)?;
    if !s.bytes().enumerate().all(|(i, b)| {
        if i == 8 {
            b == b'-'
        } else {
            b.is_ascii_digit()
        }
    }) {
        return None;
    }
    Some(format!(
        "{}-{}-{} {}:{}:{}.000",
        &s[..4],
        &s[4..6],
        &s[6..8],
        &s[9..11],
        &s[11..13],
        &s[13..15]
    ))
}
struct Event<'a> {
    time: &'a str,
    pid: u32,
    process: &'a str,
    reason: &'a str,
}
fn event<'a>(line: &'a str, since: &str, user: u32) -> Option<Event<'a>> {
    let time = line.get(..23)?;
    if time < since
        || !time.bytes().zip(since.bytes()).all(|(a, b)| {
            if b.is_ascii_digit() {
                a.is_ascii_digit()
            } else {
                a == b
            }
        })
    {
        return None;
    }
    let (tag, data) = line.split_once(": [")?;
    if !tag.contains("/am_anr") {
        return None;
    }
    let mut f = data.strip_suffix(']')?.splitn(5, ',');
    if f.next()?.trim().parse::<u32>().ok()? != user {
        return None;
    }
    let pid = f.next()?.trim().parse().ok()?;
    let process = f.next()?.trim();
    f.next()?;
    let reason = f.next()?.trim();
    Some(Event {
        time,
        pid,
        process,
        reason,
    })
}
fn field<'a>(s: &'a str, key: &str) -> Option<&'a str> {
    s.split_ascii_whitespace()
        .filter_map(|w| w.strip_prefix(key))
        .next_back()
}
fn marker(msg: &str) -> Option<(&str, &'static str)> {
    let (kind, args) = msg
        .strip_prefix("GUARD_LIFECYCLE ")
        .unwrap_or(msg)
        .split_once(' ')?;
    let (key, phase) = match kind {
        "QUIESCE_POLICY" => ("pkg=", "preparing"),
        "CGROUP_FREEZER_TAR_SCOPE_START_OK" => ("pkg=", "guard_active"),
        "CGROUP_FREEZER_TAR_SCOPE_START_UNAVAILABLE" => ("pkg=", "fallback"),
        "CGROUP_FREEZER_TAR_SCOPE_APP_STOP" => ("pkg=", "released"),
        "CGROUP_FREEZER_STOP" | "CGROUP_FREEZER_RESTORE_PACKAGE" => (
            "pkg=",
            if field(args, "rc=") == Some("0") {
                "released"
            } else {
                "release_unknown"
            },
        ),
        "GUARD_RELEASE_RECEIPT" => (
            "package=",
            if field(args, "cgroupOk=") == Some("true") {
                "released"
            } else {
                "release_unknown"
            },
        ),
        "APP_LOCAL_READ_RELEASE_BEGIN" => ("package=", "releasing"),
        "APP_LOCAL_READ_RELEASE_DONE" => ("package=", "released"),
        "RESTORE_APK_PLAN"
        | "RESTORE_LOCAL_WORKER_START"
        | "RESTORE_PREINSTALLED_BOOL_NORMALIZE"
        | "APP_BACKUP_FINALIZE_BEGIN"
        | "APP_AUDIO_SKIP" => ("package=", "target"),
        "PROGRESS_HINT_SUPPRESS_ONCE_ONLY"
            if args.starts_with("tag=backup_guard_start ")
                || args.starts_with("tag=restore_guard_start ") =>
        {
            ("package=", "target")
        }
        _ => return None,
    };
    let package = if key == "pkg=" {
        args.split_ascii_whitespace()
            .find_map(|s| s.strip_prefix(key))?
    } else {
        field(args, key)?
    };
    Some((package, phase))
}
fn correlate(log: impl BufRead, events: &[Event], since: &str) -> io::Result<String> {
    let mut states = vec![None; events.len()];
    let mut day = 0;
    let mut last_hour = &since[11..13];
    let mut previous = String::with_capacity(2);
    let mut buf = Vec::new();
    let mut log = log;
    while {
        buf.clear();
        log.read_until(b'\n', &mut buf)? != 0
    } {
        if buf.first() != Some(&b'[') || buf.get(9..11) != Some(b"] ") {
            continue;
        }
        let Ok(t) = std::str::from_utf8(&buf[1..9]) else {
            continue;
        };
        if !t.bytes().enumerate().all(|(i, b)| {
            if i == 2 || i == 5 {
                b == b':'
            } else {
                b.is_ascii_digit()
            }
        }) {
            continue;
        }
        if last_hour > &t[..2] && last_hour >= "12" && &t[..2] < "12" {
            day += 1
        }
        previous.clear();
        previous.push_str(&t[..2]);
        last_hour = &previous;
        let Ok(msg) = std::str::from_utf8(&buf[11..]) else {
            continue;
        };
        let Some((pkg, stage)) = marker(msg.trim_end()) else {
            continue;
        };
        for (e, state) in events.iter().zip(&mut states) {
            if e.process.split(':').next() != Some(pkg) {
                continue;
            }
            let phase = state.get_or_insert("before_guard");
            let eday = usize::from(e.time[..10] != since[..10]);
            if stage != "target" && (day, t) <= (eday, &e.time[11..19]) {
                *phase = if day == eday && t == &e.time[11..19] {
                    "transition_second"
                } else {
                    stage
                };
            }
        }
    }
    let mut out = String::new();
    for (e, phase) in events.iter().zip(states) {
        if let Some(phase) = phase {
            let reason = e
                .reason
                .split_whitespace()
                .map(|w| {
                    if w.contains("://") || w.contains("token=") {
                        "[redacted]"
                    } else {
                        w
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            out+=&json!({"time":e.time,"pid":e.pid,"process":e.process,"package":e.process.split(':').next(),"guardPhase":phase,"reason":reason.chars().take(512).collect::<String>()}).to_string();
            out.push('\n');
        }
    }
    Ok(out)
}
pub(super) fn collect(dir: &Path) -> io::Result<()> {
    let Some(run) = dir.parent() else {
        return Ok(());
    };
    let Some(since) = run.file_name().and_then(|n| n.to_str()).and_then(start) else {
        return Ok(());
    };
    if !fs::symlink_metadata(dir)?.is_dir() || !speedbackup_native_rs::host_identity(&dir)? {
        return Ok(());
    }
    let user = std::env::var("USER_ID")
        .unwrap_or_else(|_| "0".into())
        .parse::<u32>()
        .map_err(io::Error::other)?;
    let mut cmd = Command::new("/system/bin/logcat");
    cmd.args([
        "-d", "-b", "events", "-v", "time", "-v", "year", "-T", &since, "-s", "am_anr",
    ]);
    let (text, status) = capture_with_budget(&mut cmd, Duration::from_millis(200))?;
    let events = text
        .lines()
        .filter_map(|l| event(l, &since, user))
        .take(128)
        .collect::<Vec<_>>();
    let mut report = format!(
        "# user={user} since={since} complete={} eventLimitReached={}\n",
        status.contains("complete=true"),
        events.len() == 128
    );
    if !events.is_empty() {
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(run.join("main.log"))?;
        if !f.metadata()?.is_file() {
            return Err(io::Error::other("invalid main log"));
        }
        let limit = 64 * 1024 * 1024;
        if f.metadata()?.len() > limit {
            report += "# timeline truncated\n";
        }
        report += &correlate(BufReader::new(f.take(limit)), &events, &since)?;
    }
    write(dir, "anr-targets.log", report.as_bytes())
}
#[cfg(test)]
mod tests {
    use super::*;
    const QQ:&str="2026-12-06 12:58:49.814 I/am_anr  ( 3587): [0,31582,com.tencent.mobileqq,953695812,Input dispatching timed out (Waited 5000ms for MotionEvent).]";
    #[test]
    fn qq_backup() {
        let since = start("run_20261206-125804-8713").unwrap();
        assert!(event(QQ, &since, 10).is_none());
        assert!(event(QQ, "2026-12-06 12:59:00.000", 0).is_none());
        let events = [event(QQ, &since, 0).unwrap()];
        let log=b"[12:58:45] CGROUP_FREEZER_TAR_SCOPE_START_OK token=1 pkg=com.tencent.mobileqq stage=backup_app_scope\n[12:59:16] GUARD_LIFECYCLE GUARD_RELEASE_RECEIPT user=0 package=com.tencent.mobileqq cgroupOk=true\n";
        let r = correlate(&log[..], &events, &since).unwrap();
        assert!(r.contains("guard_active") && r.contains("31582") && r.contains("MotionEvent"));
        assert!(correlate(
            &b"[12:58:45] QUIESCE_POLICY pkg=com.tencent.mobileqq2 mode=hard_freeze\n"[..],
            &events,
            &since
        )
        .unwrap()
        .is_empty());
    }
    #[test]
    fn restore_midnight() {
        let since = "2026-12-05 23:58:00.000";
        let line = QQ
            .replace("12:58:49", "00:00:09")
            .replace("mobileqq,", "mobileqq:MSF,");
        let events = [event(&line, since, 0).unwrap()];
        for (t, phase) in [
            ("00:00:07", "released"),
            ("00:00:09", "transition_second"),
            ("00:00:11", "guard_active"),
        ] {
            let log=format!("[23:59:52] CGROUP_FREEZER_TAR_SCOPE_START_OK token=1 pkg=com.tencent.mobileqq stage=restore_app_scope\n[{t}] CGROUP_FREEZER_TAR_SCOPE_APP_STOP token=1 pkg=com.tencent.mobileqq\n");
            assert!(correlate(log.as_bytes(), &events, since)
                .unwrap()
                .contains(phase));
        }
    }
}

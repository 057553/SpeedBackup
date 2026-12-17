use super::super::diagnostic_session::snapshot_command;
use speedbackup_native_rs::{check_runtime_root, host_identity, O_NOFOLLOW_NATIVE};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, Instant},
};

fn ensure(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other("invalid debug path or operation"))
    }
}
fn private(dir: &Path, create: bool) -> io::Result<(u64, u64)> {
    if create && !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(dir)?;
    }
    let m = dir.symlink_metadata()?;
    ensure(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700 && host_identity(dir)?)?;
    Ok((m.dev(), m.ino()))
}
fn log(path: &Path, create: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .create(create)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NATIVE | 0x800 /* O_NONBLOCK */)
        .open(path)?;
    let m = file.metadata()?;
    ensure(m.is_file() && m.uid() == 0 && m.nlink() == 1)?;
    Ok(file)
}
fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
fn valid(base: &Path, run: &Path, ts: &str) -> bool {
    let Some((date, time)) = ts.split_once('-') else {
        return false;
    };
    if !(date == "unknown" || date.len() == 8 && digits(date) && time.len() == 6) || !digits(time) {
        return false;
    }
    let Some(name) = run.file_name().and_then(|v| v.to_str()) else {
        return false;
    };
    let Some(id) = name.strip_prefix(&format!("run_{ts}-")) else {
        return false;
    };
    base.join(name).as_os_str() == run.as_os_str()
        && id.split('-').count() <= 2
        && id.split('-').all(digits)
}
fn archive_name(ts: &str, session: &str) -> (String, bool) {
    if session.len() == 32
        && session
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        (format!("speed_debug_session_{session}.tar"), true)
    } else {
        (format!("speed_debug_{ts}.tar"), false)
    }
}
fn record(base: &Path, run: &Path, message: &str) {
    let clock = crate::speedscan::local_clock::stamp()
        .ok()
        .and_then(|s| s.split_once(' ').map(|(_, time)| time.to_owned()))
        .unwrap_or_default();
    for (path, create) in [(base.join("pack.log"), true), (run.join("main.log"), false)] {
        if !create && private(run, false).is_err() {
            continue;
        }
        if let Ok(mut f) = log(&path, create) {
            if create && f.lock().is_err() {
                continue;
            }
            if create {
                if f.metadata().is_ok_and(|m| m.len() >= 4 * 1024 * 1024) {
                    if crate::speedscan::publish_file::publish(
                        &path,
                        &base.join("pack.log.1"),
                        Some(0o600),
                        false,
                        None,
                    )
                    .is_ok()
                    {
                        let _ = f.set_len(0);
                    }
                }
            }
            let _ = writeln!(f, "[{}] {message}", clock.trim());
        }
    }
}
#[path = "../remote/remote_diagnostics.rs"]
mod remote_diagnostics;
pub(crate) use remote_diagnostics::{since_backup, stamp as local_stamp};
#[path = "run_evidence.rs"]
mod run_evidence;
pub(in crate::speedscan) use run_evidence::{archive_record, install};
pub(crate) fn remote_message(run: &Path, message: &str) -> io::Result<()> {
    remote_log(run, "remote_upload.log", message)
}
pub(crate) fn remote_log(run: &Path, name: &str, message: &str) -> io::Result<()> {
    remote_log_source(run, name, None, message)
}
pub(crate) fn remote_log_source(
    run: &Path,
    name: &str,
    source: Option<&str>,
    message: &str,
) -> io::Result<()> {
    let base = Path::new(speedbackup_native_rs::host_path!("/.speedbackup/debug"));
    let ts = std::env::var("SPEED_DEBUG_TS").map_err(io::Error::other)?;
    ensure(valid(base, run, &ts))?;
    let parent = base
        .parent()
        .ok_or_else(|| io::Error::other("debug parent"))?;
    check_runtime_root(parent, &parent.symlink_metadata()?, true)?;
    private(base, false)?;
    private(run, false)?;
    remote_diagnostics::append(run, name, source, message)
}
fn execute(args: &[String]) -> io::Result<()> {
    if let [_, mode] = args {
        return remote_diagnostics::token(mode);
    }
    if args.get(1).is_some_and(|op| op == "evidence") {
        return run_evidence::run(&args[2..]);
    }
    let [_, action, root, dir, ts, rest @ ..] = args else {
        return ensure(false);
    };
    let base = Path::new(root);
    let run = Path::new(dir);
    ensure(
        root == speedbackup_native_rs::host_path!("/.speedbackup/debug") && valid(base, run, ts),
    )?;
    let parent = base
        .parent()
        .ok_or_else(|| io::Error::other("debug parent"))?;
    check_runtime_root(parent, &parent.symlink_metadata()?, true)?;
    if action == "remote-log" {
        private(base, false)?;
        private(run, false)?;
        return remote_diagnostics::run(run, rest);
    }
    let first = !base.try_exists()?;
    private(base, true)?;
    match action.as_str() {
        "init" | "ensure" => {
            private(run, true)?;
            for name in [
                "stderr.log",
                "main.log",
                "command.log",
                "info.log",
                "dex_human.log",
            ] {
                let f = log(&run.join(name), true)?;
                if action == "init" {
                    f.set_len(0)?;
                }
            }
            if action == "init" {
                println!("{}", u8::from(first));
            }
            return Ok(());
        }
        "log" if rest.len() == 1 => {
            record(base, run, &rest[0]);
            return Ok(());
        }
        "finish" => {}
        _ => return ensure(false),
    }
    let [mode, ec, session, console, keep, idle, update, operation, failed, pack_idle] = rest
    else {
        return ensure(false);
    };
    ensure(matches!(mode.as_str(), "snapshot" | "final") && digits(ec))?;
    let pin = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_DIRECTORY_NATIVE)
        .open(run)?;
    let m = pin.metadata()?;
    let identity = (m.dev(), m.ino());
    ensure(private(run, false)? == identity)?;
    let remove = || {
        ensure(private(run, false)? == identity)?;
        fs::remove_dir_all(run)
    };
    if mode == "final"
        && ec == "0"
        && idle == "1"
        && update != "1"
        && operation.is_empty()
        && failed == "0"
        && pack_idle != "1"
    {
        return remove();
    }
    let clock = crate::speedscan::local_clock::stamp().unwrap_or_default();
    if let Ok(mut f) = log(&run.join("info.log"), true) {
        let _ = writeln!(f, "{mode}_time={}\n{mode}_exit_code={ec}", clock.trim());
    }
    if snapshot_command(&[dir.clone(), console.clone()]) != 0 {
        record(base, run, "CONSOLE_DIAGNOSTIC_SNAPSHOT_FAILED");
    }
    let (name, append) = archive_name(ts, session);
    let dest = if append {
        base.join(name)
    } else {
        base.join(format!(
            "speed_debug_{ts}_{}_{}.tar",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ))
    };
    let tar = parent.join("tools/tar");
    let start = Instant::now();
    record(
        base,
        run,
        &format!("DEBUG_PACK mode={mode} run={dir} out={}", dest.display()),
    );
    ensure(private(run, false)? == identity)?;
    if let Err(e) = super::archive(&tar, &dest, run, append, Duration::from_secs(5)) {
        record(
            base,
            run,
            &format!("DEBUG_PACK_FAILED mode={mode} error={e}"),
        );
        return Err(e);
    }
    let m = dest.symlink_metadata()?;
    ensure(m.is_file() && m.len() > 0)?;
    record(
        base,
        run,
        &format!(
            "DEBUG_PACK_DONE mode={mode} elapsedMs={} bytes={}",
            start.elapsed().as_millis(),
            m.len()
        ),
    );
    if mode == "final" {
        remove()?;
    }
    if super::prune_command(&[root.clone(), keep.clone()]) != 0 {
        record(base, run, "DEBUG_PRUNE_FAILED");
    }
    println!("{}", dest.display());
    Ok(())
}
pub(super) fn command(args: &[String]) -> i32 {
    match execute(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("DEBUG_RUN_FAILED {e}");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn constrained_paths() {
        let b = Path::new("/debug");
        for (name, expected) in [
            ("run_unknown-5-6-2", true),
            ("run_unknown-5-6", true),
            ("run_unknown-5-6/..", false),
            ("run_unknown-5-", false),
            ("../run_unknown-5-6", false),
            ("run_unknown-5-6/.", false),
        ] {
            assert_eq!(valid(b, &b.join(name), "unknown-5"), expected);
        }
        assert!(valid(
            b,
            &b.join("run_20261213-152040-123-1"),
            "20261213-152040"
        ));
        assert!(archive_name("a", &"f".repeat(32)).1);
        assert!(!archive_name("a", &"F".repeat(32)).1);
    }
}

fn timeline_row(message: &str, seconds: u64) -> String {
    let event = message.split(' ').next().unwrap_or("-");
    let field = |name: &str| message.split(' ').rev().find_map(|v| v.strip_prefix(name));
    let pkg = ["pkg=", "package=", "app="]
        .iter()
        .find_map(|key| field(key).filter(|v| !v.is_empty() && *v != "-"))
        .unwrap_or("-");
    let detail = field("detailFile=")
        .or_else(|| field("out="))
        .unwrap_or("-");
    format!(
        "{seconds}\t{event}\t{pkg}\t{event}\t{}\t{}\t{detail}\n",
        field("rc=").unwrap_or("-"),
        field("elapsedMs=").unwrap_or("-")
    )
}
pub(crate) fn session_info(line: &str) -> io::Result<()> {
    use crate::native_ui::env;
    let dest = env("SPEED_DEBUG_CMD_LOG");
    if dest.is_empty() || dest == "/dev/null" {
        return Ok(());
    }
    log(Path::new(&dest), true)?.write_all(format!("{line}\n").as_bytes())
}
pub(crate) fn session_log(message: &str) -> io::Result<()> {
    use crate::native_ui::env;
    if env("SPEED_DEBUG_ENABLE") != "1"
        || env("SPEED_DEBUG_PACKED") == "1"
        || env("SPEED_DEBUG_RUN_DIR_REMOVED") == "1"
    {
        return Ok(());
    }
    let root = env("SPEED_DEBUG_RUN_DIR");
    let dir = Path::new(&root);
    let main = env("SPEED_DEBUG_MAIN_LOG");
    if !dir.is_absolute()
        || !dir.symlink_metadata()?.is_dir()
        || Path::new(&main) != dir.join("main.log")
    {
        return Ok(());
    }
    let stamp = local_stamp()?;
    let time = stamp.split_once(' ').map_or("unknown", |(_, time)| time);
    log(Path::new(&main), true)?.write_all(format!("[{time}] {message}\n").as_bytes())?;
    if message.starts_with("MSG:") && env("SPEEDBACKUP_DEBUG_TIMELINE_MSG") != "1" {
        return Ok(());
    }
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let path = dir.join("debug_timeline.tsv");
    let mut file = log(&path, true)?;
    if file.metadata()?.len() == 0 {
        file.write_all(b"time\tphase\tpkg\tevent\trc\tlatencyMs\tdetailFile\n")?;
    }
    file.write_all(timeline_row(message, seconds).as_bytes())
}
#[test]
fn native_timeline_columns() {
    assert_eq!(
        timeline_row(
            "A app=x package=y pkg=z rc=1 rc=2 elapsedMs=33 detailFile=q out=t",
            12
        ),
        "12\tA\tz\tA\t2\t33\tq\n"
    );
    assert_eq!(timeline_row("B pkg=- app=x", 2), "2\tB\tx\tB\t-\t-\t-\n");
}

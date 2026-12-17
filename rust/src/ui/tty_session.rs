//! A session binds a single run directory, shell, and relay birth stamp.
//! The parent retains fd 8 and reaps its child. No control path writes to the payload pipe.
use super::{fifo_process_snapshot, stream_wait, tty_relay, PipelinePid};
use std::{
    ffi::CString,
    fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
unsafe extern "C" {
    fn mkfifo(path: *const std::ffi::c_char, mode: u32) -> i32;
}

fn location(root: &str) -> Option<PathBuf> {
    let p = Path::new(root);
    let meta = p.symlink_metadata().ok()?;
    (p.is_absolute()
        && p.file_name()?.to_str()?.starts_with(".run_")
        && meta.is_dir()
        && meta.uid() == 0
        && (meta.mode() & 0o022) == 0)
        .then(|| p.join(".ui_relay"))
}
fn prepare(dir: &Path, owner: i32) -> io::Result<u64> {
    let (start, _) = fifo_process_snapshot(owner).ok_or(io::ErrorKind::NotFound)?;
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let fifo = CString::new(dir.join("bytes.fifo").as_os_str().as_encoded_bytes())?;
    if unsafe { mkfifo(fifo.as_ptr(), 0o600) } != 0 {
        let error = io::Error::last_os_error();
        let _ = fs::remove_dir(dir);
        return Err(error);
    }
    Ok(start)
}
fn status<'a>(line: &'a str, pid: i32, stamp: u64) -> Option<&'a str> {
    let mut fields = line.split_ascii_whitespace();
    if fields.next()? != "v1"
        || fields.next()?.parse::<i32>().ok()? != pid
        || fields.next()?.parse::<u64>().ok()? != stamp
    {
        return None;
    }
    let state = fields.next()?;
    if !matches!(
        state,
        "ready" | "paused" | "breaker" | "stopping" | "stopped"
    ) {
        return None;
    }
    for _ in 0..5 {
        fields.next()?.parse::<u64>().ok()?;
    }
    fields.next().is_none().then_some(state)
}
fn owned(pid: i32, dir: &Path) -> bool {
    let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let args = raw.split(|c| *c == 0).collect::<Vec<_>>();
    args.windows(4).any(|a| {
        a[0] == b"tty-relay"
            && a[1] == dir.join("bytes.fifo").as_os_str().as_encoded_bytes()
            && a[2] == dir.join("control.sock").as_os_str().as_encoded_bytes()
            && a[3] == dir.join("stats").as_os_str().as_encoded_bytes()
    })
}
fn backup(dir: &Path, debug: &str, pid: i32, start: u64) {
    use io::Write;
    if debug.is_empty() {
        return;
    }
    let dest = Path::new(debug);
    if !dest
        .symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.uid() == 0)
    {
        return;
    }
    let Ok(raw) = fs::read_to_string(dir.join("stats")) else {
        return;
    };
    if status(&raw, pid, start).is_none() {
        return;
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest.join("tty_relay_stats.txt"))
    {
        let _ = file.write_all(raw.as_bytes());
    }
}
fn control(dir: &Path, op: &str, pid: i32, stamp: &str, debug: &str) -> Result<(), i32> {
    let mut process = PipelinePid::new(pid);
    let (start, state) = fifo_process_snapshot(pid).ok_or(1)?;
    if op == "ready" {
        let now = Instant::now();
        loop {
            stream_wait::refresh(&mut process, start)?;
            if process.exited {
                return Err(1);
            }
            if let Ok(raw) = fs::read_to_string(dir.join("stats")) {
                if status(&raw, pid, start) == Some("ready") && owned(pid, dir) {
                    println!("{start}");
                    return Ok(());
                }
            }
            if now.elapsed() >= Duration::from_millis(1500) {
                if owned(pid, dir) {
                    stream_wait::stop(&mut process, start)?;
                }
                return Err(124);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    if stamp.parse::<u64>() != Ok(start) || !owned(pid, dir) {
        return Err(73);
    }
    let socket = dir.join("control.sock");
    let rc = if matches!(state, 'T' | 't') {
        124
    } else {
        tty_relay::barrier(
            socket.to_str().ok_or(2)?,
            op,
            match op {
                "resume" => 65000,
                "flush" => 5000,
                _ => 60000,
            },
        )
    };
    let failed = !matches!(rc, 0 | 75);
    let shutdown = (|| -> Result<(), i32> {
        if failed || (op == "stop" && !stream_wait::wait_exit(&mut process, start, 1000)?) {
            if owned(pid, dir) {
                stream_wait::stop(&mut process, start)?;
            }
        }
        Ok(())
    })();
    if op == "stop" || failed {
        backup(dir, debug, pid, start)
    }
    shutdown?;
    if failed {
        Err(rc)
    } else {
        Ok(())
    }
}
fn direct(root: &str, target: &str) -> i32 {
    use io::Write;
    let marker = location(root).and_then(|d| d.parent().map(|p| p.join(".tty_drop_until")));
    let now = super::tty_relay::uptime_ms();
    if let Some(path) = &marker {
        if fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .is_some_and(|until| now > 0 && until > now)
        {
            let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
            return 0;
        }
    }
    let rc = super::tar_progress::tty_write(target == "stdout");
    if rc != 0 {
        if let Some(path) = marker {
            let temp = path.with_extension(std::process::id().to_string());
            if let Ok(mut file) = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)
            {
                if writeln!(
                    file,
                    "{}",
                    super::tty_relay::uptime_ms().saturating_add(2000)
                )
                .is_err()
                    || fs::rename(&temp, &path).is_err()
                {
                    let _ = fs::remove_file(temp);
                }
            }
        }
    }
    rc
}
pub(crate) fn flush_archive() {
    use crate::native_ui::env;
    if env("_SPEEDBACKUP_UI_RELAY_READY") != "1" {
        return;
    }
    let root = env("SPEEDBACKUP_RUN_TMPDIR");
    let Some(dir) = location(&root) else { return };
    let Ok(pid @ 2..) = env("_SPEEDBACKUP_UI_RELAY_PID").parse::<i32>() else {
        return;
    };
    if let Err(code) = control(
        &dir,
        "flush",
        pid,
        &env("_SPEEDBACKUP_UI_RELAY_START"),
        &env("SPEED_DEBUG_RUN_DIR"),
    ) {
        let _ =
            crate::speedscan::session_log(&format!("TTY_RELAY_END op=flush pid={pid} rc={code}"));
    }
}
pub(super) fn run(args: &[String]) -> i32 {
    let [op, root, pid, extra @ ..] = args else {
        return 2;
    };
    if op == "write" && matches!(pid.as_str(), "stdout" | "control") {
        return direct(root, pid);
    }
    let Some(dir) = location(root) else { return 2 };
    let Ok(pid @ 2..) = pid.parse::<i32>() else {
        return 2;
    };
    match (op.as_str(), extra) {
        ("prepare", []) => match prepare(&dir, pid) {
            Ok(start) => {
                println!("{start}");
                0
            }
            Err(_) => 1,
        },
        ("ready" | "pause" | "resume" | "flush" | "stop", [stamp, debug]) => {
            control(&dir, op, pid, stamp, debug).err().unwrap_or(0)
        }
        _ => 2,
    }
}
#[test]
fn receipt_rejects_stale_or_partial_status() {
    let line = "v1 22 120 ready 0 0 0 0 321\n";
    assert_eq!(status(line, 22, 120), Some("ready"));
    assert_eq!(status(line, 22, 121), None);
    assert_eq!(status("v1 22 120 ready 0", 22, 120), None);
    assert_eq!(status("v1 22 120 ready 0 0 0 0 321 7", 22, 120), None);
}

fn relay(root: &str, terminal: &fs::File, required: bool) -> Option<PathBuf> {
    use crate::native_ui::env;
    if env("_SPEEDBACKUP_UI_RELAY_READY") != "1" {
        return None;
    }
    let dir = location(root)?;
    let pid = env("_SPEEDBACKUP_UI_RELAY_PID")
        .parse::<i32>()
        .ok()
        .filter(|p| *p > 1)?;
    let stamp = env("_SPEEDBACKUP_UI_RELAY_START").parse::<u64>().ok()?;
    let stats = fs::read_to_string(dir.join("stats")).ok()?;
    let state = status(&stats, pid, stamp)?;
    if !matches!(state, "paused" | "ready" | "breaker") || fifo_process_snapshot(pid)?.0 != stamp {
        return None;
    }
    let stdout = fs::metadata(format!("/proc/{pid}/fd/1")).ok()?;
    let own = terminal.metadata().ok()?;
    if (stdout.dev(), stdout.ino()) != (own.dev(), own.ino()) {
        return None;
    }
    if required || state == "paused" {
        let action = if required { "pause" } else { "resume" };
        control(
            &dir,
            action,
            pid,
            &stamp.to_string(),
            &env("SPEED_DEBUG_RUN_DIR"),
        )
        .ok()?;
    }
    (!required).then(|| dir.join("bytes.fifo"))
}

fn pipe(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::FileTypeExt;
    if !path.is_absolute() || !path.symlink_metadata()?.file_type().is_fifo() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_fifo() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

pub(crate) fn output(
    terminal: &fs::File,
    mut bytes: &[u8],
    progress: bool,
    required: bool,
) -> io::Result<()> {
    use crate::native_ui::env;
    use std::io::{IsTerminal, Write};
    use std::os::fd::AsRawFd;
    let root = env("SPEEDBACKUP_RUN_TMPDIR");
    let web = env("SPEEDBACKUP_WEB_PROGRESS_FIFO");
    let target = if progress && !web.is_empty() && !env("SPEEDBACKUP_CONSOLE_DIR").is_empty() {
        pipe(Path::new(&web))?
    } else {
        let via = relay(&root, terminal, required).and_then(|path| pipe(&path).ok());
        if let Some(file) = via {
            file
        } else {
            if required {
                return (&*terminal).write_all(bytes);
            }
            let path = if progress {
                "/dev/tty".to_owned()
            } else {
                format!("/proc/self/fd/{}", terminal.as_raw_fd())
            };
            let tty = fs::OpenOptions::new()
                .write(true)
                .custom_flags(speedbackup_native_rs::O_NONBLOCK | 0x100)
                .open(path)?;
            if !tty.is_terminal() {
                return Err(io::ErrorKind::NotConnected.into());
            }
            tty
        }
    };
    match super::tar_progress::deliver_bytes(Ok(target), &mut bytes, &mut io::sink()) {
        0 => Ok(()),
        _ => Err(io::ErrorKind::TimedOut.into()),
    }
}

#[test]
fn progress_sink_rejects_regular_files() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("not-a-relay-{}", std::process::id()));
    fs::File::create_new(&path)?;
    let opened = pipe(&path);
    fs::remove_file(path)?;
    assert!(opened.is_err());
    Ok(())
}

//! Cross-process stream failure and active SMB worker records.
use super::stream_wait;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

fn clean(value: &str) -> String {
    value.replace(['\n', '\r'], " ")
}

fn publish(path: &Path, contents: &str, first: bool) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".stream-stage-{}-{seq}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut out = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                io::Error::other("stream staging collision")
            } else {
                e
            }
        })?;
    let result = (|| {
        out.write_all(contents.as_bytes())?;
        out.sync_all()?;
        if first {
            crate::speedscan::renameat2_noreplace(&tmp, path)?
        } else {
            fs::rename(&tmp, path)?
        }
        File::open(dir)?.sync_all()
    })();
    let _ = fs::remove_file(tmp);
    result
}

fn field<'a>(data: &'a str, key: &str) -> Option<&'a str> {
    data.lines()
        .find_map(|line| line.strip_prefix(key))
        .filter(|s| !s.is_empty())
}

pub(crate) fn mark(
    marker: &Path,
    rel: &str,
    rc: &str,
    http: &str,
    reason: &str,
    time: &str,
) -> io::Result<bool> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK
        .lock()
        .map_err(|_| io::Error::other("stream marker lock"))?;
    let text = format!(
        "rel={}\nrc={}\nhttp={}\nreason={}\ntime={}\n",
        clean(rel),
        clean(rc),
        clean(http),
        clean(reason),
        clean(time)
    );
    match publish(marker, &text, true) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        r => r?,
    }
    Ok(true)
}
pub(crate) fn reason(marker: &Path) -> io::Result<String> {
    let raw = fs::read_to_string(marker)?;
    Ok(field(&raw, "reason=").unwrap_or_default().to_owned())
}
fn fatal(args: &[String]) -> io::Result<i32> {
    let [op, dir, rest @ ..] = args else {
        return Ok(2);
    };
    let base = Path::new(dir);
    let marker = base.join(".remote_stream_fatal");
    match op.as_str() {
        "mark" => {
            let [rel, rc, http, reason, time] = rest else {
                return Ok(2);
            };
            if !mark(&marker, rel, rc, http, reason, time)? {
                return Ok(3);
            }
        }
        "reset" => {
            for path in [marker, base.join(".remote_stream_fatal_notice")] {
                if let Err(e) = fs::remove_file(path) {
                    if e.kind() != io::ErrorKind::NotFound {
                        return Err(e);
                    }
                }
            }
            File::open(base)?.sync_all()?;
        }
        "reason" | "summary" => {
            let text = fs::read_to_string(marker)?;
            if op == "reason" {
                let Some(reason) = field(&text, "reason=") else {
                    return Ok(1);
                };
                println!("{reason}");
            } else {
                print!("{}", text.replace('\n', " "));
            }
        }
        _ => return Ok(2),
    }
    Ok(0)
}

fn clients(args: &[String]) -> io::Result<i32> {
    let [op, base, rest @ ..] = args else {
        return Ok(2);
    };
    let dir = Path::new(base);
    if op == "stop" {
        if !dir.try_exists()? {
            return Ok(0);
        }
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Ok(2);
        }
        let mut failed = false;
        for item in fs::read_dir(dir)? {
            let entry = item?;
            let id = entry.file_name();
            let Some(pid) = id
                .to_str()
                .filter(|s| s.parse::<u32>().is_ok_and(|v| v > 1))
            else {
                continue;
            };
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Ok(text) = fs::read_to_string(entry.path()) else {
                continue;
            };
            let Some(identity) = field(&text, "identity=") else {
                continue;
            };
            if field(&text, "pid=") != Some(pid) {
                continue;
            }
            let rc = stream_wait::run(&["terminate-job".into(), pid.into(), identity.into()]);
            if !matches!(rc, 0 | 73) {
                failed = true;
                continue;
            }
            if field(&text, "tag=") == Some("smbclient_publisher") {
                if let Some((_, tick)) = identity.rsplit_once(':') {
                    crate::speedscan::daemon_health::retire_service(
                        "smbclient_publisher",
                        pid,
                        tick,
                    );
                }
            }
            if fs::read_to_string(entry.path()).is_ok_and(|v| v == text) {
                let _ = fs::remove_file(entry.path());
            }
        }
        return Ok(if failed { 75 } else { 0 });
    }
    let [id, tag, time] = rest else { return Ok(2) };
    let Some(pid) = id.parse::<i32>().ok().filter(|p| *p > 1) else {
        return Ok(2);
    };
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let Some((stamp, _)) = super::fifo_process_snapshot(pid) else {
        return Ok(1);
    };
    if !dir.try_exists()? {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?
    }
    if !fs::symlink_metadata(dir)?.is_dir() || boot.trim().is_empty() {
        return Ok(2);
    }
    publish(
        &dir.join(pid.to_string()),
        &format!(
            "identity={}:{stamp}\npid={pid}\ntag={}\ntime={}\n",
            boot.trim(),
            clean(tag),
            clean(time)
        ),
        false,
    )?;
    Ok(0)
}

pub(crate) fn run(args: &[String]) -> i32 {
    let result = match args.first().map(String::as_str) {
        Some("note" | "stop") => clients(args),
        _ => fatal(args),
    };
    result.unwrap_or(1)
}

#[test]
fn first_failure_is_immutable() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("stream-state-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let marker = dir.join("fatal");
    publish(&marker, "reason=first\n", true)?;
    assert_eq!(
        publish(&marker, "reason=second\n", true)
            .err()
            .map(|e| e.kind()),
        Some(io::ErrorKind::AlreadyExists)
    );
    assert_eq!(
        field(&fs::read_to_string(marker)?, "reason="),
        Some("first")
    );
    assert_eq!(clean("a\nidentity=b"), "a identity=b");
    fs::remove_dir_all(dir)
}

//! Per-operation diagnostic records. Keep raw archive errors separate from worker stderr.
use super::{ensure, log};
use speedbackup_native_rs::O_NOFOLLOW_NATIVE;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
fn reader(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | 0x800)
        .open(path)?;
    ensure(file.metadata()?.is_file())?;
    Ok(file)
}
fn next_sequence(body: &str) -> io::Result<u64> {
    body.strip_suffix('\n')
        .unwrap_or(body)
        .parse::<u64>()
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or(io::ErrorKind::InvalidData.into())
}
#[test]
fn corrupt_sequence_never_resets() {
    assert_eq!(next_sequence("999\n").unwrap(), 1000);
    for value in ["", "\n", "broken", "1\n\n", "18446744073709551615"] {
        assert!(next_sequence(value).is_err());
    }
}
fn sequence(root: &Path, name: &str) -> io::Result<String> {
    ensure(matches!(
        name,
        "stream_upload" | "stream_download" | "webdav_upload" | "tar_error"
    ))?;
    let path = root.join(format!(".remote_debug_seq_{name}"));
    // The sequence inode changes on publication, so serialize on a stable sidecar.
    use std::os::unix::fs::MetadataExt;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_NATIVE | 0x800)
        .open(root.join(format!(".remote_debug_seq_{name}.lock")))?;
    let meta = lock.metadata()?;
    ensure(meta.is_file() && meta.nlink() == 1 && meta.uid() == 0)?;
    lock.lock()?;
    let n = match reader(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => 1,
        Err(e) => return Err(e),
        Ok(file) => {
            let m = file.metadata()?;
            ensure(m.uid() == 0 && m.nlink() == 1 && m.len() <= 128)?;
            let mut body = Vec::new();
            file.take(129).read_to_end(&mut body)?;
            match std::str::from_utf8(&body)
                .ok()
                .and_then(|s| next_sequence(s).ok())
            {
                Some(n) => n,
                None => {
                    // A corrupt counter must not restart at 1 and reuse old log names.
                    let stamp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(io::Error::other)?
                        .as_nanos();
                    let n = u64::try_from(stamp).map_err(io::Error::other)?;
                    eprintln!("DEBUG_SEQUENCE_RECOVERED name={name} next={n}");
                    n
                }
            }
        }
    };
    crate::speedscan::publish_file::publish_bytes_guarded(
        format!("{n}\n").as_bytes(),
        &path,
        Some(0o600),
        false,
        &mut || Ok(()),
    )?;
    Ok(format!("{n:03}"))
}
pub(in crate::speedscan) fn install(
    tmp: &Path,
    dir: &Path,
    pkg: &str,
    method: &str,
    detail: &str,
) -> io::Result<()> {
    let line = format!("INSTALL_METHOD {pkg} {method} {detail}");
    let main = log(&tmp.join(".install_method_log"), true)
        .and_then(|mut f| writeln!(f, "{}", line.trim_end()));
    if dir != tmp {
        use std::os::unix::fs::DirBuilderExt;
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists && dir.symlink_metadata()?.is_dir() => {
            }
            Err(e) => return Err(e),
        }
        let stamp = crate::speedscan::local_clock::stamp().unwrap_or_default();
        writeln!(
            log(&dir.join("install_method.log"), true)?,
            "[{stamp}] {}",
            line.trim_end()
        )?;
        if matches!(
            method,
            "installer_context_ok"
                | "installer_context_pm_only"
                | "installer_context_skip"
                | "hybrid_installer_pm"
                | "hybrid_installer_pm_success"
                | "hybrid_installer_pm_failed"
                | "hybrid_installer_pm_source_mismatch"
                | "pm_install"
                | "pm_install_create"
        ) || method.starts_with("pm_fallback_after_")
        {
            writeln!(
                log(&dir.join("install_strategy.log"), true)?,
                "[{stamp}] {pkg} {method} {detail}"
            )?;
        }
    }
    main
}
fn safe(s: &str) -> String {
    let key: String = s
        .chars()
        .map(|c| if "/\\ :\t\r\n".contains(c) { '_' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || "._+-".contains(*c))
        .take(96)
        .collect();
    if key.is_empty() {
        "unknown".into()
    } else {
        key
    }
}
fn tail(s: &str, count: usize) -> &str {
    let text = s.strip_suffix('\n').unwrap_or(s);
    text.rmatch_indices('\n')
        .nth(count.saturating_sub(1))
        .map(|(i, _)| &s[i + 1..])
        .unwrap_or(s)
}
pub(in crate::speedscan) fn archive_record(
    args: &[String],
    snapshot: impl Read,
) -> io::Result<String> {
    let [tmp, dir, time, rb, comp, raw, mode, rc, pkg, label, entry, stream, remote, folder, source, pids, fg, susp] =
        args
    else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let root = Path::new(dir);
    let entry = if entry.is_empty() {
        rb.split_once('/').map(|x| x.1).unwrap_or(rb)
    } else {
        entry
    };
    let entry = entry.split(".tar").next().unwrap_or_default();
    let seq = sequence(Path::new(tmp), "tar_error")?;
    let name = format!("tar_error_{seq}_{}_{}.log", safe(pkg), safe(entry));
    let copy = root.join(&name);
    let mut summary = log(&root.join("tar_error_records.log"), true)?;
    summary.lock()?;
    writeln!(summary,"===== TAR_ERROR tag={seq} time={time} rc={rc} mode={mode} comp={comp} rb={rb} app={label} package={pkg} entry={entry} =====\nraw_log={raw}\nstream={stream} remote_type={remote} backup_folder={folder} data_path={source}")?;
    let mut bytes = Vec::new();
    if let Ok(mut file) = reader(Path::new(raw)) {
        let end = file.metadata()?.len();
        file.seek(SeekFrom::Start(end.saturating_sub(1024 * 1024)))?;
        file.take(1024 * 1024).read_to_end(&mut bytes)?;
    }
    if bytes.is_empty() {
        writeln!(summary, "raw_log_missing_or_empty={raw}")?;
    } else {
        let text = String::from_utf8_lossy(&bytes);
        writeln!(
            log(&copy, true)?,
            "===== RAW_LOG_TAIL_BEGIN raw={raw} =====\n{}===== RAW_LOG_TAIL_END =====",
            tail(&text, 200)
        )?;
        writeln!(
            summary,
            "raw_tail={}\nraw_last_40_begin\n{}raw_last_40_end",
            copy.display(),
            tail(&text, 40)
        )?;
    }
    if !pkg.is_empty() {
        let ids = pids.lines().filter(|s| !s.is_empty()).collect::<Vec<_>>();
        writeln!(summary,"post_error_process_count={} pids={} foreground_rc={fg} suspend_rc={susp}\nprocess_snapshot_begin",ids.len(),ids.join(","))?;
        io::copy(&mut snapshot.take(1024 * 1024), &mut summary)?;
        writeln!(summary, "process_snapshot_end")?;
    }
    Ok(format!("TAR_ERROR_RECORD tag={seq} app={label} package={pkg} entry={entry} rc={rc} mode={mode} raw={} saved={name}",raw.rsplit('/').next().unwrap_or_default()))
}
fn filter(file: &Path, tag: &str) -> io::Result<()> {
    use io::{BufRead, BufReader};
    let mut forwarded = 0;
    let mut filtered = 0;
    let mut err = io::stderr().lock();
    for line in BufReader::new(reader(file)?).split(b'\n') {
        let line = line?;
        let clean = String::from_utf8_lossy(&line).replace('\r', "");
        if matches!(
            (tag, clean.trim()),
            ("display_volume_watcher", "Terminated")
                | (
                    "cgfreezer_stale_stop" | "cgfreezer_preflight_probe" | "cgfreezer_parent_stop",
                    "unixsock: invalid or incomplete response header: Protocol error"
                )
                | (
                    "cgfreezer_final_stop",
                    "unixsock: connect failed: No such file or directory"
                )
        ) {
            filtered += 1;
        } else {
            err.write_all(&line)?;
            err.write_all(b"\n")?;
            forwarded += 1;
        }
    }
    println!("CLEANUP_STDERR_FILTER tag={tag} filtered={filtered} forwarded={forwarded}");
    Ok(())
}
pub(super) fn run(args: &[String]) -> io::Result<()> {
    match args {
        [op, tmp, name] if op == "seq" => println!("{}", sequence(Path::new(tmp), name)?),
        [op, tmp, dir, pkg, method, detail] if op == "install" => {
            install(Path::new(tmp), Path::new(dir), pkg, method, detail)?
        }
        [op, rest @ ..] if op == "archive" => writeln!(
            io::stdout().lock(),
            "{}",
            archive_record(rest, io::stdin())?
        )?,
        [op, file] if op == "bytes" => println!(
            "{}",
            fs::metadata(file)
                .ok()
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .unwrap_or(0)
        ),
        [op, path, tag] if op == "filter" => filter(Path::new(path), tag)?,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    Ok(())
}
#[test]
fn bounded_tail_and_component() {
    assert_eq!(safe("pkg/a b"), "pkg_a_b");
    assert_eq!(tail("a\nb\nc\n", 2), "b\nc\n");
    assert_eq!(tail("a\nb\nc", 2), "b\nc");
    assert_eq!(tail("abc", 40), "abc");
}

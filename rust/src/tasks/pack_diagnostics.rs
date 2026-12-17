//! Per-attempt diagnostics. Tar stderr belongs to the current worker only.
use super::*;
use std::os::unix::fs::MetadataExt;

pub(in super::super::super) fn facts(
    kind: &str,
    pkg: &str,
    key: &str,
    phase: &str,
    base: &str,
    root: &str,
    label: &str,
    extra: &[String],
) {
    let dir = env("SPEED_DEBUG_RUN_DIR");
    if dir.is_empty() || !Path::new(&dir).is_dir() {
        return;
    }
    let name = if kind == "media" {
        "SPEEDBACKUP_NATIVE_APP_MEDIA_INDEX"
    } else {
        "SPEEDBACKUP_NATIVE_PACK_PLAN"
    };
    let mut fields = vec![
        env("TMPDIR"),
        dir,
        setting("SPEEDBACKUP_NATIVE_FACTS_KEEP_DETAIL", "0"),
        setting("SPEEDBACKUP_NATIVE_FACTS_KEEP_ERROR_DETAIL", "1"),
        kind.into(),
        setting(name, "1"),
        setting("SPEEDBACKUP_NATIVE_PACK_PLAN_ON_ERROR", "1"),
        env(&format!("{name}_MAX_ROWS")),
        env(&format!("{name}_TIMEOUT_MS")),
        pkg.into(),
        key.into(),
        phase.into(),
        base.into(),
        root.into(),
        label.into(),
    ];
    fields.extend_from_slice(extra);
    let _ = crate::speedscan::command_lifecycle::facts_command(&fields);
}
pub(super) fn archive(
    pkg: &str,
    key: &str,
    apk: bool,
    phase: &str,
    out: &str,
    root: &str,
    names: &[String],
) {
    if env("SPEED_DEBUG_ENABLE") != "1" {
        return;
    }
    if apk {
        facts(
            "root",
            pkg,
            key,
            &format!("{phase}-glob"),
            out,
            root,
            "*.apk",
            &[],
        );
    } else if let Some((first, rest)) = names.split_first() {
        facts("pack", pkg, key, phase, out, root, first, rest);
    }
}

fn name(worker: &str) -> Result<String> {
    if worker.is_empty() {
        return Ok("compress.log".into());
    }
    let leaf = Path::new(worker)
        .file_name()
        .and_then(|v| v.to_str())
        .filter(|s| {
            s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
        .ok_or_else(invalid)?;
    Ok(format!("compress_worker_{leaf}.log"))
}
fn append(path: &Path, line: &str) -> Result {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .mode(0o600)
        .append(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.uid() != 0 || meta.nlink() != 1 || !meta.is_file() {
        return Err(invalid());
    }
    file.write_all(line.as_bytes())
}
pub(super) fn failure(
    j: &Session,
    entry: &Entry<'_>,
    journal: &Journal<'_>,
    key: &str,
    rc: u8,
    trace: Option<&Raw>,
) -> Result {
    let dir = env("SPEED_DEBUG_RUN_DIR");
    if dir.is_empty() {
        return Ok(());
    }
    let debug = Path::new(&dir);
    if let Err(e) = debug.symlink_metadata() {
        if e.kind() != std::io::ErrorKind::NotFound {
            return Err(e);
        }
        if !debug.is_absolute()
            || !debug
                .parent()
                .is_some_and(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir()))
        {
            return Err(invalid());
        }
        use std::os::unix::fs::DirBuilderExt;
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(debug) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
    }
    if !debug.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let pkg = journal.package();
    let scope = journal.identity();
    let label = scope.split('/').next().unwrap_or_default();
    let (pids, fg) = if pkg.is_empty() {
        (String::new(), 2)
    } else {
        guard::archive_processes(j, pkg)?
    };
    let mode = if entry.policy == "apk" { "glob" } else { "dir" };
    let raw = trace.map(Raw::path).transpose()?.unwrap_or("/dev/null");
    let folder = entry
        .base
        .parent()
        .and_then(Path::to_str)
        .unwrap_or_default();
    let origin = if j.protocol.is_empty() {
        "none"
    } else {
        &j.protocol
    };
    // No suspend probe was issued. Preserve the unavailable status explicitly.
    let args = [
        text(j.tmp)?,
        &dir,
        &time(),
        &scope,
        journal.codec(),
        raw,
        mode,
        &rc.to_string(),
        pkg,
        label,
        key,
        &flag(entry.stream),
        origin,
        folder,
        text(entry.root)?,
        &pids,
        &fg.to_string(),
        "127",
    ]
    .map(str::to_owned);
    let record = crate::speedscan::debug_archive::archive_record(&args, pids.as_bytes())?;
    log(&record)
}
fn time() -> String {
    crate::speedscan::debug_archive::local_stamp()
        .ok()
        .and_then(|s| s.split_once(' ').map(|(_, time)| time.to_owned()))
        .unwrap_or_else(|| "unknown".into())
}

pub(super) struct Raw {
    file: PathBuf,
    summary: PathBuf,
    temporary: bool,
    start: Instant,
    closed: bool,
}
impl Raw {
    pub(super) fn begin(tmp: &Path, line: &str) -> Result<Self> {
        let root = PathBuf::from(env("SPEED_DEBUG_RUN_DIR"));
        let summary = root.join("compress_raw.log");
        let debug = (|| -> Result<PathBuf> {
            if !root.is_absolute() || !root.symlink_metadata()?.is_dir() {
                return Err(invalid());
            }
            let leaf = name(&env("LOCAL_POOL_JOB_DIR"))?;
            let path = root.join(&leaf);
            append(
                &path,
                &format!("BEGIN kind=compress time={}\n{line}\n", time()),
            )?;
            let _ = append(&summary, &format!("BEGIN log={leaf} {line}\n"));
            Ok(path)
        })();
        let temporary = debug.is_err();
        let file = match debug {
            Ok(file) => file,
            Err(_) => {
                static ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let path = tmp.join(format!(
                    ".pack-{}-{}.log",
                    std::process::id(),
                    ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
                path
            }
        };
        Ok(Self {
            file,
            summary,
            temporary,
            start: Instant::now(),
            closed: false,
        })
    }
    pub(super) fn path(&self) -> Result<&str> {
        text(&self.file)
    }
    pub(super) fn end(&mut self, rc: u8, line: &str) {
        if self.closed {
            return;
        }
        self.closed = true;
        if self.temporary {
            return;
        }
        let elapsed = self.start.elapsed().as_millis();
        let _ = append(
            &self.file,
            &format!(
                "{line}\nEND kind=compress rc={rc} elapsedMs={elapsed} time={}\n",
                time()
            ),
        );
        if let Some(leaf) = self.file.file_name().and_then(|v| v.to_str()) {
            let _ = append(
                &self.summary,
                &format!("END log={leaf} rc={rc} elapsedMs={elapsed} {line}\n"),
            );
        }
    }
}
impl Drop for Raw {
    fn drop(&mut self) {
        self.end(125, "interrupted");
        if self.temporary {
            let _ = fs::remove_file(&self.file);
        }
    }
}

#[test]
fn raw_workers_never_share_tar_warnings() -> Result {
    assert_eq!(name("")?, "compress.log");
    assert_ne!(name("/run/worker_1")?, name("/run/worker_2")?);
    assert!(name("/run/bad\nworker").is_err());
    Ok(())
}

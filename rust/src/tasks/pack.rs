//! A single attempt owner binds producer status, guard evidence and publication.
use super::*;
use crate::native_ui::env;
use crate::speedscan::{archive_pipeline, archive_receipts};
use std::ffi::OsString;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[path = "pack_diagnostics.rs"]
pub(in super::super) mod diagnostics;
pub(in super::super) fn excluded_children(policy: &str) -> &'static [&'static str] {
    match policy {
        "hma" => &[],
        "user" | "user_de" => &[".ota", "cache", "lib", "code_cache", "no_backup"],
        _ => &["cache", "QQ", "Telegram"],
    }
}
// Only the Android owner CE alias is trusted. Never resolve app-controlled links.
pub(in super::super) fn archive_root<'a>(policy: &str, root: &'a Path) -> &'a Path {
    if policy == "user"
        && root == Path::new("/data/user/0")
        && fs::read_link(root).is_ok_and(|target| target == Path::new("/data/data"))
    {
        Path::new("/data/data")
    } else {
        root
    }
}
fn arguments(policy: &str, root: &Path, names: &[String]) -> Result<Vec<String>> {
    let root = archive_root(policy, root);
    if !root.is_absolute() || !root.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let apk = policy == "apk";
    let mut files = if apk {
        let mut found = Vec::new();
        for e in fs::read_dir(root)? {
            let e = e?;
            if e.path().extension().is_some_and(|v| v == "apk") {
                if !e.file_type()?.is_file() {
                    return Err(invalid());
                }
                let name = e.file_name().into_string().map_err(|_| invalid())?;
                if !name.starts_with('.') {
                    found.push(name);
                }
            }
        }
        found.sort_unstable();
        found
    } else {
        names.to_vec()
    };
    if files.is_empty()
        || files
            .iter()
            .any(|v| matches!(v.as_str(), "" | "." | "..") || v.contains('/') || !clean(v))
    {
        return Err(invalid());
    }
    let mut args = vec!["--warning=no-file-ignored".to_owned()];
    if !apk {
        let omit = excluded_children(policy);
        if !matches!(policy, "hma" | "user" | "user_de") {
            args.push("--exclude=Backup_*".into());
        }
        for name in &files {
            for dir in omit {
                args.push(format!("--exclude={name}/{dir}"));
            }
        }
        args.extend([
            "--exclude=speedbackup-power".into(),
            "--exclude=*/speedbackup-power".into(),
        ]);
    }
    args.extend([
        if apk { "-cf" } else { "-cpf" }.into(),
        "-".into(),
        "-C".into(),
        text(root)?.into(),
        "--".into(),
    ]);
    args.append(&mut files);
    Ok(args)
}

struct Pending(PathBuf);
impl Drop for Pending {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn private_file(path: &Path) -> Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(path)
}
struct Local {
    part: Pending,
    dest: PathBuf,
    file: fs::File,
}
impl Local {
    fn open(dest: PathBuf) -> Result<Self> {
        let suffix = if dest.extension().is_some_and(|ext| ext == "zst") {
            "tar.zst"
        } else {
            "tar"
        };
        let part = dest.with_file_name(format!(".sb-archive-{}.part.{suffix}", std::process::id()));
        let file = private_file(&part)?;
        Ok(Self {
            part: Pending(part),
            dest,
            file,
        })
    }
    fn size(&self) -> Result<u64> {
        Ok(self.file.metadata()?.len())
    }
    fn publish(&self) -> Result<u64> {
        let bytes = self.size()?;
        if bytes == 0 {
            return Err(invalid());
        }
        self.file
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        self.file.sync_all()?;
        fs::rename(&self.part.0, &self.dest)?;
        fs::File::open(self.dest.parent().ok_or_else(invalid)?)?.sync_all()?;
        Ok(bytes)
    }
}
fn flag(b: bool) -> String {
    if b { "1" } else { "0" }.into()
}
fn setting(name: &str, default: &str) -> String {
    let value = env(name);
    if value.is_empty() {
        default.into()
    } else {
        value
    }
}
fn tainted(j: &Session) -> String {
    let root = env("SPEEDBACKUP_RUN_TMPDIR");
    let path = if root.is_empty() {
        j.tmp
    } else {
        Path::new(&root)
    };
    flag(backup::tainted(
        path,
        !matches!(env("_GUARD_LIFECYCLE_VERIFIED_FAILURE").as_str(), "" | "0"),
    ))
}
#[test]
fn changed_as_read_retries_only_once_for_directory() {
    assert_eq!(receipt(1, 75, true, true), (1, true));
    for (rc, first, dir) in [
        (1, false, true),
        (1, true, false),
        (2, true, true),
        (74, true, true),
    ] {
        assert_eq!(receipt(rc, 75, first, dir), (rc, false));
    }
}
// Unfrozen tar has no freezer lease. The transport and fingerprint
// independently validate their results; never replay a completed upload
// solely because the menu daemon restarted.
fn requires_backup_fence(guard: bool, frozen: bool) -> bool {
    guard && frozen
}
#[test]
fn only_frozen_archive_requires_daemon_continuity() {
    assert!(!requires_backup_fence(true, false));
    assert!(requires_backup_fence(true, true));
    assert!(!requires_backup_fence(false, false));
}
fn receipt(rc: u8, decision: i32, first: bool, dir: bool) -> (u8, bool) {
    match (rc, decision) {
        (1, 0) => (0, false),
        (1, 75) if first && dir => (1, true),
        _ => (rc, false),
    }
}
pub(in super::super) struct Metrics {
    pub key: String,
    pub stored: String,
    pub input: String,
    pub stream: bool,
}
use super::super::backup::ledger::Journal;
struct Plan<'a> {
    fingerprint: Option<backup::Fingerprint<'a>>,
    journal: &'a Journal<'a>,
    hint: &'a str,
    last: bool,
    owner: Option<&'a guard::BackupGuard<'a>>,
}
fn attempt(
    j: &Session,
    fields: &[String],
    plan: Option<Plan<'_>>,
    metrics: &mut Option<Metrics>,
    trace: &mut Option<diagnostics::Raw>,
) -> Result<u8> {
    let [policy, out, root, remote, comp, key, pkg, label, entry, origin, source, progress, debug, hms, names @ ..] =
        fields
    else {
        return Err(invalid());
    };
    let worker = super::super::backup::worker_key(pkg, entry)?;
    let binding = plan.as_ref().map(|_| archive_pipeline::Progress {
        key,
        origin,
        worker: worker.as_deref(),
    });
    let last = plan
        .as_ref()
        .map_or_else(|| env("SB_LAST_LOCAL_READ") == "1", |p| p.last);
    let hint = plan.as_ref().map_or_else(
        || env("SPEEDBACKUP_ZSTD_PLAN_BYTES_RET"),
        |p| p.hint.to_owned(),
    );
    let tar = comp.eq_ignore_ascii_case("tar");
    if !tar && !comp.eq_ignore_ascii_case("zstd") {
        return Ok(2);
    }
    let dir = policy != "apk";
    let stream = !remote.is_empty();
    let suffix = if tar { ".tar" } else { ".tar.zst" };
    let args = arguments(policy, Path::new(root), names)?;
    let base = Path::new(out);
    if !base.is_absolute() {
        return Err(invalid());
    }
    let path = base.parent().ok_or_else(invalid)?;
    if stream {
        fs::create_dir_all(path)?;
        ui("3", "串流傳輸中 (邊壓邊傳, 不佔本機)...")?;
    }
    let rb = if stream {
        format!(
            "{remote}/{}",
            text(Path::new(base.file_name().ok_or_else(invalid)?))?
        )
    } else {
        key.clone()
    };
    let rel = format!("{rb}{suffix}");
    let enabled = setting("SPEEDBACKUP_TAR_CHANGED_XLOG_SOFT_OK", "1");
    let retry = setting("SPEEDBACKUP_TAR_CHANGED_RETRY", "1");
    let allow = dir && !matches!(policy.as_str(), "hma" | "user" | "user_de");
    let mut original = 125;
    let mut observer = None;
    for round in 0..2 {
        let perf_path = j.tmp.join(format!(
            ".stream_entry_perf_{}_{}.tsv",
            std::process::id(),
            round
        ));
        drop(private_file(&perf_path)?);
        let perf_owner = Pending(perf_path);
        let perf = text(&perf_owner.0)?.to_owned();
        let mut settings = vec![
            progress.clone(),
            setting("Zstd_level", "6"),
            setting("Zstd_threads", "4"),
            setting("Zstd_small_threads", "1"),
            setting("Zstd_small_max_bytes", "1048576"),
            hint.clone(),
            setting("Zstd_size_hint", "1"),
            perf.clone(),
            setting("TAR_OOM_TAG", "tar_child"),
            setting("ZSTD_OOM_TAG", "zstd_child"),
            debug.clone(),
            key.clone(),
            hms.clone(),
        ];
        settings.extend_from_slice(&args);
        let local = if !stream {
            Some(Local::open(format!("{out}{suffix}").into())?)
        } else {
            None
        };
        let mode = if dir { "dir" } else { "glob" };
        let log = diagnostics::Raw::begin(
            j.tmp,
            &format!("mode={mode} attempt={round} rb={rb} comp={comp} out_base={out} cd_to={root}"),
        )?;
        let raw = log.path()?.to_owned();
        *trace = Some(log);
        if dir && round == 0 {
            let stage = if stream {
                "backup-dir-stream"
            } else {
                "backup-dir-local"
            };
            observer = Some(guard::PayloadObserver::start(j, pkg, label, entry, stage));
        }
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis()
            .to_string();
        if round == 0
            && matches!(
                policy.as_str(),
                "data" | "obb" | "media" | "user" | "user_de"
            )
            && plan.as_ref().is_some_and(|p| {
                p.fingerprint.is_none() && p.owner.is_some_and(|owner| owner.frozen())
            })
        {
            backup::frozen_entry();
        }
        let daemon_guard =
            dir && !pkg.is_empty() && plan.is_some() && !env("SB_ROOT_SOCKET").is_empty();
        let frozen = plan
            .as_ref()
            .and_then(|p| p.owner)
            .is_some_and(|o| o.frozen());
        let check = |previous, phase| {
            crate::speedscan::daemon_health::TaskFence::check(
                previous,
                frozen,
                false,
                phase,
                || startup::running().unwrap_or(false),
            )
        };
        let fence = if requires_backup_fence(daemon_guard, frozen) {
            match check(None, "backup_begin") {
                Ok(f) => Some(f),
                Err(_) => {
                    if let Some(p) = &plan {
                        p.journal.reason("freezer_guard_invalid");
                    }
                    return Ok(if startup::running()? { 74 } else { 130 });
                }
            }
        } else {
            None
        };
        let before = plan
            .as_ref()
            .and_then(|p| p.fingerprint)
            .map(|probe| (probe, probe.timed_snapshot(entry, false, round)));
        original = if let Some(local) = &local {
            let log = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .custom_flags(
                    speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
                )
                .open(&raw)?;
            let opts: Vec<OsString> = settings.iter().map(OsString::from).collect();
            u8::try_from(archive_pipeline::produce_bound(
                &opts,
                !tar,
                &log,
                local.file.try_clone()?.into(),
                binding,
            )?)
            .map_err(io::Error::other)?
        } else {
            let mut params = vec![rel.clone(), raw.clone()];
            params.extend(settings);
            staged_upload::archive_rc(j, &params, binding).unwrap_or(125)
        };
        // Compare before any early release, including streamed WebDAV.
        let change = before
            .and_then(|(probe, state)| probe.compare(state, pkg, entry, round).then_some(probe));
        let guard = tainted(j);
        let ready = match &local {
            Some(file) => file.size()? > 0,
            None => true,
        };
        let decision = if original == 1 {
            archive_receipts::decision(&[
                perf.clone(),
                comp.clone(),
                flag(stream),
                raw.clone(),
                pkg.clone(),
                entry.clone(),
                enabled.clone(),
                flag(allow),
                retry.clone(),
                guard.clone(),
                flag(ready),
            ])
            .unwrap_or(1)
        } else {
            1
        };
        let (mut result, retry_now) = receipt(original, decision, round == 0, dir);
        let mut finalize = |mode: &str, status: u8, guard: &str| {
            staged_upload::finalize_rc(
                j,
                &[
                    mode.into(),
                    rb.clone(),
                    comp.clone(),
                    raw.clone(),
                    start.clone(),
                    status.to_string(),
                    perf.clone(),
                    origin.clone(),
                    source.clone(),
                    pkg.clone(),
                    label.clone(),
                    entry.clone(),
                    guard.into(),
                    enabled.clone(),
                ],
                metrics,
            )
        };
        if let Some(old) = fence.filter(|_| matches!(original, 0 | 1)) {
            let after = check(Some(old), "backup_end");
            if after.as_ref().ok() != Some(&old) {
                if stream {
                    finalize("discard", 1, &guard)?;
                }
                if let Some(p) = &plan {
                    p.journal.reason("freezer_guard_invalid");
                }
                if let Some(active) = observer.as_mut() {
                    active.stop(74)
                }
                return Ok(if startup::running()? { 74 } else { 130 });
            }
        }
        if retry_now && (!stream || !j.failed_transfer()?) {
            if let Some(p) = &plan {
                p.journal.retry()?;
            }
            if guard == "0"
                && guard::archive_barrier(
                    j,
                    pkg,
                    entry,
                    true,
                    plan.as_ref()
                        .and_then(|p| p.owner)
                        .is_some_and(|o| o.frozen()),
                )?
                && tainted(j) == "0"
            {
                if let Some(raw) = trace.take().as_mut() {
                    raw.end(1, &format!("rb={rb} attempt=1 retry=changed-as-read"));
                }
                if stream {
                    finalize("discard", 1, &guard)?;
                }
                continue;
            }
            result = 74;
            original = 74;
        }
        // Only the last attempt may notify. The existing retry/discard path
        // above owns replay. Never re-upload a successful stream for a hint.
        if let Some(probe) = change {
            probe.warn_once(ui);
        }
        if stream && dir && original == 0 && j.protocol == "webdav" && last {
            let cmd = if tar { "tar" } else { "zstd" };
            if archive_receipts::check(&["ready".into(), perf.clone(), cmd.into()]).unwrap_or(false)
            {
                if let Some(owner) = plan.as_ref().and_then(|p| p.owner) {
                    let _ = super::super::log(&format!(
                        "APP_LOCAL_READ_RELEASE_ARM package={pkg} entry={entry} producer={cmd}"
                    ));
                    if let Err(e) = owner.finish(true) {
                        let _ = super::super::log(&format!(
                            "APP_LOCAL_READ_RELEASE_PARTIAL package={pkg} kind={:?}",
                            e.kind()
                        ));
                    }
                }
            }
        }
        if let Some(active) = observer.as_mut() {
            active.stop(original)
        }
        let after = tainted(j);
        let guard = if guard == "0" { after } else { guard };
        if let Some(file) = local {
            if original == 1 && guard != "0" {
                result = 1;
            }
            if result == 0 && !startup::running()? {
                result = 130;
            }
            if result == 0 {
                let bin = std::env::current_exe()?;
                let tools = text(bin.parent().ok_or_else(invalid)?)?;
                ui_raw(
                    "1",
                    &format!(
                        "{}{}",
                        tr("校驗"),
                        text(Path::new(file.dest.file_name().ok_or_else(invalid)?))?
                    ),
                )?;
                if archive_receipts::verify(text(&file.part.0)?, tools, &env("SPEED_DEBUG_RUN_DIR"))
                    .is_err()
                {
                    if let Some(p) = &plan {
                        p.journal.reason("validation_failed");
                    }
                    return Ok(1);
                }
                if !startup::running()? {
                    return Ok(130);
                }
                if original == 1 && tainted(j) != "0" {
                    return Ok(1);
                }
                let stored = file.publish()?.to_string();
                let input = if tar {
                    stored.clone()
                } else {
                    archive_receipts::input_size(&raw, true)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".into())
                };
                *metrics = Some(Metrics {
                    key: key.clone(),
                    stored,
                    input,
                    stream: false,
                });
                if original == 1 && change.is_none() {
                    ui("0", "備份完成；來源檔案在讀取期間變動，已記錄為警告")?;
                }
            }
        } else {
            result = finalize(if dir { "dir" } else { "glob" }, original, &guard)?;
        }
        return Ok(result);
    }
    Ok(original)
}
pub(super) fn run(j: &Session, fields: &[String]) -> Result {
    let mut metrics = None;
    let mut trace = None;
    let rc = match attempt(j, fields, None, &mut metrics, &mut trace) {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("archive: {e}");
            125
        }
    };
    if let Some(raw) = trace.as_mut() {
        raw.end(rc, "standalone");
    }
    session_code(&rc.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn changed_read_retries_only_one_directory_attempt() {
        for rc in [0, 1, 2, 74, 124, 125, 126, 130] {
            assert_eq!(receipt(rc, 75, true, true), (rc, rc == 1));
            assert_eq!(receipt(rc, 75, false, true), (rc, false));
            assert_eq!(receipt(rc, 75, true, false), (rc, false));
            assert_eq!(
                receipt(rc, 0, true, true),
                (if rc == 1 { 0 } else { rc }, false)
            );
        }
    }
    #[test]
    fn parts_and_apk_arguments_are_isolated() -> Result {
        use std::os::unix::fs::symlink;
        let tmp = Scope::child(&std::env::temp_dir(), "pack")?;
        let root = &tmp.0;
        let dest = root.join("pending.tar");
        fs::write(&dest, b"previous")?;
        {
            let mut part = Local::open(dest.clone())?;
            assert!(part.publish().is_err());
            part.file.write_all(b"unpublished")?;
        }
        assert_eq!(fs::read(&dest)?, b"previous");
        {
            let mut part = Local::open(dest.clone())?;
            part.file.write_all(b"payload")?;
            assert_eq!(part.publish()?, 7);
        }
        assert_eq!(fs::read(&dest)?, b"payload");
        assert_eq!(fs::metadata(&dest)?.permissions().mode() & 0o777, 0o600);
        fs::write(root.join("-a b.apk"), b"a")?;
        fs::write(root.join("base.apk"), b"b")?;
        let apk = arguments("apk", root, &[])?;
        assert!(apk.ends_with(&["--".into(), "-a b.apk".into(), "base.apk".into()]));
        let alias = root.join("untrusted");
        symlink(root, &alias)?;
        assert!(arguments("user", &alias, &["app".into()]).is_err());
        let owner = Path::new("/data/user/0");
        assert_eq!(archive_root("media", owner), owner);
        if fs::read_link(owner).is_ok_and(|p| p == Path::new("/data/data")) {
            let args = arguments("user", owner, &["app".into()])?;
            assert!(args.windows(2).any(|w| w == ["-C", "/data/data"]));
        }
        symlink("base.apk", root.join("link.apk"))?;
        assert!(arguments("apk", root, &[]).is_err());
        for kind in ["user", "user_de", "data", "hma", "custom"] {
            let args = arguments(kind, root, &["A B".into(), "extra".into()])?;
            assert!(args.contains(&"--exclude=*/speedbackup-power".into()));
            assert_eq!(
                args.contains(&"--exclude=A B/code_cache".into()),
                kind.starts_with("user")
            );
            assert_eq!(
                args.contains(&"--exclude=extra/cache".into()),
                kind != "hma"
            );
            assert!(arguments(kind, root, &["../unsafe".into()]).is_err());
        }
        Ok(())
    }
}

fn regular_or_missing(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(m) if m.is_file() => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(invalid()),
    }
}

fn publish_local(
    stage: &Path,
    base: &Path,
    tar: bool,
    running: impl FnOnce() -> Result<bool>,
) -> Result {
    let (suffix, other) = if tar {
        ("tar", "tar.zst")
    } else {
        ("tar.zst", "tar")
    };
    let sibling = |ext: &str| {
        let mut name = base.as_os_str().to_owned();
        name.push(".");
        name.push(ext);
        PathBuf::from(name)
    };
    let target = sibling(suffix);
    let alternate = sibling(other);
    let marker = sibling("tar.incomplete");
    let folder = base.parent().ok_or_else(invalid)?;
    if !folder.symlink_metadata()?.is_dir()
        || !stage.symlink_metadata()?.is_file()
        || stage.file_name() != target.file_name()
        || stage.parent().and_then(Path::parent) != Some(folder)
    {
        return Err(invalid());
    }
    let dir = fs::File::open(folder)?;
    if !running()? {
        return Err(error("archive publish cancelled"));
    }
    regular_or_missing(&target)?;
    let retire = regular_or_missing(&alternate)?;
    // The caller retires this fence only after committing the metadata and manifest.
    if !regular_or_missing(&marker)? {
        private_file(&marker)?.sync_all()?;
        dir.sync_all()?;
    }
    fs::rename(stage, target)?;
    if retire {
        match fs::remove_file(&alternate) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(error(&format!(
                    "archive remains fenced, failed to retire {}: {e}",
                    alternate.display()
                )))
            }
        }
    }
    dir.sync_all()
}

pub(in super::super) struct Entry<'a> {
    pub fingerprint: Option<backup::Fingerprint<'a>>,
    pub policy: &'a str,
    pub out: &'a Path,
    pub base: &'a Path,
    pub root: &'a Path,
    pub names: Vec<String>,
    pub display: &'a str,
    pub origin: &'a str,
    pub source: &'a str,
    pub apk_count: usize,
    pub stream: bool,
}
// An interrupted stream is a batch stop, not an independent archive error
// for every following package. Preserve a previously recorded transport cause.
fn stream_interrupted(rc: u8, running: bool) -> bool {
    rc == 130 || !running
}

#[test]
fn interrupted_stream_stops_before_next_entry() {
    assert!(stream_interrupted(130, true));
    assert!(stream_interrupted(1, false));
    assert!(stream_interrupted(125, false));
    assert!(!stream_interrupted(1, true));
    assert!(!stream_interrupted(0, true));
}

impl Entry<'_> {
    pub(in super::super) fn run(
        self,
        j: &Session,
        journal: &Journal<'_>,
        owner: Option<&guard::BackupGuard<'_>>,
    ) -> Result<(u8, Option<Metrics>)> {
        let key = text(Path::new(self.base.file_name().ok_or_else(invalid)?))?;
        let scope = Scope::child(j.root, "entry")?;
        let task = Session {
            tmp: j.tmp,
            work: j.work,
            debug: j.debug,
            root: &scope.0,
            protocol: j.protocol.clone(),
            accounting: Default::default(),
            sizes: Default::default(),
            resume: Default::default(),
            roots: Default::default(),
            restore_docs: Default::default(),
            dav_delete: Default::default(),
            dir: String::new(),
        };
        if self
            .names
            .iter()
            .any(|n| n.contains(['\x1e', '\x1d']) || !clean(n))
        {
            return Err(invalid());
        }
        let mut trace = None;
        let entry_start = std::time::Instant::now();
        let app = journal.app();
        let identity = journal.identity();
        if !journal.matches(&identity)
            || self
                .base
                .parent()
                .and_then(Path::file_name)
                .and_then(|v| v.to_str())
                != Some(app)
            || self.out.file_name() != self.base.file_name()
            || identity.rsplit('/').next() != Some(key)
        {
            return Err(invalid());
        }
        let pkg = journal.package();
        let comp = journal.codec();
        let origin = self.origin;
        let remote = if self.stream { app } else { "" };
        let progress =
            env("SPEEDBACKUP_TAR_PROGRESS") != "0" && env("_SPEEDBACKUP_TAR_PROGRESS_READY") == "1";
        if owner.is_some_and(|guard| !guard.owns(pkg)) {
            return Err(invalid());
        }
        if progress {
            crate::eventwait::tty_session::flush_archive()
        }
        if self.policy != "apk"
            && !guard::archive_barrier(j, pkg, key, false, owner.is_some_and(|o| o.frozen()))?
        {
            journal.reason("guard_not_quiescent");
            ui("0", &format!("{}{key}{}", tr("備份"), tr("數據")))?;
            return Ok((74, None));
        }
        let mut metrics = None;
        let result = (|| -> Result<u8> {
            journal.reason("archive_failed");
            journal.begin()?;
            let debug = if env("SPEED_DEBUG_ENABLE") == "1" {
                env("SPEED_DEBUG_MAIN_LOG")
            } else {
                String::new()
            };
            let hms = crate::speedscan::debug_archive::local_stamp().unwrap_or_default();
            let clock = hms.split_once(' ').map_or("unknown", |(_, time)| time);
            let hint = journal.hint();
            let last = super::super::backup::Sizes::get(j).final_read(pkg, app, key);
            let mut fields = [
                self.policy,
                text(self.out)?,
                text(self.root)?,
                remote,
                comp,
                &identity,
                pkg,
                app,
                key,
                origin,
                self.source,
                &flag(progress),
                &debug,
                clock,
            ]
            .map(str::to_owned)
            .to_vec();
            if env("SPEED_DEBUG_ENABLE") == "1" {
                if !pkg.is_empty() && !hint.is_empty() && hint != "-" {
                    log(&format!(
                        "PACK_PLAN_CACHE_HIT pkg={pkg} entry={key} reason=pre"
                    ))?;
                } else {
                    diagnostics::archive(
                        pkg,
                        key,
                        self.policy == "apk",
                        "pre",
                        text(self.out)?,
                        text(self.root)?,
                        &self.names,
                    );
                }
            }
            fields.extend(self.names.iter().cloned());
            let rc = attempt(
                &task,
                &fields,
                Some(Plan {
                    fingerprint: self.fingerprint,
                    journal,
                    hint,
                    last,
                    owner,
                }),
                &mut metrics,
                &mut trace,
            )?;
            if rc != 0 {
                return Ok(rc);
            }
            let m = metrics.as_ref().ok_or_else(invalid)?;
            if m.stream != self.stream || m.key != identity {
                return Err(invalid());
            }
            if m.stored
                .parse::<u64>()
                .map_err(|_| error("invalid archive receipt length"))?
                == 0
            {
                return Err(error("empty archive receipt"));
            }
            let summary = if self.stream {
                archive_receipts::stream_summary(&[
                    key.into(),
                    comp.to_string(),
                    identity.to_string(),
                    m.key.clone(),
                    m.input.clone(),
                    m.stored.clone(),
                    origin.to_string(),
                ])
            } else {
                let tar = comp.eq_ignore_ascii_case("tar");
                let stage = format!(
                    "{}{}",
                    text(self.out)?,
                    if tar { ".tar" } else { ".tar.zst" }
                );
                let summary = archive_receipts::local_summary(&m.input, &m.stored, &stage).ok();
                publish_local(Path::new(&stage), self.base, tar, || startup::running())?;
                summary
            };
            if self.policy != "apk" {
                if let Some(message) = summary.filter(|s| !s.is_empty()) {
                    let _ = ui_raw("1", &message);
                }
                if self.stream {
                    let _=log(&format!("STREAM_UPLOAD_SIZE_UI entry={key} originBytes={} sentBytes={} comp={comp} source={}-stream-receipt",m.input,m.stored,j.protocol));
                }
            }
            Ok(0)
        })();
        let rc = match result {
            Ok(status) => status,
            Err(e) => {
                let _ = log(&format!(
                    "BACKUP_ARCHIVE_ERROR entry={key} kind={:?} errno={:?}",
                    e.kind(),
                    e.raw_os_error()
                ));
                125
            }
        };
        if self.stream && rc != 0 && stream_interrupted(rc, startup::running().unwrap_or(false)) {
            let _ = log(&format!(
                "STREAM_BACKUP_INTERRUPTED entry={key} originalRc={rc} action=stop_batch"
            ));
            j.stop_transfer(&identity, 130, "stream_interrupted")?;
            if let Some(trace) = trace.as_mut() {
                trace.end(rc, "stream=1 interrupted=1");
            }
            return Ok((130, None));
        }
        let stored = metrics.as_ref().map_or("-", |m| m.stored.as_str());
        if let Some(log) = trace.as_mut() {
            let mode = if self.policy == "apk" { "glob" } else { "dir" };
            log.end(
                rc,
                &format!(
                    "mode={mode} stream={} rb={} comp={} out_size={stored}",
                    u8::from(self.stream),
                    journal.identity(),
                    journal.codec()
                ),
            );
        }
        if rc != 0 {
            diagnostics::archive(
                pkg,
                key,
                self.policy == "apk",
                "error",
                text(self.out)?,
                text(self.root)?,
                &self.names,
            );
            if let Err(e) = diagnostics::failure(j, &self, journal, key, rc, trace.as_ref()) {
                let _ = log(&format!("TAR_ERROR_RECORD_FAILED kind={:?}", e.kind()));
            }
        }
        if self.policy == "custom" && !env("SPEED_DEBUG_RUN_DIR").is_empty() {
            let end = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let start = end.saturating_sub(entry_start.elapsed().as_millis());
            let report = crate::speedscan::restore_report::report(
                j.debug,
                &[
                    "backup",
                    &end.to_string(),
                    if j.protocol.is_empty() {
                        "local"
                    } else {
                        &j.protocol
                    },
                    origin,
                    key,
                    if self.display == self.source {
                        "original"
                    } else {
                        "data-media-lower"
                    },
                    self.display,
                    self.source,
                    &flag(self.stream),
                    &start.to_string(),
                    &rc.to_string(),
                    &identity,
                    &format!("comp={comp} outSize={stored}"),
                ],
            );
            let _ = log(&report);
        }
        if self.stream && rc != 0 {
            for (name, line) in [
                (".stream_failed", app.to_owned()),
                (".stream_failed_detail", format!("{app}: {key}")),
            ] {
                if let Ok(mut out) = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .custom_flags(
                        speedbackup_native_rs::O_NOFOLLOW_NATIVE
                            | speedbackup_native_rs::O_NONBLOCK,
                    )
                    .open(j.tmp.join(name))
                {
                    let _ = writeln!(out, "{line}");
                }
            }
            ui_raw("0", &format!("{} ({identity})", tr("串流備份或上傳失敗")))?;
        }
        if self.policy != "apk" || !self.stream {
            let title = match self.policy {
                "apk" => format!("{}{}{}", tr("備份"), self.apk_count, tr("個Apk")),
                "hma" => tr("備份HMA-OSS配置"),
                _ => format!("{}{key}{}", tr("備份"), tr("數據")),
            };
            if rc == 0 {
                let _ = ui_raw("1", &format!("{title}{}", tr("成功")));
                let _ = log(&format!("OK: {title}"));
            } else {
                ui_raw(
                    "0",
                    &format!(
                        "{title}{}",
                        tr("失敗，請檢查資料夾是否可讀及儲存位置是否可用")
                    ),
                )?;
                log(&format!("FAIL: {title}"))?;
                crate::native_ui::session_notify(
                    "info",
                    "0",
                    "0",
                    &format!("{app}: {title}{}", tr("失敗")),
                );
            }
        }
        Ok((rc, metrics.filter(|_| rc == 0)))
    }
}

#[test]
fn publication_rejects_unsafe_destinations_and_fences_until_metadata() -> Result {
    use std::os::unix::fs::symlink;
    let temp = Scope::child(&std::env::temp_dir(), "publish-entry")?;
    let folder = &temp.0;
    let stage = folder.join("pending");
    fs::create_dir(&stage)?;
    let src = stage.join("name.ext.tar.zst");
    let base = folder.join("name.ext");
    let dest = folder.join("name.ext.tar.zst");
    let old = folder.join("name.ext.tar");
    let marker = folder.join("name.ext.tar.incomplete");
    fs::write(&src, b"new")?;
    fs::write(&old, b"old")?;
    for path in [&dest, &marker] {
        fs::create_dir(path)?;
        assert!(publish_local(&src, &base, false, || Ok(true)).is_err());
        fs::remove_dir(path)?;
        symlink(&old, path)?;
        assert!(publish_local(&src, &base, false, || Ok(true)).is_err());
        fs::remove_file(path)?;
    }
    assert!(publish_local(&src, &base, false, || Ok(false)).is_err());
    assert_eq!(fs::read(&old)?, b"old");
    assert!(publish_local(&src, &base, false, || {
        fs::remove_file(&old)?;
        fs::create_dir(&old)?;
        Ok(true)
    })
    .is_err());
    assert!(src.exists());
    fs::remove_dir(&old)?;
    fs::write(&old, b"old")?;
    assert!(!marker.exists());
    assert!(publish_local(&src, &base, false, || {
        fs::create_dir(&dest)?;
        Ok(true)
    })
    .is_err());
    fs::remove_dir(&dest)?;
    // A target changed during cancellation polling is rejected before fencing.
    assert!(!marker.exists() && src.is_file());
    fs::write(&marker, b"")?;
    assert_eq!(fs::read(&old)?, b"old");
    publish_local(&src, &base, false, || Ok(true))?;
    assert_eq!(fs::read(&dest)?, b"new");
    assert!(marker.is_file() && !old.exists());
    let plain = stage.join("name.ext.tar");
    fs::write(&plain, b"uncompressed")?;
    publish_local(&plain, &base, true, || Ok(true))?;
    assert_eq!(fs::read(&old)?, b"uncompressed");
    assert!(!dest.exists());
    Ok(())
}

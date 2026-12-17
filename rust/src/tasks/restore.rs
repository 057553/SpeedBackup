//! Restore controller. Never dispatch writes without the existing launcher gates.
use super::super::super::restore_catalog::safe_name;
use super::*;
use crate::io_trace::IoTrace;
use crate::speedscan::restore_package_maps::inventory;
use std::cell::RefCell;
use std::time::Instant;
#[path = "install.rs"]
mod installer;
use crate::speedscan::restore_report::Trace;
#[derive(Default)]
pub(super) struct Run {
    pub(super) plan: std::cell::OnceCell<Projection>,
    cache: restore_metadata::Cache,
    failures: RefCell<Failures>,
    space: std::cell::Cell<bool>,
    current: std::cell::Cell<bool>,
    visible: std::cell::Cell<bool>,
    auto: std::cell::Cell<bool>,
    cleanup: std::cell::Cell<bool>,
    apk: RefCell<PathBuf>,
    pub(super) release_uncertain: std::cell::Cell<bool>,
    pub(super) roles: std::cell::OnceCell<[String; 2]>,
    verify: RefCell<String>,
}
#[derive(Default)]
struct Failures {
    items: u64,
    apps: u64,
    names: Vec<String>,
    other: bool,
}
impl Run {
    fn other(&self) {
        self.failures.borrow_mut().other = true;
    }
    fn failed(&self, label: &str, n: u32, reason: &str, active: bool) -> Result {
        self.record_failure(label, n, active);
        self.report_failure(label, n, reason)
    }
    fn record_failure(&self, label: &str, n: u32, active: bool) {
        let first = !active || !self.current.replace(true);
        {
            let mut f = self.failures.borrow_mut();
            f.items = f.items.saturating_add(n.into());
            if first {
                f.apps = f.apps.saturating_add(1);
                if f.names.len() < 5 {
                    f.names.push(label.into())
                }
            }
        }
    }
    fn report_failure(&self, label: &str, n: u32, reason: &str) -> Result {
        let _ = log(&format!(
            "RESTORE_APP_PAYLOAD_INCOMPLETE app={label} item={reason} count={n}"
        ));
        ui_raw(
            "0",
            &format!(
                "{label}{}{reason}{}",
                tr(" 恢復未完成："),
                tr("；不會套用此應用 AppState")
            ),
        )
    }
    fn begin(&self) {
        self.current.set(false);
        self.visible.set(false);
        self.auto.set(false);
    }
    fn reject(&self, label: &str) -> Result {
        self.other();
        ui_raw(
            "0",
            &format!("{label}{}", tr(" 資料夾或備份識別資料無效，跳過恢復")),
        )
    }
}
#[test]
fn pooled_failures_do_not_change_foreground_status() {
    let run = Run::default();
    run.begin();
    let _ = run.failed("App", 2, "worker", false);
    assert!(!run.current.get());
    run.record_failure("Next", 1, true);
    let _ = run.failed("Next", 1, "state", true);
    let f = run.failures.borrow();
    assert_eq!((f.items, f.apps), (4, 2));
    assert_eq!(f.names, ["App", "Next"]);
}
fn restore_state_selected(apk_only: bool, only_new: bool, installed: bool) -> bool {
    !apk_only && !(only_new && installed)
}
#[test]
fn protected_data_still_obeys_state_selection() {
    assert!(restore_state_selected(false, false, true));
    assert!(restore_state_selected(false, true, false));
    assert!(!restore_state_selected(false, true, true));
    assert!(!restore_state_selected(true, false, false));
}
fn safe_label(label: &str) -> bool {
    !label.is_empty()
        && label != "."
        && !label.contains("..")
        && !label.contains(['%', '/', '\r', '\n', '\t'])
        && clean(label)
}
#[test]
fn strict_restore_label() {
    assert!(safe_label("測試 app.2"));
    for bad in ["", "..", "../pkg", "/pkg", "a..b", "%2E", "a\tb", "a\nb"] {
        assert!(!safe_label(bad));
    }
}
fn precheck(dir: &Path, label: &str) -> Result {
    let debug = PathBuf::from(crate::native_ui::env("SPEED_DEBUG_RUN_DIR"));
    if !dir.is_dir() || !debug.is_absolute() || !debug.is_dir() {
        return Ok(());
    }
    let mut list = String::new();
    for file in [
        "app_details.json",
        "app_details",
        "apk.tar",
        "apk.tar.zst",
        "user.tar",
        "user.tar.zst",
        "user_de.tar",
        "user_de.tar.zst",
        "data.tar",
        "data.tar.zst",
        "obb.tar",
        "obb.tar.zst",
    ] {
        list.push_str(text(&dir.join(file))?);
        list.push('\n');
    }
    let out = format!(
        "speedscan_restore_precheck_{}.tsv",
        label.replace([' ', '/', ':', '\\'], "_")
    );
    let mut rows = Vec::new();
    let rc = crate::speedscan::stat_report_reader(list.as_bytes(), &mut rows);
    crate::speedscan::publish_file::publish_bytes_guarded(
        &rows,
        &debug.join(&out),
        Some(0o600),
        false,
        &mut || Ok(()),
    )?;
    if rc == 0 {
        log(&format!(
            "SPEEDSCAN_RESTORE_PRECHECK_OK label={label} dir={} out={out} policy=facts-only",
            dir.display()
        ))?;
    }
    Ok(())
}
fn overlay(index: usize, total: usize, pkg: &str, label: &str, meta: &Path) {
    backup::display::overlay("restore_app", index, total, pkg, label);
    if !pkg.is_empty()
        && pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
        && meta.symlink_metadata().is_ok_and(|m| m.is_file())
    {
        if let Some(icon) = crate::speedscan::restore_helpers::overlay_icon(meta) {
            crate::native_ui::archive_event(&format!("WEBUI_EVENT OVERLAY_ICON\t{pkg}\t{icon}\n"));
        }
    }
}
#[path = "restore_batch.rs"]
mod batch;
#[path = "extract.rs"]
mod extract;
#[path = "restore_finish.rs"]
mod finish;
#[path = "restore_prefetch.rs"]
mod prefetch;
pub(super) fn flush_states(job: &Session) -> Result {
    batch::flush(job)
}
fn app_notice(job: &Session, current: usize, total: usize) -> Result {
    let row =
        crate::speedscan::progress_steps::app(job.tmp, &current.to_string(), &total.to_string());
    if row == "skip" {
        return Ok(());
    }
    let mut fields = row.split_whitespace();
    let (Some(index), Some(limit), Some(pct)) = (fields.next(), fields.next(), fields.next())
    else {
        return Err(invalid());
    };
    crate::native_ui::session_notify(
        "progress",
        limit,
        index,
        &tr(&format!("恢復進度 {index}/{limit} {pct}%")),
    );
    log(&format!(
        "RESTORE_APPCOUNT_NOTIFY tag=105 idx={index} total={limit} pct={pct}"
    ))
}
fn progress_line(current: &str, total: &str, compact: bool) -> Result<String> {
    let row = speedbackup_native_rs::handoff::progress(
        current,
        total,
        if compact { "compact" } else { "full" },
    );
    let (pct, bar) = row.split_once('|').ok_or_else(invalid)?;
    Ok(format!(
        "完成{pct}%{}{bar}",
        if bar.is_empty() { "" } else { " " }
    ))
}
#[test]
fn restore_app_progress_uses_existing_percent_and_bar() -> Result {
    assert!(progress_line("1", "2", false)?.contains("50%"));
    assert!(progress_line("2", "2", true)?.contains("100%"));
    Ok(())
}
fn summary(
    label: &str,
    total: usize,
    index: usize,
    row: Instant,
    failed: bool,
    started: Instant,
) -> Result {
    let elapsed = row.elapsed().as_secs();
    ui_raw(
        "2",
        &backup::display::elapsed(
            &format!(
                "{label}{}",
                if !failed {
                    tr("恢復")
                } else {
                    tr("恢復未完成")
                }
            ),
            elapsed,
        ),
    )?;
    ui(
        "3",
        &progress_line(
            &index.to_string(),
            &total.to_string(),
            !crate::native_ui::env("SPEEDBACKUP_CONSOLE_DIR").is_empty(),
        )?,
    )?;
    {
        ui_raw(
            "1",
            &format!(
                "_________________{}___________________",
                backup::display::elapsed(
                    &tr("已經"),
                    crate::native_ui::operation_seconds(Some(started))
                )
            ),
        )?;
    }
    Ok(())
}
fn status(code: u8) -> Result {
    session_code(&code.to_string())
}
fn marked(path: &Path) -> bool {
    !matches!(path.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound)
}
fn number(v: &str) -> Option<&str> {
    if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n = v.trim_start_matches('0');
    Some(if n.is_empty() { "0" } else { n })
}
fn greater(left: &str, right: &str) -> bool {
    match (number(left), number(right)) {
        (Some(a), Some(b)) => (a.len(), a) > (b.len(), b),
        _ => false,
    }
}
fn max_size<'a>(a: &'a str, b: &'a str) -> &'a str {
    if number(b).is_some() && (number(a).is_none() || greater(b, a)) {
        b
    } else {
        a
    }
}
fn checked_path(s: &str) -> Result<&str> {
    let s = s.strip_suffix('/').unwrap_or(s);
    if !s.starts_with('/') || s[1..].split('/').any(|c| matches!(c, "" | "." | "..")) || !clean(s) {
        return Err(invalid());
    }
    Ok(s)
}
fn configuration(key: &str) -> Option<(&'static str, &'static str)> {
    match key {
        "thanox" => Some(("/data/system", "thanos")),
        "hma" => Some(("/data/misc", "hide_my_applist_")),
        _ => None,
    }
}
fn config_dirs(key: &str) -> Result<Vec<PathBuf>> {
    let (root, prefix) = configuration(key).ok_or_else(invalid)?;
    let mut paths = Vec::new();
    for entry in fs::read_dir(root).at("restore.list", Path::new(root))? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(prefix) && clean(s))
        {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}
fn cleanup_published_config(path: &Path) {
    if let Err(error) = fs::remove_dir_all(path) {
        crate::io_trace::report("restore.config.cleanup", &path.to_string_lossy(), &error);
    }
}

// Serialize publication and recovery without leaving a lock file in a system directory.
fn config_lock(root: &Path) -> io::Result<fs::File> {
    let lock = fs::File::open(root)?;
    let start = Instant::now();
    loop {
        match lock.try_lock() {
            Ok(()) => return Ok(lock),
            Err(std::fs::TryLockError::WouldBlock)
                if start.elapsed() < std::time::Duration::from_millis(500) =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn retire_config(target: &Path, entry: &str, rescue: &Path) -> Result {
    let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let retired = target.join(format!(".speedbackup-published-{entry}-{}", nonce.trim()));
    crate::speedscan::renameat2_noreplace(rescue, &retired)?;
    fs::File::open(target)?.sync_all()?;
    cleanup_published_config(&retired);
    Ok(())
}

fn config_stage_pid(name: &std::ffi::OsStr) -> Option<i32> {
    let name = name.to_str()?;
    let pid = name.strip_prefix(".restore-config-")?.parse::<i32>().ok()?;
    (pid > 1 && name == format!(".restore-config-{pid}")).then_some(pid)
}
#[test]
fn config_scope_matches_sweep_and_lock_waits() -> Result {
    use std::os::unix::fs::MetadataExt;
    let root = std::env::temp_dir().join(format!("restore-scope-test-{}", std::process::id()));
    fs::create_dir(&root)?;
    let stage = Scope::child(&root, "restore-config")?;
    assert_eq!(
        config_stage_pid(stage.0.file_name().ok_or_else(invalid)?),
        Some(std::process::id() as i32)
    );
    assert_eq!(stage.0.symlink_metadata()?.mode() & 0o7777, 0o700);
    assert_eq!(
        config_stage_pid(std::ffi::OsStr::new(".restore-config-002")),
        None
    );
    let first = config_lock(&root)?;
    let holder = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(25));
        drop(first);
    });
    let acquired = config_lock(&root);
    holder.join().map_err(|_| invalid())?;
    drop(acquired?);
    drop(stage);
    fs::remove_dir(root)?;
    Ok(())
}
fn config_sweep(entry: &str) -> Result {
    use std::os::unix::fs::MetadataExt;
    let (root, prefix) = configuration(entry).ok_or_else(invalid)?;
    let root = Path::new(root);
    let _lock = config_lock(root)?;
    recover_config(root, entry, prefix)?;
    for row in fs::read_dir(root)? {
        let row = row?;
        let name = row.file_name();
        let Some(pid) = config_stage_pid(&name) else {
            continue;
        };
        if !matches!(fs::symlink_metadata(format!("/proc/{pid}")), Err(e) if e.kind()==io::ErrorKind::NotFound)
        {
            continue;
        }
        let meta = row.path().symlink_metadata()?;
        if meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o7777 == 0o700 {
            fs::remove_dir_all(row.path())?;
        }
    }
    Ok(())
}

// A synced generation marker distinguishes rollback from cleanup after interruption.
fn recover_config(target: &Path, entry: &str, prefix: &str) -> Result {
    recover_config_generation(target, entry, prefix, false)
}

fn recover_config_generation(target: &Path, entry: &str, prefix: &str, replacing: bool) -> Result {
    use std::os::unix::fs::MetadataExt;
    let pending = format!(".speedbackup-recovery-{entry}-");
    let done = format!(".speedbackup-published-{entry}-");
    let mut candidate = None;
    for row in fs::read_dir(target)? {
        let row = row?;
        let name = row.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(id) = name
            .strip_prefix(&pending)
            .or_else(|| name.strip_prefix(&done))
        else {
            continue;
        };
        if id.len() != 36
            || !id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
        {
            continue;
        }
        let path = row.path();
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
            return Err(invalid());
        }
        if name.starts_with(&done) {
            cleanup_published_config(&path);
        } else if candidate.replace(path).is_some() {
            return Err(io::Error::other(
                "multiple config recovery generations preserved",
            ));
        }
    }
    let Some(dir) = candidate else { return Ok(()) };
    // The journal is private and written before any live rename. Only withdraw
    // exact incoming inodes, never an unrelated replacement at the same name.
    let journal = dir.join(".incoming");
    let committed = dir.join(".committed");
    if committed.try_exists()? {
        if !committed.symlink_metadata()?.is_file() {
            return Err(invalid());
        }
        return retire_config(target, entry, &dir);
    }
    let mut withdraw = Vec::new();
    let planned = journal.try_exists()?;
    if planned {
        let meta = journal.symlink_metadata()?;
        if !meta.is_file() || meta.uid() != 0 || meta.nlink() != 1 || meta.len() > 1024 * 1024 {
            return Err(invalid());
        }
        for line in fs::read_to_string(&journal)?.lines() {
            let mut fields = line.splitn(3, '\t');
            let dev = fields
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(invalid)?;
            let ino = fields
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(invalid)?;
            let name = fields
                .next()
                .filter(|s| s.starts_with(prefix) && clean(s) && !s.contains('/'))
                .ok_or_else(invalid)?;
            let live = target.join(name);
            match live.symlink_metadata() {
                Ok(m) if m.is_dir() && (m.dev(), m.ino()) == (dev, ino) => withdraw.push(live),
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
    }
    let failed = dir.join(".withdrawn");
    let mut moves = Vec::new();
    let mut legacy_collision = false;
    for row in fs::read_dir(&dir)? {
        let row = row?;
        if (planned && (row.path() == journal || row.path() == failed))
            || row.file_name() == ".writing"
        {
            continue;
        }
        if !row.file_type()?.is_dir()
            || !row
                .file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(prefix) && clean(s))
        {
            return Err(invalid());
        }
        let dest = target.join(row.file_name());
        match dest.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => moves.push((row.path(), dest)),
            Err(e) => return Err(e),
            Ok(_) if withdraw.contains(&dest) => moves.push((row.path(), dest)),
            Ok(meta) if !planned && replacing && meta.is_dir() => legacy_collision = true,
            Ok(_) => {
                return Err(io::Error::other(
                    "config recovery conflicts with live data, both preserved",
                ))
            }
        }
    }
    if legacy_collision {
        // A legacy rescue has no commit marker. Only a newly verified,
        // explicit replacement may put conflicting old data aside.
        for (source, dest) in moves {
            crate::speedscan::renameat2_noreplace(&source, &dest)?;
        }
        let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
        let conflict = target.join(format!(".speedbackup-conflict-{entry}-{}", id.trim()));
        crate::speedscan::renameat2_noreplace(&dir, &conflict)?;
        fs::File::open(target)?.sync_all()?;
        eprintln!(
            "RESTORE_CONFIG_LEGACY_PRESERVED path={}",
            conflict.display()
        );
        let _ = ui(
            "0",
            &format!(
                "已保留舊版設定衝突資料於 {}，確認不再需要後可手動清理。",
                conflict.display()
            ),
        );
        return Ok(());
    }
    if !withdraw.is_empty() {
        if !failed.try_exists()? {
            fs::create_dir(&failed)?;
        }
        if !failed.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        for live in withdraw {
            crate::speedscan::renameat2_noreplace(
                &live,
                &failed.join(live.file_name().ok_or_else(invalid)?),
            )?;
        }
        fs::File::open(&failed)?.sync_all()?;
        fs::File::open(target)?.sync_all()?;
    }
    for (source, dest) in moves {
        crate::speedscan::renameat2_noreplace(&source, &dest)?;
    }
    fs::File::open(target)?.sync_all()?;
    retire_config(target, entry, &dir)
}

#[test]
fn config_rescue_recovers_missing_and_keeps_conflicting_data() -> Result {
    use std::os::unix::fs::DirBuilderExt;
    let root = std::env::temp_dir().join(format!("restore-test-{}", std::process::id()));
    fs::create_dir(&root)?;
    let id = "12345678-1234-1234-1234-123456789012";
    let rescue = root.join(format!(".speedbackup-recovery-hma-{id}"));
    let saved = rescue.join("hide_my_applist_1");
    let live = root.join("hide_my_applist_1");
    fs::DirBuilder::new().mode(0o700).create(&rescue)?;
    fs::create_dir(&saved)?;
    recover_config(&root, "hma", "hide_my_applist_")?;
    assert!(live.is_dir() && !rescue.exists());
    fs::DirBuilder::new().mode(0o700).create(&rescue)?;
    fs::create_dir(&saved)?;
    assert!(recover_config(&root, "hma", "hide_my_applist_").is_err());
    assert!(live.is_dir() && saved.is_dir());
    fs::rename(
        &rescue,
        root.join(format!(".speedbackup-published-hma-{id}")),
    )?;
    recover_config(&root, "hma", "hide_my_applist_")?;
    fs::remove_dir(live)?;
    fs::remove_dir(root)?;
    Ok(())
}
#[test]
fn config_transaction_distinguishes_rollback_commit_and_legacy_collision() -> Result {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let root = std::env::temp_dir().join(format!("restore-journal-{}", std::process::id()));
    fs::create_dir(&root)?;
    let _lock = config_lock(&root)?;
    let rescue = root.join(".speedbackup-recovery-hma-12345678-1234-1234-1234-123456789012");
    let old = "hide_my_applist_1";
    let extra = "hide_my_applist_2";
    let live = root.join(old);
    fs::DirBuilder::new().mode(0o700).create(&rescue)?;
    fs::create_dir(rescue.join(old))?;
    fs::write(rescue.join(old).join("old"), b"old")?;
    let mut journal = String::new();
    for name in [old, extra] {
        fs::create_dir(root.join(name))?;
        let m = fs::metadata(root.join(name))?;
        journal.push_str(&format!("{}\t{}\t{name}\n", m.dev(), m.ino()));
    }
    fs::write(rescue.join(".incoming"), journal)?;
    recover_config(&root, "hma", "hide_my_applist_")?;
    assert!(live.join("old").exists() && !root.join(extra).exists());
    fs::DirBuilder::new().mode(0o700).create(&rescue)?;
    fs::create_dir(rescue.join(old))?;
    fs::write(rescue.join(".committed"), b"")?;
    recover_config(&root, "hma", "hide_my_applist_")?;
    assert!(live.join("old").exists() && !rescue.exists());
    fs::DirBuilder::new().mode(0o700).create(&rescue)?;
    fs::create_dir(rescue.join(old))?;
    recover_config_generation(&root, "hma", "hide_my_applist_", true)?;
    assert!(live.join("old").exists() && !rescue.exists());
    assert!(fs::read_dir(&root)?.flatten().any(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with(".speedbackup-conflict-hma-")
        && e.path().join(old).exists()));
    fs::remove_dir_all(root)?;
    Ok(())
}

fn publish_config(entry: &str, stage: &Path, target: &Path) -> Result {
    let (root, prefix) = configuration(entry).ok_or_else(invalid)?;
    if target != Path::new(root) || stage.parent() != Some(target) {
        return Err(invalid());
    }
    let mut incoming = Vec::new();
    for item in fs::read_dir(stage)? {
        let item = item?;
        let name = item.file_name();
        if !item.file_type()?.is_dir()
            || !name
                .to_str()
                .is_some_and(|s| s.starts_with(prefix) && clean(s))
        {
            return Err(invalid());
        }
        incoming.push((item.path(), target.join(name)));
    }
    if incoming.is_empty() {
        return Err(invalid());
    }
    use std::os::unix::fs::MetadataExt;
    let _lock = config_lock(target)?;
    let mut manifest = String::new();
    for (src, _) in &incoming {
        let meta = src.symlink_metadata()?;
        let name = src
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        manifest.push_str(&format!("{}\t{}\t{name}\n", meta.dev(), meta.ino()));
    }
    if manifest.len() > 1024 * 1024 {
        return Err(invalid());
    }
    recover_config_generation(target, entry, prefix, true)?;
    let old = config_dirs(entry)?;
    let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let rescue = target.join(format!(".speedbackup-recovery-{entry}-{}", nonce.trim()));
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&rescue)?;
    let result = (|| -> Result {
        let draft = rescue.join(".writing");
        fs::write(&draft, manifest)?;
        fs::File::open(&draft)?.sync_all()?;
        fs::rename(&draft, rescue.join(".incoming"))?;
        fs::File::open(&rescue)?.sync_all()?;
        fs::File::open(target)?.sync_all()?;
        for path in old {
            let saved = rescue.join(path.file_name().ok_or_else(invalid)?);
            crate::speedscan::renameat2_noreplace(&path, &saved)?;
        }
        fs::File::open(&rescue)?.sync_all()?;
        fs::File::open(target)?.sync_all()?;
        for (src, dest) in &incoming {
            crate::speedscan::renameat2_noreplace(src, dest)?;
        }
        for (_, dest) in &incoming {
            crate::speedscan::android_policy::relabel(dest, None, 0, 12)?;
        }
        fs::File::open(target)?.sync_all()?;
        fs::rename(rescue.join(".incoming"), rescue.join(".committed"))?;
        Ok(())
    })();
    if let Err(e) = result {
        if let Err(error) = recover_config(target, entry, prefix) {
            crate::io_trace::report("restore.config.rollback", &rescue.to_string_lossy(), &error);
        }
        return Err(e);
    }
    if let Err(error) = fs::File::open(&rescue)
        .and_then(|f| f.sync_all())
        .and_then(|_| retire_config(target, entry, &rescue))
    {
        crate::io_trace::report("restore.config.retire", &rescue.to_string_lossy(), &error);
    }
    Ok(())
}

fn admission(
    package: &str,
    media: bool,
    space_abort: bool,
    unsafe_app: bool,
) -> (u8, &'static str) {
    if space_abort {
        return (1, "");
    }
    if !media {
        if !crate::speedscan::workflow::valid_package(package)
            || !package.contains('.')
            || !package
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
        {
            return (1, "invalid_package");
        }
        if unsafe_app {
            return (125, "");
        }
    }
    (0, "")
}

#[test]
fn payload_admission_distinguishes_media_and_fenced_apps() {
    for bad in ["", "single", "1.a", ".a", "a..b", "a.b/../c", "a.b."] {
        assert_eq!(admission(bad, false, false, false), (1, "invalid_package"));
    }
    assert_eq!(admission("com.app", false, false, true).0, 125);
    assert_eq!(admission("com.app", false, false, false).0, 0);
    assert_eq!(admission("", true, false, true).0, 0);
    assert_eq!(admission("", true, true, false).0, 1);
}

struct Payloads<'a> {
    dir: &'a Path,
    pkg: &'a str,
    label: &'a str,
    failures: u32,
    unsafe_app: bool,
}
impl<'a> Payloads<'a> {
    fn new(dir: &'a Path, pkg: &'a str, label: &'a str) -> Self {
        Self {
            dir,
            pkg,
            label,
            failures: 0,
            unsafe_app: false,
        }
    }
    fn failed(&mut self, reason: &str) {
        self.failures = self.failures.saturating_add(1);
        let _ = log(&format!(
            "RESTORE_APP_PAYLOAD_FAILED package={} reason={reason}",
            self.pkg
        ));
    }
    fn item(
        &mut self,
        job: &Session,
        filename: &str,
        remote: &str,
        tail: Option<&mut external::Tail>,
    ) -> Result<u8> {
        if filename.is_empty()
            || filename.contains(['/', '\x1d'])
            || matches!(filename, "." | "..")
            || !self.dir.is_absolute()
            || self.dir.file_name().is_some_and(|s| s == "Media")
        {
            return Err(invalid());
        }
        let (mut rc, reason) = admission(self.pkg, false, false, self.unsafe_app);
        let source = self.dir.join(filename);
        if rc == 0 {
            let args = [
                text(&source)?.into(),
                self.label.into(),
                self.pkg.into(),
                job.data_roots().external.clone(),
                job.data_roots().ce.clone(),
                job.data_roots().de.clone(),
                u8::from(!remote.is_empty()).to_string(),
                remote.into(),
                startup::user()?,
                String::new(),
            ];
            let _ = log(&format!(
                "RESTORE_PAYLOAD_OPEN package={} file={}",
                self.pkg,
                text(&source)?
            ));
            if let Err(e) = payload(job, &args, &mut rc, tail, None, &mut self.unsafe_app) {
                eprintln!("restore payload {filename}: {e}");
                rc = 1;
            }
        }
        if rc != 0 {
            self.failed(if reason.is_empty() { filename } else { reason });
        }
        Ok(rc)
    }
}

fn valid_root(path: &Path, user: &str, entry: &str) -> bool {
    let exact = |value: &str| path.as_os_str() == std::ffi::OsStr::new(value);
    match entry {
        "user" => exact(&format!("/data/user/{user}")) || (user == "0" && exact("/data/data")),
        "user_de" => exact(&format!("/data/user_de/{user}")),
        "media" => exact(&format!("/data/media/{user}/Android/media")),
        "hma" | "thanox" => configuration(entry).is_some_and(|(dir, _)| exact(dir)),
        _ => false,
    }
}
fn checked_root(path: &Path, user: &str, entry: &str) -> bool {
    valid_root(path, user, entry)
        && path.is_dir()
        && path
            .canonicalize()
            .is_ok_and(|p| valid_root(&p, user, entry))
}
#[test]
fn user_roots_are_exact_and_kind_specific() {
    for (user, kind, path, ok) in [
        ("10", "user", "/data/user/10", true),
        ("0", "user", "/data/data", true),
        ("10", "user", "/data/data", false),
        ("0", "user", "/data/user/0/../10", false),
        ("0", "user", "/data/user_de/0", false),
        ("0", "user", "/data/user/0/org.app", false),
        ("10", "media", "/data/media/0/Android/media", false),
    ] {
        assert_eq!(valid_root(Path::new(path), user, kind), ok);
    }
}

fn listed_size(src: &str) -> Result<String> {
    let raw = Endpoint::current()?.media_index;
    if raw.is_empty() {
        return Ok(String::new());
    }
    Ok(
        crate::speedscan::shell_helpers::restore_raw_payload_size(Path::new(&raw), src)
            .ok()
            .flatten()
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or_default(),
    )
}
fn extract_outcome(job: &Session, label: &str, rel: &str, rc: u8) -> Result<u8> {
    if rc == 74 {
        return Ok(rc);
    }
    if job.failed_transfer()? {
        return Ok(126);
    }
    let message = match rc {
        0 | 130 => return Ok(rc),
        65 => " 的封存成員路徑被拒絕，預期目錄與實際路徑已記入解包日誌",
        66 => " 的壓縮資料或 tar 格式不完整或無效，詳見解包日誌",
        73 => " 的 tar 解包失敗，請查看解包日誌中的原始錯誤",
        _ if read(&job.tmp.join(".stream_download_remote_missing"))
            .is_ok_and(|s| s.lines().any(|line| line == rel)) =>
        {
            log(&format!(
                "RESTORE_PAYLOAD_REMOTE_MISSING app={label} rel={rel} rc={rc}"
            ))?;
            ui_raw("0", &format!("{label}{}{rel}", tr(" 缺少遠端檔案：")))?;
            return Ok(1);
        }
        75 | 76 => {
            let why = if rc == 76 {
                "遠端檔案長度與清單不符"
            } else {
                "遠端下載中斷"
            };
            job.stop_transfer(rel, 126, why)?;
            ui_raw(
                "0",
                &format!("{}{}{rel}", tr(why), tr("，已停止本輪還原：")),
            )?;
            return Ok(126);
        }
        69 => " 的遠端檔案讀取失敗，詳見下載日誌",
        _ => return Ok(1),
    };
    ui_raw("0", &format!("{label}{}", tr(message)))?;
    Ok(1)
}

#[path = "ownership.rs"]
mod ownership;
fn keep_detail() -> bool {
    !matches!(
        crate::native_ui::env("SPEEDBACKUP_NATIVE_FACTS_KEEP_DETAIL").as_str(),
        "" | "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disabled" | "DISABLED"
    )
}
fn verify_tree(
    job: &Session,
    target: &str,
    receipt: &str,
    mode: &str,
    mtime: &str,
    reuse: bool,
    policy: Option<&str>,
) -> Result {
    let prefix = receipt.split('\x1d').next().ok_or_else(invalid)?;
    let owner = match (mode, policy) {
        ("keep", Some(s)) => s,
        ("ignore", None) if !reuse => "ignore",
        _ => return Err(invalid()),
    };
    let path = Path::new(prefix);
    let base = path.parent().ok_or_else(invalid)?;
    let worker = crate::native_ui::env("LOCAL_POOL_JOB_DIR");
    let index = Path::new(&worker)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    if !Path::new(target).is_absolute()
        || !path.is_absolute()
        || !(base == job.tmp
            || base == job.debug
            || (!index.is_empty()
                && index.bytes().all(|b| b.is_ascii_digit())
                && job.tmp == Path::new(&worker)
                && base == job.debug.join(format!("local-restore-{index}"))))
    {
        return Err(invalid());
    }
    let pid = path
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("restore_source_"))
        .and_then(|s| s.split_once('_'))
        .map_or("", |p| p.0);
    let keep = if keep_detail() { "1" } else { "0" };
    let result = crate::speedscan::restore_report::verify(&[
        target,
        prefix,
        mode,
        owner,
        mtime,
        if reuse { "1" } else { "0" },
        text(base)?,
        pid,
        keep,
    ]);
    log(&format!(
        "RESTORE_SOURCE_VERIFY state={result} source={prefix}"
    ))?;
    verification_status(result)
}
fn verification_status(result: &str) -> Result {
    match result {
        "ok" => Ok(()),
        "limited" => ui(
            "2",
            "恢復檔案已比對；部分擴充屬性或系統管理標記有驗證限制，詳見 restore_source 記錄",
        ),
        _ => fail("恢復來源比對失敗，請查看 speed_debug 的 restore_source 記錄"),
    }
}

// On derived storage the writable mount and the backing tree are distinct.
// The extractor must use exactly the target accepted by the Android policy.
struct ExternalPlan<'a> {
    target: &'a str,
    backing: &'a str,
    backend: &'a str,
    uid: &'a str,
}
fn external_plan<'a>(raw: &'a str, user: &str, pkg: &str, kind: &str) -> Result<ExternalPlan<'a>> {
    let mut cells = raw.strip_suffix('\n').ok_or_else(invalid)?.split('\t');
    let (Some(target), Some(backing), Some(backend), Some(uid), None) = (
        cells.next(),
        cells.next(),
        cells.next(),
        cells.next(),
        cells.next(),
    ) else {
        return Err(invalid());
    };
    let id = user.parse::<u32>().map_err(|_| invalid())?;
    let canonical = format!("/data/media/{user}/Android/{kind}/{pkg}");
    let derived = format!("/mnt/runtime/default/emulated/{user}/Android/{kind}/{pkg}");
    if !matches!(kind, "data" | "obb")
        || !crate::speedscan::process_helpers::is_valid_android_pkg(pkg)
        || uid.parse::<u32>().map_err(|_| invalid())? / 100000 != id
        || !match backend {
            "vold" => target == canonical && backing == canonical,
            "derived" => {
                target == derived
                    && (backing == canonical
                        || kind == "obb" && backing == format!("/data/media/obb/{pkg}"))
            }
            _ => false,
        }
    {
        return Err(invalid());
    }
    Ok(ExternalPlan {
        target,
        backing,
        backend,
        uid,
    })
}
#[path = "external.rs"]
mod external;
#[test]
fn external_plan_binds_user_and_mount() -> Result {
    let lower = "/data/media/10/Android/data/com.test";
    let wire = format!("{lower}\t{lower}\tvold\t1012345\n");
    assert_eq!(
        external_plan(&wire, "10", "com.test", "data")?.target,
        lower
    );
    assert!(external_plan(&wire, "0", "com.test", "data").is_err());
    assert!(external_plan(&wire, "10", "com.test", "obb").is_err());
    assert!(external_plan(&wire.replace("1012345", "12345"), "10", "com.test", "data").is_err());
    let upper = "/mnt/runtime/default/emulated/0/Android/obb/com.test";
    let wire = format!("{upper}\t/data/media/obb/com.test\tderived\t12345\n");
    assert_eq!(external_plan(&wire, "0", "com.test", "obb")?.target, upper);
    assert!(external_plan(&wire.replace("derived", "vold"), "0", "com.test", "obb").is_err());
    Ok(())
}

fn payload(
    job: &Session,
    args: &[String],
    exit: &mut u8,
    tail: Option<&mut external::Tail>,
    media: Option<&mut MediaRun>,
    unsafe_app: &mut bool,
) -> Result {
    let [source, label, pkg, android, user, de, stream, remote, user_id, media_enabled] = args
    else {
        return Err(invalid());
    };
    let mut trace = Trace::new("payload", source.rsplit('/').next().unwrap_or(source), pkg);
    let streaming = stream == "1";
    let network = streaming && !remote.is_empty();
    let src = Path::new(source);
    let filename = text(Path::new(src.file_name().ok_or_else(invalid)?))?;
    let parent = src
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let base = filename.strip_suffix(".zst").unwrap_or(filename);
    let stem = base.strip_suffix(".incomplete").unwrap_or(base);
    let entry = stem.strip_suffix(".tar").unwrap_or(stem);
    if !streaming && marked(&src.with_file_name(format!("{entry}.tar.incomplete"))) {
        return fail_raw(&format!(
            "{text0}{filename}",
            text0 = tr("備份未完成，跳過恢復：")
        ));
    }
    if filename.starts_with("speed_debug_") && base.ends_with(".tar") {
        return Ok(());
    }
    if !base.ends_with(".tar") || entry.is_empty() || stem != base {
        return fail_raw(&format!(
            "{filename}{text0}",
            text0 = tr(" 壓縮包不支持解壓縮")
        ));
    }
    let custom = parent == "Media";
    if custom != media.is_some() {
        return Err(invalid());
    }
    let private = matches!(entry, "user" | "user_de") && !custom;
    let external = matches!(entry, "data" | "obb") && !custom;
    let gated = private || external || entry == "media" && !custom;
    let [mut size, keystore, raw, bytes] = job
        .restore_docs
        .cache
        .read(src.parent().ok_or_else(invalid)?)?
        .map(|doc| doc.restore_payload(entry))
        .transpose()?
        .unwrap_or_default();
    trace.mark("details_read");
    let raw_size = if network && (custom || filename.ends_with(".tar")) {
        listed_size(remote)?
    } else {
        String::new()
    };
    if custom {
        size = max_size(&size, &raw_size).into();
    }
    let mut display = String::new();
    let mut actual = String::new();
    let mut top = pkg.clone();
    let target = if custom {
        if media_enabled != "1" {
            return Err(invalid());
        }
        let Ok(path) = checked_path(&raw) else {
            return fail("Media 恢復路徑不安全，已略過");
        };
        let target_user = crate::native_ui::env("SB_ROOT_USER");
        if target_user != *user_id {
            return Err(invalid());
        }
        let (normalized, lower) = media_path(path, user_id)?;
        display = normalized;
        actual = display.clone();
        if let Some(lower) = lower {
            user_storage(Path::new(&display), user_id)?;
            if lower.parent().is_some_and(Path::is_dir) {
                user_storage(&lower, user_id)?;
                actual = text(&lower)?.into();
            }
        } else if !confirm(
            &format!("即將恢復自訂目錄，覆寫目標：{display}"),
            "確認恢復",
            "離開／略過",
        )? {
            return fail("未取得路徑確認，已略過此目錄");
        }
        let path = Path::new(checked_path(&actual)?);
        top = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?
            .to_owned();
        let dir = path.parent().ok_or_else(invalid)?;
        ui_raw("2", &format!("{text0}{}", display, text0 = tr("解壓路徑 ")))?;
        dir.to_owned()
    } else if private {
        let dir = Path::new(if entry == "user" { user } else { de });
        let dest = dir.join(pkg);
        if !dest.is_dir() {
            if !dir.is_dir() || inventory::lookup_value(job.tmp, "uid", pkg).is_err() {
                return fail_raw(&format!(
                    "{}{text0}{entry}{text1}",
                    dest.display(),
                    text0 = tr("不存在 無法恢復"),
                    text1 = tr("數據")
                ));
            }
            ui_raw(
                "3",
                &format!(
                    "{}{text0}{entry}{text1}",
                    dest.display(),
                    text0 = tr("暫不存在，將由備份資料重建"),
                    text1 = tr("數據")
                ),
            )?;
        } else if entry == "user" && keystore == "true" {
            ui_raw(
                "0",
                &format!("{label}{text0}", text0 = tr("存在keystore 恢復可能閃退")),
            )?;
        }
        dir.to_owned()
    } else if gated {
        Path::new(android).join(entry)
    } else if let Some((dir, prefix)) = configuration(entry) {
        top = format!("{prefix}*");
        PathBuf::from(dir)
    } else {
        return fail("不支援的還原項目");
    };
    let target_s = text(&target)?;
    trace.mark("target_prepare");
    let amount = if number(&size).is_some() {
        crate::speedscan::restore_report::report(job.debug, &["size", &size])
    } else {
        crate::speedscan::backup_storage::format_amount(&size, false)
    };
    ui_raw(
        "3",
        &format!("{}{entry}{}{amount}", tr("恢復"), tr("數據 釋放")),
    )?;
    if network
        && crate::speedscan::workflow::stream_query(
            job.tmp,
            &["CHECK", &job.protocol, &format!("{parent}/{filename}")],
        )
        .as_deref()
        .is_ok_and(|v| v == "missing")
    {
        return fail_raw(&format!(
            "{label}{text0}{filename}{text1}",
            text0 = tr(" 缺少遠端檔案 "),
            text1 = tr("，已略過此項目")
        ));
    }
    if custom {
        if let Err(e) = media_capacity(&actual, user_id, max_size(&size, &bytes)) {
            media.ok_or_else(invalid)?.space = true;
            operation_problem("restore_media_space_insufficient")?;
            log(&format!(
                "MEDIA_RESTORE_SPACE_SKIP_RECORD file={filename} payload={entry} need={size}"
            ))?;
            return Err(e);
        }
    }
    trace.mark("ui_and_space_precheck");
    let available = if network {
        job.live_file(remote, None)
            .trace("restore.probe", "remote-archive")
            .unwrap_or(false)
    } else {
        fs::File::open(src)
            .and_then(|f| f.metadata())
            .at("restore.source.stat", Path::new(src))
            .is_ok_and(|m| m.is_file() && m.len() > 0)
    };
    if !available {
        return fail_raw(&format!(
            "{label}{text0}{filename}",
            text0 = tr(" 來源檔案不可用，未開始解壓：")
        ));
    }
    if custom {
        fs::create_dir_all(&target).at("restore.mkdir", &target)?;
    }
    let planned = if external {
        Some(
            external::Mapping::plan(source, user_id, pkg, entry).inspect_err(|e| {
                let _ = external::failure(e);
            })?,
        )
    } else {
        None
    };
    let target_s = match &planned {
        Some(map) => text(map.root()?)?,
        None => target_s,
    };
    let mut observer = (private || external)
        .then(|| guard::PayloadObserver::start(job, pkg, label, entry, "restore-extract"));
    if !custom {
        if entry == "media" && target_s == format!("/data/media/{user_id}/Android/media") {
            ownership::media_root(&target, user_id)?;
        }
        if !external && !checked_root(&target, user_id, entry) {
            return fail("恢復路徑或套件名稱無效，已停止");
        }
        if !gated {
            // Keep special configuration cleanup confined to the two supported packages.
            if !matches!(
                (entry, pkg.as_str()),
                ("thanox", "github.tornaco.android.thanos") | ("hma", "org.frknkrc44.hma_oss")
            ) {
                return Err(invalid());
            }
        }
    }
    // Extract special configuration to a sibling on the same filesystem.
    // Existing data stays live until the archive and tree have both passed.
    let config_stage = if !gated && !custom {
        Some(Scope::child(&target, "restore-config")?)
    } else {
        None
    };
    let target_s = match &config_stage {
        Some(stage) => text(&stage.0)?,
        None => target_s,
    };
    let plain = filename.ends_with(".tar");
    let flags = if !plain {
        "-xmpf"
    } else if custom {
        "-axf"
    } else {
        "-amxf"
    };
    trace.mark("target_checked");
    let base = if job.debug.is_absolute() && job.debug.is_dir() && !job.debug.is_symlink() {
        job.debug
    } else {
        job.tmp
    };
    let seq = installer::next_seq();
    let prefix = base.join(format!("restore_source_{}_{seq}", std::process::id()));
    let progress = crate::native_ui::env("SPEEDBACKUP_TAR_PROGRESS") != "0"
        && crate::native_ui::env("_SPEEDBACKUP_TAR_PROGRESS_READY") == "1";
    let estimate = if plain && number(&raw_size).is_some_and(|v| v != "0") {
        &raw_size
    } else if bytes.is_empty() && crate::native_ui::env("SPEEDBACKUP_TAR_WORKER").is_empty() {
        &size
    } else {
        &bytes
    };
    if let Some(run) = media.filter(|_| network) {
        let done = run.index.saturating_sub(1);
        crate::native_ui::session_notify(
            "progress",
            &run.total.to_string(),
            &done.to_string(),
            &format!(
                "{}{filename} → {target_s} {done}/{} {}%",
                tr("正在串流解壓 "),
                run.total,
                done * 100 / run.total
            ),
        );
    }
    let marker = if external && network && tail.is_some() {
        format!("{}.external-finish", text(&prefix)?)
    } else {
        String::new()
    };
    let receipt = [
        text(&prefix)?,
        if progress { "1" } else { "0" },
        estimate,
        "",
        &marker,
    ]
    .join("\x1d");
    if let Some(marker) = receipt.split('\x1d').nth(4).filter(|s| !s.is_empty()) {
        if !network
            || !external
            || tail.is_none()
            || marker
                != format!(
                    "{}.external-finish",
                    receipt.split('\x1d').next().ok_or_else(invalid)?
                )
            || !matches!(fs::symlink_metadata(marker),Err(e) if e.kind()==io::ErrorKind::NotFound)
        {
            return Err(invalid());
        }
    }
    let item = extract::Item {
        external: planned.as_ref(),
        src: if network { remote } else { source },
        dest: target_s,
        scope: &top,
        flags,
        gated,
        user: user_id,
        pkg,
        label,
        entry,
        display: &display,
        actual: &actual,
    };
    if network {
        trace.mark("stream_setup");
    }
    let outcome = if network {
        item.stream(job, &receipt, &size)
    } else {
        item.local(job, &receipt)
    };
    let mut rc = match outcome {
        Ok(code) => code,
        Err(e) => {
            eprintln!("restore data: {e}");
            if gated {
                74
            } else {
                1
            }
        }
    };
    trace.mark(if network {
        "pipeline_wait"
    } else {
        "local_extract_and_log"
    });
    if network {
        rc = extract_outcome(job, label, remote, rc)?;
    }
    if gated && rc == 74 {
        rc = 1;
        *unsafe_app = true;
        if job.debug.is_dir()
            && !job.debug.is_symlink()
            && !job.debug.join("freezer-system-restore-failed.log").exists()
        {
            let _ = crate::speedscan::crash_diagnostics::collect_freezer(
                job.debug,
                pkg,
                "restore-failed",
            );
        }
        let _ = log(&format!("RESTORE_WRITE_UNSAFE package={pkg} entry={entry}"));
        ui_raw(
            "0",
            &format!(
                "{label}/{entry}{text0}",
                text0 = tr(" 資料清理或靜止/凍結確認失敗，已停止此應用剩餘資料恢復")
            ),
        )?;
    }
    let mut deferred = false;
    if let Some(map) = &planned {
        let prefix = receipt.split('\x1d').next().ok_or_else(invalid)?;
        let marker = format!("{prefix}.external-finish");
        if receipt.split('\x1d').nth(4) == Some(marker.as_str())
            && Path::new(&marker).try_exists()?
        {
            let removed = fs::remove_file(&marker)
                .at("restore.unlink", Path::new(&marker))
                .is_ok();
            if removed && rc == 0 && !job.failed_transfer().unwrap_or(true) && tail.is_some() {
                let keep = keep_detail();
                tail.ok_or_else(invalid)?
                    .launch(map.clone(), prefix, keep)?;
                deferred = true;
            } else {
                // An unretired handoff marker cannot certify a committed item.
                if map.repair().is_err() || !removed {
                    rc = 1;
                }
            }
        }
    }
    if let Some(active) = observer.as_mut() {
        active.stop(rc)
    }
    trace.mark("observer_stop");
    if private && rc != 0 {
        ui_raw(
            "0",
            &format!(
                "{label}/{entry}{}",
                tr(" 資料可能不完整，請重新還原。若仍無法使用，請先確認備份再清除應用資料。")
            ),
        )?;
    }
    if !custom {
        let state = if rc == 0 { tr("成功") } else { tr("失敗") };
        ui_raw(
            if rc == 0 { "1" } else { "0" },
            &format!("{}{filename}{state}", tr("解壓縮")),
        )?;
    }
    if rc == 126 && network {
        if let Err(e) = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(job.tmp.join(".restore-stream-cancel"))
        {
            if e.kind() != io::ErrorKind::AlreadyExists {
                crate::io_trace::report("restore.cancel", ".restore-stream-cancel", &e);
            }
        }
    }
    if streaming && job.failed_transfer()? {
        *exit = 126;
        return Ok(());
    }
    let mut policy = None;
    if rc == 0 {
        if private {
            let dest = target.join(pkg);
            if !dest.symlink_metadata()?.is_dir() {
                return Err(invalid());
            }
            let prefix = if streaming {
                Some(receipt.split('\x1d').next().ok_or_else(invalid)?)
            } else {
                None
            };
            policy = Some(ownership::apply(job, user_id, pkg, entry, &dest, prefix)?);
        }
        if !custom && entry == "media" {
            let owner = inventory::lookup_value(job.tmp, "owner", pkg)?;
            let (u, g) = owner.split_once(':').ok_or_else(invalid)?;
            let uid = u.parse::<u32>().map_err(|_| invalid())?;
            if u != g || (uid / 100000).to_string() != *user_id {
                return Err(invalid());
            }
            let prefix = receipt.split('\x1d').next().ok_or_else(invalid)?;
            let (count, skipped) =
                crate::speedscan::tar_source::remap_media_dirs(&target, prefix, pkg, uid)?;
            log(&format!(
                "RESTORE_MEDIA_OWNER package={pkg} directoriesRemapped={count} ownerMismatches={skipped}"
            ))?;
            if skipped > 0 {
                ui_raw(
                    "0",
                    &format!(
                        "{label} Android/media {}{skipped}",
                        tr("目錄擁有者不符，已略過變更數量：")
                    ),
                )?;
            }
        }
        if !deferred {
            verify_tree(
                job,
                target_s,
                &receipt,
                if private { "keep" } else { "ignore" },
                if custom && plain { "keep" } else { "ignore" },
                private && streaming,
                policy.as_deref(),
            )?;
        }
        if let Some(stage) = config_stage.as_ref() {
            publish_config(entry, &stage.0, &target)?;
            ui("0", "設定已還原，請重新啟動裝置使設定生效")?;
        }
    }
    trace.mark("payload_cleanup");
    trace.outcome(rc);
    *exit = rc;
    Ok(())
}

fn install(
    job: &Session,
    label: &str,
    dir: &Path,
    streaming: bool,
    src: &str,
    pkg: &str,
    slot: Option<&mut prefetch::Slot>,
    policy: &mut installer::Policy,
    timing: &mut installer::Timing,
    allow_data: bool,
) -> Result<u8> {
    if !streaming && marked(&dir.join("apk.tar.incomplete")) {
        job.restore_docs.failed(label, 1, "apk_uncommitted", true)?;
        return Ok(1);
    }
    if !installer::target(&startup::user()?) {
        ui("0", "恢復目標使用者不一致，已停止；請重新選擇使用者")?;
        return Ok(1);
    }
    let start = Instant::now();
    let (internal, bytes) =
        restore_metadata::install_facts(&job.restore_docs.cache, dir, streaming)?;
    job.restore_docs.auto.set(
        internal
            && allow_data
            && matches!(
                crate::native_ui::env("SPEEDBACKUP_INSTALL_AUTO_RESTORE_GUARD").as_str(),
                "" | "1"
            ),
    );
    let root = installer::workspace(job)?;
    installer::clear(job)?;
    let mut stage = root.join("work");
    let prefix = installer::evidence(job).join(format!(
        "restore_source_{}_{}",
        std::process::id(),
        installer::next_seq()
    ));
    let raw = [
        text(&prefix)?,
        installer::progress(),
        &bytes,
        text(&root)?,
        "",
    ]
    .join("\x1d");
    let receipt = raw.as_str();
    let prepared = match slot {
        Some(slot) => slot.take(label, pkg, dir, streaming, src),
        None => Ok(None),
    };
    match prepared {
        Ok(Some(path)) => {
            if streaming && job.failed_transfer()? {
                return Ok(126);
            }
            stage = path;
        }
        Err(_) => return Ok(if job.failed_transfer()? { 126 } else { 1 }),
        Ok(None) => {
            if streaming && !src.is_empty() {
                let user = startup::user()?;
                let item = extract::Item {
                    external: None,
                    src,
                    dest: text(&stage)?,
                    scope: "@apk",
                    flags: "-xmpf",
                    gated: false,
                    user: &user,
                    pkg,
                    label,
                    entry: "apk",
                    display: "",
                    actual: "",
                };
                let rc = match item.stream(job, receipt, &bytes) {
                    Ok(code) => code,
                    Err(e) => {
                        eprintln!("restore APK: {e}");
                        1
                    }
                };
                installer::extracted("apk", rc)?;
                if extract_outcome(job, label, src, rc)? != 0 {
                    return Ok(if job.failed_transfer()? { 126 } else { 1 });
                }
            } else {
                let mut archive = None;
                for name in ["apk.tar", "apk.tar.zst"] {
                    let path = dir.join(name);
                    if marked(&path) {
                        if archive.is_some() || !present(&path) {
                            ui("0", "APK 備份重複、為空或不是一般檔案，已停止安裝")?;
                            return Ok(1);
                        }
                        archive = Some(path);
                    }
                }
                let Some(path) = archive else {
                    ui("0", "找不到 APK 備份，請先手動安裝後再執行還原")?;
                    return Ok(1);
                };
                let user = startup::user()?;
                let item = extract::Item {
                    external: None,
                    src: text(&path)?,
                    dest: text(&stage)?,
                    scope: "@apk",
                    flags: "-xmpf",
                    gated: false,
                    user: &user,
                    pkg,
                    label,
                    entry: "apk",
                    display: "",
                    actual: "",
                };
                let code = match item.local(job, receipt) {
                    Ok(rc) => rc,
                    Err(e) => {
                        eprintln!("restore apk: {e}");
                        1
                    }
                };
                installer::extracted(
                    text(path.file_name().map(Path::new).ok_or_else(invalid)?)?,
                    code,
                )?;
                if code != 0 {
                    return Ok(1);
                }
                let extra = dir.join("nmsl.apk");
                if present(&extra) {
                    let target = stage.join("nmsl.apk");
                    if target.is_symlink() {
                        return Err(invalid());
                    }
                    fs::copy(extra, target).trace("restore.copy", "extra-file")?;
                }
            }
            timing.extract = start.elapsed().as_millis();
            verify_tree(job, text(&stage)?, receipt, "ignore", "ignore", false, None)?;
        }
    }
    if !stage.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let mut apks = Vec::new();
    let mut bytes = 0u64;
    for e in fs::read_dir(&stage).at("restore.list", &stage)? {
        let e = e?;
        if e.path().extension().is_some_and(|s| s == "apk") {
            if !e.file_type()?.is_file() {
                return Err(invalid());
            }
            bytes = bytes.saturating_add(e.metadata()?.len());
            apks.push(e.path());
        }
    }
    let count = apks.len();
    let install_start = Instant::now();
    timing.bytes = bytes;
    let rc = match installer::execute(job, policy, pkg, &stage, count, timing) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("install {pkg}: {e}");
            75
        }
    };
    policy.remember(pkg, rc);
    timing.install = install_start.elapsed().as_millis();
    timing.total = start.elapsed().as_millis();
    Ok(rc)
}
#[path = "restore_pool.rs"]
mod pool;

fn local_items(job: &Session, items: &mut Payloads, parallel: Option<usize>) -> Result {
    let files = match crate::speedscan::workflow::restore_archives(items.dir, parallel.is_some()) {
        Ok(list) => list,
        Err(_) => {
            items.failed(if parallel.is_some() {
                "parallel_payload_plan_changed"
            } else {
                "payload_list_failed"
            });
            return Ok(());
        }
    };
    let count = files.len();
    let mut done = 0;
    for filename in files {
        if let Some(slot) = parallel {
            let key = filename.split('.').next().ok_or_else(invalid)?;
            pool::progress(
                slot,
                items.pkg,
                items.label,
                key,
                "work",
                &format!("items\t{done}\t{count}"),
            )?;
        }
        if items.item(job, &filename, "", None)? == 0 {
            done += 1
        }
    }
    Ok(())
}
pub(super) struct Projection {
    pub(super) media: bool,
    list: String,
    wifi: String,
    pub(super) messages: String,
    pub(super) calls: String,
}
pub(super) fn projected(
    job: &Session,
    base: &str,
    remote: Option<(&str, &str)>,
    apps: bool,
    media: bool,
    wifi: &str,
    messages: &str,
    calls: &str,
) -> Result<u8> {
    use crate::native_ui::env;
    let (list, subdir) = remote.unwrap_or_default();
    let stream = remote.is_some();
    let mode = if stream { "1" } else { "0" };
    let mut args = vec![
        "custom".to_string(),
        base.into(),
        mode.into(),
        list.into(),
        subdir.into(),
    ];
    if apps {
        job.restore_docs
            .plan
            .set(Projection {
                media,
                list: if stream {
                    format!("{list}.system")
                } else {
                    String::new()
                },
                wifi: wifi.into(),
                messages: messages.into(),
                calls: calls.into(),
            })
            .map_err(|_| invalid())?;
        let target = env("Backup");
        args = vec![
            "workflow".into(),
            base.into(),
            if stream {
                env("SPEEDBACKUP_ENTRY_DIR")
            } else {
                base.into()
            },
            mode.into(),
            list.into(),
            subdir.into(),
            startup::user()?,
            env("ssaid_mode"),
            env("_SELECTION_EXEC_LIST"),
            if stream { "0" } else { "1" }.into(),
            env("_PICKER_CONFIRMED_EXTRAS"),
            if target.is_empty() {
                base.into()
            } else {
                target
            },
            env("SPEEDBACKUP_RESTORE_INSTALL_EXISTING_FOR_OWNER"),
            env("local_parallel_apps"),
            env("recover_wifi"),
            env("backup_messages"),
            env("backup_calllogs"),
        ];
    }
    run(job, &args)?;
    Ok(take_code(false))
}
pub(super) fn run(_job: &Session, args: &[String]) -> Result {
    match args.split_first() {
        Some((name, rest)) => match name.as_str() {
            "extract" => extract::run(_job, rest),
            "states" => restore_selection::states(_job, rest),
            "custom" => {
                admission::battery()?;
                custom_media(_job, rest)
            }
            "select" => restore_selection::select(_job, rest, |selected| {
                if selected.single.is_none() {
                    list_session::send_selected(
                        &selected.raw.lines().map(str::to_owned).collect::<Vec<_>>(),
                        selected.count,
                    )?;
                }
                Ok(())
            }),
            "workflow" => {
                let result = batch::workflow(_job, rest);
                result.and(_job.accounting.audio_summary())
            }
            "report" => report(rest),
            "media" => media(_job, rest, &mut MediaRun::default()),
            "media-prepare" => media_prepare(_job, rest),
            "local-worker" => pool::work(_job, rest),
            "apps" => apps(
                _job,
                rest,
                &descriptor_lines(SessionInput::Selection)?,
                &[],
                None,
            ),
            "batch" => batch::run(_job, rest),
            _ => Err(invalid()),
        },
        None => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sizes() {
        assert_eq!(max_size("012", "0100"), "0100");
        assert_eq!(
            max_size("9999999999999999999999", "4"),
            "9999999999999999999999"
        );
        assert_eq!(max_size("null", "5"), "5");
        assert!(!greater("1", "null"));
    }
    #[test]
    fn custom_roots() {
        for path in [
            "/", "../a", "/a/../b", "/a/./b", "/a//b", "relative", "/a\nb",
        ] {
            assert!(checked_path(path).is_err());
        }
        assert_eq!(checked_path("/a b/").ok(), Some("/a b"));
    }
}

fn row(line: &str, stream: bool) -> Result<(String, &str, bool)> {
    let mut words = line.split_ascii_whitespace();
    let first = words.next().ok_or_else(invalid)?;
    let raw = if matches!(first, "!play" | "！play") {
        words.next().ok_or_else(invalid)?
    } else {
        first
    };
    // Remote selections may carry only the directory label. The package
    // must then come from verified staging metadata before any writes.
    let pkg = match words.next() {
        Some(pkg) => pkg,
        None if stream => "",
        None => return Err(invalid()),
    };
    let skip = raw.starts_with(['!', '！']) || raw.ends_with(['!', '！']);
    let label = if skip {
        raw.replace(['!', '！'], "")
    } else {
        raw.into()
    };
    Ok((safe_name(&label, pkg), pkg, skip))
}
type RestoreRow<'a> = (String, &'a str, bool);

fn batch_rows(raw: &str, count: usize, stream: bool) -> Result<Vec<RestoreRow<'_>>> {
    let rows = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with(['#', '＃']))
        .map(|line| {
            if !clean(line) || line.contains('\x1e') {
                return Err(invalid());
            }
            row(line, stream)
        })
        .collect::<Result<Vec<_>>>()?;
    if rows.len() != count {
        return Err(invalid());
    }
    Ok(rows)
}

fn skip_version(backup: &str, current: &str) -> Option<(&'static str, &'static str)> {
    if number(backup).is_none() {
        Some((
            "skip_installed_uncomparable",
            "installed_backup_version_uncomparable",
        ))
    } else if number(current).is_none() {
        Some(("skip_version_read_failed", "installed_version_map_miss"))
    } else if greater(backup, current) {
        None
    } else {
        Some((
            if greater(current, backup) {
                "skip_newer_local"
            } else {
                "skip_same_version"
            },
            "installed_version_sufficient",
        ))
    }
}
#[derive(Default)]
struct InstallIssues {
    pending: Option<prefetch::Slot>,
    current: Option<prefetch::Slot>,
    policy: installer::Policy,
    warnings: Vec<String>,
    errors: Vec<String>,
}
fn launcher(package: &str) -> bool {
    matches!(
        package,
        "com.android.launcher3"
            | "com.android.launcher"
            | "com.miui.home"
            | "com.oneplus.launcher"
            | "com.google.android.apps.nexuslauncher"
            | "com.sec.android.app.launcher"
    )
}
impl InstallIssues {
    fn report(&self) -> Result {
        for (rows, level, file, heading) in [
            (
                &self.warnings,
                "2",
                "restore_install_vendor_warnings.tsv",
                tr("APK安裝系統限制警告"),
            ),
            (
                &self.errors,
                "0",
                "restore_install_issues.tsv",
                tr("APK安裝/驗證異常"),
            ),
        ] {
            let count = rows.len();
            if count == 0 {
                continue;
            }
            ui(
                level,
                &format!("{heading}: {count} 個（詳情見 speed_debug/{file}）"),
            )?;
            for line in rows.iter().take(12) {
                ui(level, line)?;
            }
            if count > 12 {
                ui(
                    level,
                    &format!("其餘 {} 個見 speed_debug/{file}", count - 12),
                )?;
            }
        }
        Ok(())
    }
}
fn refresh_installed(
    job: &Session,
    pkg: &str,
    label: &str,
) -> Result<Option<inventory::PackageFacts>> {
    let start = Instant::now();
    let result = inventory::package(job.tmp, pkg, true);
    let elapsed = start.elapsed().as_millis().to_string();
    match result {
        Ok(facts) => {
            job.restore_docs.visible.set(true);
            log(&format!(
                "RESTORE_INVENTORY phase=after package={pkg} elapsedMs={elapsed}"
            ))?;
            Ok(Some(facts))
        }
        Err(code) => {
            log(&format!(
                "RESTORE_INVENTORY phase=after package={pkg} rc={code}"
            ))?;
            if code == 125 {
                // The daemon may still be writing maps. Do not issue another
                // install or allow this UID through the data gate.
                job.restore_docs
                    .failed(label, 1, "package_maps_unsafe", true)?;
                return Err(error("restore package map writer unconfirmed"));
            }
            Ok(None)
        }
    }
}
fn enable_existing(job: &Session, pkg: &str, label: &str, backup: &str) -> Result<Option<String>> {
    let user = startup::user()?;
    let evidence = text(installer::evidence(job))?;
    let _ = crate::speedscan::debug_archive::install(
        job.tmp,
        installer::evidence(job),
        pkg,
        "pm_install_existing_try",
        &format!("user={user} backupVersion={backup}"),
    );
    log(&format!("RESTORE_INSTALL_METHOD method=pm_install_existing_try package={pkg} user={user} backupVersion={backup}"))?;
    let status = crate::speedscan::pm_install::existing_logged(&user, pkg, Path::new(&evidence));
    if status == 75 {
        job.restore_docs
            .failed(label, 1, "package_maps_unsafe", true)?;
        return Err(error("install-existing outcome unknown"));
    }
    if status != 0 {
        return Ok(None);
    }
    let Some(facts) = refresh_installed(job, pkg, label)? else {
        return Ok(None);
    };

    ui_raw(
        "1",
        &format!("{}{user}{}{label}", tr("已為用戶"), tr("啟用既有安裝：")),
    )?;
    Ok(Some(facts.version))
}
fn package_ready(
    dir: &Path,
    streaming: bool,
    before: &inventory::PackageFacts,
    try_existing: bool,
    issues: &mut InstallIssues,
    job: &Session,
    pkg: &str,
    label: &str,
    backup: String,
    source: &str,
    allow_data: bool,
) -> Result<bool> {
    if issues.policy.blocked(pkg).is_some() {
        ui(
            "0",
            "此 App 前次安裝未確認或版本不相容，本輪不再自動安裝或寫入資料",
        )?;
        return Ok(false);
    }
    let mut timing = installer::Timing::default();
    let installed = before.installed;
    let (action, current) = if installed {
        let version = if number(&before.version).is_some() {
            before.version.clone()
        } else {
            inventory::lookup_value(job.tmp, "version", pkg).unwrap_or_default()
        };
        let current = version.trim().to_owned();
        if let Some((why, note)) = skip_version(&backup, &current) {
            let display = if current.is_empty() {
                tr("未知")
            } else {
                current.clone()
            };
            ui_raw(
                "2",
                &format!("{}{display}{}", tr("已安裝版本"), tr("，跳過APK安裝")),
            )?;
            timing.record(job, pkg, label, &current, &backup, why, note);
            return Ok(true);
        }
        ("update", current)
    } else if try_existing {
        match enable_existing(job, pkg, label, &backup)? {
            Some(v) => ("install_existing", v),
            _ => ("install", String::new()),
        }
    } else {
        ("install", String::new())
    };
    let existing = action == "install_existing";
    let upgrade = installed || existing;
    let mut ok = true;
    let mut code = 0u8;
    if !existing || greater(&backup, &current) {
        let _ = existing;
        code = match install(
            job,
            label,
            dir,
            streaming,
            source,
            pkg,
            issues.current.as_mut(),
            &mut issues.policy,
            &mut timing,
            allow_data,
        ) {
            Ok(rc) => rc,
            Err(e) => {
                eprintln!("install controller {pkg}: {e}");
                75
            }
        };
        installer::clear(job)?;
        issues.policy.remember(pkg, code);
        ok = !matches!(code, 75 | 78 | 126) && (code == 0 || upgrade);
        if ok {
            let start = Instant::now();
            ok = refresh_installed(job, pkg, label)?.is_some();
            timing.verify = start.elapsed().as_millis();
        }
        if !ok || code != 0 {
            let reason = match (action, code, ok) {
                ("install", 0, _) => "install_success_but_package_missing",
                ("install", _, _) => "install_failed_not_installed",
                ("install_existing", _, true) => {
                    "install_existing_then_update_failed_existing_package_used"
                }
                ("install_existing", _, false) => {
                    "install_existing_then_update_package_unavailable"
                }
                (_, 78, _) => "upgrade_android_sdk_incompatible",
                (_, 0, _) => "upgrade_success_but_package_missing",
                (_, _, true) => "upgrade_install_failed_existing_package_used",
                _ => "upgrade_install_failed_package_unavailable",
            };
            let missing = code == 0;
            operation_problem("restore_install_failed")?;
            let warning = missing
                && (launcher(pkg)
                    || appstate_run::protected_role(job, "home")
                        .as_deref()
                        .is_ok_and(|p| p == pkg));
            if !warning {
                job.restore_docs.other();
            }
            let label = label.replace(['\t', '\n', '\r'], " ");
            let (rows, file, msg) = if warning {
                (
                    &mut issues.warnings,
                    "restore_install_vendor_warnings.tsv",
                    "system/vendor constrained",
                )
            } else {
                (&mut issues.errors, "restore_install_issues.tsv", reason)
            };
            rows.push(format!("{label} {pkg} {msg}"));
            if job.debug.is_absolute() && job.debug.is_dir() {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                if let Ok(mut log) = fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
                    .open(job.debug.join(file))
                {
                    let current = if current.is_empty() { "none" } else { &current };
                    let backup = if backup.is_empty() {
                        "unknown"
                    } else {
                        &backup
                    };
                    let detail = format!("current={current} backup={backup} result={code}")
                        .replace(['\t', '\n', '\r'], " ");
                    let _ = writeln!(log, "{pkg}\t{label}\t{reason}\t{detail}");
                }
            }
            if code == 0 {
                code = 1;
            }
        }
    }
    let prefix = if installed {
        "upgrade"
    } else if existing {
        "new_install_existing"
    } else {
        "new_install"
    };
    timing.record(
        job,
        pkg,
        label,
        &current,
        &backup,
        action,
        &format!("{prefix}_result_{code}"),
    );
    Ok(ok)
}
fn apk_path_result(code: i32, complete: bool, out: &[u8], err: &[u8]) -> Result<bool> {
    // Distinguish an absent APK from an interrupted or malformed PM query.
    if complete && matches!(code, 0 | 1) && out.is_empty() && err.is_empty() {
        return Ok(false);
    }
    if !complete || code != 0 {
        return Err(error("cannot verify installed APK"));
    }
    let path = std::str::from_utf8(out)
        .map_err(io::Error::other)?
        .lines()
        .next()
        .and_then(|s| s.strip_prefix("package:"))
        .map(Path::new)
        .filter(|p| p.is_absolute())
        .ok_or_else(invalid)?;
    match path.metadata() {
        Ok(meta) => Ok(meta.is_file()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn apk_installed(pkg: &str, user: &str) -> Result<bool> {
    let mut cmd = std::process::Command::new("/system/bin/pm");
    cmd.args(["path", "--user", user, pkg]);
    let (code, out, complete, err) =
        crate::pm_process::capture_both(&mut cmd, std::time::Duration::from_secs(30))?;
    apk_path_result(code, complete, &out, &err)
}
#[test]
fn pm_query_failure_must_not_retire_a_restore_receipt() -> Result {
    assert!(apk_path_result(124, false, b"", b"").is_err());
    assert!(apk_path_result(1, true, b"", b"binder unavailable").is_err());
    assert!(apk_path_result(0, true, b"bad output", b"").is_err());
    assert!(!apk_path_result(1, true, b"", b"")?);
    assert!(apk_path_result(0, true, b"package:/proc/self/exe\n", b"")?);
    Ok(())
}
fn resumed_app(job: &Session, user: &str, pkg: &str, label: &str, meta: &Path) -> Result<bool> {
    use crate::speedscan::workflow;
    let env = crate::native_ui::env;
    let dir = job.resume_dir();
    if dir.is_empty() {
        return Ok(false);
    }
    let dir = Path::new(&dir);
    let root = Path::new(&env("SPEEDBACKUP_FILES")).join(".speedbackup/resume");
    if workflow::restored(&root, dir, pkg, meta, user)? {
        if !apk_installed(pkg, user)? {
            log(&format!(
                "OPERATION_RESUME_INVALID package={pkg} reason=missing-live-apk"
            ))?;
        } else {
            finish::queue(job, pkg, label, meta)?;
            log(&format!("OPERATION_RESUME_APP package={pkg} kind=restore action=skip-payloads-queue-appstate"))?;
            ui_raw(
                "2",
                &format!("{label} {}", tr("已還原資料，繼續批次套用應用設定")),
            )?;
            return Ok(true);
        }
    }
    workflow::invalidate_restore(&root, dir, pkg)?;
    Ok(false)
}
#[derive(Default)]
struct PrefetchIndex(std::collections::HashMap<String, String>);
impl PrefetchIndex {
    fn parse(raw: &str) -> Self {
        let mut index = Self::default();
        for line in raw.lines().skip(1) {
            let mut cols = line.split('\t');
            if let Some(pkg) = cols.nth(2).filter(|p| !p.is_empty()) {
                index
                    .0
                    .entry(pkg.into())
                    .or_insert_with(|| cols.nth(21).unwrap_or_default().into());
            }
        }
        index
    }
    fn allows(&self, pkg: &str, stream: bool) -> bool {
        let action = self.0.get(pkg).map(String::as_str).unwrap_or_default();
        if stream {
            action == "install"
        } else {
            !action.starts_with("skip")
        }
    }
}
#[test]
fn only_prefetch_known_stream_installs_and_keep_first_plan() {
    let row = |pkg: &str, action: &str| format!("1\tapp\t{pkg}{}{action}\twhy", "\t".repeat(22));
    let plan = PrefetchIndex::parse(
        &[
            "header".into(),
            row("com.first", "skip_same"),
            row("com.first", "install"),
            "2\tapp\tshort".into(),
            row("android", "skip"),
            row("com.last", "install"),
        ]
        .join("\n"),
    );
    assert!(!plan.allows("com.first", false));
    assert!(!plan.allows("com.first", true));
    assert!(!plan.allows("android", false));
    assert!(plan.allows("com.last", true));
    for pkg in ["short", "missing"] {
        assert!(plan.allows(pkg, false));
        assert!(!plan.allows(pkg, true));
    }
}
struct RestoreApps<'a> {
    started: Instant,
    prefetch: PrefetchIndex,
    user: &'a str,
    issues: InstallIssues,
    audio: guard::audio_playback::Playback,
    root: &'a Path,
    stream: bool,
    single: bool,
    only_new: bool,
    try_existing: bool,
}
impl RestoreApps<'_> {
    fn prepare_next(&self, job: &Session, row: &RestoreRow<'_>) -> Result<prefetch::Plan> {
        use crate::speedscan::workflow;
        let (label, package, skip) = row;
        if *skip || label.is_empty() || label.contains('/') || matches!(label.as_str(), "." | "..")
        {
            return Err(invalid());
        }
        if self.stream
            && !matches!(
                crate::native_ui::env("SPEEDBACKUP_STREAM_APK_PREFETCH").as_str(),
                "" | "1"
            )
        {
            return Err(invalid());
        }
        let stage = installer::workspace(job)?;
        let subdir = crate::native_ui::env("_RESTORE_SUBDIR")
            .trim_end_matches('/')
            .to_owned();
        let dir = self.root.join(label);
        if !dir.symlink_metadata()?.is_dir() || marked(&dir.join("nmsl.apk")) {
            return Err(invalid());
        }
        let metadata = workflow::read_regular(&dir.join("app_details.json"))?;
        let pkg = if self.stream {
            super::super::super::profile::regen_identity(&io::read_to_string(metadata)?)
                .map_err(io::Error::other)?
                .1
        } else {
            package.to_string()
        };
        if !self.prefetch.allows(&pkg, self.stream) {
            return Err(invalid());
        }
        let archive = if self.stream {
            workflow::prefetch_plan(&dir, Path::new(&stage), "1")?;
            apk_suffix(job, label, true)?
        } else {
            workflow::prefetch_plan(&dir, Path::new(&stage), "0")?
        };
        if !workflow::valid_package(&pkg) || archive.is_empty() {
            return Err(invalid());
        }
        let archive = if self.stream {
            format!("{subdir}/{label}/apk.{archive}")
        } else {
            archive
        };
        Ok(prefetch::Plan {
            label: label.clone(),
            pkg,
            root: PathBuf::from(stage),
            dir,
            archive,
            remote: self.stream,
            progress: installer::progress() == "1",
        })
    }

    fn reject(&self, job: &Session, label: &str, folder: &Path) -> Result {
        job.restore_docs.reject(label)?;
        if self.stream && folder.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            fs::remove_dir_all(folder)?;
        }
        Ok(())
    }
    fn one(
        &mut self,
        job: &Session,
        index: usize,
        total: usize,
        trace: &mut Trace,
        pool: &mut pool::Pool,
        current: &RestoreRow<'_>,
        next: Option<&RestoreRow<'_>>,
    ) -> Result<&'static str> {
        let (label, package, no_data) = current;
        let (label, package, no_data) = (label.clone(), *package, *no_data);
        if label.is_empty() || label.contains('/') || matches!(label.as_str(), "." | "..") {
            return Err(invalid());
        }
        let dir = if self.single {
            self.root.to_owned()
        } else {
            self.root.join(&label)
        };
        job.restore_docs.begin();
        if no_data {
            ui_raw(
                "0",
                &format!("{}{label}{}", tr("跳過恢復"), tr(" 所有數據")),
            )?;
        }
        if !safe_label(&label) {
            log(&format!("RESTORE_LABEL_STRICT_GATE_FAIL package={package} stage=restore_loop reason=unsafe_path_component"))?;
            ui_raw(
                "0",
                &format!("{label}{}", tr(" 路徑名稱不安全，已拒絕恢復此項")),
            )?;
            job.restore_docs.reject(&label)?;
            return Ok("1");
        }
        if !self.stream {
            let _ = precheck(&dir, &label);
        }
        trace.mark("label_and_local_precheck");
        if self.stream && !marked(&dir) {
            fs::create_dir(&dir)?;
        }
        if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            job.restore_docs.reject(&label)?;
            return Ok("1");
        }
        let (pkg, version) = match restore_metadata::restore_identity(
            &job.restore_docs.cache,
            &dir,
            self.stream,
            package,
        ) {
            Ok(data) => data,
            Err(_) => {
                restore_metadata::unavailable(&dir, &label)?;
                self.reject(job, &label, &dir)?;
                return Ok("1");
            }
        };
        if pkg.is_empty()
            || !pkg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
            || pkg.split('.').any(str::is_empty)
        {
            self.reject(job, &label, &dir)?;
            return Ok("1");
        }
        trace.package(&pkg);
        trace.mark("metadata_select");
        if !self.stream && marked(&dir.join("apk.tar.incomplete")) {
            ui_raw("0", &format!("{}{label}/apk", tr("備份未完成，跳過恢復：")))?;
            job.restore_docs
                .failed(&label, 1, "apk_uncommitted", true)?;
            return Ok("1");
        }
        if self.audio.blocks(&pkg)? {
            guard::skip_playing(job, &pkg, &label, "restore")?;
            return Ok("0");
        }
        trace.mark("strict_gate");
        if resumed_app(job, self.user, &pkg, &label, &dir.join("app_details.json"))? {
            return Ok("0");
        }
        ui_raw("2", &format!("{}{label}", tr("恢復")))?;
        overlay(index, total, &pkg, &label, &dir.join("app_details.json"));
        trace.mark("background_check");
        let protect = backup::switch(&crate::native_ui::env("Background_apps_ignore"), false)?;
        if appstate_run::protect_active(job, &pkg, protect)? {
            ui_raw(
                "0",
                &format!("{label}{}", tr(" 依前台／後台保護設定略過恢復")),
            )?;
            return Ok("");
        }
        let suffix = if self.stream {
            apk_suffix(job, &label, false)?
        } else {
            String::new()
        };
        let started = Instant::now();
        let before = inventory::package(job.tmp, &pkg, false).map_err(|rc| {
            let _ = ui_raw(
                "0",
                &format!("{label}{}", tr(" 無法確認套件安裝狀態，已停止恢復")),
            );
            error(&format!("restore inventory unavailable rc={rc}"))
        })?;
        let previous = before.installed;
        let started_row = Instant::now();
        // Updates can change UID and directory identity. Drain older writers
        // before invoking PM and re-evaluate all keys after the new install.
        let stable = previous
            && number(&before.version).is_some()
            && skip_version(&version, before.version.trim()).is_some();
        let mut keys = pool.admit(job, &dir, &pkg, if stable { &before.uid } else { "" })?;
        log(&format!(
            "RESTORE_PERF_TIMING tag=pm_pre_status package={pkg} installed={previous} elapsedMs={}",
            started.elapsed().as_millis()
        ))?;
        let source = if self.stream {
            format!(
                "{}/{label}/apk.{suffix}",
                crate::native_ui::env("_RESTORE_SUBDIR").trim_end_matches('/')
            )
        } else {
            String::new()
        };
        let allow_state = restore_state_selected(no_data, self.only_new, previous);
        let allow_data = allow_state && pkg != "bin.mt.plus";
        let ok = package_ready(
            &dir,
            self.stream,
            &before,
            self.try_existing,
            &mut self.issues,
            job,
            &pkg,
            &label,
            version,
            &source,
            allow_data,
        )?;
        if self.stream && job.failed_transfer()? {
            return Err(error("transfer interrupted"));
        }
        if !ok {
            job.restore_docs.record_failure(&label, 1, true);
            log(&format!(
                "RESTORE_APP_INSTALL_INCOMPLETE package={pkg} dataSkipped=true"
            ))?;
        }
        // MT can host the terminal. Never replace its data directories, but
        // retain the backed-up AppState on an explicit full restore.
        if ok && allow_state && !allow_data {
            let queued = finish::queue(job, &pkg, &label, &dir.join("app_details.json")).is_ok();
            log(&format!(
                "RESTORE_STATE_ONLY package={pkg} reason=protected_data queued={queued}"
            ))?;
            if !queued {
                job.restore_docs
                    .failed(&label, 1, "appstate_queue_failed", true)?;
            }
        }
        if ok && allow_data {
            let confirmed = if job.restore_docs.visible.get() || previous {
                "1"
            } else {
                "0"
            };
            let visible = if job.restore_docs.visible.get() {
                "1"
            } else {
                "0"
            };
            let mut stage = Trace::new("app-guard", &label, &pkg);
            let admission =
                guard::RestoreGuard::start(job, &pkg, &label, previous, confirmed, visible);
            stage.mark("app_guard");
            stage.outcome(if admission.is_ok() { 0 } else { 125 });
            drop(stage);
            trace.mark("app_guard");
            let lease = match admission {
                Ok(v) => v,
                Err(e) => {
                    log(&format!(
                        "RESTORE_GUARD_UNSAFE pkg={pkg} kind={:?}",
                        e.kind()
                    ))?;
                    pool.flush(job)?;
                    job.restore_docs.failed(&label, 1, "guard_unsafe", true)?;
                    ui_raw(
                        "0",
                        &format!(
                            "{label}{}",
                            tr(" 無法安全停止，已略過此應用資料/AppState恢復")
                        ),
                    )?;
                    operation_problem("restore_entry_failed")?;
                    summary(
                        &label,
                        total,
                        index,
                        started_row,
                        job.restore_docs.current.get(),
                        self.started,
                    )?;
                    return Ok("0");
                }
            };
            if !stable && pool.empty() {
                let uid = inventory::lookup_value(job.tmp, "uid", &pkg).unwrap_or_default();
                keys = pool.admit(job, &dir, &pkg, &uid)?;
            }
            if let Some(keys) = keys.filter(|_| lease.independent()) {
                pool.submit(index, &pkg, &label, &dir, keys, lease.trimmed, started_row)?;
                return Ok("");
            }
            pool.flush(job)?;
            let mut items = Payloads::new(&dir, &pkg, &label);
            if self.stream {
                let overlap = lease.covered()?
                    && !lease.protected()
                    && matches!(
                        crate::native_ui::env("SPEEDBACKUP_RESTORE_STREAM_TAIL_OVERLAP").as_str(),
                        "" | "1"
                    );
                stream_data(job, &mut items, overlap)?;
                if job.failed_transfer()? {
                    operation_problem("restore_entry_failed")?;
                    return Err(error("restore stream interrupted"));
                }
            }
            let pending = next.and_then(|row| self.prepare_next(job, row).ok());
            let pending = if self.stream {
                pending
            } else {
                self.issues.pending = pending.and_then(|plan| plan.start(job).ok());
                local_items(job, &mut items, None)?;
                None
            };
            finish::complete(
                job,
                &lease,
                &items,
                pending,
                &mut self.issues.pending,
                false,
            )?;
        }
        summary(
            &label,
            total,
            index,
            started_row,
            job.restore_docs.current.get(),
            self.started,
        )?;
        Ok("0")
    }
}
fn apps(
    job: &Session,
    args: &[String],
    raw: &str,
    remaining: &[u128],
    limit: Option<&str>,
) -> Result {
    let [start, end, base, entry, remote, recovery, user, owner, single_label, single_pkg] = args
    else {
        return Err(invalid());
    };
    let start = start.parse::<usize>().map_err(io::Error::other)?;
    let end = end.parse::<usize>().map_err(io::Error::other)?;
    let stream = remote == "1";
    let single = Path::new(entry).join("app_details.json").is_file();
    let stage = job.tmp.join(".restore_stage");
    let root = if single {
        Path::new(entry)
    } else if stream {
        fs::create_dir_all(&stage).at("restore.stage.mkdir", &stage)?;
        if !stage.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        &stage
    } else {
        Path::new(base)
    };
    if !root.is_absolute() || start == 0 || (single && end > 1) || single && stream {
        return Err(invalid());
    }
    let rows = if single {
        if single_label.is_empty() || single_pkg.is_empty() || end != 1 {
            return Err(invalid());
        }
        vec![(single_label.clone(), single_pkg.as_str(), false)]
    } else {
        if !single_label.is_empty() || !single_pkg.is_empty() {
            return Err(invalid());
        }
        batch_rows(raw, end, stream)?
    };
    let mut pool = pool::Pool::new(job, end, limit)?;
    let mut plan = RestoreApps {
        started: Instant::now(),
        prefetch: fs::read_to_string(job.tmp.join(".restore_package_compare_map.tsv"))
            .trace("?restore.read", ".restore_package_compare_map.tsv")
            .map(|raw| PrefetchIndex::parse(&raw))
            .unwrap_or_default(),
        user,
        issues: InstallIssues::default(),
        audio: Default::default(),
        root,
        stream,
        single,
        only_new: stream && recovery == "true",
        try_existing: user != "0" || owner == "1",
    };
    let result = (|| -> Result {
        for index in start..=end {
            pool.before(job, index)?;
            plan.issues.current = plan.issues.pending.take();
            if let Some(slot) = &mut plan.issues.current {
                slot.join()
            }
            if job.restore_docs.space.get() {
                return Err(error("restore storage exhausted"));
            }
            let in_flight = !pool.empty();
            if !single {
                ui(
                    "3",
                    &format!("恢復第{index}/{end}個應用 剩下{}個", end - index),
                )?;
                if !pool.active() {
                    app_notice(job, index, end)?;
                }
            }
            if stream && job.failed_transfer()? {
                log(&format!(
                    "REMOTE_STREAM_FATAL_ABORT_APP_LOOP i={index} total={end} reason={}",
                    job.transfer_reason()
                ))?;
                return fail("遠端串流已中斷，停止本輪後續應用恢復");
            }
            if !in_flight && index > 1 && !remaining.is_empty() {
                capacity(job, *remaining.get(index - 1).ok_or_else(invalid)?)?;
            }
            // Selection, capacity suffixes and prefetch use the complete one-based order.
            let current = rows.get(index - 1).ok_or_else(invalid)?;
            let mut timing =
                Trace::new("app-transition-head", &format!("{index}/{end}"), current.1);
            let trace = plan.one(
                job,
                index,
                end,
                &mut timing,
                &mut pool,
                current,
                rows.get(index),
            )?;
            timing.mark("app_transition_tail");
            timing.outcome(u8::from(trace == "1"));
            if trace == "1" {
                operation_problem("restore_entry_failed")?;
            }
            plan.issues.current = None;
        }
        plan.issues.report()
    })();
    let flushed = pool.flush(job);
    pool.end(result.is_ok() && flushed.is_ok())?;
    result.and(flushed)
}
#[cfg(test)]
mod app_tests {
    use super::*;
    #[test]
    fn markers() {
        assert_eq!(
            row("！play ！Media！ com.test note", false).ok(),
            Some(("app_Media".to_string(), "com.test", true))
        );
        assert!(row("!play missing", false).is_err());
        assert!(batch_rows("Demo com.test\n", 2, false).is_err());
        assert!(batch_rows("Demo\n", 1, false).is_err());
        assert_eq!(
            batch_rows("# comment\nDemo\n", 1, true).ok(),
            Some(vec![("Demo".to_owned(), "", false)])
        );
    }
    #[test]
    fn upgrades() {
        assert_eq!(
            skip_version("042", "42").map(|v| v.0),
            Some("skip_same_version")
        );
        assert!(skip_version("10000000000000000000000", "9999999999999999999999").is_none());
        assert_eq!(
            skip_version("1", "?").map(|v| v.0),
            Some("skip_version_read_failed")
        );
    }
}

use super::super::super::{applist_web, restore_item, restore_summary, shell_helpers};
fn media_path(raw: &str, user: &str) -> Result<(String, Option<PathBuf>)> {
    let path = checked_path(raw)?;
    if number(user).is_none()
        || matches!(
            path,
            "/sdcard" | "/storage/self/primary" | "/storage/emulated" | "/data/media"
        )
    {
        return Err(invalid());
    }
    let lower = restore_summary::media_destination(path, user)?;
    let upper = path.starts_with("/sdcard/")
        || path.starts_with("/storage/self/primary/")
        || path.starts_with("/storage/emulated/");
    let root = Path::new("/data/media").join(user);
    let Ok(rel) = lower.strip_prefix(&root) else {
        return Ok((path.into(), None));
    };
    if rel.as_os_str().is_empty() {
        return Err(invalid());
    }
    let display = if upper {
        Path::new("/storage/emulated").join(user).join(rel)
    } else {
        lower.clone()
    };
    Ok((text(&display)?.to_owned(), Some(lower)))
}
fn user_storage(path: &Path, user: &str) -> Result {
    let existing = path.ancestors().find(|p| marked(p)).ok_or_else(invalid)?;
    if !existing.is_dir() {
        return Err(invalid());
    }
    let resolved = existing.canonicalize()?;
    let final_path = resolved.join(path.strip_prefix(existing).map_err(io::Error::other)?);
    for base in ["/data/media", "/storage/emulated"] {
        let root = Path::new(base).join(user);
        if resolved.starts_with(&root) && final_path != root {
            return Ok(());
        }
    }
    Err(invalid())
}
fn media_capacity(path: &str, user: &str, size: &str) -> Result {
    // Even legacy payloads without a size require a writable volume and reserve.
    let n = number(size).unwrap_or("0");
    let required = n
        .parse::<u128>()
        .map_err(io::Error::other)?
        .checked_add(64 * 1024 * 1024)
        .ok_or_else(invalid)?;
    let mut candidates = vec![PathBuf::from(path)];
    for root in ["/storage/emulated", "/data/media"] {
        if let Ok(tail) = Path::new(path).strip_prefix(Path::new(root).join(user)) {
            for base in [
                format!("/data/media/{user}"),
                format!("/storage/emulated/{user}"),
                format!("/mnt/pass_through/{user}/emulated/{user}"),
            ] {
                let p = Path::new(&base).join(tail);
                if !candidates.contains(&p) {
                    candidates.push(p);
                }
            }
        }
    }
    let mut volumes = Vec::new();
    for mut p in candidates {
        if !p.is_dir() {
            p.pop();
        }
        if !p.is_dir() {
            continue;
        }
        let Ok(free) = restore_summary::available(&p) else {
            continue;
        };
        let kind = shell_helpers::mounts_fs_type(Path::new("/proc/mounts"), text(&p)?)?;
        volumes.push((kind.as_deref() != Some("tmpfs"), free, p));
    }
    let Some((normal, free, p)) = volumes.into_iter().min() else {
        return fail("無法確認媒體目標可用空間，已停止恢復");
    };
    if !normal {
        ui_raw(
            "2",
            &format!(
                "{text0}{}{text1}",
                p.display(),
                text0 = tr("偵測到 Media 目標路徑被 tmpfs 掛載，實際可用空間以 "),
                text1 = tr(" 為準")
            ),
        )?;
    }
    if free < required {
        return fail_raw(&format!(
            "{text0}{path}{text1}{}{text2}{n}{text3}{free} bytes",
            p.display(),
            text0 = tr("Media恢復空間不足，目標 "),
            text1 = tr("，實際檢查 "),
            text2 = tr("，需要 "),
            text3 = tr(" bytes 及 64MiB 餘量，可用 ")
        ));
    }
    Ok(())
}
fn media_rows(data: &str) -> Result<std::collections::BTreeSet<&str>> {
    data.lines()
        .filter(|s| !s.trim().is_empty() && !s.trim_start().starts_with(['#', '＃']))
        .map(|s| {
            if !clean(s)
                || s.contains('/')
                || restore_item::downloadable_media_stem(s).is_none_or(str::is_empty)
            {
                return Err(invalid());
            }
            Ok(s)
        })
        .collect()
}
fn custom_media(job: &Session, args: &[String]) -> Result {
    let [base, mode, configured, subdir] = args else {
        return Err(invalid());
    };
    ui(
        "2",
        "目前為恢復自定義資料夾模式，若要恢復應用請改選「恢復備份」",
    )?;
    ui("0", "需要中止時，請在工作畫面點選「停止工作」")?;
    if !confirm("繼續恢復自定義資料夾?", "恢復自定義資料夾", "取消還原")? {
        return Ok(());
    }
    let root = if mode == "1" {
        if media_prepare(job, &[base.clone(), configured.clone(), subdir.clone()]).is_err() {
            return fail("串流 Media metadata 準備失敗，無法恢復自定義資料夾");
        }
        job.tmp.join(".restore_stage")
    } else {
        PathBuf::from(base)
    };
    media(
        job,
        &[
            base.clone(),
            text(&root.join("Media"))?.into(),
            mode.clone(),
            text(&root.join("mediaList.txt"))?.into(),
            "108".into(),
        ],
        &mut MediaRun::default(),
    )
}

fn media_result(elapsed: &str, failed: usize) -> String {
    if failed == 0 {
        format!("Media恢復完成 {elapsed}")
    } else {
        format!("Media恢復部分完成 {elapsed}（{failed} 個 Media 項目未恢復）")
    }
}
#[test]
fn failed_media_is_never_announced_complete() {
    assert!(media_result("4s", 1).contains("部分完成"));
    assert!(!media_result("4s", 0).contains("部分"));
}
#[derive(Default)]
struct MediaRun {
    index: usize,
    total: usize,
    failures: usize,
    space: bool,
    cancelled: bool,
}
impl MediaRun {
    fn item(&mut self, job: &Session, root: &Path, name: &str, stream: bool) -> Result<u8> {
        use crate::native_ui::env;
        let source = root.join(name);
        let remote = if stream {
            format!(
                "{}/Media/{name}",
                env("_RESTORE_SUBDIR").trim_end_matches('/')
            )
        } else {
            String::new()
        };
        let mut rc = 1;
        let args = [
            text(&source)?.into(),
            name.into(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            u8::from(stream).to_string(),
            remote,
            startup::user()?,
            "1".into(),
        ];
        if let Err(e) = payload(job, &args, &mut rc, None, Some(self), &mut false) {
            log(&format!(
                "MEDIA_PAYLOAD_FAILED index={} error={e}",
                self.index
            ))?;
            return Ok(1);
        }
        Ok(rc)
    }
}
fn media(job: &Session, args: &[String], run: &mut MediaRun) -> Result {
    let [base, dir, remote, list, tag] = args else {
        return Err(invalid());
    };
    let standalone = tag == "108";
    let stream = remote == "1";
    let root = Path::new(dir);
    if !root.is_absolute()
        || root.file_name().and_then(|v| v.to_str()) != Some("Media")
        || !root.symlink_metadata().is_ok_and(|m| m.is_dir())
    {
        ui("0", "媒體資料夾不存在")?;
        return status(2);
    }
    let json = Path::new(base).join("mediaList.json");
    let file = if stream {
        PathBuf::from(list)
    } else if json.is_file() {
        json
    } else {
        Path::new(base).join("mediaList.txt")
    };
    if !file.is_file() {
        ui("0", "媒體清單遺失，請返回 SpeedBackup 選擇要恢復的資料夾")?;
        return status(2);
    }
    if standalone && !stream {
        let rc = job.edit_restore_list(&file, "media")?;
        if rc != 0 {
            return status(rc);
        }
    }
    let data = if file.extension().is_some_and(|s| s == "json") {
        applist_web::restore_media_lines(&file)?
    } else {
        read(&file)?
    };
    let rows = media_rows(&data)?;
    if rows.is_empty() {
        ui("0", "媒體清單為空或未勾選項目")?;
        return status(u8::from(standalone));
    }
    if standalone {
        let parent = root.parent().ok_or_else(invalid)?;
        let capacity = [
            if stream { "remote" } else { "local" }.into(),
            text(parent)?.into(),
            crate::native_ui::env("_RESTORE_SUBDIR"),
            "0".into(),
            crate::native_ui::env("recovery_mode"),
            startup::user()?,
            "true".into(),
            if stream { list.clone() } else { String::new() },
            u8::from(stream).to_string(),
            "0".into(),
        ];
        if let Err(e) = payload_report::space(job, &capacity, "") {
            if e.kind() == std::io::ErrorKind::StorageFull {
                return Err(e);
            }
            return fail(
                "無法確認所選備份大小或本機可用空間，已停止恢復。請檢查除錯紀錄中的清冊項目。",
            );
        }
    }
    use crate::native_ui::{env, session_notify};
    let _screen = standalone.then(|| {
        backup::runtime::Screen::start(job.tmp, env("setDisplayPowerMode") == "true", false)
    });
    let start = Instant::now();
    let media_start = crate::native_ui::boot_ms();
    run.total = rows.len();
    let total = run.total.to_string();
    session_notify("info", &total, "0", &tr("Media恢復開始"));
    for (i, name) in rows.into_iter().enumerate() {
        if !startup::running()? {
            run.cancelled = true;
            return status(130);
        }
        run.index = i + 1;
        let index = run.index.to_string();
        ui(
            "3",
            &format!(
                "恢復第{index}/{total}個壓縮包 剩下{}個",
                run.total - run.index
            ),
        )?;
        backup::display::overlay("media", run.index, run.total, "-", name);
        let timer = Instant::now();
        let rc = run.item(job, root, name, stream)?;
        if rc != 0 {
            run.failures += 1;
            operation_problem("restore_media_incomplete")?;
            ui_raw(
                "0",
                &format!(
                    "{}{name}{}",
                    tr("Media 未恢復："),
                    tr("（已略過或處理失敗，請查看前方原因）")
                ),
            )?;
            log(&format!(
                "MEDIA_RESTORE_INCOMPLETE file={dir}/{name} rc={rc} count={}",
                run.failures
            ))?;
        }
        if run.space {
            return Err(error("media capacity"));
        }
        if rc == 126 || rc == 130 {
            run.cancelled = true;
            return status(rc);
        }
        let pct = run.index * 100 / run.total;
        let line = progress_line(&index, &total, !env("SPEEDBACKUP_CONSOLE_DIR").is_empty())?;
        ui_raw(
            "2",
            &backup::display::elapsed(&format!("{name}{}", tr("恢復")), timer.elapsed().as_secs()),
        )?;
        ui("3", &line)?;
        session_notify(
            "progress",
            &total,
            &index,
            &tr(&format!("Media恢復進度 {index}/{total} {pct}%")),
        );
        ui("1", "____________________________________")?;
    }
    let seconds = crate::native_ui::boot_ms()
        .checked_sub(media_start)
        .filter(|_| media_start != 0)
        .map_or_else(|| start.elapsed().as_secs(), |ms| ms / 1000);
    let elapsed = backup::display::elapsed("", seconds);
    let message = media_result(&elapsed, run.failures);
    if run.failures > 0 {
        ui("0", &message)?;
    }
    session_notify("info", &total, &total, &tr(&message));
    status(u8::from(standalone && run.failures > 0))
}
#[cfg(test)]
mod media_tests {
    use super::*;
    #[test]
    fn destinations() {
        for bad in [
            "/sdcard",
            "/data/media/10",
            "/storage/emulated/0/../x",
            "/data/media/other/a",
        ] {
            assert!(media_path(bad, "10").is_err());
        }
        assert_eq!(
            media_path("/sdcard/DCIM", "10").ok(),
            Some((
                "/storage/emulated/10/DCIM".into(),
                Some("/data/media/10/DCIM".into())
            ))
        );
    }
    #[test]
    fn list_validation() {
        assert_eq!(
            media_rows("#a\n ＃b\nb.tar.zst\na.tar\nb.tar.zst")
                .ok()
                .map(|s| s.into_iter().collect::<Vec<_>>()),
            Some(vec!["a.tar", "b.tar.zst"])
        );
        assert!(media_rows("ok.tar\n../bad.tar").is_err());
    }
}

pub(super) fn media_prepare(job: &Session, args: &[String]) -> Result {
    let [base, configured, remote] = args else {
        return Err(invalid());
    };
    let mut list = if configured.is_empty() {
        Path::new(base).join("appList_network.json")
    } else {
        PathBuf::from(configured)
    };
    if !list.is_file() {
        list = Path::new(base).join("appList_network.txt")
    }
    let selection = read(&list)?;
    if !applist_web::wants_media(&selection)? {
        return Err(error("media not selected"));
    }
    let stage = job.tmp.join(".restore_stage");
    let dir = stage.join("Media");
    for path in [&stage, &dir] {
        if !marked(path) {
            fs::create_dir(path)?
        }
        if !path.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
    }
    let raw = stage.join("media_remote_files_raw.txt");
    let json = dir.join("app_details.json");
    let out = stage.join("mediaList.txt");
    for f in [&raw, &json] {
        if marked(f) && !f.symlink_metadata()?.is_file() {
            return Err(invalid());
        }
    }
    if remote.is_empty()
        || remote.starts_with('/')
        || remote
            .split('/')
            .any(|part| matches!(part, "." | ".." | ""))
    {
        return Err(invalid());
    }
    job.list(&format!("{remote}/Media"), &raw)?;
    if job.failed_transfer()? {
        return Err(invalid());
    }
    if !present(&raw) {
        return Err(error("empty remote media inventory"));
    }
    if job
        .download_file(&format!("{remote}/Media/app_details.json"), &json)
        .is_err()
    {
        return fail("Media/app_details.json 下載失敗，跳過串流 Media 恢復");
    }
    applist_web::restore_media_plan(
        text(&list)?,
        &selection,
        text(&raw)?,
        text(&json)?,
        text(&out)?,
    )?;
    connection::update(|link| link.media_index = raw.to_string_lossy().into_owned())?;
    ui(
        "1",
        "串流 Media metadata 已下載，將依遠端清單選項恢復自定義資料夾壓縮包",
    )
}
fn archive_codec(method: &str) -> &'static str {
    match method {
        "tar" | "Tar" | "TAR" => "tar",
        _ => "zstd",
    }
}
#[test]
fn codec_choice_preserves_index_preference() {
    for value in ["tar", "Tar", "TAR"] {
        assert_eq!(archive_codec(value), "tar");
    }
    for value in ["", "zstd", "TAr"] {
        assert_eq!(archive_codec(value), "zstd");
    }
}
fn apk_suffix(job: &Session, label: &str, prefetch: bool) -> Result<String> {
    let codec = archive_codec(&crate::native_ui::env("Compression_method"));
    let preferred = if codec == "tar" { "tar" } else { "tar.zst" };
    let suffix = crate::speedscan::workflow::stream_query(
        job.tmp,
        &["SOURCE", &job.protocol, &codec, &format!("{label}/apk")],
    )?;
    if suffix == "missing" {
        return Ok(if prefetch {
            String::new()
        } else {
            preferred.into()
        });
    }
    if !matches!(suffix.as_str(), "tar" | "tar.zst") {
        return Err(invalid());
    }
    if suffix != preferred {
        log(&format!("RESTORE_PAYLOAD_CODEC_FROM_INDEX preferred={label}/apk.{preferred} selected={label}/apk.{suffix}"))?;
    }
    Ok(suffix)
}
fn stream_plan(job: &Session, dir: &Path, overlap: &str) -> Result<String> {
    let (exact, mask) = job
        .restore_docs
        .cache
        .read(dir)?
        .ok_or_else(invalid)?
        .restore_mask()?;
    crate::speedscan::workflow::stream_query(
        job.tmp,
        &["PLAN", &mask, if exact { overlap } else { "0" }],
    )
}
fn stream_data(job: &Session, items: &mut Payloads, overlap: bool) -> Result {
    let label = items.label;
    let dir = items.dir;
    use super::super::super::workflow::stream_query;
    let overlap = u8::from(overlap).to_string();
    let Ok(plan) = stream_plan(job, dir, &overlap) else {
        items.failed("stream_plan_unavailable");
        return Ok(());
    };
    let codec = archive_codec(&crate::native_ui::env("Compression_method"));
    let mut pending = external::Tail::default();
    let result = (|| -> Result {
        for step in plan.split(',').filter(|s| *s != "-") {
            let mut fields = step.split(':');
            let (Some(key), Some(pct), Some(tail), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(invalid());
            };
            if !matches!(
                key,
                "user" | "user_de" | "media" | "data" | "obb" | "thanox" | "hma"
            ) || number(pct).is_none()
                || !matches!(tail, "1" | "0")
            {
                return Err(invalid());
            }
            if job.failed_transfer()? {
                break;
            }
            let suffix = stream_query(
                job.tmp,
                &["SOURCE", &job.protocol, &codec, &format!("{label}/{key}")],
            );
            let problem = match suffix.as_deref() {
                Ok("missing") => {
                    ui_raw(
                        "0",
                        &format!(
                            "{label}{text0}{key}{text1}",
                            text0 = tr(" 缺少遠端檔案 "),
                            text1 = tr("，已略過此項目")
                        ),
                    )?;
                    "remote_missing"
                }
                Ok(ext @ ("tar" | "tar.zst")) => {
                    let filename = format!("{key}.{ext}");
                    let remote = format!(
                        "{}/{label}/{filename}",
                        crate::native_ui::env("_RESTORE_SUBDIR").trim_end_matches('/')
                    );
                    let outcome = items.item(
                        job,
                        &filename,
                        &remote,
                        if tail == "1" && overlap == "1" {
                            Some(&mut pending)
                        } else {
                            None
                        },
                    );
                    if key == "user_de" {
                        if let Some(reason) = pending.join()? {
                            items.failed(&reason);
                        }
                    }

                    outcome?;
                    continue;
                }
                Ok(_) => "source_invalid",
                Err(_) => "source_unavailable",
            };
            items.failed(&format!("{key}:{problem}"));
        }
        Ok(())
    })();
    if let Some(reason) = pending.join()? {
        items.failed(&reason);
    }
    result
}
fn capacity(job: &Session, bytes: u128) -> Result {
    let free = restore_summary::available(Path::new("/data")).ok();
    if free.is_some_and(|n| bytes <= n) {
        return Ok(());
    }
    job.restore_docs.space.set(true);
    let remaining = crate::speedscan::backup_storage::format_amount(&bytes.to_string(), false);
    let available = free.map(|v| v.to_string()).unwrap_or_else(|| tr("未知"));
    ui(
        "0",
        &format!("恢復已停止。剩餘需要 {remaining}，本機可用 {available} bytes"),
    )?;
    Err(error("insufficient or unknown restore capacity"))
}

fn report(args: &[String]) -> Result {
    let [fatal, why, failed, apps, names, media, other, skipped, elapsed] = args else {
        return Err(invalid());
    };
    let mut rc = fatal.parse::<u8>().map_err(io::Error::other)?;
    let items = failed.parse::<usize>().map_err(io::Error::other)?;
    let msg = if rc != 0 {
        format!("恢復中止：{why}")
    } else if items > 0 {
        rc = 1;
        let count = apps.parse::<usize>().map_err(io::Error::other)?.max(1);
        let suffix = if count > 5 { " 等" } else { "" };
        let list = if names.is_empty() {
            String::new()
        } else {
            format!("{names}{suffix}；")
        };
        format!("恢復部分完成：{count} 個應用未完成（{list}{items} 個項目）、{media} 個 Media 項目未完成")
    } else if media != "0" {
        rc = 1;
        format!("恢復部分完成：{media} 個 Media 項目未恢復")
    } else if other != "0" {
        rc = 1;
        "恢復部分完成：安裝、metadata 或附加設定有失敗，詳見本輪日誌".into()
    } else if skipped != "0" {
        format!("恢復完成但有 {skipped} 個 Media 項目因空間不足跳過")
    } else {
        "還原項目已處理，正在核對最後結果…".into()
    };
    let full = format!("{msg} {elapsed}");
    ui(if rc == 0 && skipped == "0" { "3" } else { "0" }, &full)?;
    crate::native_ui::session_notify("progress", "100", "100", &tr(&full));
    session_code(&rc.to_string())
}

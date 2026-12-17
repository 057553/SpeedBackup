//! Backup dispatch. Device state is held by the launcher. All payload requests,
//! exclusion decisions and release ordering are issued by this controller.
use super::super::super::restore_catalog::safe_name;
use super::*;
use crate::io_trace::IoTrace;
use backup_metadata::Edit;
use std::time::Instant;
#[path = "backup_resume.rs"]
mod resume;
#[path = "backup_runtime.rs"]
pub(super) mod runtime;

fn stream_running() -> bool {
    startup::running().unwrap_or_else(|error| {
        let _ = log(&format!("STREAM_CONTROL_UNAVAILABLE error={error}"));
        false
    })
}

fn stopped(j: &Session, site: &str, kind: &str) -> Result<bool> {
    if !stream_running() {
        j.stop_transfer(site, 130, "stream_interrupted")?;
        return Ok(true);
    }
    let issue = if transfer::interrupted(j.tmp, site, "netwatch", true)? {
        "遠端 LAN 路由／位址已變更"
    } else if j.failed_transfer()? {
        "遠端串流已中斷"
    } else {
        return Ok(false);
    };
    ui("0", &format!("{issue}，停止本輪後續{kind}備份"))?;
    Ok(true)
}
fn real_dir(path: &Path) -> Result {
    fs::create_dir_all(path).at("backup.mkdir", path)?;
    if !path.symlink_metadata().at("backup.stat", path)?.is_dir() {
        return Err(invalid());
    }
    Ok(())
}
fn unlink(path: &Path) -> Result {
    match fs::remove_file(path).optional_at("backup.unlink", path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        v => v,
    }
}
fn clear_stage(tmp: &Path, label: &str) -> Result<PathBuf> {
    if !clean(label) || label.is_empty() || matches!(label, "." | "..") || label.contains('/') {
        return Err(invalid());
    }
    let stage = tmp.join(".stream_stage");
    real_dir(&stage)?;
    let dir = stage.join(label);
    match dir
        .symlink_metadata()
        .optional_at("backup.stage.stat", &dir)
    {
        Ok(m) if m.is_dir() => fs::remove_dir_all(&dir).at("backup.stage.clear", &dir)?,
        Ok(_) => return Err(invalid()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(dir)
}
fn exactly(path: &Path, key: &str) -> Result<bool> {
    match read(path) {
        Ok(data) => Ok(data.lines().any(|s| s == key)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn media_paths(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .map(|v| v.trim().trim_end_matches('/').to_owned())
        .filter(|v| !v.is_empty() && !v.starts_with(['#', '＃']))
        .collect()
}
// Start partial backups from the prior catalog so unselected folders
// remain visible. An invalid or unreadable listed catalog is not an empty one.
fn seed_media(j: &Session, dest: &Path) -> Result<bool> {
    let file = "Media/app_details.json";
    let inventory = j.tmp.join(".remote_files");
    let known = inventory.is_file() && exactly(&inventory, file)?;
    let remote = format!("{}/{file}", backup_directory()?);
    let staging = Scope::child(dest.parent().ok_or_else(invalid)?, "media-seed")?;
    let staged = staging.0.join("app_details.json");
    if transfer::single(j, &remote, &staged).is_err() {
        log(&format!(
            "MEDIA_APPDETAILS_REMOTE_SEED_SKIP rel={remote} dest={}",
            dest.display()
        ))?;
        if known || j.failed_transfer()? {
            return Err(invalid());
        }
        return Ok(false);
    }
    let body = read(&staged)?;
    if !body.trim_start().starts_with('{') || crate::speedscan::profile::media_keys(&body).is_err()
    {
        ui("0", "遠端媒體索引格式錯誤，已停止更新以保留原有清單")?;
        return Err(invalid());
    }
    if fs::symlink_metadata(dest).is_ok_and(|m| m.is_file() && m.len() == 0) {
        repair_empty_details(dest, body.as_bytes())?;
        if read(dest)? != body {
            return Err(invalid());
        }
    } else {
        crate::speedscan::local_backup_manage::move_new(&staged, dest)?;
    }
    log(&format!(
        "MEDIA_APPDETAILS_REMOTE_SEED_OK rel={remote} dest={}",
        dest.display()
    ))?;
    Ok(true)
}

fn has_archives(folder: &Path) -> Result<bool> {
    if !folder.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    for child in fs::read_dir(folder).at("backup.list", folder)? {
        let child = child?;
        let leaf = child.file_name();
        let leaf = leaf.to_string_lossy();
        if (leaf.contains(".tar") || leaf.contains(".zst")) && child.file_type()?.is_file() {
            return Ok(true);
        }
    }
    Ok(false)
}
fn start_accounting(j: &Session) -> Result {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    transfer::reset_upload(j.tmp)?;
    for name in [".backup_run.events", ".backup_run.plan"] {
        let f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(j.tmp.join(name))?;
        let meta = f.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(invalid());
        }
        f.set_len(0)?;
    }
    unlink(&j.tmp.join(".backup_payload_smb_post_size_map.tsv"))
}
#[path = "backup_display.rs"]
pub(super) mod display;
fn media_only(j: &mut Session, args: &[String]) -> Result {
    use crate::native_ui::env;
    let [scope, parent, entry, stream, manager, keep] = args else {
        return Err(invalid());
    };
    if scope != "only" || !Path::new(parent).is_absolute() {
        return Err(invalid());
    }
    let paths = descriptor_lines(SessionInput::Selection)?;
    admission::battery()?;
    let dest = transfer::Destination::standalone(j, parent, entry, stream == "1", keep)?;
    let root = &dest.root;
    let args = [scope.clone(), root.clone(), stream.clone(), manager.clone()];
    start_accounting(j)?;
    runtime::config(j, None, &paths)?;
    ui("0", "需要中止時，請在工作畫面點選「停止工作」")?;
    let streaming = stream == "1" && !j.protocol.is_empty();
    let mut failed = false;
    if let Err(e) = media(j, &args, &paths, dest.usb) {
        log(&format!("BACKUP_MEDIA_FAILED error={e}"))?;
        failed = true;
    }
    let per_app = env("remote_upload_per_app");
    let mut fatal = streaming && j.failed_transfer()?;
    if let Err(e) = finish_remote(
        j,
        Path::new(root),
        None,
        streaming,
        &per_app,
        false,
        &dest.before,
    ) {
        log(&format!("REMOTE_CLEANUP_FAILED error={e}"))?;
        failed = true;
    }
    transfer::finish_watch(j)?;
    fatal |= streaming && j.failed_transfer()?;
    if fatal {
        log("REMOTE_STREAM_FATAL_MEDIA_ONLY_EXIT rc=126")?;
    }
    guard::backup_warning(j)?;
    failed |= payload_report::Estimate::default().finish(j).is_err();
    if failed || fatal {
        ui("0", "自定義備份部分完成或失敗，請查看本輪失敗／未完成項目")?;
    }
    conclude(exit_status(if fatal { 126 } else { 0 }, failed))
}

fn details_missing(path: &Path) -> bool {
    !fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
}

fn repair_empty_details(path: &Path, body: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // Never truncate or replace a raced file. Serialize cooperating writers
    // on the opened inode and recheck its length under the lock.
    let mut file = fs::OpenOptions::new()
        .append(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    file.lock()?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(invalid());
    }
    if meta.len() == 0 {
        file.write_all(body)?;
        file.sync_all()?;
    }
    Ok(())
}

fn init_details(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.len() == 0) {
        return repair_empty_details(path, b"{\n}\n");
    }
    let parent = path.parent().ok_or_else(invalid)?;
    let stage = Scope::child(parent, "initial-details").at("backup.details.stage", path)?;
    let draft = stage.0.join("app_details.json");
    let mut f = fs::File::create_new(&draft).at("backup.details.create", path)?;
    f.write_all(b"{\n}\n").at("backup.details.write", path)?;
    f.sync_all().at("backup.details.sync", path)?;
    drop(f);
    publish_initial_details(path, crate::speedscan::renameat2_noreplace(&draft, path))
        .at("backup.details.publish", path)?;
    let dir = fs::File::open(parent).at("backup.details.open_parent", path)?;
    match dir.sync_all() {
        Err(e) if matches!(e.raw_os_error(), Some(22 | 95)) => Ok(()),
        result => result.at("backup.details.sync_parent", path),
    }
}

fn publish_initial_details(path: &Path, result: io::Result<()>) -> io::Result<()> {
    match result {
        // sdcardfs rejects RENAME_NOREPLACE and hard links. Only the initial
        // empty object can be created directly. Never truncate a racing file.
        Err(e) if matches!(e.raw_os_error(), Some(22 | 38 | 95)) => {
            let mut file = fs::File::create_new(path)?;
            file.write_all(
                b"{
}
",
            )?;
            file.sync_all()
        }
        other => other,
    }
}

#[test]
fn details_sdcardfs_fallback_never_clobbers() {
    let base = std::env::temp_dir().join(format!("sb-details-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let path = base.join("app_details.json");
    let publish = |errno| publish_initial_details(&path, Err(io::Error::from_raw_os_error(errno)));
    assert!(publish(13).is_err() && !path.exists());
    publish(22).unwrap();
    assert_eq!(
        fs::read(&path).unwrap(),
        b"{
}
"
    );
    fs::write(&path, b"").unwrap();
    assert!(details_missing(&path));
    init_details(&path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"{\n}\n");
    assert!(!details_missing(&path));
    fs::write(&path, b"other").unwrap();
    repair_empty_details(&path, b"{}").unwrap();
    assert_eq!(
        publish(95).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), b"other");
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink("other", &path).unwrap();
    assert!(publish(38).is_err() && !base.join("other").exists());
    fs::remove_dir_all(base).unwrap();
}

fn media(j: &Session, args: &[String], raw: &str, usb: bool) -> Result {
    let [scope, backup, stream, manager] = args else {
        return Err(invalid());
    };
    let standalone = scope == "only";
    let remote = !j.protocol.is_empty();
    let streaming = stream == "1" && remote;
    let root = Path::new(backup);
    if backup.is_empty() {
        return Err(invalid());
    }
    let paths = media_paths(raw.lines().map(str::to_owned).collect());
    if paths.is_empty() {
        ui("0", "自定義路徑為空 無法備份")?;
        if standalone {
            return Err(invalid());
        }
        return Ok(());
    }
    let mut archive_names = std::collections::BTreeSet::new();
    for path in &paths {
        let leaf = path.rsplit('/').next().ok_or_else(invalid)?;
        if !archive_names.insert(leaf.to_lowercase()) {
            ui("0", "自定義目錄名稱重複，已停止以免覆蓋備份")?;
            return Err(invalid());
        }
    }
    let total = paths.len();
    let count = total.to_string();
    let (folder, list) = if streaming {
        let stage = j.tmp.join(".stream_stage");
        real_dir(&stage)?;
        (stage.join("Media"), stage.join("mediaList.txt"))
    } else {
        let list = j.tmp.join(".local_backup_mediaList.txt");
        unlink(&list)?;
        for name in ["mediaList.json", "mediaList.txt"] {
            let current = root.join(name);
            if current.is_file() {
                let contents = crate::speedscan::applist_web::backup_media_lines(&current)?;
                list_session::commit(&list, None, &contents)?;
                break;
            }
        }
        (root.join("Media"), list)
    };
    let details = folder.join("app_details.json");
    let _screen = standalone.then(|| {
        runtime::Screen::start(
            j.tmp,
            crate::native_ui::env("setDisplayPowerMode") == "true",
            false,
        )
    });
    let mut previous = 0;
    if !standalone {
        ui("1", "開始備份自定義目錄")?;
    }
    crate::native_ui::session_notify(
        if standalone { "info" } else { "progress" },
        &count,
        "0",
        &tr("Media備份開始"),
    );
    let mut created = false;
    let mut failed = false;
    for (i, path) in paths.iter().enumerate() {
        if streaming
            && stopped(
                j,
                if standalone {
                    "media_only_loop_top"
                } else {
                    "media_loop_top"
                },
                " Media ",
            )?
        {
            failed = true;
            break;
        }
        let name = path.rsplit('/').next().ok_or_else(invalid)?;
        if matches!(name, "" | "." | "..") || name.contains(['\t', '\\']) {
            failed = true;
            continue;
        }
        let msg = format!("備份第{}/{total}個資料夾 剩下{}個", i + 1, total - i - 1);
        ui("3", &msg)?;
        display::overlay("media", i + 1, total, "-", name);
        if !standalone {
            crate::native_ui::session_notify("progress", &count, &i.to_string(), &tr(&msg));
        }
        let item_start = Instant::now();
        if name == "adb" && manager != "magisk" {
            ui("0", "目前管理器不支援備份 adb（只允許已確認的 Magisk）")?;
        } else {
            if name == "adb" {
                ui("", "Magisk adb")?;
            }
            if !created {
                real_dir(&folder)?;
                if details_missing(&details) && !(streaming && seed_media(j, &details)?) {
                    init_details(&details)?;
                }
                if !list.is_file() {
                    fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&list)
                        .at("backup.list.open", &list)?
                        .write_all(
                            "#不需要恢復的資料夾請在開頭使用#注釋 比如：#Download\n".as_bytes(),
                        )?;
                }
                if standalone {
                    previous = display::before(&folder);
                }
                created = true;
            }
            let env = crate::native_ui::env;
            failed |= !entry(j, "", "Media", name, stream == "1", |journal| {
                data(
                    j,
                    journal,
                    &[
                        name.into(),
                        path.to_string(),
                        String::new(),
                        String::new(),
                        text(&folder)?.into(),
                        env("path"),
                        env("path2"),
                        env("path3"),
                        stream.clone(),
                        String::new(),
                        String::new(),
                    ],
                    None,
                    &mut QuietScope::default(),
                )
            })?;
        }
        display::item_end(
            i + 1,
            total,
            name,
            item_start,
            true,
            !standalone,
            root,
            streaming,
            usb,
        )?;
    }
    let has_list = list.is_file()
        && read(&list)?
            .lines()
            .any(|v| !v.trim().is_empty() && !v.starts_with('#'));
    if streaming {
        if failed || j.failed_transfer()? {
            ui("0", "Media 遠端串流已中斷，跳過 mediaList/app_details 上傳")?;
            clear_stage(j.tmp, "Media")?;
            unlink(&list)?;
            failed = true;
        } else if !created {
            clear_stage(j.tmp, "Media")?;
            if !has_list {
                unlink(&list)?;
            }
        } else {
            connection::update(|link| link.media_ready = true)?;
            if present(&details)
                && !crate::speedscan::profile::media_keys(&read(&details)?)
                    .map_err(io::Error::other)?
                    .is_empty()
            {
                if transfer::staged(
                    j,
                    &backup_directory()?,
                    "Media/app_details.json",
                    Path::new(&details),
                )? {
                    ui(
                        "1",
                        "Media metadata 已上傳遠端，mediaList.json 保留本地重建",
                    )?;
                } else {
                    failed = true;
                    ui("0", "Media metadata 上傳失敗，本輪備份未完整完成")?;
                }
            } else {
                ui("2", "Media 本輪全部資料夾無變化，跳過 JSON 上傳")?;
            }
        }
    } else {
        if folder.is_dir()
            && !match has_archives(&folder) {
                Ok(found) => found,
                Err(e) => {
                    ui("0", "Media 掃描失敗，保留現有目錄與清單")?;
                    return Err(e);
                }
            }
        {
            if let Err(e) = fs::remove_dir(&folder) {
                if !matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                ) {
                    let _: io::Result<()> = Err(e).at("backup.media.rmdir", &folder);
                }
            }
            ui("0", "Media 無實際備份內容，僅移除真正空目錄；其他檔案保留")?;
        } else {
            if has_list {
                list_session::sync_list(root, &list, "media")?;
            }
            if standalone {
                display::size(&folder, previous)?;
            }
            if remote {
                connection::update(|link| link.media_ready = true)?;
            }
        }
        unlink(&list)?;
    }
    display::finished("自定義備份", total, standalone);
    if failed {
        return Err(error("media incomplete"));
    }
    Ok(())
}

#[derive(PartialEq, Debug)]
enum Freeze {
    Skip,
    Normal,
    Ordinary,
}
fn freeze(policy: &str, special: bool, full: bool) -> Freeze {
    match policy {
        "all" | "full" | "on" | "enable" | "enabled" | "1" | "true" | "TRUE" => Freeze::Normal,
        "none" | "off" | "disable" | "disabled" | "0" | "false" | "FALSE" => Freeze::Skip,
        _ if special => Freeze::Normal,
        _ if full => Freeze::Ordinary,
        _ => Freeze::Skip,
    }
}
fn net(policy: &str, high_risk: bool) -> bool {
    match policy {
        "all" | "full" | "on" | "enable" | "enabled" => true,
        "none" | "off" | "disable" | "disabled" => false,
        _ => high_risk,
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Volume(u64, u64);
impl Volume {
    fn identity(path: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = path.symlink_metadata()?;
        if !m.is_dir() {
            return Err(invalid());
        }
        Ok(Self(m.dev(), m.ino()))
    }
    fn encode(self) -> String {
        format!("{}:{}", self.0, self.1)
    }
    fn worker(raw: &str) -> Result<Option<Self>> {
        if raw.is_empty() {
            return Ok(None);
        }
        let (dev, ino) = raw.split_once(':').ok_or_else(invalid)?;
        Ok(Some(Self(
            dev.parse().map_err(io::Error::other)?,
            ino.parse().map_err(io::Error::other)?,
        )))
    }
    fn verify(self, path: &Path) -> Result {
        if Self::identity(path).is_ok_and(|actual| actual == self) {
            return Ok(());
        }
        fail("隨身碟意外斷開 請檢查穩定性")
    }
}
#[test]
fn volume_is_bound_to_original_directory() -> Result {
    let root = Scope::child(&std::env::temp_dir(), "test-volume")?;
    let path = root.0.join("backup");
    fs::create_dir(&path)?;
    let expected = Volume::identity(&path)?;
    assert_eq!(Volume::worker(&expected.encode())?, Some(expected));
    assert!(Volume::worker("1:").is_err());
    fs::rename(&path, root.0.join("old"))?;
    fs::create_dir(&path)?;
    assert_ne!(Volume::identity(&path)?, expected);
    Ok(())
}
struct Run<'a> {
    volume: Option<Volume>,
    total: usize,
    usb: bool,
    protect_active: bool,
    audio: guard::audio_playback::Playback,
    tmp: &'a Path,
    backup: &'a Path,
    remote: bool,
    stream: bool,
    full: bool,
    exclude: bool,
    resume: &'a str,
    receipts: resume::Receipts,
    per_app: bool,
    freezer: &'a str,
    network: &'a str,
    blacklist: std::collections::HashMap<String, usize>,
}
use crate::speedscan::profile::BackupMetadata;
fn bundle(j: &Session, name: &str) -> PathBuf {
    j.work
        .join(".stream_appdetails_bundle")
        .join(name)
        .join("app_details.json")
}
fn metadata(j: &Session, name: &str) -> Option<BackupMetadata> {
    if !metadata_index::leaf(name) {
        return None;
    }
    BackupMetadata::from_text(&read(&bundle(j, name)).ok()?, true)
}
fn media_metadata(j: &Session, stream: bool) -> Result<Option<BackupMetadata>> {
    let rel = "Media/app_details.json";
    let inventory = j.tmp.join(".remote_files");
    if inventory.is_file()
        && ((stream && j.tmp.join(".remote_filelist_ok").is_file())
            || (j.protocol == "webdav" && j.tmp.join(".remote_webdav_last_list_ok").is_file()))
        && !exactly(&inventory, rel)?
    {
        return Ok(None);
    }
    let file = j.root.join("comparison.json");
    let remote = format!("{}/{rel}", backup_directory()?);
    for attempt in 0..2 {
        unlink(&file)?;
        if transfer::single(j, &remote, &file).is_ok() {
            return Ok(BackupMetadata::from_text(&read(&file)?, false));
        }
        if attempt == 0 {
            std::thread::sleep(std::time::Duration::from_secs(1))
        }
    }
    Ok(None)
}
#[test]
fn timeline_scope_is_maps_only() {
    assert!(!payloads("com.example.test").contains(&"timeline"));
    assert!(payloads("com.google.android.apps.maps").contains(&"timeline"));
}
fn payloads(pkg: &str) -> Vec<&'static str> {
    if pkg == "bin.mt.plus" {
        return Vec::new();
    }
    let mut v = vec!["data", "obb", "media", "user", "user_de"];
    if pkg == "com.google.android.apps.maps" {
        v.push("timeline");
    }
    match pkg {
        "github.tornaco.android.thanos" => v.push("thanox"),
        "org.frknkrc44.hma_oss" => v.push("hma"),
        _ => {}
    }
    v
}
use super::super::super::backup_pool::FingerprintStats;
// One serial dispatcher per thread. Pool workers return their counters in
// backup-counts, so no per-entry logging, locks or extra files are required.
thread_local! {
    static FP_STATS:std::cell::Cell<Option<FingerprintStats>>=const { std::cell::Cell::new(None) };
    static FP_MISSING:std::cell::Cell<usize>=const {std::cell::Cell::new(0)};
}
fn update_fp(update: impl FnOnce(&mut FingerprintStats)) {
    if let Some(mut s) = FP_STATS.get() {
        update(&mut s);
        FP_STATS.set(Some(s));
    }
}
pub(super) fn frozen_entry() {
    update_fp(|s| s.frozen += 1);
}
fn fp_summary(s: FingerprintStats, missing: usize) -> String {
    let ms = |ns: u64| ns as f64 / 1_000_000.0;
    format!("BACKUP_DIR_FINGERPRINT_SUMMARY checked={} skippedFrozen={} changed={} failed={} retries={} beforeScans={} afterScans={} beforeMs={:.3} afterMs={:.3} totalMs={:.3} missingWorkers={missing}",
        s.checked,s.frozen,s.changed,s.failed,s.retries,s.before,s.after,ms(s.before_ns),ms(s.after_ns),ms(s.before_ns.saturating_add(s.after_ns)))
}
// One warning budget per app, not per archive or retry.
#[derive(Clone, Copy)]
pub(super) struct Fingerprint<'a> {
    path: &'a Path,
    warned: &'a std::cell::Cell<bool>,
}
impl<'a> Fingerprint<'a> {
    fn for_app(
        path: &'a Path,
        standard: bool,
        frozen: bool,
        warned: &'a std::cell::Cell<bool>,
    ) -> Option<Self> {
        (standard && !frozen).then_some(Self { path, warned })
    }

    pub(super) fn timed_snapshot(
        &self,
        key: &str,
        after: bool,
        round: usize,
    ) -> io::Result<speedbackup_native_rs::dir_fingerprint::DirFingerprint> {
        let Some(mut s) = FP_STATS.get() else {
            return self.snapshot(key);
        };
        let start = Instant::now();
        let result = self.snapshot(key);
        let ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        if after {
            s.after += 1;
            s.after_ns = s.after_ns.saturating_add(ns);
            if result.is_ok() {
                s.checked += 1;
            }
        } else {
            s.before += 1;
            s.before_ns = s.before_ns.saturating_add(ns);
            s.retries += u64::from(round > 0);
        }
        FP_STATS.set(Some(s));
        result
    }
    pub(super) fn snapshot(
        &self,
        key: &str,
    ) -> io::Result<speedbackup_native_rs::dir_fingerprint::DirFingerprint> {
        let physical;
        let path = if let Some(parent) = self
            .path
            .parent()
            .filter(|p| *p == Path::new("/data/user/0") && key == "user")
        {
            physical = transfer::pack::archive_root(key, parent)
                .join(self.path.file_name().ok_or_else(invalid)?);
            &physical
        } else {
            self.path
        };
        let omit = transfer::pack::excluded_children(key);
        let private = matches!(key, "user" | "user_de");
        speedbackup_native_rs::dir_fingerprint::snapshot_filtered(path, |direct, name| {
            name != b"speedbackup-power"
                && (private || !name.starts_with(b"Backup_"))
                && !(direct && omit.iter().any(|s| s.as_bytes() == name))
        })
    }

    pub(super) fn compare(
        &self,
        before: io::Result<speedbackup_native_rs::dir_fingerprint::DirFingerprint>,
        pkg: &str,
        key: &str,
        round: usize,
    ) -> bool {
        use speedbackup_native_rs::dir_fingerprint::changed_during_scan;
        let (phase, error) = match before {
            Ok(first) => match self.timed_snapshot(key, true, round) {
                Ok(last) if first == last => return false,
                Ok(_) => ("compare", None),
                Err(e) => ("after", Some(e)),
            },
            Err(e) => ("before", Some(e)),
        };
        // Do not confuse a permissions/IO failure with evidence of a writer.
        let changed = error.as_ref().is_none_or(|e| {
            changed_during_scan(e)
                || (phase == "after"
                    && matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ))
        });
        update_fp(|s| {
            if changed {
                s.changed += 1
            } else {
                s.failed += 1
            }
        });
        let event = if changed {
            "BACKUP_DIR_FINGERPRINT_CHANGED"
        } else {
            "BACKUP_DIR_FINGERPRINT_UNAVAILABLE"
        };
        let detail = error.map_or_else(String::new, |e| format!(" error={e}"));
        let _ = log(&format!(
            "{event} package={pkg} scope={key} attempt={} phase={phase}{detail}",
            round + 1
        ));
        changed
    }

    pub(super) fn warn_once(self, emit: impl FnOnce(&str, &str) -> Result) {
        if !self.warned.replace(true) {
            let _ = emit(
                "warning",
                "偵測到備份期間應用資料有變動（未凍結模式），建議關閉該應用後重新備份",
            );
        }
    }
}

#[test]
fn unfrozen_snapshots_retry_and_warning_budget() -> Result {
    let root = Scope::child(&std::env::temp_dir(), "dir-fingerprint-budget")?;
    let warned = std::cell::Cell::new(false);
    assert!(Fingerprint::for_app(&root.0, true, true, &warned).is_none());
    assert!(Fingerprint::for_app(&root.0, false, false, &warned).is_none());
    let probe = Fingerprint::for_app(&root.0, true, false, &warned).ok_or_else(invalid)?;
    fs::create_dir(root.0.join("cache"))?;
    let stable = probe.snapshot("user")?;
    fs::write(root.0.join("cache/transient"), b"ignored")?;
    assert_eq!(stable, probe.snapshot("user")?);
    FP_STATS.set(Some(FingerprintStats::default()));
    frozen_entry();
    let before = probe.timed_snapshot("user", false, 0);
    fs::write(root.0.join("file"), b"abc")?;
    assert!(probe.compare(before, "org.test", "user", 0));
    assert!(!probe.compare(
        probe.timed_snapshot("user", false, 1),
        "org.test",
        "user",
        1
    ));
    assert!(!probe.compare(
        Err(io::ErrorKind::PermissionDenied.into()),
        "org.test",
        "data",
        0
    ));
    let stats = FP_STATS.take().ok_or_else(invalid)?;
    assert_eq!(
        (
            stats.before,
            stats.after,
            stats.checked,
            stats.changed,
            stats.failed,
            stats.retries,
            stats.frozen
        ),
        (2, 2, 2, 1, 1, 1, 1)
    );
    let mut combined = FingerprintStats {
        before_ns: 1_234_000,
        after_ns: 2_000_000,
        ..Default::default()
    };
    combined.merge(combined);
    assert!(fp_summary(combined, 2)
        .ends_with("beforeMs=2.468 afterMs=4.000 totalMs=6.468 missingWorkers=2"));
    assert!(!warned.get());
    let mut calls = 0;
    for _ in 0..2 {
        probe.warn_once(|level, msg| {
            assert_eq!(level, "warning");
            assert!(msg.contains("未凍結模式"));
            assert!(crate::native_ui::rgb(msg, level, "", ["1", "2", "3"]).contains("[38;5;220m"));
            calls += 1;
            Ok(())
        });
    }
    assert_eq!(calls, 1);
    Ok(())
}

// The cache is scoped to a single entries() call. A new app, a release
// receipt or an unsuccessful admission always requires a fresh check.
#[derive(Default)]
struct QuietScope<'a> {
    warned: std::cell::Cell<bool>,
    since: Option<Instant>,
    owner: Option<&'a guard::BackupGuard<'a>>,
}
impl QuietScope<'_> {
    fn fresh(&self, ttl: u64, marker: &Path) -> bool {
        self.since
            .is_some_and(|start| start.elapsed().as_millis() <= u128::from(ttl))
            && matches!(marker.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound)
    }
    fn prepare(&mut self, j: &Session, pkg: &str, entry: &str) -> Result {
        let env = crate::native_ui::env;
        let enabled = !matches!(
            env("SPEEDBACKUP_APP_QUIESCE_SCOPE_CACHE").as_str(),
            "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
        );
        let ttl = env("SPEEDBACKUP_APP_QUIESCE_SCOPE_CACHE_TTL_MS")
            .parse::<u64>()
            .unwrap_or(900000);
        let safe = pkg.replace(|c: char| !c.is_ascii_alphanumeric(), "_");
        let marker = j.tmp.join(format!(".app_local_read_released_{safe}"));
        if enabled && self.fresh(ttl, &marker) {
            return log(&format!("APP_SCOPE_QUIESCE_CACHE_HIT pkg={pkg} entry={entry} ttlMs={ttl} action=skip-kill-app"));
        }
        self.since = None;
        if self.owner.ok_or_else(invalid)?.stop_app()? {
            self.since = Some(Instant::now());
        } else {
            let debug = PathBuf::from(env("SPEED_DEBUG_RUN_DIR"));
            if debug.is_absolute() && debug.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                use std::os::unix::fs::OpenOptionsExt;
                if let Ok(mut f) = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(debug.join("freezer-restart-target.txt"))
                {
                    let _ = writeln!(f, "{pkg}");
                }
            }
            log(&format!(
                "BACKUP_QUIESCE_UNCONFIRMED pkg={pkg} entry={entry}"
            ))?;
        }
        Ok(())
    }
}
#[test]
fn quiet_cache_expires_on_release_or_new_task() -> Result {
    let root = Scope::child(&std::env::temp_dir(), "test-quiet")?;
    let marker = root.0.join("released");
    assert!(!QuietScope::default().fresh(60000, &marker));
    let recent = QuietScope {
        since: Some(Instant::now()),
        owner: None,
        warned: Default::default(),
    };
    assert!(recent.fresh(60000, &marker));
    let old = QuietScope {
        since: Instant::now().checked_sub(std::time::Duration::from_secs(1)),
        owner: None,
        warned: Default::default(),
    };
    assert!(!old.fresh(100, &marker));
    fs::write(&marker, b"released")?;
    assert!(!recent.fresh(60000, &marker));
    Ok(())
}
impl Run<'_> {
    fn guard(&self, j: &Session, pkg: &str, quiet: &mut QuietScope<'_>) -> Result {
        ui("3", "正在啟動備份守護...")?;
        let owner = quiet.owner.ok_or_else(invalid)?;
        let policy = owner.policy(self.freezer, self.network)?;
        let flag = |key| policy.split_ascii_whitespace().any(|name| name == key);
        let special =
            (flag("hard") || flag("fast")) && (!flag("never") || flag("home") || flag("ime"));
        let action = freeze(self.freezer, special, self.full);
        if (flag("global") || flag("scope")) && !matches!(action, Freeze::Skip) {
            if let Err(e) = owner.freeze(matches!(action, Freeze::Ordinary), flag("fast")) {
                log(&format!(
                    "BACKUP_FREEZER_UNAVAILABLE pkg={pkg} kind={:?}",
                    e.kind()
                ))?;
            }
        }
        if !owner.frozen() {
            quiet.prepare(j, pkg, "app")?;
        }
        if let Err(e) = owner.watch(net(self.network, flag("risk")) && flag("net")) {
            log(&format!(
                "BACKUP_WATCH_UNAVAILABLE pkg={pkg} kind={:?}",
                e.kind()
            ))?;
        }
        Ok(())
    }
    fn entries(
        &self,
        j: &Session,
        pkg: &str,
        folder: &Path,
        excluded: bool,
        no_data: bool,
        paths: Vec<String>,
        owner: &guard::BackupGuard,
    ) -> Result<bool> {
        let mut quiet = QuietScope {
            warned: Default::default(),
            since: None,
            owner: Some(owner),
        };
        let mut complete = !excluded;
        if !excluded {
            if !no_data && pkg != "bin.mt.plus" {
                self.guard(j, pkg, &mut quiet)?;
            }
            let label = folder
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or_else(invalid)?;
            let stream = u8::from(self.stream).to_string();
            let (version, _) = backup_metadata::snapshot(&folder.join("app_details.json"))?
                .map(|doc| doc.header())
                .unwrap_or_default();
            let success = entry(j, pkg, label, "apk", self.stream, |journal| {
                let title = if paths.len() == 1 {
                    "非Split Apk"
                } else {
                    "Split Apk支持備份"
                };
                apk(
                    j,
                    journal,
                    &[
                        label.into(),
                        pkg.into(),
                        text(folder)?.into(),
                        text(&folder.join("app_details.json"))?.into(),
                        version.into(),
                        stream.clone(),
                        title.into(),
                        text(self.backup)?.into(),
                    ],
                    paths,
                )
            })?;
            complete = success && backup_metadata::state(j, folder, label, pkg)?;
            if !no_data && complete {
                if self.full {
                    if pkg == "bin.mt.plus" {
                        ui("0", "此應用無法備份")?;
                    }
                    let prior = if self.remote {
                        metadata(j, label)
                    } else {
                        None
                    };
                    for key in payloads(pkg) {
                        if self.stream && !stream_running() {
                            j.stop_transfer(key, 130, "stream_interrupted")?;
                            complete = false;
                            break;
                        }
                        if self.stream && j.failed_transfer()? {
                            complete = false;
                            ui_raw(
                                "0",
                                &format!(
                                    "{} {label} {}",
                                    tr("遠端串流已中斷，停止"),
                                    tr("後續 payload 備份")
                                ),
                            )?;
                            log(&format!("REMOTE_STREAM_FATAL_ABORT_APP_PAYLOADS app={label} package={pkg} where=before_{key}"))?;
                            break;
                        } else {
                            if key == "timeline" {
                                if !entry(j, pkg, label, key, self.stream, |journal| {
                                    timeline_session::app(
                                        j,
                                        label,
                                        folder,
                                        Some(journal),
                                        self.stream,
                                    )
                                })? {
                                    complete = false;
                                    operation_problem("timeline_backup_failed")?;
                                }
                            } else {
                                complete &= entry(j, pkg, label, key, self.stream, |journal| {
                                    let paths = j.data_roots();
                                    let roots = [
                                        paths.external.clone(),
                                        paths.ce.clone(),
                                        paths.de.clone(),
                                    ];
                                    if !roots.iter().all(|s| Path::new(s).is_absolute()) {
                                        return Err(invalid());
                                    }
                                    let [android, user, de] = roots;
                                    data(
                                        j,
                                        journal,
                                        &[
                                            key.into(),
                                            String::new(),
                                            label.into(),
                                            pkg.into(),
                                            text(folder)?.into(),
                                            android,
                                            user,
                                            de,
                                            stream.clone(),
                                            String::new(),
                                            String::new(),
                                        ],
                                        prior.as_ref(),
                                        &mut quiet,
                                    )
                                })?;
                            }
                        }
                    }
                }
            }
            let legacy = folder.join(format!("{pkg}.sh"));
            if !pkg.contains('/') && legacy.symlink_metadata().is_ok_and(|m| m.is_file()) {
                unlink(&legacy)?;
            }
            if self.stream {
                real_dir(folder)?;
            }
        }
        let name = folder
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?;
        metadata_index::attach_icon(j, &folder.join("app_details.json"), name, pkg, self.stream)?;
        if !self.stream {
            backup_metadata::normalize(&folder.join("app_details.json"))?;
        }
        Ok(complete)
    }
    fn one(&mut self, j: &Session, label: &str, pkg: &str, index: usize) -> Result {
        let started = Instant::now();
        if label.is_empty()
            || pkg.is_empty()
            || pkg.contains(['/', '\\', '\t'])
            || matches!(pkg, "." | "..")
        {
            return fail("警告! 應用清單（appList.json）包名獲取失敗，可能修改有問題");
        }
        if let Some(volume) = self.volume {
            volume.verify(self.backup)?;
        }
        let stripped = label.replace(['!', '！'], "");
        let base = safe_name(&stripped, pkg);
        log(&format!(
            "BACKUP_APP_START index={index} pkg={pkg} label={label}"
        ))?;
        if !self.resume.is_empty()
            && self.receipts.apply(
                j,
                self.resume,
                self.backup,
                pkg,
                &base,
                self.stream,
                self.per_app,
            )?
        {
            return Ok(());
        }
        if self.audio.blocks(pkg)? {
            guard::skip_playing(j, pkg, label, "backup")?;
            let app = safe_name(label, pkg);
            if self.stream && present(&bundle(j, &base)) {
                metadata_index::stage_one(j, &base, pkg, &bundle(j, &base))?;
            }
            let plan = fs::read_to_string(j.tmp.join(".backup_run.plan"))
                .optional_at("backup.plan.read", &j.tmp.join(".backup_run.plan"))
                .unwrap_or_default();
            let mut matched = false;
            for line in plan.lines() {
                if let ["DIR" | "APK", label, id, kind, ..] =
                    line.split('\t').collect::<Vec<_>>().as_slice()
                {
                    if *label == app && *id == pkg && !kind.is_empty() {
                        Journal::new(j, &app, pkg, kind, "", String::new(), self.stream)?
                            .skipped("audio_playing")?;
                        matched = true;
                    }
                }
            }
            if !matched {
                Journal::new(j, &app, pkg, "app", "", String::new(), self.stream)?
                    .skipped("audio_playing")?;
            }
            return Ok(());
        }
        let paths =
            crate::speedscan::restore_package_maps::inventory::lookup_value(j.tmp, "paths", pkg)
                .and_then(|p| apk_inputs(&p.replace('\n', "\x1e")));
        let Some(paths) = paths.ok().filter(|paths| {
            paths
                .first()
                .and_then(|p| Path::new(p).parent())
                .is_some_and(Path::is_dir)
        }) else {
            ui_raw(
                "0",
                &format!(
                    "{label}[{pkg}{text0}",
                    text0 = tr("] 不在安裝列表，備份個寂寞？")
                ),
            )?;
            resume::account(j, label, "blocked", "1", "apk_path_unavailable")?;
            return Ok(());
        };
        display::item_begin(index, self.total, pkg, label)?;
        let active = appstate_run::protect_active(j, pkg, self.protect_active)?;
        if active {
            ui_raw(
                "0",
                &format!(
                    "{label}{text0}",
                    text0 = tr(" 依前台／後台保護設定略過備份")
                ),
            )?;
        }
        let flagged = self.full && label.starts_with(['!', '！']);
        let black = self.full && self.blacklist.contains_key(pkg);
        let excluded = active || black && self.exclude;
        let no_data = flagged || black;
        if flagged {
            ui("0", "跳過備份所有數據")?;
        }
        if black {
            ui(
                "0",
                if self.exclude {
                    "黑名單應用跳過備份"
                } else {
                    "黑名單應用跳過備份所有數據"
                },
            )?;
        }
        let name = if flagged { base } else { safe_name(label, pkg) };
        let folder = if self.stream {
            self.tmp.join(".stream_stage").join(&name)
        } else {
            self.backup.join(&name)
        };
        let details = folder.join("app_details.json");
        if !self.stream {
            pending_cleanup(&folder)?;
        }
        if self.stream && !excluded {
            let mut expected = fs::OpenOptions::new()
                .append(true)
                .open(self.tmp.join(".appdetails_expected"))?;
            writeln!(expected, "{name}\t{pkg}")?;
        }
        let fast = self.stream
            && !excluded
            && pkg != "com.google.android.apps.maps"
            && Sizes::get(j).fast.contains(&name)
            && present(&bundle(j, &name));
        let tracked = !self.resume.is_empty() && !excluded && !fast;
        let window = resume::Window::begin(j, tracked)?;
        let guard_at = started.elapsed();
        let mut metadata_at = guard_at;
        let owner = guard::BackupGuard::open(j, pkg, &name)?;
        let mut complete = fast;
        if fast {
            let overlay = j.accounting.overlay();
            j.accounting.count("same")?;
            let cache = Sizes::get(j);
            if let Some(keys) = cache.archived.get(&name) {
                for key in keys {
                    if key == "apk" || (self.full && !no_data) {
                        Journal::new(
                            j,
                            &name,
                            pkg,
                            key,
                            cache.hint(pkg, &name, key),
                            overlay.clone(),
                            self.stream,
                        )?
                        .skipped("whole_app_fastskip")?;
                    }
                }
            }
            completed_app(j, &name, pkg)?;
            metadata_index::stage_one(j, &name, pkg, &bundle(j, &name))?;
            ui("2", "整個應用無變化(遠端備份無變化) 快速跳過")?;
        } else {
            if self.stream {
                clear_stage(self.tmp, &name)?;
                real_dir(&folder)?;
                let file = bundle(j, &name);
                if present(&file) {
                    fs::copy(file, &details).at("backup.details.copy", &details)?;
                }
            }
            if details.try_exists()? {
                backup_metadata::update(
                    &details,
                    Edit::Package {
                        label: &name,
                        pkg,
                        seed: self.stream,
                    },
                )?;
            }
            if let Some(doc) = backup_metadata::snapshot(&details)? {
                backup_metadata::last_backup(&doc.header().1)?;
            }
            if let Some(volume) = self.volume {
                volume.verify(self.backup)?;
            }
            if matches!(pkg, "com.tencent.mobileqq" | "com.tencent.mm") {
                ui_raw(
                    "2",
                    &format!(
                        "{name}{text0}",
                        text0 = tr(" 聊天記錄建議另用應用內建的備份功能保存。")
                    ),
                )?;
            }
            complete = self.entries(j, pkg, &folder, excluded, no_data, paths, &owner)?;
            metadata_at = started.elapsed();
        }
        let lost = self.stream && transfer::interrupted(j.tmp, "backup_app_end", &name, true)?;
        let mut indexed = !self.stream || fast;
        if lost
            || (self.stream && !excluded && !complete)
            || exactly(&self.tmp.join(".stream_failed"), &name)?
        {
            indexed = false;
            backup_metadata::normalize(&details)?;
            ui_raw(
                "0",
                &format!(
                    "{name}{text0}",
                    text0 = tr(" 本輪備份或上傳未完成，不更新遠端 json (下次將重新備份此應用)")
                ),
            )?;
        } else if self.stream && !excluded && !fast {
            let finalize = || backup_metadata::finalize(j, &name, pkg, &details);
            indexed = finalize().or_else(|_| finalize()).unwrap_or_else(|e| {
                eprintln!("profile stage {name}: {e}");
                false
            });
            if indexed {
                ui("1", "已將應用資訊加入待上傳的備份索引")?;
            } else {
                ui("0", "無法將應用資訊加入待上傳的備份索引")?;
                j.stop_transfer(
                    &format!("{name}/app_details.json"),
                    1,
                    "appdetails_bundle_stage_failed",
                )?;
            }
        }
        let reason = if excluded {
            "app_policy_excluded"
        } else if no_data {
            "data_policy_excluded"
        } else if !complete {
            "apk_or_metadata_failed"
        } else {
            "entry_not_dispatched"
        };
        let skipped = excluded || no_data;
        resume::account(
            j,
            &name,
            if skipped { "skipped" } else { "blocked" },
            if skipped { "0" } else { "1" },
            reason,
        )?;
        let receipt = if indexed && tracked && complete && j.accounting.valid() {
            window.finish(&name).unwrap_or_else(|e| {
                let _ = log(&format!(
                    "OPERATION_RESUME_LEDGER_INVALID package={pkg} error={e}"
                ));
                None
            })
        } else {
            None
        };
        let per_app = !self.stream && self.remote && self.per_app;
        if per_app && complete {
            if let Some(keys) = &receipt {
                if let Err(err) = resume::save(j, self.resume, pkg, &name, false, &folder, keys) {
                    log(&format!(
                        "OPERATION_RESUME_RECORD_FAILED kind=backup package={pkg} error={err}"
                    ))?;
                }
            }
            if exactly(&self.tmp.join(".changed_apps"), &name)? || metadata(j, &name).is_none() {
                if let Err(e) = transfer::upload_app(
                    j,
                    self.backup,
                    &name,
                    receipt.as_ref().map(|_| (pkg, Path::new(self.resume))),
                ) {
                    fs::write(j.tmp.join(".nonstream_metadata_upload_failed"), "")?;
                    log(&format!("UPLOAD_APP_FAILED package={pkg} error={e}"))?;
                }
            } else {
                ui("2", "無備份變更，跳過上傳")?;
            }
        }
        let release_at = started.elapsed();
        ui_raw(
            "3",
            &format!(
                "{text0}{name}{text1}",
                text0 = tr("正在完成"),
                text1 = tr("備份收尾...")
            ),
        )?;
        owner.finish(false)?;
        log(&format!("BACKUP_GUARD_RELEASED pkg={pkg}"))?;
        if let Some(keys) = receipt.filter(|_| !per_app) {
            if !j.failed_transfer()? && j.accounting.valid() {
                if let Err(err) =
                    resume::save(j, self.resume, pkg, &name, self.stream, &folder, &keys)
                {
                    log(&format!(
                        "OPERATION_RESUME_RECORD_FAILED kind=backup package={pkg} error={err}"
                    ))?;
                }
            }
        }
        let ui_at = started.elapsed();
        display::item_end(
            index,
            self.total,
            &name,
            started,
            false,
            true,
            self.backup,
            self.stream,
            self.usb,
        )?;
        log(&format!("BACKUP_APP_PHASES preflightMs={} entryAndGuardMs={} metadataFinalMs={} guardFinalMs={} uiFinalMs={} totalMs={} clock=monotonic",guard_at.as_millis(),(metadata_at-guard_at).as_millis(),(release_at-metadata_at).as_millis(),(ui_at-release_at).as_millis(),(started.elapsed()-ui_at).as_millis(),started.elapsed().as_millis()))
    }
}
#[derive(Debug, PartialEq)]
struct AppRow<'a> {
    label: &'a str,
    package: &'a str,
}
fn selected_apps(raw: &str, base: usize, start: usize, end: usize) -> Result<Vec<AppRow<'_>>> {
    if base == 0 || start < base {
        return Err(invalid());
    }
    if end < start {
        return Ok(Vec::new());
    }
    let count = end - start + 1;
    let rows = raw
        .split_terminator('\n')
        .skip(start - base)
        .take(count)
        .map(|row| {
            let (label, rest) = row.split_once(' ').ok_or_else(invalid)?;
            let package = rest.split(' ').next().ok_or_else(invalid)?;
            if label.is_empty()
                || !clean(label)
                || package.is_empty()
                || !clean(package)
                || package.contains(['/', '\\', '\t'])
                || matches!(package, "." | "..")
            {
                return Err(invalid());
            }
            Ok(AppRow { label, package })
        })
        .collect::<Result<Vec<_>>>()?;
    if rows.len() != count {
        return Err(invalid());
    }
    Ok(rows)
}

#[test]
fn serial_and_worker_ranges_agree() -> Result {
    let rows = "應用一 com.a\n!App com.b value\n";
    assert_eq!(
        selected_apps(rows, 1, 2, 2)?,
        selected_apps("!App com.b value\n", 2, 2, 2)?
    );
    assert!(selected_apps(rows, 1, 1, 3).is_err());
    assert!(selected_apps(rows, 2, 1, 1).is_err());
    assert!(selected_apps("A com.app\nB ../app\n", 1, 1, 2).is_err());
    assert!(selected_apps("", 1, 1, 0)?.is_empty());
    Ok(())
}

fn apps(j: &Session, args: &[String]) -> Result {
    let [first, last, backup, stream, mode, exclude, resume, per_app, freezer, net, entry, base] =
        args
    else {
        return Err(invalid());
    };
    let env = crate::native_ui::env;
    let native = std::env::var_os("SB_POOL_PARENT").is_some();
    let selection = if native {
        env("SB_WORKER_ROW")
    } else {
        descriptor_lines(SessionInput::Selection)?
    };
    let blacklist = if native {
        let pkg = env("LOCAL_WORKER_PKG");
        if env("SB_WORKER_BLACK") == "1" {
            blacklist_counts(&pkg)
        } else {
            Default::default()
        }
    } else {
        read_blacklist()?
    };
    let volume = Volume::worker(&crate::native_ui::env("SB_WORKER_VOLUME"))?;
    let mut job = Run {
        volume,
        total: selection.lines().count(),
        usb: volume.is_some(),
        protect_active: switch(&crate::native_ui::env("Background_apps_ignore"), false)?,
        receipts: Default::default(),
        audio: Default::default(),
        tmp: j.tmp,
        backup: Path::new(backup),
        remote: !j.protocol.is_empty(),
        stream: stream == "1" && !j.protocol.is_empty(),
        full: mode == "true",
        exclude: exclude == "true",
        resume,
        per_app: per_app == "1",
        freezer,
        network: net,
        blacklist,
    };
    let partial = run_apps(
        j,
        &mut job,
        Path::new(entry),
        &selection,
        base.parse().map_err(io::Error::other)?,
        first.parse().map_err(io::Error::other)?,
        last.parse().map_err(io::Error::other)?,
    )?;
    if !crate::native_ui::env("LOCAL_POOL_JOB_DIR").is_empty() {
        j.accounting.commit_worker(j.tmp)?;
        if partial.is_some() {
            fs::File::create_new(j.tmp.join("backup-partial"))?.sync_all()?;
        }
        return Ok(());
    }
    partial.map_or(Ok(()), Err)
}
fn read_blacklist() -> Result<std::collections::HashMap<String, usize>> {
    Ok(blacklist_counts(&descriptor_lines(SessionInput::Extra)?))
}
#[test]
fn repeated_exclusions_do_not_enable_backup() {
    let blocked = blacklist_counts("org.app\norg.app\n");
    assert!(blocked.contains_key("org.app"));
    assert!(!blocked.contains_key("org.app2"));
}
fn blacklist_counts(rows: &str) -> std::collections::HashMap<String, usize> {
    let mut entries = std::collections::HashMap::new();
    for pkg in rows.lines() {
        *entries.entry(pkg.to_owned()).or_insert(0usize) += 1;
    }
    entries
}
fn run_apps(
    j: &Session,
    job: &mut Run<'_>,
    entry: &Path,
    selection: &str,
    base: usize,
    start: usize,
    end: usize,
) -> Result<Option<io::Error>> {
    if start == 0 || job.backup.as_os_str().is_empty() {
        return Err(invalid());
    }
    let single = entry.join("app_details.json");
    let identity;
    let rows = if end < start {
        Vec::new()
    } else if single.is_file() {
        if end != start {
            return Err(invalid());
        }
        identity = super::super::super::profile::regen_identity(&read(&single)?)
            .map_err(io::Error::other)?;
        vec![AppRow {
            label: &identity.0,
            package: &identity.1,
        }]
    } else {
        selected_apps(selection, base, start, end)?
    };
    let mut first_error = None;
    for (offset, row) in rows.into_iter().enumerate() {
        if job.stream && stopped(j, "app_loop_top", "應用")? {
            break;
        }
        if let Err(e) = job.one(j, row.label, row.package, start + offset) {
            let _ = log(&format!(
                "BACKUP_APP_FAILED package={} error={e}",
                row.package
            ));
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::BrokenPipe | io::ErrorKind::StorageFull
            ) || !j.accounting.valid()
                || (job.stream && j.failed_transfer()?)
            {
                return Err(e);
            }
            if let Some(volume) = job.volume {
                volume.verify(job.backup)?;
            }
            let _ = ui_raw("0", &format!("{} {}", tr("備份失敗"), row.package));
            first_error.get_or_insert(e);
        }
    }
    Ok(first_error)
}
pub(super) fn run(j: &mut Session, args: &[String]) -> Result {
    let enabled = crate::native_ui::env("SPEED_DEBUG_ENABLE") == "1";
    let previous = FP_STATS.replace(enabled.then(FingerprintStats::default));
    let old_missing = FP_MISSING.replace(0);
    let result = dispatch_backup(j, args);
    let stats = FP_STATS.replace(previous);
    let missing = FP_MISSING.replace(old_missing);
    if let Some(stats) = stats {
        let worker = args.first().is_some_and(|s| s == "apps")
            && std::env::var_os("SB_POOL_PARENT").is_some();
        if !worker
            && (stats.before > 0
                || stats.frozen > 0
                || args.first().is_some_and(|s| s == "workflow"))
        {
            let _ = log(&fp_summary(stats, missing));
        }
    }
    result
}
fn dispatch_backup(j: &mut Session, args: &[String]) -> Result {
    match args.split_first() {
        Some((cmd, rest)) => match cmd.as_str() {
            "apps" => apps(j, rest),
            "workflow" => workflow(j, rest),
            "apk" => standalone(j, rest, true),
            "data" => standalone(j, rest, false),
            "media" => media_only(j, rest),
            _ => Err(invalid()),
        },
        None => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard_policy() {
        assert_eq!(freeze("auto", false, true), Freeze::Ordinary);
        assert_eq!(freeze("auto", true, true), Freeze::Normal);
        assert_eq!(freeze("off", true, true), Freeze::Skip);
        assert!(!net("smart", false));
        assert!(net("smart", true));
        assert!(!net("off", true));
    }
    #[test]
    fn order() {
        assert_eq!(payloads("bin.mt.plus"), Vec::<&str>::new());
        assert_eq!(payloads("app"), ["data", "obb", "media", "user", "user_de"]);
        assert_eq!(
            payloads("github.tornaco.android.thanos").last(),
            Some(&"thanox")
        );
        assert_eq!(payloads("org.frknkrc44.hma_oss").last(), Some(&"hma"));
    }
}

fn pending_cleanup(folder: &Path) -> Result {
    if !folder.is_absolute() || folder.parent().is_none() || folder.is_symlink() {
        return Err(invalid());
    }
    if !folder.is_dir() {
        return Ok(());
    }
    for item in fs::read_dir(folder).at("backup.list", folder)? {
        let item = item?;
        let filename = item.file_name();
        let Some(s) = filename.to_str() else { continue };
        if !s.starts_with(".apk_pending_") && !s.starts_with(".data_pending_") {
            continue;
        }
        let ty = item.file_type()?;
        if ty.is_symlink() {
            fs::remove_file(item.path())?;
        } else if ty.is_dir() {
            fs::remove_dir_all(item.path())?;
        }
    }
    Ok(())
}
struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0).optional_at("backup.stage.cleanup", &self.0);
    }
}
impl Stage {
    fn create(dir: &Path, kind: &str) -> Result<Self> {
        let id = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
        let id = id.trim();
        if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(invalid());
        }
        let path = dir.join(format!(".{kind}_pending_{id}"));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
fn apk_error(journal: &Journal<'_>, reason: &str, rc: u8) -> Result {
    session_code(&rc.to_string())?;
    journal.reason(reason);
    Ok(())
}
#[path = "publication.rs"]
mod publication;
pub(super) use publication::tainted;
use publication::Receipt;

fn receipt(metrics: Option<transfer::pack::Metrics>) -> Result<Receipt> {
    let m = metrics.ok_or_else(invalid)?;
    Receipt::new(m.key, m.input, m.stored, m.stream)
}
fn confirm_archive(
    j: &Session,
    journal: &Journal<'_>,
    base: &Path,
    mut receipt: Receipt,
    track_app: bool,
) -> Result {
    use std::os::unix::fs::OpenOptionsExt;
    receipt.publish(
        base,
        &mut |key| {
            let file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(
                    speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
                )
                .open(j.tmp.join(".backup_manifest"))?;
            publication::append(file, key)
        },
        |r| {
            if track_app {
                journal.changed()?;
            } else {
                j.accounting.mark(j.tmp, None)?;
            }
            journal.success(&r.input, &r.stored)
        },
    )
}
fn completed_app(j: &Session, name: &str, pkg: &str) -> Result {
    if name.is_empty() || pkg.is_empty() || !clean(name) || !clean(pkg) {
        return Err(invalid());
    }
    crate::speedscan::backup_helpers::append_done(
        &j.tmp.join(".backup_done"),
        vec![format!("{name} {pkg}")],
    )
}
fn trichrome(root: &Path, folder: &Path) -> Result {
    use crate::speedscan::publish_file;
    use std::os::unix::fs::MetadataExt;
    let mut best = None;
    for top in fs::read_dir(root)?.flatten() {
        if !top.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(children) = fs::read_dir(top.path()) else {
            continue;
        };
        for child in children.flatten() {
            if !child
                .file_name()
                .as_encoded_bytes()
                .starts_with(b"com.google.android.trichromelibrary_")
                || !child.file_type().is_ok_and(|t| t.is_dir())
            {
                continue;
            }
            let apk = child.path().join("base.apk");
            if let Some(meta) = apk.symlink_metadata().ok().filter(|m| m.is_file()) {
                best = best.max(Some((meta.mtime(), apk)));
            }
        }
    }
    if let Some((_, source)) = best {
        let dest = folder.join("nmsl.apk");
        publish_file::publish(
            &source,
            &dest,
            None,
            publish_file::auto_preserve(&dest)?,
            None,
        )?;
    }
    Ok(())
}
fn apk_stage(
    j: &Session,
    journal: &Journal<'_>,
    folder: &Path,
    stream: bool,
    paths: &[String],
    origin: &str,
) -> Result<(u8, Option<transfer::pack::Metrics>)> {
    let base = folder.join("apk");
    let root = paths
        .first()
        .and_then(|s| Path::new(s).parent())
        .ok_or_else(invalid)?;
    if paths.iter().any(|s| Path::new(s).parent() != Some(root)) {
        return Err(invalid());
    }
    let stage = if stream {
        None
    } else {
        if pending_cleanup(folder).is_err() {
            apk_error(journal, "apk_pending_cleanup_failed", 1)?;
            return Ok((1, None));
        }
        match Stage::create(folder, "apk") {
            Ok(dir) => Some(dir),
            Err(_) => {
                apk_error(journal, "apk_pending_create_failed", 1)?;
                return Ok((1, None));
            }
        }
    };
    let out = stage.as_ref().map_or(folder, |s| s.0.as_path()).join("apk");
    transfer::pack::Entry {
        policy: "apk",
        fingerprint: None,
        out: &out,
        base: &base,
        root,
        names: Vec::new(),
        display: "",
        stream,
        source: "",
        origin,
        apk_count: paths.len(),
    }
    .run(j, journal, None)
}
fn apk_member(path: &Path) -> bool {
    path.is_absolute()
        && path.parent().and_then(Path::file_name).is_some()
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && path.extension().is_some_and(|ext| ext == "apk")
}
fn apk_inputs(list: &str) -> Result<Vec<String>> {
    let mut paths = Vec::new();
    for item in list.split('\x1e') {
        if !apk_member(Path::new(item)) || item.contains(['\x1d', '\r', '\n', '\0']) {
            return Err(invalid());
        }
        paths.push(item.into());
    }
    Ok(paths)
}
#[test]
fn apk_split_paths_preserve_spaces() -> Result {
    let files = apk_inputs("/data/A B/base.apk\x1e/data/A B/split.apk")?;
    assert_eq!(files, ["/data/A B/base.apk", "/data/A B/split.apk"]);
    assert!(apk_inputs("").is_err());
    assert!(apk_inputs("relative.apk").is_err());
    assert!(apk_inputs("/base.apk").is_err());
    assert!(apk_inputs("/data/../base.apk").is_err());
    assert!(apk_inputs("/data/not-apk").is_err());
    Ok(())
}
#[path = "ledger.rs"]
pub(super) mod ledger;
pub(super) use ledger::Accounting;
use ledger::Journal;

fn record_failure(pkg: &str, key: &str, reason: &str) -> Result {
    let detail = match reason {
        "freezer_guard_invalid" | "guard_not_quiescent" => {
            Some("無法確認 App 在讀取期間維持凍結，本項未完成。")
        }
        "validation_failed" | "validation_or_record_missing" => Some("封存檔未通過驗證。"),
        "retry_changed_as_read" => Some("讀取時檔案仍在變動，重試後無法完成封存。"),
        "source_lookup_failed" => Some("無法讀取備份來源，請檢查目錄與權限。"),
        "timeline_upload_failed" => Some("時間軸上傳失敗。"),
        _ => None,
    };
    let target = crate::native_ui::env("_UI_FAILURE_FILE");
    if let Some(why) = detail.filter(|_| Path::new(&target).is_absolute()) {
        if let Ok(mut out) = fs::OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .write(true)
            .open(format!("{target}.entry"))
        {
            let mut prefix = String::new();
            if !pkg.is_empty()
                && pkg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
            {
                prefix.push_str(&pkg[..pkg.len().min(192)]);
                prefix.push(' ');
            }
            if matches!(key, "apk" | "data" | "user" | "user_de" | "obb" | "media") {
                prefix.push_str(key);
                prefix.push(' ');
            }
            let _ = writeln!(out, "{prefix}{}", tr(why));
        }
    }
    operation_problem("backup_entry_failed")
}
fn progress_key(job: &str, pkg: &str, key: &str) -> Result<Option<String>> {
    if job.is_empty() {
        return Ok(None);
    }
    let index = Path::new(job)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    let safe = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    };
    if !index.parse::<usize>().is_ok_and(|n| n > 0) || !safe(pkg) || !safe(key) {
        return Err(invalid());
    }
    Ok(Some(format!("backup/{index}/{pkg}/{key}")))
}
pub(super) fn worker_key(pkg: &str, key: &str) -> Result<Option<String>> {
    progress_key(&crate::native_ui::env("LOCAL_POOL_JOB_DIR"), pkg, key)
}
#[test]
fn worker_progress_binding_is_per_archive() -> Result {
    assert_eq!(
        progress_key("/run/local-backup/2", "com.app", "user_de")?.as_deref(),
        Some("backup/2/com.app/user_de")
    );
    assert!(progress_key("", "", "custom")?.is_none());
    assert!(progress_key("/run/2", "com.app", "user/other").is_err());
    assert!(progress_key("/run/0", "com.app", "user").is_err());
    Ok(())
}
pub(super) fn entry(
    j: &Session,
    pkg: &str,
    app: &str,
    key: &str,
    stream: bool,
    run: impl FnOnce(&Journal<'_>) -> Result,
) -> Result<bool> {
    let hint = Sizes::get(j).hint(pkg, app, key);
    if let Some(binding) = worker_key(pkg, key)? {
        let id = binding.split('/').nth(1).ok_or_else(invalid)?;
        let label = app.replace(['\t', '\r', '\n'], " ");
        let user = startup::user()?;
        crate::native_ui::archive_event(&format!("WEBUI_EVENT LOCAL_WORKER\tbackup\t{id}\t{pkg}\t{label}\t{key}\twork\t-\t-\t-\t{user}\n"));
    }
    let overlay = j.accounting.overlay();
    let mut code = 1;
    let mut reason = None;
    let logged = (|| -> Result {
        let journal = Journal::new(j, app, pkg, key, hint, overlay, stream)?;
        journal.consider()?;
        let outcome = run(&journal);
        if let Err(error) = &outcome {
            eprintln!("backup payload {key}: {error}");
        }
        code = take_code(outcome.is_err());
        reason = journal.close(code)?;
        if reason.is_some() && code == 0 {
            code = 1;
        }
        Ok(())
    })();
    if logged.is_err() {
        code = code.max(1);
        reason = Some("ledger_failed".into());
    }
    if let Some(why) = reason {
        record_failure(pkg, key, &why)?;
    }
    logged?;
    Ok(code == 0)
}
fn standalone(j: &Session, args: &[String], is_apk: bool) -> Result {
    let (name, pkg, key, stream) = match (is_apk, args) {
        (true, [name, pkg, _, _, _, stream, ..]) => (name.as_str(), pkg, "apk", stream),
        (false, [key, _, name, pkg, _, _, _, _, stream, ..]) => (
            if pkg.is_empty() {
                "Media"
            } else {
                name.as_str()
            },
            pkg,
            key.as_str(),
            stream,
        ),
        _ => return Err(invalid()),
    };
    if entry(j, pkg, name, key, stream == "1", |journal| {
        if is_apk {
            apk(j, journal, args, session_rows(SessionInput::Selection)?)
        } else {
            data(
                j,
                journal,
                args,
                metadata(j, name).as_ref(),
                &mut QuietScope::default(),
            )
        }
    })? {
        Ok(())
    } else {
        Err(error("archive failed"))
    }
}
fn apk(j: &Session, journal: &Journal<'_>, args: &[String], paths: Vec<String>) -> Result {
    let [name, pkg, target, details, version, stream, title, root] = args else {
        return Err(invalid());
    };
    let folder = Path::new(target);
    let details = Path::new(details);
    if folder.is_symlink() {
        return apk_error(journal, "apk_parent_symlink", 1);
    }
    if real_dir(folder).is_err() {
        return apk_error(journal, "apk_parent_create_failed", 1);
    }
    if details.is_symlink() {
        return apk_error(journal, "app_details_symlink", 1);
    }
    if details_missing(details) {
        if let Err(e) = init_details(details) {
            let cause = match e.raw_os_error() {
                Some(28) => "儲存空間不足",
                Some(30) => "儲存裝置為唯讀",
                Some(1 | 13) => "沒有寫入權限",
                Some(22 | 38 | 95) => "請確認儲存裝置支援所需的檔案操作",
                _ => "請檢查備份目錄和儲存裝置",
            };
            let _ = ui(
                "0",
                &format!("{name} 無法建立備份資訊檔 app_details.json，{cause}"),
            );
            return apk_error(journal, "app_details_create_failed", 1);
        }
    }
    let mut current = Sizes::get(j)
        .versions
        .get(pkg)
        .cloned()
        .or_else(|| {
            crate::speedscan::restore_package_maps::inventory::lookup_value(j.tmp, "version", pkg)
                .ok()
        })
        .unwrap_or_default();
    if current.is_empty() {
        current = if version.is_empty() {
            "unknown".to_owned()
        } else {
            version.clone()
        };
        ui_raw(
            "0",
            &format!(
                "{text0}{current}",
                text0 = tr("當前apk版本號獲取失敗，保留/寫入保底版本:")
            ),
        )?;
    }
    let stream = stream == "1";
    let remote = !j.protocol.is_empty();
    let local = super::super::super::archive_exists_local(target, "", "apk");
    let mut checked = false;
    if remote {
        let file = bundle(j, name);
        let previous = metadata(j, name);
        checked = previous.is_some();
        if let Some(saved) = previous {
            let old = saved.version(name);
            let inventory = j.tmp.join(".remote_files");
            let listed = exactly(&inventory, &format!("{name}/apk.tar.zst"))?
                || exactly(&inventory, &format!("{name}/apk.tar"))?;
            if exactly(&j.tmp.join(".listver_changed"), pkg)? {
                ui("3", "清單偵測到版本已更新, 重新備份apk")?;
            } else if !old.is_empty() && old == current && (stream || local || listed) {
                if listed
                    || !stream
                    || j.live_file(&format!("{}/{name}/apk.tar.zst", backup_directory()?), None)
                        .unwrap_or(false)
                {
                    if !stream && backup_metadata::seed(details, &file).is_err() {
                        return apk_error(journal, "apk_seed_publish_failed", 1);
                    }
                    completed_app(j, name, pkg)?;
                    j.accounting.count("same")?;
                    return ui("2", "Apk版本無更新(遠端備份無變化) 跳過備份");
                }
                ui("0", "版本相符但遠端缺apk檔, 補備份一次")?;
            }
        } else {
            ui("2", "遠端無此備份 將備份一次並上傳")?;
        }
    }
    if !stream && version == &current && local {
        completed_app(j, name, pkg)?;
        j.accounting.count("same")?;
        if remote && !checked {
            journal.changed()?;
            ui("2", "Apk版本無更新 遠端缺檔: 直接上傳本地備份(免重壓)")?;
        } else {
            ui("2", "Apk版本無更新 跳過備份")?;
        }
    } else {
        let (kind, msg) = if version.is_empty() {
            ("add", format!("版本:{current}"))
        } else if version != &current {
            ("update", format!("版本:{version}>{current}"))
        } else {
            (
                "same",
                format!(
                    "版本:{version} ({}，補備份一次)",
                    if remote || stream {
                        "遠端無此版本"
                    } else {
                        "本機無備份檔"
                    }
                ),
            )
        };
        if kind != "same" {
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(j.tmp.join(format!(".{kind}_apks")))?;
            writeln!(f, "{name} \"{pkg}\"")?;
        }
        j.accounting.count(kind)?;
        ui("", &msg)?;
        let parent = paths
            .first()
            .and_then(|p| Path::new(p).parent())
            .ok_or_else(invalid)?;
        if paths.iter().map(Path::new).any(|p| {
            !apk_member(p)
                || p.parent() != Some(parent)
                || !p.symlink_metadata().is_ok_and(|m| m.is_file())
        }) || !parent.symlink_metadata().is_ok_and(|m| m.is_dir())
            || parent.canonicalize()?.parent().is_none()
        {
            return apk_error(journal, "apk_path_invalid", 1);
        }
        let size = match walk_bytes(parent) {
            Ok(n) => n.to_string(),
            Err(_) => return apk_error(journal, "apk_size_failed", 1),
        };
        match payload_report::partition(root, &format!("{name} apk"), &size, journal.hint(), stream)
        {
            Ok(_) => (),
            Err(e) => {
                return apk_error(
                    journal,
                    if e.to_string() == "insufficient_space" {
                        "insufficient_space"
                    } else {
                        "storage_query_failed"
                    },
                    28,
                )
            }
        };
        ui("", title)?;
        for path in &paths {
            let p = Path::new(path);
            let Some(leaf) = p.file_name() else { continue };
            let size = p.symlink_metadata().map(|m| m.len()).unwrap_or_default();
            ui(
                "",
                &format!(
                    "{} {}",
                    leaf.to_string_lossy(),
                    speedbackup_native_rs::display_size::binary(size as f64)
                ),
            )?;
        }
        let (rc, metrics) = apk_stage(j, journal, folder, stream, &paths, &size)?;
        if rc != 0 {
            apk_error(journal, "apk_archive_failed", rc)?;
        } else {
            ui(
                "",
                if version.is_empty() {
                    "新增app_details"
                } else {
                    "覆蓋app_details"
                },
            )?;
            let validated = receipt(metrics)?;
            if backup_metadata::update(
                details,
                Edit::Apk {
                    label: name,
                    pkg,
                    version: &current,
                    input: &validated.input,
                },
            )
            .is_err()
                || confirm_archive(j, journal, &folder.join("apk"), validated, true).is_err()
            {
                apk_error(journal, "apk_metadata_failed", 1)?;
            } else if pkg == "com.android.chrome" {
                if let Err(e) = trichrome(Path::new("/data/app"), folder) {
                    eprintln!("Chrome auxiliary APK: {e}");
                }
            } else {
                completed_app(j, name, pkg)?;
            }
        }
    }
    if !stream && pkg == "bin.mt.plus" && paths.len() == 1 {
        let dest = Path::new(root).join(format!("{name}.apk"));
        let src = Path::new(&paths[0]);
        if !crate::speedscan::command_lifecycle::same_file(&dest, src)? {
            crate::speedscan::publish_file::publish(src, &dest, Some(0o600), false, None)
                .at("backup.apk.publish", &dest)?;
        }
    }
    Ok(())
}

fn fingerprint<'a>(data: &'a str, pkg: &str, key: &str, path: &str) -> &'a str {
    for row in data.lines() {
        let mut it = row.splitn(4, '\t');
        let (Some(p), Some(k), Some(fp)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        if (p == pkg && k == key)
            || (p == "__speedbackup_custom_media__" && !path.is_empty() && it.next() == Some(path))
        {
            return if fp.starts_with("stat-v1-") { fp } else { "" };
        }
    }
    ""
}
#[derive(Debug, PartialEq)]
enum Decision {
    Skip,
    Upload,
    Pack,
}
fn local_decision(
    equal: bool,
    archive: bool,
    remote: bool,
    checked: bool,
    stream: bool,
) -> Decision {
    match (equal && archive && !stream, remote, checked) {
        (true, true, false) => Decision::Upload,
        (true, false, _) => Decision::Skip,
        _ => Decision::Pack,
    }
}
fn comparison(raw: &str) -> (&str, &str) {
    raw.split_once('\t').unwrap_or((raw, ""))
}
// Loaded once after the prescan. Worker sessions read their immutable
// snapshots, and a missing cache entry always triggers a no-follow walk.
#[derive(Default)]
pub(super) struct Sizes {
    uids: std::collections::HashMap<String, String>,
    versions: std::collections::HashMap<String, String>,
    final_reads: std::collections::HashMap<String, Option<(String, String)>>,
    values: std::collections::HashMap<(String, String), Vec<u64>>,
    custom: std::collections::HashMap<String, String>,
    hints: std::collections::HashMap<(String, String), Option<(String, String)>>,
    archived: std::collections::HashMap<String, Vec<String>>,
    fingerprints: String,
    fast: std::collections::HashSet<String>,
    missing: std::collections::HashMap<String, std::collections::HashSet<String>>,
}
#[test]
fn final_read_release_requires_unique_exact_identity() {
    let mut table = Sizes::default();
    table.read_plan("Demo\tcom.a\tdata\nDemo\tcom_a\tuser\nDemo\torg.frknkrc44.hma_oss\tdata\n");
    assert!(table.final_read("com.a", "Demo", "data"));
    assert!(!table.final_read("com_a", "Demo", "data"));
    assert!(!table.final_read("com.a", "Other", "data"));
    assert!(!table.final_read("org.frknkrc44.hma_oss", "Demo", "data"));
    table.read_plan("Demo\tcom.a\tdata\n");
    assert!(!table.final_read("com.a", "Demo", "data"));
}
impl Sizes {
    fn read_plan(&mut self, rows: &str) {
        for row in rows.lines() {
            let mut parts = row.split('\t');
            let (Some(app), Some(pkg), Some(entry)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            self.final_reads
                .entry(pkg.into())
                .and_modify(|v| *v = None)
                .or_insert(Some((app.into(), entry.into())));
        }
    }
    pub(super) fn final_read(&self, pkg: &str, app: &str, key: &str) -> bool {
        !matches!(
            pkg,
            "" | "github.tornaco.android.thanos" | "org.frknkrc44.hma_oss"
        ) && self
            .final_reads
            .get(pkg)
            .and_then(Option::as_ref)
            .is_some_and(|(a, k)| a == app && k == key)
    }
    fn load(rows: &str, fingerprints: String) -> Self {
        let mut cache = Self {
            fingerprints,
            ..Default::default()
        };
        for row in rows.lines() {
            let mut fields = row.split('\t');
            if let (Some(pkg), Some(key), Some(value), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            {
                if let Ok(bytes) = value.parse::<u64>() {
                    cache
                        .values
                        .entry((pkg.into(), key.into()))
                        .or_default()
                        .push(bytes);
                }
            }
        }
        for row in cache.fingerprints.lines() {
            let mut fields = row.splitn(4, '\t');
            if let (Some("__speedbackup_custom_media__"), Some(key), Some(_), Some(src)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            {
                if key.starts_with("media_") && !key.ends_with("_exclude_cache") {
                    cache.custom.entry(src.into()).or_insert_with(|| key.into());
                }
            }
        }
        cache
    }
    pub(super) fn get<'a>(j: &'a Session) -> &'a Self {
        j.sizes.get_or_init(|| {
            let mut cache = Self::load(
                &read(&j.tmp.join(".dir_sizes")).unwrap_or_default(),
                read(&j.tmp.join(".dir_fingerprints")).unwrap_or_default(),
            );
            cache.uids = list_session::versions(&j.tmp.join(".pkg_uid"));
            cache.versions = list_session::versions(&j.tmp.join(".pkg_ver"));
            cache.read_plan(
                &read(&j.tmp.join(".remote_stream_local_read_plan.tsv")).unwrap_or_default(),
            );
            cache.plan(
                &read(&j.tmp.join(".backup_run.plan")).unwrap_or_default(),
                &read(&j.tmp.join(".remote_payload_set.tsv")).unwrap_or_default(),
            );
            cache.remote(
                &read(&j.tmp.join(".remote_fast_skip_ok")).unwrap_or_default(),
                &read(&j.tmp.join(".remote_payload_missing_map")).unwrap_or_default(),
            );
            cache
        })
    }
    fn plan(&mut self, plan: &str, archived: &str) {
        self.hints.clear();
        self.archived.clear();
        // Hints travel with an exact package and entry. Shared labels
        // cannot alias another package or expand its compression estimate.
        for row in plan.lines() {
            let cells = row.split('\t').collect::<Vec<_>>();
            let [ty, app, pkg, kind, bytes] = cells.as_slice() else {
                continue;
            };
            let valid = matches!(*ty, "DIR" | "APK")
                && !app.is_empty()
                && !bytes.is_empty()
                && bytes.len() <= 15
                && bytes.bytes().all(|v| v.is_ascii_digit());
            let hint = if valid {
                bytes
                    .parse::<u64>()
                    .ok()
                    .map(|v| (app.to_string(), v.to_string()))
            } else {
                None
            };
            self.hints
                .entry((pkg.to_string(), kind.to_string()))
                .and_modify(|v| *v = None)
                .or_insert(hint);
        }
        for line in archived.lines() {
            let rel = line.split('\t').next().unwrap_or_default();
            let Some((label, filename)) = rel.split_once('/') else {
                continue;
            };
            let Some(key) = filename
                .strip_suffix(".tar.zst")
                .or_else(|| filename.strip_suffix(".tar"))
            else {
                continue;
            };
            if !matches!(key, "apk" | "user" | "user_de" | "data" | "obb" | "media") {
                continue;
            }
            let rows = self.archived.entry(label.into()).or_default();
            if !rows.iter().any(|v| v == key) {
                rows.push(key.into());
            }
        }
    }
    fn hint(&self, pkg: &str, name: &str, key: &str) -> &str {
        self.hints
            .get(&(pkg.into(), key.into()))
            .and_then(|v| v.as_ref())
            .filter(|(app, _)| !pkg.is_empty() && app == name)
            .map_or("", |(_, bytes)| bytes.as_str())
    }
    fn remote(&mut self, fast: &str, missing: &str) {
        self.fast = fast
            .lines()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        self.missing.clear();
        for line in missing.lines() {
            let mut cells = line.split('\t');
            if let (Some(app), Some(key)) = (cells.next(), cells.nth(1)) {
                if !app.is_empty() && !key.is_empty() {
                    self.missing
                        .entry(app.into())
                        .or_default()
                        .insert(key.into());
                }
            }
        }
    }
    fn size(&self, pkg: &str, key: &str, path: &str) -> Result<u64> {
        let id = if let Some(media) = self.custom.get(path).filter(|_| pkg.is_empty()) {
            ("__speedbackup_custom_media__".to_owned(), media.clone())
        } else {
            (pkg.into(), key.into())
        };
        if let Some(bytes) = self.values.get(&id).and_then(|v| v.last()) {
            return Ok(*bytes);
        }
        walk_bytes(Path::new(path))
    }
    fn config(&self, pkg: &str, key: &str, paths: &[String]) -> Result<(u64, String)> {
        if let Some(bytes) = self
            .values
            .get(&(pkg.into(), key.into()))
            .filter(|v| v.len() == paths.len())
        {
            let mut paired = Vec::new();
            for line in self.fingerprints.lines() {
                let mut row = line.splitn(4, '\t');
                if row.next() == Some(pkg) && row.next() == Some(key) {
                    if let (Some(fp), Some(path)) = (row.next(), row.next()) {
                        if fp.starts_with("stat-v1-") {
                            paired.push((fp, path))
                        }
                    }
                }
            }
            if paired
                .iter()
                .map(|v| v.1)
                .eq(paths.iter().map(String::as_str))
            {
                let total = bytes
                    .iter()
                    .try_fold(0u64, |a, b| a.checked_add(*b).ok_or_else(invalid))?;
                return Ok((
                    total,
                    paired.iter().map(|v| v.0).collect::<Vec<_>>().join("+"),
                ));
            }
        }
        let total = paths.iter().try_fold(0u64, |sum, p| {
            sum.checked_add(walk_bytes(Path::new(p))?)
                .ok_or_else(invalid)
        })?;
        Ok((total, String::new()))
    }
}
// Only a genuinely absent optional source may skip. A failed lookup,
// dangling link or wrong type must not become a successful empty backup.
fn source_directory(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() || (m.is_symlink() && path.metadata()?.is_dir()) => Ok(true),
        Ok(_) => Err(error("not a source directory")),
    }
}

#[cfg(unix)]
#[test]
fn missing_source_before_remote_comparison() -> Result {
    let tmp = Scope::child(&std::env::temp_dir(), "missing-source")?;
    let source = tmp.0.join("pkg");
    assert!(!source_directory(&source)?);
    fs::write(&source, b"x")?;
    assert!(source_directory(&source).is_err());
    assert!(source_directory(&source.join("sub")).is_err());
    fs::remove_file(&source)?;
    std::os::unix::fs::symlink("absent", &source)?;
    assert!(source_directory(&source).is_err());
    assert!(source_directory(&tmp.0)?);
    Ok(())
}

fn walk_bytes(path: &Path) -> Result<u64> {
    let scan = crate::speedscan::scan(path);
    if scan.errors != 0 {
        return Err(error("incomplete directory scan"));
    }
    Ok(scan.bytes)
}
fn config_paths(root: &Path, prefix: &str) -> Result<Vec<String>> {
    use std::os::unix::ffi::OsStrExt;
    let mut paths = Vec::new();
    for item in fs::read_dir(root)? {
        let item = item?;
        if !item.file_name().as_bytes().starts_with(prefix.as_bytes())
            || !item.file_type()?.is_dir()
        {
            continue;
        }
        let path = item.path();
        let name = text(&path)?;
        if !clean(name) || name.contains(['\t', '\x1e']) {
            return Err(invalid());
        }
        fs::read_dir(&path)?;
        paths.push(name.to_owned());
    }
    paths.sort_unstable();
    Ok(paths)
}

#[test]
fn config_snapshot_requires_all_roots_in_order() -> Result {
    let dir = std::env::temp_dir().join(format!("sb-config-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let _cleanup = Scope(dir.clone());
    for prefix in ["thanos", "hide_my_applist_"] {
        assert!(config_paths(&dir, prefix)?.is_empty());
        let a = dir.join(format!("{prefix}a"));
        let b = dir.join(format!("{prefix}b space"));
        fs::create_dir(&b)?;
        fs::create_dir(&a)?;
        fs::write(a.join("file"), b"12345")?;
        fs::write(dir.join(format!("{prefix}file")), b"")?;
        std::os::unix::fs::symlink(&a, dir.join(format!("{prefix}link")))?;
        let paths = config_paths(&dir, prefix)?;
        assert_eq!(paths, [text(&a)?, text(&b)?]);
        let cache = Sizes::load(
            "pkg\tkey\t3000000000\npkg\tkey\t17",
            format!(
                "pkg\tkey\tstat-v1-A\t{}\npkg\tkey\tstat-v1-B\t{}",
                a.display(),
                b.display()
            ),
        );
        assert_eq!(
            cache.config("pkg", "key", &paths)?,
            (3000000017, "stat-v1-A+stat-v1-B".into())
        );
        fs::remove_dir(&b)?;
        assert_eq!(
            cache.config("pkg", "key", &config_paths(&dir, prefix)?)?,
            (5, String::new())
        );
        fs::create_dir(dir.join(format!("{prefix}bad\nrow")))?;
        assert!(config_paths(&dir, prefix).is_err());
    }
    assert!(config_paths(&dir.join("absent"), "").is_err());
    Ok(())
}
#[test]
fn plan_hints_and_skip_inventory_require_exact_keys() {
    let mut cache = Sizes::default();
    cache.plan("DIR\tA\tcom.a\tuser\t0023\nAPK\tA\tcom.a\tapk\t4\nAPK\tA\tcom.b\tapk\t7\nDIR\tB\tcom.b\tuser\t-1",
        "A/user.tar\t88\nA/user.tar.zst\nA/other.tar\nA/apk.tar\n");
    assert_eq!(cache.hint("com.a", "A", "user"), "23");
    assert_eq!(cache.hint("com.a", "B", "user"), "");
    assert_eq!(cache.hint("com.a", "A", "apk"), "4");
    assert_eq!(cache.hint("com.b", "A", "apk"), "7");
    assert_eq!(cache.hint("com.b", "B", "user"), "");
    assert_eq!(cache.archived["A"], ["user", "apk"]);
}
#[test]
fn skip_keys_are_exact_and_reset_per_inventory() {
    let mut cache = Sizes::default();
    cache.remote("A|B\nC\n", "A|B\torg.test\tdata\tA|B/data.tar\n");
    assert!(cache.fast.contains("A|B") && !cache.fast.contains("A"));
    assert!(cache.missing["A|B"].contains("data"));
    cache.remote("", "");
    assert!(cache.fast.is_empty() && cache.missing.is_empty());
}
#[test]
fn custom_sizes_exclude_policy_rows() -> Result {
    let cache=Sizes::load("__speedbackup_custom_media__\tmedia_a\t123\n__speedbackup_custom_media__\tmedia_a_exclude_cache\t11",
        "__speedbackup_custom_media__\tmedia_a_exclude_cache\tstat-v1-A\t/photos\n__speedbackup_custom_media__\tmedia_a\tstat-v1-A\t/photos".into());
    assert_eq!(cache.size("", "Photos", "/photos")?, 123);
    Ok(())
}

fn data(
    j: &Session,
    journal: &Journal<'_>,
    args: &[String],
    prior: Option<&BackupMetadata>,
    quiet: &mut QuietScope,
) -> Result {
    let [entry, src, label, pkg, folder, android, user, de, stream, config_len, config_fp] = args
    else {
        return Err(invalid());
    };
    if entry.is_empty()
        || entry.contains(['/', '\t', '\n', '\r'])
        || matches!(entry.as_str(), "." | "..")
        || folder.is_empty()
    {
        return Err(invalid());
    }
    let key = entry.as_str();
    let cache = Sizes::get(j);
    let mut config = Vec::new();
    let mut aggregate = None;
    if !pkg.is_empty() && matches!(key, "hma" | "thanox") {
        let (base, prefix) = if key == "hma" {
            ("/data/misc", "hide_my_applist_")
        } else {
            ("/data/system", "thanos")
        };
        config = config_paths(Path::new(base), prefix)?;
        if config.is_empty() {
            journal.missing();
            return log(&format!(
                "DATA_SOURCE_MISSING_SKIP app={label} package={pkg} entry={key}"
            ));
        }
        aggregate = Some(cache.config(pkg, key, &config)?);
        journal.ready();
    }
    let src = config.first().unwrap_or(src);
    let standard = !pkg.is_empty() && matches!(key, "data" | "obb" | "media" | "user" | "user_de");
    let custom = !standard && config.is_empty();
    let stream = stream == "1";
    let remote = !j.protocol.is_empty();
    let source = match if custom { "" } else { key } {
        "user" => Path::new(user).join(pkg),
        "user_de" => Path::new(de).join(pkg),
        "data" | "obb" | "media" => Path::new(android).join(key).join(pkg),
        _ if custom => {
            let lower = crate::speedscan::backup_storage::lower(src).unwrap_or_default();
            if !lower.is_empty() && Path::new(&lower).is_dir() {
                PathBuf::from(lower)
            } else {
                PathBuf::from(src)
            }
        }
        _ => PathBuf::from(src),
    };
    // Old remote metadata is not evidence that the local directory still exists.
    match source_directory(&source) {
        Ok(true) => {}
        Ok(false) if standard && journal.hint().parse::<u64>().is_err() => {
            journal.missing();
            return Ok(());
        }
        Ok(false) => return Err(error("missing planned or custom source")),
        Err(e) => {
            journal.reason("source_lookup_failed");
            return Err(e);
        }
    }
    let actual = text(&source)?;
    let existing = backup_metadata::snapshot(&Path::new(folder).join("app_details.json"))?
        .map(|doc| doc.comparison(key))
        .unwrap_or_default();
    let (old_size, local_fp) = comparison(&existing);
    let mut previous = local_fp.to_owned();
    let size_value = || -> Result<String> {
        if let Some((bytes, _)) = &aggregate {
            return Ok(bytes.to_string());
        }
        cache.size(pkg, key, actual).map(|value| value.to_string())
    };
    let fp = if let Some((_, fp)) = &aggregate {
        fp.clone()
    } else if config_len.is_empty() {
        fingerprint(&cache.fingerprints, pkg, key, actual).to_owned()
    } else {
        config_fp.clone()
    };
    let archive = super::super::super::archive_exists_local(folder, "", key);
    let mut checked = false;
    let mut current = None;
    if !j.protocol.is_empty() {
        let lookup = if custom { "Media" } else { label };
        let media = if custom {
            media_metadata(j, stream)?
        } else {
            None
        };
        let fact = prior
            .or(media.as_ref())
            .map(|doc| doc.comparison(key))
            .unwrap_or_default();
        if !fact.is_empty() {
            let (size, old) = comparison(&fact);
            previous = old.into();
            if !matches!(size, "" | "null") {
                checked = true;
                let value = size_value()?;
                let exists = archive
                    || (stream
                        && read(&j.tmp.join(".remote_files")).is_ok_and(|files| {
                            let base = format!("{lookup}/{key}.tar");
                            let compressed = format!("{base}.zst");
                            files.lines().any(|rel| rel == base || rel == compressed)
                        }));
                let missing = stream
                    && cache
                        .missing
                        .get(lookup)
                        .is_some_and(|keys| keys.contains(key));
                if !fp.is_empty() && fp == previous && value == size && exists && !missing {
                    return ui_raw(
                        "2",
                        &format!(
                            "{key}{text0}",
                            text0 = tr("數據無變化(遠端備份無變化) 跳過備份")
                        ),
                    );
                }
                current = Some(value);
            }
        }
    }
    if custom || matches!(key, "data" | "obb" | "media") {
        transfer::pack::diagnostics::facts(
            "media",
            pkg,
            key,
            if custom {
                "backup_custom_media_pre"
            } else {
                "backup_payload_pre"
            },
            "4",
            actual,
            label,
            &[],
        );
    }
    let value = match current {
        Some(v) => v,
        None => size_value()?,
    };
    if value.is_empty() {
        return Ok(());
    }
    match local_decision(
        !fp.is_empty() && fp == previous && old_size == value,
        archive,
        remote,
        checked,
        stream,
    ) {
        Decision::Upload => {
            if standard {
                journal.changed()?;
            } else {
                j.accounting.mark(j.tmp, None)?;
            }
            return ui_raw(
                "2",
                &format!(
                    "{key}{text0}",
                    text0 = tr("數據無變化 遠端缺檔: 直接上傳本地備份(免重壓)")
                ),
            );
        }
        Decision::Skip => {
            return ui_raw(
                "2",
                &format!("{key}{text0}", text0 = tr("數據無發生變化 跳過備份")),
            )
        }
        Decision::Pack => {}
    }
    if old_size == value && !archive && !remote {
        ui_raw(
            "2",
            &format!(
                "{key}{text0}",
                text0 = tr("數據無變化但本機無備份檔, 補備份一次")
            ),
        )?;
    }
    let keystore = if standard && key == "user" {
        let uid = cache.uids.get(pkg).map(String::as_str).unwrap_or("");
        match backup_metadata::keystore(pkg, uid) {
            Some(true) => {
                ui_raw(
                    "0",
                    &format!("{label}{text0}", text0 = tr("包含keystore 恢復可能閃退")),
                )?;
                "true"
            }
            Some(false) => "false",
            _ => "",
        }
    } else {
        ""
    };
    if standard && matches!(key, "user" | "user_de" | "data" | "obb") {
        quiet.prepare(j, pkg, key)?;
    }
    let root = Path::new(folder).parent().ok_or_else(invalid)?;
    let Ok(_) = payload_report::partition(text(root)?, key, &value, journal.hint(), stream) else {
        journal.reason("storage_unavailable");
        return session_code("28");
    };
    ui_raw(
        "",
        &format!(
            "{text0}{key}{text1}",
            text0 = tr("備份"),
            text1 = tr("數據")
        ),
    )?;
    let folder = Path::new(folder);
    if !folder.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let stage = if stream {
        None
    } else {
        Some(Stage::create(folder, "data")?)
    };
    let base = stage.as_ref().map_or(folder, |s| s.0.as_path()).join(key);
    let root = source.parent().ok_or_else(invalid)?;
    let names = archive_names(&source, &config)?;
    let target = folder.join(key);
    let (rc, metrics) = transfer::pack::Entry {
        policy: if custom { "custom" } else { key },
        fingerprint: Fingerprint::for_app(
            &source,
            standard,
            quiet.owner.is_some_and(|owner| owner.frozen()),
            &quiet.warned,
        ),
        out: &base,
        base: &target,
        root,
        names,
        display: src,
        stream,
        source: actual,
        origin: &value,
        apk_count: 0,
    }
    .run(j, journal, quiet.owner)?;
    if rc != 0 {
        return Err(error("data archive incomplete"));
    }
    let validated = receipt(metrics)?;
    let date = crate::speedscan::debug_archive::local_stamp()?.replace('-', ".");
    backup_metadata::update(
        &folder.join("app_details.json"),
        Edit::Payload {
            key,
            label,
            path: (!standard).then_some(src.as_str()),
            size: &value,
            date: &date,
            input: &validated.input,
            fingerprint: &fp,
            keystore,
        },
    )?;
    if custom {
        let list = j.tmp.join(if stream {
            ".stream_stage/mediaList.txt"
        } else {
            ".local_backup_mediaList.txt"
        });
        media_archive(&list, key)?;
    }
    confirm_archive(j, journal, &target, validated, !custom)
}
fn media_archive(list: &Path, key: &str) -> Result {
    let name = format!("{key}.tar");
    let previous = read(list)?;
    if previous
        .lines()
        .any(|line| line.trim().trim_start_matches(['#', '＃']).trim() == name)
    {
        return Ok(());
    }
    let mut out = fs::OpenOptions::new()
        .append(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(list)?;
    if !previous.is_empty() && !previous.ends_with('\n') {
        out.write_all(b"\n")?;
    }
    writeln!(out, "{name}")?;
    out.sync_all()
}
#[test]
fn media_archives_match_literal_filenames_and_preserve_disabled_rows() -> Result {
    let root = Scope::child(&std::env::temp_dir(), "media-list")?;
    let path = root.0.join("list");
    fs::write(&path, "#Photos.tar\n[0].tar")?;
    for name in ["Photos", "[0]", "0", "0", "long dir"] {
        media_archive(&path, name)?;
    }
    assert_eq!(read(&path)?, "#Photos.tar\n[0].tar\n0.tar\nlong dir.tar\n");
    Ok(())
}
fn archive_names(source: &Path, config: &[String]) -> Result<Vec<String>> {
    let parent = source.parent().ok_or_else(invalid)?;
    let leaf = |path: &Path| -> Result<String> {
        if path.parent() != Some(parent) {
            return Err(invalid());
        }
        Ok(text(Path::new(path.file_name().ok_or_else(invalid)?))?.into())
    };
    if config.is_empty() {
        return Ok(vec![leaf(source)?]);
    }
    if Path::new(&config[0]) != source {
        return Err(invalid());
    }
    config.iter().map(|p| leaf(Path::new(p))).collect()
}
#[test]
fn config_archives_do_not_reuse_previous_roots() -> Result {
    for prefix in ["hide_my_applist_", "thanos"] {
        let a = format!("/base/{prefix}a");
        let b = format!("/base/{prefix}b space");
        let root = Path::new(&a);
        assert_eq!(
            archive_names(root, &[a.clone(), b])?,
            [format!("{prefix}a"), format!("{prefix}b space")]
        );
        assert_eq!(archive_names(root, &[a.clone()])?, [format!("{prefix}a")]);
        assert!(archive_names(root, &[a.clone(), "/other/hidden".into()]).is_err());
    }
    Ok(())
}
#[cfg(test)]
mod backup_tests {
    use super::*;
    #[test]
    fn fingerprint_order() {
        let data="__speedbackup_custom_media__\tmedia_1\tstat-v1-custom\t/src\np\tuser\tstat-v1-app\t/src";
        assert_eq!(fingerprint(data, "p", "user", "/src"), "stat-v1-custom");
        assert_eq!(fingerprint(data, "p", "user", "/other"), "stat-v1-app");
        assert_eq!(
            fingerprint(&data.replace("stat-v1-custom", "bad"), "p", "user", "/src"),
            ""
        );
    }
    #[test]
    fn conservative_local() {
        assert_eq!(
            local_decision(true, true, true, false, false),
            Decision::Upload
        );
        assert_eq!(
            local_decision(true, true, true, true, false),
            Decision::Pack
        );
        assert_eq!(
            local_decision(true, true, true, false, true),
            Decision::Pack
        );
        assert_eq!(
            local_decision(true, true, false, false, false),
            Decision::Skip
        );
        assert_eq!(
            local_decision(true, false, false, false, false),
            Decision::Pack
        );
    }
}

fn exit_status(fatal: u8, error: bool) -> u8 {
    if fatal != 0 {
        fatal
    } else {
        u8::from(error)
    }
}
fn health(j: &Session, root: &Path) -> Result {
    let changes = j.tmp.join(".changed_apps");
    if !present(&changes) {
        return Ok(());
    }
    let raw = read(&changes)?;
    let apps: BTreeSet<_> = raw.lines().filter(|s| !s.is_empty()).collect();
    if apps
        .iter()
        .any(|s| s.contains('/') || matches!(*s, "." | "..") || !clean(s))
    {
        return Err(invalid());
    }
    let count = apps.len().to_string();
    ui("3", "—————— 備份後 JSON 結構驗證 ——————")?;
    progress_step(
        false,
        [
            "0",
            &count,
            "正在批量檢查本地 JSON",
            "post_json_health_verify",
        ],
    )?;
    let mut health = metadata_index::Health::default();
    for label in apps {
        let key = label.split_once(' ').map_or(label, |p| p.0);
        if !metadata_index::leaf(key) {
            return Err(invalid());
        }
        health.local(label, &root.join(key).join("app_details.json"))?;
    }
    progress_step(
        false,
        [
            &count,
            &count,
            "本地 JSON 批量檢查完成",
            "post_json_health_verify",
        ],
    )?;
    health.report(j, None)?;
    ui("1", &format!("檢查完成 {count}/{count}"))
}
fn conclude(rc: u8) -> Result {
    session_code(&rc.to_string())
}
// Plan every admission key before opening the pool. A plan failure can
// run serially. After admission starts we must drain, never replay jobs.

struct BatchOptions<'a> {
    full: bool,
    exclude: bool,
    protect_active: bool,
    volume: Option<Volume>,
    limit: &'a str,
    blacklist: &'a std::collections::HashMap<String, usize>,
    entry: &'a str,
    resume: &'a str,
}

fn parallel_apps(
    j: &Session,
    root: &Path,
    rows: &str,
    last: usize,
    options: BatchOptions<'_>,
) -> Result<Option<u8>> {
    use super::super::super::backup_pool::{collect, jobs, Job, Settings};
    use crate::eventwait::local_worker::{available, init_backup, worker_key, Worker};
    use crate::native_ui::{archive_event, env};
    use std::os::unix::process::CommandExt;
    let home = env("_DEFAULT_HOME_PKG_CACHE");
    let ime = env("_DEFAULT_IME_PKG_CACHE");
    let settings = Settings {
        backup: text(root)?,
        ce: &env("path2"),
        de: &env("path3"),
        external: &env("path"),
        home: &home,
        ime: &ime,
        mode: options.full,
        first: 1,
        last,
    };
    let parts = j.root.join("parts");
    let Ok(plan) = jobs(j.tmp, &parts, &settings, rows) else {
        log("LOCAL_BACKUP_PLAN_UNAVAILABLE action=serial")?;
        return Ok(None);
    };
    let pool = j.tmp.join("local-backup");
    let limit = options.limit.parse::<usize>().map_err(|_| invalid())?;
    let Ok(start) = init_backup(&pool, options.limit) else {
        log("LOCAL_BACKUP_POOL_UNAVAILABLE action=serial")?;
        return Ok(None);
    };
    let user = startup::user()?;
    let progress = |index: usize, pkg: &str, label: &str, stage: &str| {
        archive_event(&format!("WEBUI_EVENT LOCAL_WORKER\tbackup\t{index}\t{pkg}\t{label}\t-\t{stage}\t-\t-\t-\t{user}\n"));
    };
    let submit = |spec: Option<Job>, key: String| -> Result<Worker> {
        let (index, pkg, label, row) = match spec {
            Some(job) => (job.index, job.pkg, job.label, job.row),
            None => (0, String::new(), String::new(), String::new()),
        };
        let id = index.to_string();
        let dir = pool.join(&id);
        let mut cmd = std::process::Command::new("/proc/self/exe");
        cmd.arg0("speedscan").args([
            "remote-ops",
            "session",
            "backup-task",
            text(&dir)?,
            text(&dir)?,
            text(j.debug)?,
            "",
            "apps",
            &id,
            &id,
            text(root)?,
            "0",
            &options.full.to_string(),
            &options.exclude.to_string(),
            options.resume,
            "0",
            &env("SPEEDBACKUP_CGROUP_FREEZER"),
            &env("SPEEDBACKUP_UID_NETBLOCK_POLICY"),
            options.entry,
            &id,
        ]);
        cmd.env("SB_WORKER_PLAN", j.accounting.overlay())
            .env(
                "SB_WORKER_VOLUME",
                options.volume.map(Volume::encode).unwrap_or_default(),
            )
            .env(
                "SB_WORKER_PARTS",
                if parts.is_dir() { text(&parts)? } else { "" },
            )
            .env("SB_WORKER_ROW", &row)
            .env(
                "SB_WORKER_BLACK",
                u8::from(options.blacklist.contains_key(&pkg)).to_string(),
            )
            .env("Background_apps_ignore", options.protect_active.to_string())
            .env("LOCAL_WORKER_PKG", &pkg)
            .env("LOCAL_WORKER_UI_NAME", label.replace('\\', "\\\\"))
            .env("LOCAL_POOL_ACTIVE", "0")
            .env_remove("SPEEDBACKUP_TAR_WORKER");
        if index != 0 {
            progress(index, &pkg, &label, "start");
        }
        Worker::start(cmd, &pool, index, pkg, key, &start)
    };
    // Exercise the actual group lease and watcher before any package can be touched.
    let probe = (|| -> Result<bool> {
        let mut worker = submit(None, "!".into())?;
        let since = Instant::now();
        loop {
            if let Some(ok) = worker.poll()? {
                return Ok(ok);
            }
            if !startup::running()? || since.elapsed().as_secs() >= 10 {
                return Ok(false);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    })();
    if !startup::running()? {
        return Ok(Some(130));
    }
    if !matches!(probe, Ok(true)) {
        log(&format!(
            "LOCAL_BACKUP_PROBE_FAILED action=serial result={probe:?}"
        ))?;
        return Ok(None);
    }
    archive_event("WEBUI_EVENT PARALLEL_BACKUP\t1\n");
    display::overlay("app", 0, last, "-", "備份");
    let mut submitted = 0;
    let mut processed = 0usize;
    let mut failed_apps = 0usize;
    let mut active = Vec::<Worker>::new();
    let mut pending = plan
        .into_iter()
        .map(|job| {
            let key = worker_key(job.uid, &job.dest, &job.extras);
            (job, key)
        })
        .peekable();
    let dispatch = (|| -> Result<u8> {
        let mut rc = 0;
        while !active.is_empty() || (rc == 0 && pending.peek().is_some()) {
            if !startup::running()? {
                return Ok(130);
            }
            if pool.join("cancel").try_exists()? {
                return Ok(1);
            }
            for slot in (0..active.len()).rev() {
                let Some(ok) = active[slot].poll()? else {
                    continue;
                };
                let work = active.swap_remove(slot);
                // A partial receipt is a completed worker, but not a successful
                // application. Count it for progress without stopping dispatch.
                let partial = ok
                    && super::super::super::backup_pool::worker_partial(
                        &pool.join(work.index.to_string()),
                    );
                progress(
                    work.index,
                    &work.package,
                    "-",
                    if ok && !partial { "done" } else { "failed" },
                );
                if !ok {
                    rc = 1;
                    continue;
                }
                processed += 1;
                failed_apps += usize::from(partial);
                let (label, message) = if failed_apps == 0 {
                    let title = tr("備份進度");
                    (
                        "備份".to_owned(),
                        format!("{title} {processed}/{last} {}%", processed * 100 / last),
                    )
                } else {
                    let failed = tr("失敗");
                    let done = tr("已處理");
                    (
                        format!("{done}，{failed} {failed_apps}"),
                        format!("{done} {processed}/{last}，{failed} {failed_apps}"),
                    )
                };
                display::overlay("app", processed, last, "-", &label);
                crate::native_ui::session_notify(
                    "progress",
                    &last.to_string(),
                    &processed.to_string(),
                    &message,
                );
            }
            if rc == 0
                && pending
                    .peek()
                    .is_some_and(|(_, key)| available(&active, limit, key))
            {
                let (job, key) = pending.next().ok_or_else(invalid)?;
                let index = job.index;
                active.push(submit(Some(job), key)?);
                submitted = index;
            } else if !active.is_empty() {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
        Ok(rc)
    })();
    drop(active);
    archive_event("WEBUI_EVENT PARALLEL_BACKUP\t0\n");
    let mut rc = dispatch?;
    if submitted != 0 {
        let report = collect(j.tmp, 1, submitted)?;
        update_fp(|s| s.merge(report.fingerprints));
        FP_MISSING.set(
            FP_MISSING
                .get()
                .saturating_add(submitted.saturating_sub(report.measured)),
        );
        j.accounting.merge(report.totals)?;
        if report.audio.contains('\x1e') {
            return Err(invalid());
        }
        j.accounting.add_audio(&report.audio)?;
        if rc == 0 {
            rc = if report.incomplete {
                1
            } else if report.partial || failed_apps > 0 {
                POOL_PARTIAL
            } else {
                0
            };
        }
    }
    Ok(Some(rc))
}
// Internal pool result only. Fatal dispatch errors never produce this value.
const POOL_PARTIAL: u8 = 2;
fn remote_progress(step: &str, message: &str) -> Result {
    progress_step(true, [step, "5", message, "prepare_remote_prescan_overall"])?;
    Ok(())
}
fn remote_facts(
    j: &Session,
    selected: bool,
    dest: &mut transfer::Destination,
    stream: bool,
    keep: &str,
) -> Result {
    if !j.protocol.is_empty() {
        remote_progress("0", "正在預掃遠端")?;
        remote_progress("1", "正在預掃遠端備份大小")?;
    }
    dest.prepare(j, stream, keep)?;
    let bin = crate::native_ui::env("filepath");
    if Endpoint::current()?.protocol != j.protocol {
        return Err(invalid());
    }
    if j.protocol.is_empty() {
        return Ok(());
    }
    let base = backup_directory()?;
    remote_progress("2", "遠端連線 / 容量預掃完成")?;
    let missing = match j.snapshot(&base) {
        Ok(value) => value,
        Err(e) => {
            log(&format!("REMOTE_FILELIST_UNAVAILABLE error={e}"))?;
            false
        }
    };
    dest.missing = missing;
    remote_progress("3", "遠端檔案列表預掃完成")?;
    metadata_index::prepare_backup(j, Path::new(&bin), &base, selected, missing)?;
    remote_progress("4", "遠端 app_details 預掃完成")
}

pub(super) fn finish_remote(
    j: &Session,
    root: &Path,
    apps: Option<&str>,
    stream: bool,
    per_app: &str,
    wifi: bool,
    before: &str,
) -> Result {
    use crate::native_ui::env;
    let link = Endpoint::current()?;
    if link.protocol.is_empty() {
        if stream {
            return fail("無法確認本輪上傳範圍，已停止發布");
        }
        return Ok(());
    }
    if link.protocol != j.protocol || link.url.is_empty() {
        return fail("無法確認本輪上傳範圍，已停止發布");
    }
    let changed = j.accounting.changed() || (apps.is_none() && wifi);
    if j.protocol.is_empty() || before.parse::<u64>().is_err() {
        return Err(invalid());
    }
    if !stream {
        j.resolve_endpoint()?;
        if base_url()?.is_empty() {
            return Err(invalid());
        }
    }
    let stage = Scope::child(j.root, "finish-backup")?;
    let mut task = Session {
        tmp: j.tmp,
        work: j.work,
        debug: j.debug,
        root: &stage.0,
        protocol: j.protocol.clone(),
        accounting: Default::default(),
        sizes: Default::default(),
        resume: Default::default(),
        roots: Default::default(),
        restore_docs: Default::default(),
        dav_delete: Default::default(),
        dir: String::new(),
    };
    let publication = transfer::Publication {
        root,
        apps,
        media: link.media_ready && (apps.is_some() || !wifi),
        wifi,
        keep: link.keep,
    };
    let flag = |key, default: &str| {
        let v = env(key);
        if v.is_empty() {
            default.to_owned()
        } else {
            v
        }
    };
    task.finish_backup(
        &[
            u8::from(stream).to_string(),
            u8::from(wifi).to_string(),
            per_app.into(),
            u8::from(changed).to_string(),
            flag("SPEEDBACKUP_STREAM_REMOTE_TOTAL_DEEP_VERIFY", "0"),
            before.into(),
            flag("SPEEDBACKUP_STREAM_HEALTH_REMOTE_VERIFY", "0"),
            flag("SPEEDBACKUP_STREAM_HEALTH_TRUSTED_FAST", "1"),
            flag("SPEEDBACKUP_STREAM_HEALTH_DEEP_VERIFY", "0"),
        ],
        Some(publication),
    )
}

pub(super) fn switch(raw: &str, default: bool) -> Result<bool> {
    match raw {
        "1" | "true" | "True" | "TRUE" => Ok(true),
        "0" | "false" | "False" | "FALSE" => Ok(false),
        "" => Ok(default),
        _ => Err(invalid()),
    }
}
fn backup_path_ok(root: &str) -> bool {
    let path = Path::new(root);
    ![
        "/storage/emulated/0/Android",
        "/data/media/0/Android",
        "/sdcard/Android",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}
fn selected_keyboard(rows: &str, ime: &str) -> bool {
    rows.is_empty()
        || rows
            .lines()
            .any(|row| row.split_whitespace().nth(1) == Some(ime))
}
#[test]
fn startup_contract() {
    for root in [
        "/sdcard/Android",
        "/data/media/0/Android",
        "/storage/emulated/0/Android",
    ] {
        assert!(!backup_path_ok(root));
        assert!(!backup_path_ok(&format!("{root}/data/x")));
    }
    assert!(backup_path_ok("/sdcard/AndroidBackup"));
    assert!(switch("", true).is_ok_and(|v| v));
    assert!(switch("yes", false).is_err());
    assert!(selected_keyboard("A com.ime.mod\nB com.ime", "com.ime"));
    assert!(!selected_keyboard("A com.ime.mod", "com.ime"));
    assert!(selected_keyboard("", "com.ime"));
}
fn checkpoint_partial(
    j: &Session,
    root: &Path,
    dest: &Path,
    home: &str,
    stream: bool,
    rc: &str,
    interrupted: bool,
) {
    if let Err(e) = resume::account(
        j,
        "",
        "blocked",
        rc,
        if interrupted {
            "stream_interrupted"
        } else {
            "local_backup_worker_failed"
        },
    ) {
        let _ = log(&format!("BACKUP_WORKER_ACCOUNTING_FAILED error={e}"));
    }
    if present(&j.tmp.join(".backup_done")) {
        if let Err(e) = list_session::finish_backup(j, root, dest, home, stream) {
            let _ = log(&format!("BACKUP_PARTIAL_LIST_FAILED error={e}"));
        }
    }
}

#[test]
fn interrupted_stream_preserves_completed_rows_without_remote_sync() -> Result {
    let dir = Scope::child(&std::env::temp_dir(), "cancel-checkpoint")?;
    let tmp = &dir.0;
    let j = Session {
        tmp,
        root: tmp,
        work: tmp,
        debug: tmp,
        protocol: "webdav".into(),
        dir: String::new(),
        accounting: Default::default(),
        sizes: Default::default(),
        resume: Default::default(),
        dav_delete: Default::default(),
        roots: Default::default(),
        restore_docs: Default::default(),
    };

    let list = tmp.join("staged.txt");
    let events = tmp.join(".backup_run.events");
    fs::write(&list, "Old com.old\n")?;
    fs::write(tmp.join(".backup_done"), "Done com.done\n")?;
    fs::write(
        tmp.join(".backup_run.plan"),
        "DIR\tDone\tcom.done\tuser\t50\nDIR\tNext\tcom.next\tuser\t60\n",
    )?;
    fs::write(&events, "Done/user\tDone\tuser\t1\tsuccess\n")?;
    for _ in 0..2 {
        checkpoint_partial(&j, tmp, &list, "", true, "130", true);
    }
    let ledger = fs::read_to_string(events)?;
    assert_eq!(ledger.lines().count(), 2);
    assert!(ledger.contains("Next/user\tNext\tuser\t0\tblocked"));
    assert_eq!(fs::read_to_string(list)?, "Old com.old\nDone com.done\n");
    assert!(!tmp.join("appList.json").exists());
    Ok(())
}

fn workflow(j: &Session, args: &[String]) -> Result {
    let [entry, root, file, stream, media, pool, per_app, keep, wifi, home, updates, confirmed, extras] =
        args
    else {
        return Err(invalid());
    };
    let env = crate::native_ui::env;
    let direct = admission::admit(j, "備份")?;
    let method = env("Compression_method");
    if !backup_path_ok(root) {
        ui_raw("0", &format!("{}{root}{}", tr("請勿在"), tr("內備份")))?;
        return conclude(2);
    }
    if !matches!(
        method.as_str(),
        "zstd" | "Zstd" | "ZSTD" | "tar" | "Tar" | "TAR"
    ) {
        ui_raw("0", &format!("{method}{}", tr("為不支持的壓縮算法")))?;
        return conclude(2);
    }
    let black_rows = descriptor_lines(SessionInput::Extra)?;
    let confirmed_full = confirmed == "backup" && env("_SELECTION_CONFIRMED") == "1";
    let mut flags = String::new();
    for (name, raw, default) in [
        (
            "Backup_Mode",
            if confirmed_full {
                "true".into()
            } else {
                env("Backup_Mode")
            },
            true,
        ),
        ("blacklist_mode", env("blacklist_mode"), false),
        ("backup_media", media.clone(), false),
        ("setDisplayPowerMode", env("setDisplayPowerMode"), false),
        (
            "Background_apps_ignore",
            env("Background_apps_ignore"),
            false,
        ),
    ] {
        let enabled = match switch(&raw, default) {
            Ok(v) => v,
            Err(_)
                if name == "blacklist_mode"
                    && (!flags.starts_with('1')
                        || !black_rows
                            .lines()
                            .any(crate::speedscan::backup_helpers::is_noncomment_nonempty)) =>
            {
                false
            }
            Err(_) => {
                ui_raw(
                    "0",
                    &format!(
                        "{}{name}{}{}",
                        tr("設定項目「"),
                        tr("」的開關值無效；請在設定頁重新選擇開啟或關閉。設定檔："),
                        env("conf_path")
                    ),
                )?;
                return conclude(2);
            }
        };
        flags.push(if enabled { '1' } else { '0' });
    }
    let enabled = |index| flags.as_bytes().get(index) == Some(&b'1');
    let full = enabled(0).to_string();
    let blackmode = enabled(1).to_string();
    let media = enabled(2).to_string();
    let file = if !file.is_empty() {
        file.clone()
    } else {
        let schedule = env("_schedule_list");
        if schedule.is_empty() {
            text(&crate::speedscan::applist_web::resolve_list(
                Path::new(root),
                &env("list_location"),
            )?)?
            .to_owned()
        } else {
            schedule
        }
    };
    if !clean(&file) || !Path::new(&file).is_file() {
        ui("0", "請返回 SpeedBackup 重新選擇要備份的應用")?;
        return conclude(1);
    }
    ui(
        "3",
        "備份期間可離開 SpeedBackup。需要中止時，請返回執行日誌並點選「停止工作」。",
    )?;
    start_accounting(j)?;
    runtime::config(j, Some((&flags, &black_rows)), "")?;
    let stage = Scope::child(j.root, "inventory")?;
    let raw = crate::speedscan::restore_package_maps::inventory::backup(j.tmp, &stage.0)
        .inspect_err(|_| {
            let _ = ui("0", "套件清單驗證失敗，已停止備份");
        })?;
    let inventory = prescan::installed_set(&raw)?
        .into_iter()
        .collect::<Vec<_>>()
        .join("\n");
    log("BACKUP_INVENTORY_MAPS_OK source=single-request refresh=1")?;
    let blacklist = blacklist_counts(&black_rows);
    let custom_paths = if media == "true" {
        descriptor_lines(SessionInput::Media)?
    } else {
        String::new()
    };
    let env = crate::native_ui::env;
    let debug = env("SPEED_DEBUG_RUN_DIR");
    let single = Path::new(entry).join("app_details.json").is_file();
    let remote = !j.protocol.is_empty();
    let stream = stream == "1";
    if stream && !remote {
        return fail("真串流上傳不可用：遠端初始化失敗，已終止");
    }
    if remote {
        j.resolve_endpoint()?;
    }
    let mut destination = transfer::Destination::select(root, entry, stream, false)?;
    let selected_root = destination.root.clone();
    let volume = if destination.usb && !stream {
        Some(Volume::identity(Path::new(&selected_root))?)
    } else {
        None
    };
    let root = Path::new(&selected_root);
    if stream {
        transfer::reset_stream(j)?;
        transfer::early(j)?;
        if updates == "true" {
            destination.prepare(j, true, keep)?;
        }
    }
    fs::write(j.tmp.join(".listver_changed"), b"")?;
    let plan = list_session::backup_plan(
        j,
        &[
            file.clone(),
            text(root)?.into(),
            entry.clone(),
            home.clone(),
            updates.clone(),
            confirmed.clone(),
            extras.clone(),
        ],
        &inventory,
    )?;
    let Some((rows, n)) = plan else {
        return conclude(0);
    };
    for name in [".backup_done", ".update_apks", ".add_apks", ".changed_apps"] {
        fs::write(j.tmp.join(name), b"")?;
    }
    let selection = rows.join("\n");
    let resume = if !single && n > 0 {
        j.begin_resume(
            "backup",
            &format!(
                "{}:{}:{}",
                text(root)?,
                u8::from(stream),
                backup_directory()?
            ),
            &selection,
        )?
    } else {
        String::new()
    };
    if media == "false" {
        ui("0", "「自訂資料夾備份」已關閉，本次不備份自訂資料夾")?;
    }
    let dest = if stream {
        let stage = j.tmp.join(".stream_stage");
        real_dir(&stage)?;
        real_dir(&stage.join(".infra"))?;
        stage.join(".infra/appList.txt")
    } else {
        real_dir(root)?;
        let dst = j.tmp.join(".local_backup_appList.txt");
        unlink(&dst)?;
        for filename in ["appList.json", "appList.txt"] {
            let src = root.join(filename);
            if src.is_file() {
                if super::super::super::applist_web::backup_app_lines(&src)
                    .and_then(|rows| fs::write(&dst, rows))
                    .is_err()
                {
                    unlink(&dst)?;
                    return fail("備份清單更新失敗，原清單已保留");
                }
                break;
            }
        }
        dst
    };
    if !dest.is_file() {
        fs::write(
            &dest,
            "#不需要恢復還原的應用請在開頭使用#注釋 比如：#酷安 com.coolapk.market\n",
        )?;
    }
    let previous = if stream { 0 } else { display::before(root) };
    let mut screen = runtime::Screen::start(j.tmp, enabled(3), !remote && !stream && n != 0);
    let input = crate::android_settings::InputServices::capture(env("SB_ROOT_SOCKET"), |ime| {
        selected_keyboard(&selection, ime)
    })
    .inspect_err(|_| {
        let _ = log("INPUT_SNAPSHOT_UNAVAILABLE");
    })
    .ok();
    let (identity, pkg) = if single {
        let (label, pkg) = super::super::super::profile::regen_identity(&read(
            &Path::new(entry).join("app_details.json"),
        )?)
        .map_err(io::Error::other)?;
        (format!("{label} {pkg}"), pkg)
    } else {
        Default::default()
    };
    if single || n != 0 {
        if prescan::selected_state(j, &debug, &pkg, &selection, direct).is_err() {
            ui("0", "AppState snapshot 預掃失敗，已中止應用備份")?;
            return conclude(2);
        }
        let prepare = |op: &str| -> Result {
            let sizes = op == "sizes";
            let workers = env("SPEEDSCAN_DIRSIZE_WORKERS");
            let paths = j.data_roots();
            let [a, u, d] = [paths.external.clone(), paths.ce.clone(), paths.de.clone()];
            if ![&a, &u, &d].iter().all(|v| Path::new(v).is_absolute()) {
                return Err(invalid());
            }
            let started = Instant::now();
            if op == "local-join" {
                ui("3", "正在掃描既有本地備份變更狀態...")?;
            }
            let result = prescan::prepare(
                j,
                &[
                    op.into(),
                    text(root)?.into(),
                    full.clone(),
                    blackmode.clone(),
                    a,
                    u,
                    d,
                    u8::from(stream).to_string(),
                    entry.clone(),
                    if debug.is_empty() {
                        "-".into()
                    } else {
                        debug.clone()
                    },
                    if sizes { pkg.clone() } else { String::new() },
                    media.clone(),
                    if workers.is_empty() {
                        "auto".into()
                    } else {
                        workers
                    },
                ],
                &selection,
                if sizes { &custom_paths } else { &black_rows },
            );
            let elapsed = started.elapsed();
            let stage = match op {
                "local-fastskip-presize-bundle-v1" => "prepare_local_fast_skip_presize_plan",
                "remote-fastskip-presize-bundle-v1" => "prepare_remote_fast_skip_presize_plan",
                "remote-stream-local-read-plan-v2" => "prepare_remote_fast_skip_map",
                "local-join" => "prepare_local_fast_skip_map",
                _ => "prepare_dir_size_map",
            };
            let rc = u8::from(result.is_err());
            log(&format!(
                "PREPARE_END name={stage} rc={rc} elapsedMs={}",
                elapsed.as_millis()
            ))?;
            if !debug.is_empty() && Path::new(&debug).is_dir() {
                if let Ok(mut file) = fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(Path::new(&debug).join("prepare_timing.tsv"))
                {
                    let _ = writeln!(file, "{stage}\t{rc}\t{}", elapsed.as_millis());
                }
            }
            if op == "local-join" && elapsed.as_millis() >= 1500 {
                ui(
                    "2",
                    &format!("既有本地備份變更掃描完成，用時{}秒", elapsed.as_secs()),
                )?;
            }
            result
        };
        if !single {
            prepare("local-fastskip-presize-bundle-v1")?;
            if stream {
                remote_facts(
                    j,
                    !selection.trim().is_empty(),
                    &mut destination,
                    stream,
                    keep,
                )?;
                prepare("remote-fastskip-presize-bundle-v1")?;
            }
        }
        prepare("sizes")?;
        if single || !stream {
            remote_facts(
                j,
                !selection.trim().is_empty(),
                &mut destination,
                stream,
                keep,
            )?;
        }
        prepare("remote-stream-local-read-plan-v2")?;
        if remote {
            remote_progress("5", "遠端預掃完成")?;
        }
        prepare("local-join")?;
        if !present(&j.tmp.join(".pkg_appstate")) {
            ui("0", "AppState snapshot map缺失")?;
            return conclude(2);
        }
    }
    let started = Instant::now();
    let _icons = if !env("SPEEDBACKUP_WEB_ORIGIN_SOCKET").is_empty()
        && present(&j.tmp.join(".pkg_appstate"))
    {
        let path = PathBuf::from(env("_BACKUP_ICON_DIR"));
        if path.parent() == Some(j.tmp)
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|v| v.starts_with("backup-icons."))
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Some(Scope(path))
        } else {
            None
        }
    } else {
        None
    };
    screen.ready();
    let icon_root = if stream {
        j.tmp.join(".stream_appdetails_bundle")
    } else {
        root.to_owned()
    };
    if let Err(e) = metadata_index::batch_icons(j, &icon_root, true, &pkg, Some(&selection)) {
        log(&format!("BACKUP_ICONS_UNAVAILABLE error={e}"))?;
    }
    let preview = payload_report::preview(
        j,
        &[
            u8::from(stream).to_string(),
            blackmode.clone(),
            u8::from(single).to_string(),
            u8::from(!debug.is_empty()).to_string(),
        ],
        if single { &identity } else { &selection },
        &black_rows,
        full == "true",
    );
    let estimate = match preview {
        Ok(summary) => summary,
        Err(e) => {
            log(&format!(
                "BACKUP_PRESCAN_SIZE_SUMMARY_FAIL stage=compute error={e}"
            ))?;
            payload_report::Estimate::default()
        }
    };
    crate::native_ui::session_notify("progress", &n.to_string(), "0", &tr("開始備份"));
    let publish_rows = if single {
        text(Path::new(Path::new(entry).file_name().ok_or_else(invalid)?))?.to_owned()
    } else {
        selection.clone()
    };
    // The directory plan consumes exactly the rows that survived fast skip.
    let (rows, collapsed_count) = prescan::collapse(
        j,
        &[
            if stream {
                "remote".into()
            } else {
                "local".into()
            },
            u8::from(stream).to_string(),
            entry.clone(),
            full.clone(),
            blackmode.clone(),
            crate::native_ui::env("Compression_method"),
        ],
        selection,
    )?;
    if stream && !rows.trim().is_empty() {
        let prepared = match j.protocol.as_str() {
            "webdav" => transfer::dav_dirs(
                j,
                &crate::native_ui::env("SPEEDBACKUP_WEBDAV_PREPARE_DIRS_TIMEOUT_SEC"),
                &crate::native_ui::env("SPEEDBACKUP_WEBDAV_PREPARE_DIRS_PROGRESS_SLICE_MS"),
                &rows,
            ),
            "smb" => transfer::smb_dirs(j, &rows),
            _ => return Err(invalid()),
        };
        if prepared.is_err() {
            if j.failed_transfer()? {
                return conclude(126);
            }
            log("STREAM_DIR_BATCH_PREPARE_WARN action=per-upload-check")?;
        }
    }
    let message = "正在啟動備份守護 session（live-safe：只守護當前 App）";
    ui("3", message)?;
    log(&format!(
        "PROGRESS_HINT tag=backup_batch_guard_prewarm msg={}",
        tr(message)
    ))?;
    let batch = guard::BackupBatch::open(j);
    if !matches!(
        env("SPEEDBACKUP_PROCESS_OBSERVER_GUARD").as_str(),
        "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
    ) {
        ui("2", "事件驅動守護已啟用（cgroup優先，失敗才瞬殺）")?;
    }
    if full == "true" {
        if let Err(e) = guard::observe(j, false, &rows, &black_rows) {
            log(&format!("BACKUP_GUARD_BATCH_UNAVAILABLE error={e}"))?;
        }
    }
    let remaining = collapsed_count.unwrap_or(n);
    log(&format!(
        "BACKUP_PREAPP_FULL_TIMING elapsedMs={} remaining={remaining} clock=monotonic",
        started.elapsed().as_millis()
    ))?;
    if stream {
        fs::write(j.tmp.join(".appdetails_expected"), "")
            .trace("backup.details.init", ".appdetails_expected")?;
    }
    let parallel = matches!(pool.as_str(), "2" | "3")
        && remaining > 1
        && !remote
        && !stream
        && !single
        && !batch.active();
    let dispatched = if parallel {
        match parallel_apps(
            j,
            root,
            &rows,
            remaining,
            BatchOptions {
                full: full == "true",
                exclude: blackmode == "true",
                protect_active: enabled(4),
                volume,
                limit: pool,
                blacklist: &blacklist,
                entry,
                resume: &resume,
            },
        ) {
            Ok(status) => status,
            Err(err) => {
                eprintln!("backup pool: {err}");
                Some(1)
            }
        }
    } else {
        None
    };
    let mut app_failed = dispatched == Some(POOL_PARTIAL);
    let rc = if let Some(status) = dispatched {
        if app_failed {
            0
        } else {
            status
        }
    } else {
        let env = crate::native_ui::env;
        let freezer = env("SPEEDBACKUP_CGROUP_FREEZER");
        let net = env("SPEEDBACKUP_UID_NETBLOCK_POLICY");
        let mut job = Run {
            volume,
            total: remaining,
            usb: destination.usb,
            protect_active: enabled(4),
            receipts: Default::default(),
            audio: Default::default(),
            tmp: j.tmp,
            backup: root,
            remote,
            stream,
            full: full == "true",
            exclude: blackmode == "true",
            resume: &resume,
            per_app: per_app == "1",
            freezer: &freezer,
            network: &net,
            blacklist,
        };
        match run_apps(j, &mut job, Path::new(entry), &rows, 1, 1, remaining) {
            Ok(partial) => {
                app_failed = partial.is_some();
                0
            }
            Err(err) => {
                eprintln!("backup dispatch: {err}");
                1
            }
        }
    };
    let interrupted = stream && (!stream_running() || j.transfer_reason() == "stream_interrupted");
    let rc = if interrupted { 130 } else { rc };
    if rc != 0 {
        {
            checkpoint_partial(j, root, &dest, home, stream, &rc.to_string(), interrupted);
            // finish_backup in stream mode only merges the local staged list.
            // Never enter remote publication or run another transfer after cancellation.
            if interrupted {
                let _ = batch.stop();
                let _ = estimate.finish(j);
                let _ = log("STREAM_BACKUP_CANCELLED action=local_checkpoint_only");
                return conclude(130);
            }
            let _ = operation_problem("local_backup_worker_failed");
            let _ = guard::backup_warning(j);
            let _ = estimate.finish(j);
        }
        let _ = batch.stop();
        return conclude(rc);
    }
    let [updated, same, added] = j.accounting.totals();
    drop(input);
    display::report(j, &updated, &same, &added, remaining)?;
    let merged = list_session::finish_backup(j, root, &dest, home, stream);
    if let Err(e) = &merged {
        log(&format!("BACKUP_LIST_FAILED error={e}"))?;
    }
    batch.stop()?;
    for key in [".backup_done", ".update_apks", ".add_apks"] {
        let _ = unlink(&j.tmp.join(key));
    }
    let mut failed = app_failed || merged.is_err();
    let mut fatal_code = 0;
    if stream {
        if !j.failed_transfer()? && metadata_index::checkpoint(j, destination.missing).is_err() {
            failed = true;
            if !j.failed_transfer()? {
                j.stop_transfer(
                    "app_details_bundle.tar.zst",
                    1,
                    "appdetails_bundle_checkpoint_failed",
                )?;
            }
        }
        fatal_code = if j.failed_transfer()? { 126 } else { 0 };
    }
    if media == "true" && !single && fatal_code == 0 {
        if let Err(e) = self::media(
            j,
            &[
                "batch".into(),
                text(root)?.into(),
                if stream { "1" } else { "0" }.into(),
                crate::native_ui::env("_SPEEDBACKUP_ROOT_MANAGER"),
            ],
            &custom_paths,
            destination.usb,
        ) {
            failed = true;
            log(&format!("BACKUP_MEDIA_FAILED error={e}"))?;
        }
        if stream {
            fatal_code = if j.failed_transfer()? { 126 } else { 0 };
        }
    }
    if !single && !stream && !failed {
        let mut list = root.join("appList.json");
        if !list.is_file() {
            list = dest.clone();
        }
        if let Err(e) = local_session::orphans(j, root, &list, None) {
            log(&format!(
                "ORPHAN_BACKUP_CLEANUP_SKIP context=backup_after_local error={e}"
            ))?;
        }
    }
    if fatal_code != 0 {
        ui(
            "0",
            "本輪已因遠端中斷進入快速中止收尾，略過 wifi/tools/遠端統計",
        )?;
    } else {
        let dir = if stream {
            j.tmp.join(".stream_stage/wifi")
        } else {
            root.join("wifi")
        };
        if let Err(e) = system_session::backup_system(j, root, &dir, stream, wifi) {
            log(&format!("BACKUP_SYSTEM_FAILURE error={e}"))?;
            failed = true;
            operation_problem("system_backup_failed")?;
        }
    }
    drop(screen);
    display::failures(j)?;
    if !stream {
        display::size(root, previous)?;
    }
    if stream && fatal_code == 0 {
        fatal_code = if j.failed_transfer()? { 126 } else { 0 };
    }
    if fatal_code != 0 {
        let reason = j.transfer_reason();
        ui(
            "0",
            if reason.starts_with("appdetails_bundle_") {
                "批量備份因 metadata 安全檢查或索引更新失敗而停止，請查看 APPDETAILS_BUNDLE_AUDIT 診斷"
            } else {
                "批量備份因遠端連線變更／中斷而停止，請確認遠端連線後重新執行"
            },
        )?;
    }
    ui(
        "",
        &format!(
            "備份結束時間{}",
            crate::speedscan::debug_archive::local_stamp().unwrap_or_default()
        ),
    )?;
    display::finished("批量備份開始到結束", 100, false);
    if present(&j.tmp.join(".backup_manifest")) {
        let base = if remote {
            backup_directory()?
        } else {
            String::new()
        };
        let strict = env("SPEEDBACKUP_STREAM_MANIFEST_STRICT_RELIST");
        let args = [
            text(root)?.to_owned(),
            base,
            u8::from(stream).to_string(),
            method.clone(),
            strict,
        ];
        if let Err(e) = j.isolated("manifest", |scope| payload_report::manifest(scope, &args)) {
            log(&format!("BACKUP_MANIFEST_FAILED error={e}"))?;
            failed = true;
        }
    }
    if stream && fatal_code == 0 {
        fatal_code = if j.failed_transfer()? { 126 } else { 0 };
    }
    if Path::new(&file).is_file() {
        prescan::align_generated(Path::new(&file))?;
    }
    let published = root.join("appList.json");
    let target = if !stream && published.is_file() {
        &published
    } else {
        &dest
    };
    if target.is_file() {
        prescan::align_generated(target)?;
    }
    let removed = per_app == "1" && !matches!(keep.as_str(), "1" | "true" | "True" | "TRUE");
    if !stream && (!remote || (!removed && j.accounting.changed())) && health(j, root).is_err() {
        failed = true;
    }
    if let Some(volume) = volume {
        volume.verify(root)?;
    }
    if let Err(e) = finish_remote(
        j,
        root,
        Some(&publish_rows),
        stream,
        per_app,
        matches!(wifi.as_str(), "1" | "true"),
        &destination.before,
    ) {
        failed = true;
        log(&format!("REMOTE_CLEANUP_FAILED error={e}"))?;
    }
    transfer::finish_watch(j)?;
    if stream && fatal_code == 0 {
        fatal_code = if j.failed_transfer()? { 126 } else { 0 };
    }
    guard::backup_warning(j)?;
    failed |= estimate.finish(j).is_err();
    j.accounting.audio_summary()?;
    failed |= !j.accounting.valid();
    let rc = exit_status(fatal_code, failed);
    if rc != 0 {
        ui("0", "批量備份部分完成或失敗，請查看本輪失敗／未完成項目")?;
    } else {
        ui("3", "備份項目處理完畢，正在確認作業結果…")?;
    }
    conclude(rc)
}

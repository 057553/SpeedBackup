//! Serialize each payload's related fields in one document before releasing its receipt.
use super::*;
use crate::speedscan::{profile, publish_file, workflow};
pub(super) use profile::BackupEdit as Edit;

fn elapsed(seconds: u64) -> String {
    let minutes = seconds / 60 % 60;
    let hours = seconds / 3600 % 24;
    match seconds {
        0..60 => format!("{seconds}秒前"),
        60..3600 => format!("{minutes}分鐘前"),
        3600..86400 if minutes == 0 => format!("{hours}小時前"),
        3600..86400 => format!("{hours}小時{minutes}分前"),
        _ => format!("{}天{hours}小時{minutes}分前", seconds / 86400),
    }
}
pub(super) fn last_backup(date: &str) -> Result {
    let when = crate::speedscan::debug_archive::since_backup(date)
        .map(elapsed)
        .unwrap_or_else(|| date.to_owned());
    ui("", &format!("上次備份時間{when}"))
}
#[test]
fn relative_display_keeps_minute_boundaries() {
    assert_eq!(elapsed(59), "59秒前");
    assert_eq!(elapsed(60), "1分鐘前");
    assert_eq!(elapsed(3600), "1小時前");
    assert_eq!(elapsed(90061), "1天1小時1分前");
    assert!(crate::speedscan::debug_archive::since_backup("invalid").is_none());
}
fn load(path: &Path) -> Result<String> {
    std::io::read_to_string(workflow::read_regular(path)?)
}
pub(super) fn snapshot(path: &Path) -> Result<Option<profile::BackupMetadata>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    profile::BackupMetadata::from_text(&load(path)?, false)
        .map(Some)
        .ok_or_else(invalid)
}
pub(super) fn seed(path: &Path, source: &Path) -> Result {
    let before = load(path)?;
    let after = load(source)?;
    profile::BackupMetadata::from_text(&after, true).ok_or_else(invalid)?;
    commit(path, &before, &after)
}
pub(super) fn finalize(j: &Session, name: &str, pkg: &str, path: &Path) -> Result<bool> {
    if !present(path) {
        return Ok(false);
    }
    normalize(path)?;
    if !present(path) {
        return Ok(false);
    }
    metadata_index::stage_one(j, name, pkg, path)?;
    Ok(true)
}
// Detach the candidate first. Never unlink the live name after a separate content check.
fn retire_empty(path: &Path, before: &str) -> Result {
    use crate::speedscan::local_backup_manage::move_new;
    let dir = path.parent().ok_or_else(invalid)?;
    let parked = dir.join(format!(".app_details.empty.{}", std::process::id()));
    move_new(path, &parked)?;
    if !load(&parked).is_ok_and(|body| body == before) {
        move_new(&parked, path).map_err(|e| {
            error(&format!(
                "metadata conflict, preserved {}: {e}",
                parked.display()
            ))
        })?;
        return Err(error("metadata changed before retirement"));
    }
    fs::remove_file(parked)?;
    fs::File::open(dir)?.sync_all()
}
fn commit(path: &Path, before: &str, after: &str) -> Result {
    if before == after {
        return Ok(());
    }
    let mut check = || {
        if load(path)? != before {
            return Err(error("metadata changed during backup"));
        }
        Ok(())
    };
    if after.is_empty() {
        check()?;
        return retire_empty(path, before);
    }
    publish_file::publish_bytes_guarded(
        after.as_bytes(),
        path,
        None,
        publish_file::auto_preserve(path)?,
        &mut check,
    )
    .map(drop)
}
pub(super) fn update(path: &Path, edit: Edit<'_>) -> Result {
    let before = load(path)?;
    let after = profile::edit_backup(&before, edit).map_err(io::Error::other)?;
    commit(path, &before, &after)
}
pub(super) fn normalize(path: &Path) -> Result {
    if path.try_exists()? {
        update(path, Edit::Normalize)?;
        if let Some(parent) = path.parent() {
            for child in fs::read_dir(parent)? {
                let child = child?;
                let name = child.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("app_details.json.pre")
                    && name.ends_with(".bak")
                    && child.file_type()?.is_file()
                {
                    let _ = fs::remove_file(&child.path());
                }
            }
        }
    }
    Ok(())
}
pub(super) fn state(j: &Session, folder: &Path, label: &str, pkg: &str) -> Result<bool> {
    let path = folder.join("app_details.json");
    let apply = || -> Result {
        let before = load(&path)?;
        let map = j.tmp.join(".pkg_appstate");
        if let Some(next) =
            profile::state_update(&before, label, text(&map)?, pkg).map_err(io::Error::other)?
        {
            commit(&path, &before, &next.document)?;
            if next.missing {
                ui("2", "寫入統一AppState快照")?;
            } else {
                let _ = appstate_run::diff_text(
                    j,
                    &next.previous,
                    &next.current,
                    &crate::native_ui::env("SPEED_DEBUG_DEX_HUMAN_LOG"),
                );
            }
            j.accounting.mark(j.tmp, Some(label))?;
            ui("1", "備份統一AppState快照成功")?;
            log(&format!("OK: {}", tr("備份統一AppState快照")))?;
        }
        Ok(())
    };
    if let Err(e) = apply() {
        eprintln!("profile {pkg}: {e}");
        j.accounting.merge([0, 0, 0, 0, 1, 0])?;
        operation_problem("appstate_failed")?;
        ui_raw(
            "0",
            &format!("{} {pkg}", tr("AppState快照讀取或持久化裁剪失敗:")),
        )?;
        return Ok(false);
    }
    Ok(true)
}
#[test]
fn conflicting_metadata_is_never_overwritten() -> Result {
    let root = std::env::temp_dir().join(format!("profile-commit-{}", std::process::id()));
    fs::create_dir(&root)?;
    let path = root.join("app_details.json");
    fs::write(&path, "{}")?;
    assert!(commit(&path, "stale", "updated").is_err());
    assert_eq!(load(&path)?, "{}");
    assert!(retire_empty(&path, "stale").is_err());
    assert_eq!(load(&path)?, "{}");
    update(
        &path,
        Edit::Apk {
            label: "Fixture",
            pkg: "com.fixture",
            version: "12",
            input: "10",
        },
    )?;
    assert!(load(&path)?.contains("com.fixture"));
    fs::remove_file(path)?;
    fs::remove_dir(root)
}

// Only retain whether a second line was present, never alias names. The
// keystore query is advisory. Unknown results preserve existing metadata.
fn list_keystore(uid: u32) -> Result<bool> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("/system/bin/keystore_cli_v2");
    cmd.arg("list").uid(uid).gid(uid);
    let mut lines = KeystoreLines::default();
    read_tool(cmd, |chunk| {
        lines.consume(chunk);
        Ok(())
    })?;
    Ok(lines.multiple)
}
#[derive(Default)]
struct KeystoreLines {
    newline: bool,
    multiple: bool,
}
impl KeystoreLines {
    fn consume(&mut self, chunk: &[u8]) {
        for &byte in chunk {
            if byte == b'\n' {
                self.newline = true
            } else if self.newline {
                self.multiple = true;
                break;
            }
        }
    }
}
#[test]
fn keystore_count_matches_trimmed_command_output() {
    let mut lines = KeystoreLines::default();
    lines.consume(b"heading\n\n");
    assert!(!lines.multiple);
    lines.consume(b"entry\n");
    assert!(lines.multiple);
}
pub(super) fn keystore(pkg: &str, uid: &str) -> Option<bool> {
    let uid = uid
        .parse::<u32>()
        .ok()
        .filter(|u| *u > 0 && *u <= i32::MAX as u32)?;
    let user = startup::user().ok()?.parse::<u32>().ok()?;
    if uid / 100000 != user {
        return None;
    }
    match list_keystore(uid) {
        Ok(false) => {
            // A numeric UID switch cannot attest the app's SELinux context.
            // An empty listing must not erase a known positive from an earlier scan.
            let _=log(&format!("KEYSTORE_SCAN_SKIP package={pkg} uid={uid} backend=uid reason=empty metadata=unknown action=preserve"));
            None
        }
        Ok(value) => {
            let _ = log(&format!(
                "KEYSTORE_SCAN_OK package={pkg} uid={uid} backend=uid metadata=known"
            ));
            Some(value)
        }
        Err(e) => {
            let _=log(&format!("KEYSTORE_SCAN_SKIP package={pkg} uid={uid} backend=uid reason={:?} metadata=unknown action=preserve",e.kind()));
            None
        }
    }
}

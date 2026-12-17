//! Local backup manager: the editor selects from a fixed snapshot. It never supplies a path.
use super::super::{comm, media_stem, Extras};
use super::*;
use crate::speedscan::{local_backup_manage as local, local_bundle, remote_health};
use serde_json::Value;
use std::collections::BTreeMap;

struct Preview<'a> {
    token: &'a str,
    items: Vec<&'a str>,
}
fn preview(data: &str) -> Result<Preview<'_>> {
    let mut lines = data.lines();
    let mut header = lines.next().ok_or_else(invalid)?.split('\t');
    if header.next() != Some("count") {
        return Err(invalid());
    }
    let count = header
        .next()
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or_else(invalid)?;
    let token = header.next().ok_or_else(invalid)?;
    if count == 0 || !digest(token) || header.next().is_some() {
        return Err(invalid());
    }
    let items = lines
        .map(|row| {
            row.strip_prefix("item\t")
                .filter(|s| !s.is_empty() && clean(s))
                .ok_or_else(invalid)
        })
        .collect::<Result<Vec<_>>>()?;
    if items.len() != count {
        return Err(invalid());
    }
    Ok(Preview { token, items })
}

fn authorize<'a>(
    plan: &Preview<'a>,
    mut ask: impl FnMut(&[&str]) -> Result<bool>,
    refresh: impl FnOnce() -> Result,
) -> Result<Option<&'a str>> {
    for prompt in [
        ["是否清理這些已卸載 App 的本機備份?", "清理", "保留"],
        [
            "二次確認：將刪除上述備份資料夾並從應用清單（appList.json）移除",
            "確認刪除",
            "取消",
        ],
    ] {
        if !ask(&prompt)? {
            return Ok(None);
        }
    }
    refresh()?;
    Ok(Some(plan.token))
}
pub(super) fn orphans(j: &Session, root: &Path, list: &Path, hint: Option<&Path>) -> Result {
    use crate::speedscan::{backup_helpers::orphan_action, debug_archive::local_stamp};
    if !root.is_dir() || !crate::speedscan::applist_web::session_interactive() {
        return Ok(());
    }
    let context = if hint.is_some() {
        "restore_list_regen"
    } else {
        "backup_after_local"
    };
    let report = j.debug.join("orphan_backup_cleanup.log");
    let mut fields = [
        "orphan-backup-preview".into(),
        text(root)?.into(),
        text(&j.tmp.join(".installed_pkgs"))?.into(),
        hint.map(text).transpose()?.unwrap_or("-").into(),
        context.into(),
        text(&report)?.into(),
        text(list)?.into(),
        "membership".into(),
    ];
    let mut output = Vec::new();
    let installed =
        || crate::speedscan::restore_package_maps::inventory::refresh_map(j.tmp, "installed");
    if hint.is_none() && installed().is_ok() {
        orphan_action(&fields, &mut output)?;
        if output.is_empty() {
            return Ok(());
        }
        output.clear();
    }
    installed()?;
    fields[7] = local_stamp()?;
    orphan_action(&fields, &mut output)?;
    if output.is_empty() {
        return Ok(());
    }
    let body = String::from_utf8(output).map_err(io::Error::other)?;
    let plan = preview(&body)?;
    let count = plan.items.len();
    log(&format!(
        "ORPHAN_BACKUP_SCAN context={context} count={count} base={}",
        fields[1]
    ))?;
    crate::native_ui::required(&tr(&format!(
        "偵測到 {count} 個已卸載 App 的本機備份孤兒項:"
    )))?;
    for item in &plan.items {
        crate::native_ui::required(item)?;
    }
    let token = authorize(
        &plan,
        |prompt| confirm(prompt[0], prompt[1], prompt[2]),
        || {
            if installed().is_ok() {
                Ok(())
            } else {
                fail("無法重新確認已安裝應用，已取消清理，未刪除備份")
            }
        },
    )?;
    let Some(token) = token else {
        return log(&format!(
            "ORPHAN_BACKUP_CLEANUP_CANCEL context={context} count={count}"
        ));
    };
    fields[0] = "orphan-backup-delete".into();
    fields[7] = token.into();
    let mut events = Vec::new();
    let result = orphan_action(&fields, &mut events);
    // orphan_action is also a CLI that publishes a buffered deletion receipt.
    for row in std::str::from_utf8(&events)
        .map_err(io::Error::other)?
        .lines()
    {
        let (tag, text) = row.split_once('\t').ok_or_else(invalid)?;
        show_row(tag, text)?;
    }
    if result.is_err() {
        ui("0", "孤兒備份清理未完整完成，請重新掃描並查看除錯日誌")?;
    }
    result
}
#[test]
fn literal_orphan_preview() -> Result {
    let raw = format!(
        "count\t1\t{}\nitem\t$(echo injected) [com.gone]\n",
        "a".repeat(64)
    );
    assert_eq!(preview(&raw)?.items, ["$(echo injected) [com.gone]"]);
    assert!(preview(&raw.replace("count\t1", "count\t2")).is_err());
    assert!(preview(&raw.replace("item\t", "log\t")).is_err());
    Ok(())
}
#[test]
fn orphan_confirmation_requires_fresh_inventory() -> Result {
    let raw = format!("count\t1\t{}\nitem\tA [com.gone]\n", "a".repeat(64));
    let plan = preview(&raw)?;
    for approvals in 0..=2 {
        let mut prompts = 0;
        let mut refreshed = false;
        let got = authorize(
            &plan,
            |_| {
                prompts += 1;
                Ok(prompts <= approvals)
            },
            || {
                refreshed = true;
                Ok(())
            },
        )?;
        assert_eq!(prompts, (approvals + 1).min(2));
        assert_eq!(refreshed, approvals == 2);
        assert_eq!(got, (approvals == 2).then_some(plan.token));
    }
    assert!(authorize(&plan, |_| Ok(true), || Err(invalid())).is_err());
    Ok(())
}

type Evidence = BTreeMap<String, Vec<(String, String, Value)>>;
fn collect(root: &fs::File) -> Result<(String, Evidence)> {
    let mut items = Extras::default();
    let mut files = Evidence::new();
    for group in ["communications", "wifi", "Media"] {
        let path = local::fd_path(root).join(group);
        let folder = match local::directory(&path) {
            Ok(x) => x,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue
            }
            Err(e) if e.raw_os_error() == Some(40) => continue,
            Err(e) => return Err(e),
        };
        for file in fs::read_dir(local::fd_path(&folder))? {
            let file = file?;
            let Ok(name) = file.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.') || name.chars().any(char::is_control) {
                continue;
            }
            let m = file.metadata()?;
            if !m.is_file() {
                continue;
            }
            let key = match group {
                "communications" if comm(&name, "calls") => "@manage:calls".into(),
                "communications" if comm(&name, "messages") => "@manage:messages".into(),
                "wifi" => "@manage:wifi".into(),
                "Media" if media_stem(&name).is_some() => format!("@manage:media:{name}"),
                _ => continue,
            };
            items.add(group, &name);
            files
                .entry(key)
                .or_default()
                .push((group.into(), name, local::stamp(&m)));
        }
    }
    for list in files.values_mut() {
        list.sort_by(|a, b| a.1.cmp(&b.1));
    }
    let mut out = Vec::new();
    items.emit(&mut out)?;
    Ok((String::from_utf8(out).map_err(|_| invalid())?, files))
}
fn purge(root: &fs::File, files: &[(String, String, Value)]) -> Result {
    let group = &files.first().ok_or_else(invalid)?.0;
    let path = local::fd_path(root).join(group);
    let folder = local::directory(&path)?;
    let base = local::fd_path(&folder);
    // Validate every member before the first unlink and recheck each at removal.
    for (g, name, original) in files {
        let now = base.join(name).symlink_metadata()?;
        if g != group || !now.is_file() || local::stamp(&now) != *original {
            return Err(invalid());
        }
    }
    for (g, name, original) in files {
        let file = base.join(name);
        let now = file.symlink_metadata()?;
        if g != group || !now.is_file() || local::stamp(&now) != *original {
            return Err(invalid());
        }
        fs::remove_file(file)?;
    }
    local::sync_directory(&folder)?;
    if local::id(&folder.metadata()?) == local::id(&path.symlink_metadata()?) {
        let _ = fs::remove_dir(path);
    }
    Ok(())
}
fn reason(stage: &str, index: Option<&str>, e: &io::Error) -> String {
    let errno = e.raw_os_error().unwrap_or(0);
    let step = match (index, stage) {
        (Some(_), _) => "核對備份索引",
        (_, s) if s.starts_with("CHILD_") || s == "ENUMERATE" => "掃描備份子目錄",
        (_, "ROOT_RESTAT") => "重新核對備份目錄",
        (_, s) if s.starts_with("ROOT_") => "開啟選定目錄",
        (_, s) if s.starts_with("WORK_") => "建立管理暫存區",
        _ => "儲存清單快照",
    };
    let message = match (errno, e.to_string().as_str()) {
        (_, "metadata exceeds size limit") => "備份索引超過管理清單的大小上限。",
        (_, "backup index changed while reading") => {
            "讀取清單期間備份索引已變動，請稍後重新開啟管理。"
        }
        (_, s) if s.starts_with("invalid backup root") => {
            "選取的路徑無法作為備份目錄，請重新選取備份位置。"
        }
        (_, "not a regular file") => "備份索引不是一般檔案，無法建立管理清單。",
        (2, _) => "建立管理清單時找不到所需的目錄或檔案。",
        (13, _) => "系統拒絕存取建立管理清單所需的目錄或索引。",
        (20 | 40, _) => "備份路徑或索引包含無法安全開啟的目錄元件或連結。",
        (28, _) => "沒有足夠空間建立管理清單的暫存副本。",
        _ => "本機備份管理無法建立清單。",
    };
    let code = index.map_or_else(|| stage.to_owned(), |i| format!("INDEX_{i}_{stage}"));
    format!("{message} 尚未刪除任何備份。失敗步驟：{step}（{code}/{errno}）。")
}

pub(super) fn guard(scopes: &[String]) -> Result<(PathBuf, bool)> {
    let files = PathBuf::from(crate::native_ui::env("SPEEDBACKUP_FILES"));
    if !files.is_absolute() {
        return Err(invalid());
    }
    let store = files.join(".speedbackup/backup-management");
    match store.join("active").symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((store, false)),
        Err(e) => return Err(e),
        Ok(m) => {
            navigation::answer(130);
            if !m.is_file() {
                return Err(invalid());
            }
        }
    }
    local::guard(&store, scopes).inspect_err(|_| {
        let _ = ui(
            "0",
            "上次本地備份管理尚未復原。請接回原儲存裝置，保留交易記錄後重試",
        );
    })?;
    Ok((store, true))
}

struct JournalWork(PathBuf);
impl JournalWork {
    fn allocate(store: &Path) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(store)?;
        if !store.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        let mut random = fs::File::open("/dev/urandom")?;
        for _ in 0..16 {
            let mut bytes = [0u8; 4];
            std::io::Read::read_exact(&mut random, &mut bytes)?;
            let path = store.join(format!("op.{:08x}", u32::from_ne_bytes(bytes)));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(invalid())
    }
}
impl Drop for JournalWork {
    fn drop(&mut self) {
        let Some(store) = self.0.parent() else { return };
        if store
            .join("active")
            .symlink_metadata()
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}
#[test]
fn private_work_is_retained_for_recovery() -> Result {
    let scope = Scope::child(&std::env::temp_dir(), "journalwork")?;
    let store = scope.0.join("manage");
    let job = JournalWork::allocate(&store)?;
    let scratch = job.0.clone();
    drop(job);
    assert!(!scratch.exists());
    let job = JournalWork::allocate(&store)?;
    let pending = job.0.clone();
    fs::write(store.join("active"), "pending")?;
    drop(job);
    assert!(pending.is_dir());
    Ok(())
}

pub(super) fn run(j: &Session, args: &[String]) -> Result {
    let [source, conf, key, zstd] = args else {
        return Err(invalid());
    };
    let current = || key.len() == 64 && remote_health::target_key(Path::new(conf)) == *key;
    if !current() {
        return fail("備份來源已變更，請重新選擇");
    }
    navigation::begin();
    let (store, _) = guard(&["--exclusive".into()])?;
    let transaction = JournalWork::allocate(&store)?;
    let work = transaction.0.clone();
    let finish = |failed: bool| {
        drop(transaction);
        if current() && navigation::local_receipt(Path::new(source), &store, &work, failed).is_err()
        {
            let _ = log("LOCAL_MANAGE_RECEIPT_UNAVAILABLE");
        }
        if failed {
            Err(error("local backup planning failed"))
        } else {
            Ok(())
        }
    };
    let work = work.as_path();
    let mut stage = "ROOT_ALIAS";
    let mut index = None;
    if let Err(e) = local::plan_at(Path::new(source), work, &mut stage, &mut index) {
        let msg = reason(stage, index, &e);
        log(&format!(
            "LOCAL_BACKUP_PLAN_FAILED stage={stage} reason={msg}"
        ))?;
        ui("0", &msg)?;
        if let Some(file) = std::env::var_os("_UI_FAILURE_FILE").filter(|v| !v.is_empty()) {
            let _ = fs::write(file, format!("{}\n", tr(&msg)));
        }
        return finish(true);
    }
    let snap = local::read_json(&work.join("snapshot.json"))?;
    let root = local::snapshot_root(&snap)?;
    let (more, files) = collect(&root)?;
    let displayed = read(&work.join("candidates.tsv"))? + &more;
    if displayed.is_empty() {
        return ui("2", "此目錄沒有可管理的備份項目");
    }
    let list = work.join("selected.tsv");
    local::write_new(&list, displayed.as_bytes())?;
    if j.pick_backups(&list, source, "", "", "", "", true)? != 0 {
        return Err(invalid());
    }
    let picked = read(&list)?;
    if picked.is_empty() {
        ui("2", "已取消，沒有刪除備份")?;
        return finish(false);
    }
    verify_picks(&displayed, &picked)?;
    let mut apps = String::new();
    let mut extras = Vec::new();
    let mut unique = BTreeSet::new();
    crate::native_ui::required(&format!("{}{}", tr("本地備份資料夾："), source))?;
    for row in picked.lines() {
        if !unique.insert(row) {
            return Err(invalid());
        }
        let (label, pkg) = row.split_once('\t').ok_or_else(invalid)?;
        if pkg.starts_with("@manage:") {
            if !files.contains_key(pkg) {
                return Err(invalid());
            }
            extras.push((label, pkg));
            crate::native_ui::required(label)?;
        } else {
            apps.push_str(row);
            apps.push('\n');
            crate::native_ui::required(&format!("{label} [{pkg}]"))?;
        }
    }
    let count = unique.len();
    if count == 0 {
        return Err(invalid());
    }
    if !confirm(
        &format!("是否刪除上列 {count} 項本地備份？"),
        "繼續",
        "保留",
    )? || !confirm(
        &format!("二次確認：永久刪除所選的 {count} 項本地備份並更新索引？"),
        "確認刪除",
        "取消",
    )? {
        navigation::answer(21);
        return finish(false);
    }
    if read(&list)? != picked || !current() {
        return fail("備份來源已變更，已取消刪除");
    }
    if !apps.is_empty() {
        fs::remove_file(&list)?;
        local::write_new(&list, apps.as_bytes())?;
        if local::prepare_lists(work).is_err() {
            return fail("無法核對選取的本地備份與索引，尚未刪除任何備份。");
        }
        if local_bundle::prepare(work, Path::new(zstd)).is_err() {
            return fail("無法準備更新後的備份索引封存，尚未刪除任何備份。");
        }
        if read(&list)? != apps || !current() {
            return fail("備份來源已變更，已取消刪除");
        }
        log("LOCAL_DELETE_TRANSACTION_BEGIN")?;
        if let Err(e) = local::commit(work) {
            return fail(&format!(
                "本地備份交易：{}",
                e.to_string().lines().next().unwrap_or("無法確認結果")
            ));
        }
    }
    if !extras.is_empty() {
        if !apps.is_empty() {
            let _ = ui("1", "已刪除選取的應用備份並更新索引，正在處理附加項目。");
        }
        if !current() {
            return fail("備份來源已變更，已取消刪除附加項目");
        }
        let Ok(reopened) = local::snapshot_root(&snap) else {
            return fail("無法重新開啟備份來源，未刪除附加項目");
        };
        let Ok((_, now)) = collect(&reopened) else {
            return fail("無法核對附加項目，未刪除附加項目");
        };
        let mut failed = 0;
        for &(label, pkg) in &extras {
            if files.get(pkg).is_some_and(|originals| {
                now.get(pkg) == Some(originals) && purge(&reopened, originals).is_ok()
            }) {
                let _ = ui_raw("1", &format!("{}{label}", tr("已刪除本地備份: ")));
            } else {
                failed += 1;
                let _ = ui_raw("0", &format!("{}{label}", tr("刪除本地備份失敗: ")));
            }
        }
        if failed > 0 {
            return fail(&format!(
                "本地備份管理完成（部分附加項目刪除失敗：成功 {}、失敗 {failed}）",
                extras.len() - failed
            ));
        }
    }
    let _ = ui(
        "1",
        &format!("已刪除所選 {count} 項本地備份，清單與索引已更新"),
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_extra_scope() -> Result {
        let temp = Scope::child(&std::env::temp_dir(), "extras")?;
        let media = temp.0.join("Media");
        fs::create_dir(&media)?;
        fs::write(media.join("keep.json"), "x")?;
        fs::write(media.join("a.tar"), "x")?;
        std::os::unix::fs::symlink("a.tar", media.join("b.tar"))?;
        let root = local::directory(&temp.0)?;
        let (rows, map) = collect(&root)?;
        assert_eq!(rows, "a\t@manage:media:a.tar\n");
        let files = map.get("@manage:media:a.tar").ok_or_else(invalid)?;
        fs::write(media.join("a.tar"), "changed")?;
        assert!(purge(&root, files).is_err());
        let (_, fresh) = collect(&root)?;
        purge(&root, fresh.get("@manage:media:a.tar").ok_or_else(invalid)?)?;
        assert!(media.join("keep.json").exists() && !media.join("a.tar").exists());
        Ok(())
    }
}

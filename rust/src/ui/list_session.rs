//! Foreground list generation and update selection. Only Dex inventory and UI
//! operations cross the launcher boundary. Publish against the input snapshot.
use super::super::super::{profile, publish_file, restore_catalog};
use super::*;
use crate::applist::{self, MergeReport};

pub(super) fn snapshot(path: &Path) -> Result<Option<String>> {
    match path.symlink_metadata() {
        Ok(m) if m.is_file() => applist::read(text(path)?)
            .map(Some)
            .map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(invalid()),
    }
}
pub(super) fn commit(path: &Path, before: Option<&str>, after: &str) -> Result {
    if after.len() > 16 * 1024 * 1024 || after.contains('\0') {
        return Err(invalid());
    }
    publish_file::publish_bytes_guarded(
        after.as_bytes(),
        path,
        None,
        publish_file::auto_preserve(path)?,
        &mut || {
            if snapshot(path)?.as_deref() != before {
                return Err(error("application list changed during merge"));
            }
            Ok(())
        },
    )?;
    Ok(())
}
fn record(path: &Path, data: &str) -> Result {
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data.as_bytes())?;
    f.sync_all()
}
fn guide() -> String {
    format!(
        "{}\n{}\n",
        tr("#不需要備份的應用請在開頭使用#注釋 比如：#酷安 com.coolapk.market（忽略安裝包和資料）"),
        tr("#不需要備份資料的應用請在開頭使用!注釋 比如：!酷安 com.coolapk.market（僅忽略資料）")
    )
}
fn clean_guide(input: &str) -> String {
    let mut out = guide();
    for line in input.split_terminator('\n') {
        let l = line.trim_start_matches([' ', '\t']);
        if l.starts_with('#')
            && (l.contains("不需要備份") || l.contains("不需要备份"))
            && l.contains("酷安")
            && l.contains("com.coolapk.market")
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}
#[derive(Default, Debug, PartialEq)]
struct Counts {
    printed: usize,
    filtered: usize,
    xposed: usize,
    black: usize,
    existing: usize,
    commented: usize,
    changed: bool,
}
fn classify(
    report: &MergeReport,
    block: bool,
    mut emit: impl FnMut(&str, &str) -> Result,
) -> Result<Counts> {
    let mut c = Counts::default();
    let mut seen = 0;
    for row in report.events.lines() {
        let mut cells = row.split('\t');
        let (Some(kind), Some(label), Some(pkg), None) =
            (cells.next(), cells.next(), cells.next(), cells.next())
        else {
            return Err(invalid());
        };
        if pkg.is_empty() || !clean(label) || !clean(pkg) {
            return Err(invalid());
        }
        let color = 118 + seen % 111;
        seen += 1;
        let role = match (report.home == pkg, report.ime == pkg) {
            (true, true) => tr(" [預設桌面] [預設鍵盤]"),
            (true, false) => tr(" [預設桌面]"),
            (false, true) => tr(" [預設鍵盤]"),
            _ => String::new(),
        };
        match kind {
            "EXIST" => {
                c.existing += 1;
                if !role.is_empty() {
                    emit("2", &format!("{label}{}{role}", tr(" 已存在")))?
                }
                continue;
            }
            "EXIST_CMT" => {
                c.commented += 1;
                emit("0", &format!("{label}{}", tr(" 已註解 略過輸出")))?;
                continue;
            }
            "BLACK" => {
                if !report.blacklist_enabled {
                    continue;
                }
                c.black += 1;
                if block {
                    emit("0", &format!("{label}{}", tr("黑名單應用 不輸出")))?;
                    continue;
                }
            }
            "PRELOAD" => {
                c.changed = true;
                c.filtered += 1;
                emit("0", &format!("{label}{}", tr(" 預裝應用 忽略輸出")))?;
                continue;
            }
            "PRELOAD_XP" | "XPOSED" => c.xposed += 1,
            "PRELOAD_WL" | "HOME_IME" | "HOME" | "IME" | "NORMAL" | "XPOSED_UNKNOWN" => (),
            _ => return Err(invalid()),
        }
        c.changed = true;
        c.printed += 1;
        if kind == "PRELOAD_XP" {
            emit(
                "0",
                &format!("{}:{label}{}", c.printed, tr("為Xposed模塊 進行添加")),
            )?
        } else {
            let xp = if kind == "XPOSED" { "Xposed: " } else { "" };
            emit(
                if role.is_empty() { "" } else { "2" },
                &format!("{}:{xp}{label} {pkg}({color}){role}", c.printed),
            )?
        }
    }
    if seen != report.quantity {
        return Err(error("application classification count mismatch"));
    }
    Ok(c)
}
fn display(r: &MergeReport, block: bool, quiet: bool, started: std::time::Instant) -> Result {
    let n = r.quantity;
    if !quiet && n > 0 {
        ui("2", "列出第三方應用.......")?
    }
    let c = classify(
        r,
        block,
        |level, line| if quiet { Ok(()) } else { ui_raw(level, line) },
    )?;
    if r.events.lines().count() != n {
        return Err(error("application event count mismatch"));
    }
    if quiet {
        return Ok(());
    }
    if n == 0 {
        ui(
            "2",
            if r.count == 0 {
                "未找到可列出的第三方或白名單系統應用，已生成空列表"
            } else {
                "未找到可列出的第三方或白名單系統應用，保留既有已安裝應用"
            },
        )?;
    } else {
        ui("1", &format!("✅ 數量核對1: 全部 {n} 個 app 皆已分類處理"))?;
        if c.changed {
            ui(
                "0",
                "已將系統預裝應用加入應用清單（預設不勾選，需要備份時請在清單中勾選）",
            )?;
            ui("",&format!("第三方apk數量=\"{n}\"\\n 已過濾=\"{}\"\\n xposed=\"{}\"\\n 黑名單應用=\"{}\"\\n 存在列表中=\"{}\"\\n 已註解略過=\"{}\"\\n 輸出=\"{}\"",c.filtered,c.xposed,c.black,c.existing,c.commented,c.printed))?;
            ui(
                "1",
                &format!(
                    "✅ 數量核對2: 列表有效行={} (原有{}+本次新增有效{})",
                    r.old_count + r.added,
                    r.old_count,
                    r.added
                ),
            )?;
        } else {
            ui("2", "本次無新增應用 (全部已存在或已註解)")?
        }
        for line in r.missing.lines() {
            ui_raw("0", &format!("{line}{}", tr("不存在系統，從列表中刪除")))?
        }
        ui("3", "—————— 應用列表結構驗證 ——————")?;
        ui("1", &format!("✅ 列表結構正常 ({} 個有效應用)", r.count))?;
    }
    show_elapsed("輸出包名耗時", started)
}
pub(super) fn report_dir(j: &Session, dir: &Path) -> Result {
    if dir.parent() != Some(j.tmp)
        || !dir
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("selection-flow."))
        || !dir.symlink_metadata()?.is_dir()
    {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn generate(j: &Session, args: &[String]) -> Result {
    let started = std::time::Instant::now();
    let [target, white, black, mode, user, system, quiet, report] = args else {
        return Err(invalid());
    };
    let dest = Path::new(target);
    if !dest.is_absolute() {
        return Err(invalid());
    }
    ui("", "正在掃描應用，請等待完成")?;
    ui(
        "0",
        "提示：預設會略過預裝應用，如需備份請加入預裝應用白名單",
    )?;
    let before = snapshot(dest)?;
    let old = before.clone().unwrap_or_else(guide);
    let filter = system
        .split_whitespace()
        .filter(|s| !s.starts_with(['#', '＃']))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(",");
    use crate::unixsock::root_daemon_client::{current_user, Client};
    let socket = crate::native_ui::env("SB_ROOT_SOCKET");
    let client = Client { socket: &socket };
    let Some(reply) = client
        .inventory(
            "appInventoryGetlist",
            &[current_user(), filter, "refresh".into()],
        )
        .ok()
        .filter(|reply| reply.code == 0)
    else {
        return fail("無法取得完整的本機應用資料；請查看除錯包中的 Dex／權限錯誤。");
    };
    let inventory = applist::decode_input(reply.body).map_err(io::Error::other)?;
    let merged = applist::merge_report(&old, &inventory, white, black, mode, user)
        .map_err(io::Error::other)?;
    let contents = if target.ends_with(".json") {
        applist::encode_apps_json(&merged.text).map_err(io::Error::other)?
    } else {
        merged.text.clone()
    };
    display(&merged, mode == "true", quiet == "1", started)?;
    if !report.is_empty() {
        let dir = Path::new(report);
        report_dir(j, dir)?;
        record(&dir.join("old"), &old)?;
        record(&dir.join("inventory"), &inventory)?;
    }
    commit(dest, before.as_deref(), &contents)?;
    prescan::align_generated(dest)?;
    if merged.quantity > 0 {
        ui_raw("", &format!("{}{target}", tr("輸出包名結束 請查看")))?
    }
    Ok(())
}

#[derive(Default)]
struct Changes {
    checked: usize,
    missing: usize,
    failed: usize,
    selected: Vec<(String, String)>,
}
fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
pub(super) fn versions(path: &Path) -> std::collections::HashMap<String, String> {
    let mut values = std::collections::HashMap::new();
    if let Ok(raw) = read(path) {
        for row in raw.lines() {
            let mut parts = row.split('\t');
            if let (Some(pkg), Some(code)) = (parts.next(), parts.next()) {
                values
                    .entry(pkg.to_owned())
                    .or_insert_with(|| code.replace([' ', '\r'], ""));
            }
        }
    }
    values
}
fn update(j: &Session, data: &str, root: &str, selected: &mut Vec<String>) -> Result {
    let marker = j.tmp.join(".listver_changed");
    ui("3", "檢查備份列表中已經更新應用")?;
    let stage = j.root.join("bundle");
    let endpoint = Endpoint::current()?;
    let remote = endpoint.stream
        && !endpoint.raw.is_empty()
        && matches!(endpoint.protocol.as_str(), "webdav" | "smb");
    let base = if remote {
        fs::create_dir(&stage)?;
        let bin = crate::native_ui::env("filepath");
        let base = backup_directory()?;
        if metadata_index::run(
            j,
            &[
                bin,
                "fetch".into(),
                base,
                text(&stage)?.into(),
                String::new(),
                "known".into(),
            ],
        )
        .is_err()
        {
            return fail("無法讀取遠端備份版本：備份索引 缺失、損壞或連線失敗；已中止，未判定為無更新。首次備份請開啟「備份應用」");
        }
        &stage
    } else {
        Path::new(root)
    };
    let map = j.tmp.join(".pkg_ver");
    if !map.is_file() {
        crate::speedscan::restore_package_maps::inventory::refresh_map(j.tmp, "version")?;
    }
    let mut cache = versions(&map);
    let mut stats = Changes::default();
    for row in data.lines() {
        let mut fields = row.split_whitespace();
        let (Some(label), Some(pkg)) = (fields.next(), fields.next()) else {
            continue;
        };
        if label.starts_with(['#', '＃']) {
            continue;
        }
        let apk_only = label.starts_with(['!', '！']);
        let label = label.strip_prefix(['!', '！']).unwrap_or(label);
        if !clean(label) || !clean(pkg) || !applist::package(pkg) {
            stats.failed += 1;
            continue;
        }
        let safe = restore_catalog::safe_name(label, pkg);
        let folder = base.join(&safe);
        let path = folder.join("app_details.json");
        let meta = match folder.symlink_metadata() {
            Ok(m) if m.is_dir() => snapshot(&path),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            _ => Err(invalid()),
        };
        let identity = match meta {
            Ok(Some(raw)) if !raw.is_empty() => profile::update_identity(&raw),
            Ok(_) => {
                stats.missing += 1;
                log(&format!(
                    "UPDATE_BACKUP_SKIP package={pkg} reason=no_backup_metadata"
                ))?;
                continue;
            }
            Err(e) => Err(e.to_string()),
        };
        let Ok((record, old)) = identity else {
            stats.failed += 1;
            continue;
        };
        let current = match cache.get(pkg).filter(|v| digits(v)) {
            Some(v) => v.clone(),
            None => {
                let v = crate::speedscan::restore_package_maps::inventory::lookup_value(
                    j.tmp, "version", pkg,
                )
                .unwrap_or_default();
                cache = versions(&map);
                v
            }
        };
        if record != pkg || !digits(&old) || !digits(&current) {
            stats.failed += 1;
            log(&format!(
                "UPDATE_BACKUP_COMPARE_FAIL package={pkg} reason=invalid_version_or_identity"
            ))?;
            continue;
        }
        stats.checked += 1;
        if old != current {
            ui_raw(
                "3",
                &format!("{label}{} {old} → {current}", tr(" 版本變化:")),
            )?;
            stats.selected.push((
                if apk_only { format!("!{safe}") } else { safe },
                pkg.to_owned(),
            ));
        }
    }
    ui(
        "2",
        &format!(
            "版本比對：已比對 {}、版本變更 {}、未有備份紀錄 {}、無法判定 {}",
            stats.checked,
            stats.selected.len(),
            stats.missing,
            stats.failed
        ),
    )?;
    if stats.failed > 0 {
        return fail("部分備份版本無法可靠比對，已中止；請查看日誌，不會視為無更新");
    }
    let mut changed = String::new();
    for (name, pkg) in stats.selected {
        selected.push(format!("{name} {pkg}"));
        changed.push_str(&pkg);
        changed.push('\n');
    }
    publish_file::publish_bytes_guarded(
        changed.as_bytes(),
        &marker,
        Some(0o600),
        false,
        &mut || Ok(()),
    )?;
    Ok(())
}
fn home_last(source: &str, home: &str) -> Result<Vec<String>> {
    // The shared reorderer deduplicates active packages. "-" disables the
    // restore-only label map because backup rows already have package IDs.
    super::super::super::shell_helpers::applist_home_last(home, Path::new("-"), "", source)
}
fn merged_rows(previous: &str, done: &str, home: &str) -> Result<String> {
    let source = crate::speedscan::backup_helpers::merge_finished(
        previous.lines().chain(done.lines()).map(str::to_owned),
    )
    .join("\n");
    let mut ordered = home_last(&source, home)?.join("\n");
    if ordered.is_empty() {
        return Err(invalid());
    }
    ordered.push('\n');
    Ok(ordered)
}

pub(super) fn sync_list(root: &Path, staged: &Path, kind: &str) -> Result {
    let stem = match kind {
        "apps" => "appList",
        "media" => "mediaList",
        _ => return Err(invalid()),
    };
    let target = root.join(format!("{stem}.json"));
    crate::speedscan::applist_web::sync_selection(&[
        "--sync".into(),
        text(&target)?.into(),
        text(staged)?.into(),
        kind.into(),
    ])?;
    prescan::align_generated(&target)?;
    let legacy = root.join(format!("{stem}.txt"));
    match fs::remove_file(legacy) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

pub(super) fn finish_backup(
    j: &Session,
    root: &Path,
    staged: &Path,
    home: &str,
    stream: bool,
) -> Result {
    let done = j.tmp.join(".backup_done");
    if present(&done) {
        let before = snapshot(staged)?;
        let completed = snapshot(&done)?.ok_or_else(invalid)?;
        let merged = merged_rows(before.as_deref().unwrap_or(""), &completed, home)?;
        if let Err(e) = commit(staged, before.as_deref(), &merged) {
            ui("0", "備份清單更新失敗，原清單已保留")?;
            return Err(e);
        }
    }
    if !stream && staged.is_file() {
        if let Err(e) = sync_list(root, staged, "apps") {
            ui("0", "備份清單（appList.json）同步失敗，請檢查清單與權限")?;
            return Err(e);
        }
    }
    Ok(())
}

#[test]
fn finished_rows_merge_before_home_order() -> Result {
    let merged = merged_rows(
        "# note\nHome com.home\nOld com.app\n",
        "New com.app\nAdded com.add\n",
        "com.home",
    )?;
    assert_eq!(
        merged,
        "# note\nNew com.app\nAdded com.add\nHome com.home\n"
    );
    assert!(merged_rows("", "", "").is_err());
    Ok(())
}
fn active_lines(rows: &str, home: &str) -> Result<Vec<String>> {
    let mut active = home_last(rows, home)?;
    active.retain(|line| !line.trim_start().starts_with(['#', '＃']) && !line.trim().is_empty());
    if active
        .iter()
        .any(|line| !clean(line) || line.contains('\x1e'))
    {
        return Err(invalid());
    }
    Ok(active)
}
pub(super) fn backup_plan(
    j: &Session,
    args: &[String],
    inventory: &str,
) -> Result<Option<(Vec<String>, usize)>> {
    let [file, root, entry, home, updates, confirmed, extras] = args else {
        return Err(invalid());
    };
    let path = Path::new(file);
    let single = Path::new(entry).join("app_details.json").is_file();
    if inventory.trim().is_empty() {
        return fail("Apk_info變量為空").map(|_| None);
    }
    let json = path.extension().is_some_and(|ext| ext == "json");
    let original = if json {
        super::super::super::applist_web::backup_app_lines(path)?
    } else if path.extension().is_some_and(|ext| ext == "txt") {
        snapshot(path)?.ok_or_else(invalid)?
    } else {
        return fail_raw(&format!("{}{file}", tr("無法讀取這個清單格式："))).map(|_| None);
    };
    if original.contains(['\0', '\x1c', '\x1e']) {
        return Err(invalid());
    }
    let ordered = home_last(&original, home)?.join("\n");
    let mut source = clean_guide(&ordered);
    let mut removed = String::new();
    if !single {
        ui("3", "檢查備份列表中是否存在已經卸載應用")?;
        let (filtered, report, valid) = applist::filter_installed(&source, &inventory, home);
        if !valid {
            for row in report.lines() {
                if let Some((n, value)) = row.split_once('\t') {
                    ui_raw(
                        "0",
                        &format!(
                            "{}{n}{}{value}{}",
                            tr("備份名單第"),
                            tr("行格式錯誤："),
                            tr("（原名單已保留）")
                        ),
                    )?;
                }
            }
            return fail("備份名單篩選失敗，原名單已保留").map(|_| None);
        }
        source = filtered;
        removed = report;
    }
    let mut selected = Vec::new();
    if updates == "true" {
        update(j, &source, root, &mut selected)?;
        selected.sort_unstable();
    }
    let unchanged = selected.is_empty() && !updates.is_empty();
    let effective = if updates.is_empty() {
        source.as_str()
    } else {
        &selected.join("\n")
    };
    let rows = active_lines(effective, home)?;
    // JSON is the editable document. Its execution projection is never published.
    if !json && original != source {
        commit(path, Some(&original), &source)?;
    }
    for line in removed.lines() {
        ui_raw("0", &format!("{line}{}", tr("不存在系統，從列表中刪除")))?;
    }
    if unchanged && !(confirmed == "backup" && extras.contains('1')) {
        ui(
            "2",
            "已完成版本比對：沒有版本變更的應用（可在「備份應用」選擇尚未備份的項目）",
        )?;
        return Ok(None);
    }
    let count = if single { 1 } else { rows.len() };
    Ok(Some((rows, count)))
}
fn plan(j: &Session, args: &[String]) -> Result {
    match backup_plan(j, args, &descriptor_lines(SessionInput::Selection)?)? {
        Some((rows, n)) => send_selected(&rows, n),
        None => need("ls-selected", &["-1", ""]).map(drop),
    }
}
pub(super) fn send_selected(rows: &[String], count: usize) -> Result {
    if rows
        .iter()
        .any(|line| !clean(line) || line.contains('\x1e'))
    {
        return Err(invalid());
    }
    let count = count.to_string();
    // Bound each launcher frame. Reserved framing bytes are rejected before publication.
    if rows.is_empty() {
        return need("ls-selected", &[&count, ""]).map(drop);
    }
    for chunk in rows.chunks(32) {
        need("ls-selected", &[&count, &chunk.join("\x1e")])?;
    }
    Ok(())
}
#[test]
fn backup_selection_order() -> Result {
    let rows = active_lines(
        "# C com.comment\nHome com.home\n＃D com.off\n!App com.keep\nApp com.keep\n",
        "com.home",
    )?;
    assert_eq!(rows, ["!App com.keep", "Home com.home"]);
    assert!(active_lines("X com.keep\x1eZ", "").is_err());
    Ok(())
}

pub(super) fn run(j: &Session, args: &[String]) -> Result {
    match args {
        [mode, rest @ ..] if mode == "restore" => super::restore_selection::run(rest),
        [mode, file, home] if mode == "reorder" => {
            let path = Path::new(file);
            let Some(before) = snapshot(path)? else {
                return Ok(());
            };
            let mut after = home_last(&before, home)?.join("\n");
            if !after.is_empty() {
                after.push('\n');
            }
            if after != before {
                commit(path, Some(&before), &after)?;
            }
            Ok(())
        }
        [mode, rest @ ..] if mode == "generate" => generate(j, rest),
        [mode, rest @ ..] if mode == "plan" => plan(j, rest),
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventory_wire_errors() {
        assert!(applist::decode_input(vec![255]).is_err());
        assert!(applist::decode_input(b"a\0b".to_vec()).is_err());
        assert!(applist::decode_input(vec![1; 16 * 1024 * 1024 + 1]).is_err());
    }
    #[test]
    fn inventory_counts_and_names() -> Result {
        let raw="#META\tinventoryBegin\t1\t0\n#META\tinstalled\tcom.test\n#META\tdefaultHome\tcom.test\t-\t-\n測試資料夾 com.test normal\n#META\tinventoryEnd\t0\t1\t1\n";
        let mut r =
            applist::merge_report("", raw, "", "", "true", "0").map_err(io::Error::other)?;
        let mut rows = Vec::new();
        let c = classify(&r, true, |level, row| {
            rows.push((level.to_owned(), row.to_owned()));
            Ok(())
        })?;
        assert_eq!(c.printed, 1);
        assert_eq!(rows[0].0, "2");
        assert!(rows[0].1.contains("測試資料夾 com.test(118)"));
        r.quantity += 1;
        assert!(classify(&r, true, |_, _| Ok(())).is_err());
        Ok(())
    }
    #[test]
    fn guide_is_idempotent_and_does_not_drop_user_comments() {
        let clean = clean_guide("#測試\n 應用 com.test");
        assert_eq!(clean, clean_guide(&clean));
        assert!(clean.ends_with("#測試\n 應用 com.test\n"));
    }
    #[test]
    fn versions_are_decimal_only() {
        assert!(!digits(""));
        assert!(!digits("3:2"));
        assert!(digits("001"));
    }
}

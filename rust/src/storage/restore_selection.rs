//! Resolve one restore list before handing any rows to the launcher.
use super::super::super::{applist_web, shell_helpers};
use super::list_session::{send_selected, snapshot};
use super::*;

fn ordered(raw: &str, home: &str, map: &str, ime: &str) -> Result<Vec<String>> {
    let path = Path::new(map);
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid());
    }
    let mut rows = shell_helpers::applist_home_last(home, path, ime, raw)?;
    rows.retain(|row| !row.trim().is_empty() && !row.trim_start().starts_with(['#', '＃']));
    Ok(rows)
}

fn source(path: &Path, stream: bool) -> Result<String> {
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid());
    }
    let raw = if path.extension().is_some_and(|ext| ext == "json") {
        if stream {
            applist_web::remote_app_lines(path)?
        } else {
            applist_web::backup_app_lines(path)?
        }
    } else {
        snapshot(path)?.ok_or_else(invalid)?
    };
    if stream {
        Ok(shell_helpers::stream_app_lines(&raw).join("\n"))
    } else {
        Ok(raw)
    }
}

fn details(root: &Path) -> Result<String> {
    if !root.is_absolute() || !root.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let mut index = String::new();
    for file in super::super::super::collect_appdetails_paths(root)? {
        let name = text(&file)?;
        if name.chars().any(char::is_control) {
            return Err(invalid());
        }
        index.push_str(name);
        index.push('\n');
    }
    Ok(index)
}

pub(super) fn states(j: &Session, args: &[String]) -> Result {
    let [base, user, confirmed, projected, path] = args else {
        return Err(invalid());
    };
    let root = Path::new(base);
    let index = match details(root) {
        Ok(data) => data,
        Err(_) => return fail("備份索引掃描失敗，已停止本次操作；請查看除錯日誌"),
    };
    let installed = prescan::current_installed()?;
    let packages = installed.lines().collect();
    let collect = |list: &str| appstate_run::collect_states(list, user, Some(&packages));
    let states = if confirmed == "restore" || projected == "1" {
        let selection = chosen(root, path, "appList");
        match applist_web::selection_plan::collect_selected_details(
            text(&selection)?,
            &index,
            collect,
        ) {
            Ok(data) => data,
            Err(_) => return session_code("65"),
        }
    } else {
        collect(&index)?
    };
    appstate_run::stage_states(j, &states)?;
    if states.is_empty() {
        return ui("2", "SSAID無備份值，已略過");
    }
    ui("2", "開始恢復含SSAID應用的完整AppState")?;
    restore::flush_states(j)
}

fn ssaid(root: &Path, selection: &str) -> Result<String> {
    let index = details(root)?;
    let collect = |list: &str| super::appstate_run::collect_states(list, "", None);
    if selection.is_empty() {
        collect(&index)
    } else {
        applist_web::selection_plan::with_selected_states(selection, &index, collect)
    }
}

pub(super) fn run(args: &[String]) -> Result {
    let rows = match args {
        [mode] if mode == "missing" => {
            let before = descriptor_lines(SessionInput::Selection)?;
            let installed = super::prescan::current_installed()?;
            crate::applist::missing_rows(&before, &installed)
                .map_err(io::Error::other)?
                .into_iter()
                .map(str::to_owned)
                .collect()
        }
        [mode, path, option, home, map, ime] => {
            let raw = match mode.as_str() {
                "source" if option == "0" || option == "1" => {
                    source(Path::new(path), option == "1")?
                }
                "ssaid" => ssaid(Path::new(path), option)?,
                _ => return Err(invalid()),
            };
            ordered(&raw, home, map, ime)?
        }
        _ => return Err(invalid()),
    };
    send_selected(&rows, rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn immutable_restore_order() -> Result {
        let root = Scope::child(&std::env::temp_dir(), "restore-order")?;
        let path = root.0.join("list.txt");
        let map = root.0.join("map");
        let raw="Home com.home\n＃Ignore com.skip\nKeyboard com.keyboard\nwifi\nMedia\nfile.tar.zst\n!Other com.other\n";
        fs::write(&path, raw)?;
        let input = source(&path, true)?;
        assert!(ordered(&input, "com.home", text(&map)?, "com.keyboard").is_err());
        fs::write(&map, "")?;
        assert_eq!(
            ordered(&input, "com.home", text(&map)?, "com.keyboard")?,
            ["!Other com.other", "Keyboard com.keyboard", "Home com.home"]
        );
        assert_eq!(read(&path)?, raw);
        Ok(())
    }
}

fn source_user(path: &str, remote: bool) -> &str {
    let suffix = path
        .trim_end_matches('/')
        .rsplit(['/', '_'])
        .next()
        .unwrap_or("");
    let tail = suffix.trim_end_matches(|c: char| c.is_ascii_digit());
    if remote {
        &suffix[tail.len()..]
    } else {
        let mut numbers = suffix
            .split(|c: char| !c.is_ascii_digit())
            .filter(|v| !v.is_empty());
        let id = numbers.next().unwrap_or("");
        if numbers.next().is_some() {
            ""
        } else {
            id
        }
    }
}
#[test]
fn ambiguous_user_is_never_a_match() {
    assert_eq!(source_user("/x2/Backup_10/", false), "10");
    assert_eq!(source_user("Backup_2user10", false), "");
    assert_eq!(source_user("Backup_2user10", true), "10");
    assert_eq!(source_user("Backup_10old", true), "");
}
fn chosen(root: &Path, path: &str, stem: &str) -> PathBuf {
    let first = if path.is_empty() {
        root.join(format!("{stem}.json"))
    } else {
        PathBuf::from(path)
    };
    if first.is_file() {
        first
    } else {
        root.join(format!("{stem}.txt"))
    }
}
#[derive(Debug, Eq, PartialEq)]
enum Action {
    Apps,
    Extra,
    Empty,
}
fn action(n: usize, confirmed: bool, extras: &str) -> Action {
    if n > 0 {
        Action::Apps
    } else if confirmed && extras.contains('1') {
        Action::Extra
    } else {
        Action::Empty
    }
}
#[test]
fn empty_restore_requires_explicit_extras() {
    assert_eq!(action(1, true, "01"), Action::Apps);
    assert_eq!(action(0, true, "01"), Action::Extra);
    assert_eq!(action(0, false, "01"), Action::Empty);
    assert_eq!(action(0, true, "00"), Action::Empty);
}

pub(super) struct Selected {
    pub raw: String,
    pub count: usize,
    pub single: Option<(String, String)>,
    pub recovery: String,
    pub media: bool,
    pub staged_media: bool,
    pub remaining: Vec<u128>,
}

pub(super) fn select(
    j: &Session,
    args: &[String],
    enter: impl FnOnce(Selected) -> Result,
) -> Result {
    use crate::native_ui::env;
    use crate::speedscan::restore_package_maps::inventory;
    let [base, entry, mode, configured, subdir, user, ssaid_mode, exec_list, projected, extras] =
        args
    else {
        return Err(invalid());
    };
    let root = Path::new(base);
    if inventory::snapshot_restore(j.tmp).is_err() {
        return fail("套件清單驗證失敗，已停止恢復");
    }
    if env("SPEED_DEBUG_ENABLE") == "1" {
        let count = |name: &str| {
            fs::read_to_string(j.tmp.join(name))
                .map(|s| s.lines().count())
                .unwrap_or_default()
        };
        log(&format!(
            "RESTORE_SESSION_MAP_KEEP_BEGIN keep=1 installed={} pkg_ver={} pkg_uid={}",
            count(".installed_pkgs"),
            count(".pkg_ver"),
            count(".pkg_uid")
        ))?;
    }
    let single = Path::new(entry).join("app_details.json").is_file();
    let stream = mode == "1";
    let ssaid_only = ssaid_mode == "true";
    let confirmed = env("_SELECTION_CONFIRMED_KIND") == "restore";
    let stage = if stream {
        j.tmp.join(".restore_stage")
    } else {
        root.to_owned()
    };
    let mut recovery = env("recovery_mode");
    let projection = j.restore_docs.plan.get();
    let mut media = projection.map_or_else(|| env("media_recovery"), |v| v.media.to_string());
    let mut ready = false;
    let selection;
    let mut identity = None;
    let count;
    if single {
        let details = crate::speedscan::workflow::read_regular(&root.join("app_details.json"))?;
        let (mut name, pkg) =
            super::super::super::profile::regen_identity(&io::read_to_string(details)?)
                .map_err(io::Error::other)?;
        if name.is_empty() {
            name = root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .into();
        }
        if name.is_empty() || pkg.is_empty() || pkg == "null" || !clean(&pkg) || !clean(&name) {
            ui("0", "應用名或包名獲取失敗")?;
            return session_code("2");
        }
        selection = format!("{name} {pkg}");
        identity = Some((name, pkg));
        count = 1;
    } else {
        ui("0", "如需中止恢復，請在執行日誌點選「停止工作」。")?;
        ui("1", "若找不到多個應用的資料夾，請檢查選取的備份目錄。")?;
        let path = if stream {
            chosen(root, configured, "appList_network")
        } else {
            chosen(root, "", "appList")
        };
        if !path.is_file() {
            if stream {
                return fail("appList_network.json 不存在或被刪除，無法串流恢復");
            }
            ui("0", "請返回 SpeedBackup 重新選擇要恢復的應用")?;
            return session_code("2");
        }
        let home = appstate_run::protected_role(j, "home")?;
        let ime = appstate_run::protected_role(j, "ime")?;
        let map = inventory::summary(j.tmp, text(&stage)?)?;
        let order = |raw: &str| ordered(raw, &home, text(&map)?, &ime);
        let mut rows = match source(&path, stream).and_then(|raw| order(&raw)) {
            Ok(rows) => rows,
            Err(_) => return fail("無法解析清單或確認預設桌面恢復順序，已停止"),
        };
        let request = action(rows.len(), confirmed, extras);
        if request == Action::Empty {
            ui("0", "應用清單（appList.json）為空或未勾選項目")?;
            return fail("請返回 SpeedBackup 重新選擇要恢復的應用");
        }
        if stream {
            ready = restore::media_prepare(j, &[base.clone(), configured.clone(), subdir.clone()])
                .is_ok();
        }
        let source = if stream {
            backup_directory()?
        } else {
            base.clone()
        };
        let id = source_user(&source, stream);
        if id != user {
            let source = if id.is_empty() { "未知" } else { id };
            if !confirm(
                &format!("備份來源使用者 {source}，要將 App 和資料恢復到使用者 {user} 嗎？"),
                &format!("恢復到使用者 {user}"),
                "取消恢復",
            )? {
                return session_code("2");
            }
        }
        recovery = backup::switch(&recovery, false)?.to_string();
        media = backup::switch(&media, false)?.to_string();
        if !stream && media == "true" {
            let list = chosen(root, "", "mediaList");
            if list.is_file() {
                let code = j.edit_restore_list(&list, "media")?;
                if code != 0 {
                    return session_code(&code.to_string());
                }
            }
        }
        if request == Action::Extra {
            let (msgs, calls) = projection.map_or_else(
                || (env("restore_messages"), env("restore_calllogs")),
                |v| (v.messages.clone(), v.calls.clone()),
            );
            system_session::local(j, text(&root.join("communications"))?, &msgs, &calls, user)?;
            return Ok(());
        }
        if recovery == "true" && !ssaid_only && !stream {
            ui("1", "獲取未安裝應用中")?;
            let all = rows.join("\n");
            rows = crate::applist::missing_rows(&all, &prescan::current_installed()?)
                .map_err(io::Error::other)?
                .into_iter()
                .map(str::to_owned)
                .collect();
            if rows.is_empty() {
                ui("0", "獲取完成，但備份內應用都已安裝")?;
                return Ok(());
            }
            ui("1", &format!("獲取完成 預計安裝{}個應用", rows.len()))?;
            ui("1", "未安裝應用列表")?;
            for line in &rows {
                ui_raw("1", &format!("{} {line}", tr("待安裝：")))?;
            }
            if !confirm("確認恢復?", "恢復安裝", "取消")? {
                return Ok(());
            }
        }
        if ssaid_only {
            let selected = if confirmed || projected == "1" {
                chosen(root, exec_list, "appList")
            } else {
                PathBuf::new()
            };
            rows = match ssaid(root, text(&selected)?).and_then(|raw| order(&raw)) {
                Ok(v) => v,
                Err(_) => return session_code("65"),
            };
            if rows.is_empty() {
                ui("2", "SSAID無備份值，已略過")?;
                return Ok(());
            }
        }
        count = rows.len();
        selection = rows.join("\n");
    }
    let mut remaining = Vec::new();
    if ssaid_only && media != "true" {
        ui("3", "恢復預掃：僅恢復 SSAID，不下載或解開應用備份檔")?;
    } else {
        let list = if stream {
            text(&stage.join("mediaList.txt"))?.into()
        } else {
            String::new()
        };
        let args = [
            if stream { "remote" } else { "local" }.into(),
            text(&stage)?.into(),
            subdir.clone(),
            u8::from(single).to_string(),
            recovery.clone(),
            user.clone(),
            media.clone(),
            list,
            u8::from(ready).to_string(),
            count.to_string(),
        ];
        if let Err(e) = payload_report::estimate(j, &args, &selection, &mut remaining) {
            if e.kind() == std::io::ErrorKind::StorageFull {
                return Err(e);
            }
            return fail(
                "無法確認所選備份大小或本機可用空間，已停止恢復。請檢查除錯紀錄中的清冊項目。",
            );
        }
    }
    enter(Selected {
        raw: selection,
        count,
        single: identity,
        recovery,
        media: media == "true",
        staged_media: ready,
        remaining,
    })
}

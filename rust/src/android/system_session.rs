//! Data stays on the framed Dex streams. Only validated generation names,
//! completion status and presentation events traverse the controller channel.
use super::super::super::{
    command_lifecycle as child, publish_file, restore_helpers, shell_helpers,
};
use super::*;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
const KINDS: [&str; 2] = ["messages", "calls"];
fn enabled(value: &str) -> bool {
    matches!(value, "1" | "true")
}
fn chosen(kind: &str, messages: &str, calls: &str) -> bool {
    enabled(if kind == "messages" { messages } else { calls })
}
fn index(j: &Session, remote: bool, dir: &str, kind: &str) -> Result<String> {
    let raw = if remote {
        let path = j.root.join(format!("{kind}.current"));
        j.download_file(&format!("{dir}/{kind}.current"), &path)?;
        read(&path)?
    } else {
        read(&Path::new(dir).join(format!("{kind}.current")))?
    };
    let name = raw.trim_end_matches('\n');
    if !transfer::generation(kind, name) {
        return Err(invalid());
    }
    Ok(name.to_owned())
}
pub(super) fn retention(
    j: &Session,
    remote: bool,
    dir: &str,
    scope: &str,
    messages: &str,
    calls: &str,
) -> Result {
    let folder = Path::new(dir);
    let (base, list) = if remote {
        let remote_dir = backup_directory()?;
        if !matches!(j.protocol.as_str(), "smb" | "webdav") || !safe_relative(&remote_dir) {
            return Err(invalid());
        }
        let path = j.root.join("files");
        j.list(&remote_dir, &path)?;
        (
            format!("{}/communications", remote_dir),
            read(&path)?.lines().map(str::to_owned).collect::<Vec<_>>(),
        )
    } else {
        if !folder.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        let mut rows = Vec::new();
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                if let Ok(name) = entry.file_name().into_string() {
                    rows.push(format!("communications/{name}"))
                }
            }
        }
        (dir.to_owned(), rows)
    };
    let mut failed = false;
    for kind in KINDS {
        if scope == "backup" && !chosen(kind, messages, calls) {
            continue;
        }
        let Ok(current) = index(j, remote, &base, kind) else {
            continue;
        };
        if restore_helpers::parse_telephony_gen(kind, &current).is_none() {
            continue;
        }
        let drop = restore_helpers::prune_generations(kind, &current, &list);
        if drop.is_empty() {
            continue;
        }
        // Re-read before deletion. A concurrent pointer change invalidates this plan.
        match index(j, remote, &base, kind) {
            Ok(latest) if latest == current => (),
            Ok(_) => {
                log("COMMUNICATIONS_RETENTION_SKIP reason=pointer_changed")?;
                failed = true;
                continue;
            }
            Err(_) => {
                log("COMMUNICATIONS_RETENTION_SKIP reason=pointer_unreadable")?;
                failed = true;
                continue;
            }
        }
        for rel in drop {
            if remote {
                if !j.delete(rel, false)? {
                    failed = true
                }
            } else {
                let name = rel.strip_prefix("communications/").ok_or_else(invalid)?;
                if fs::remove_file(folder.join(name)).is_err() {
                    failed = true
                }
            }
        }
    }
    if failed {
        return Err(error("communications retention failed"));
    }
    Ok(())
}
fn save_local(folder: &Path, kind: &str, name: &str) -> Result {
    fs::create_dir_all(folder)?;
    if !folder.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let path = folder.join(name);
    let output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let ready = (|| -> Result {
        if phone_io("backup", kind, Stdio::null(), output.try_clone()?.into()) != 0 {
            return Err(invalid());
        }
        if output.metadata()?.len() == 0 {
            return Err(error("empty communications export"));
        }
        output.sync_all()?;
        fs::File::open(folder)?.sync_all()
    })();
    if let Err(e) = ready {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    publish_file::publish_bytes_guarded(
        format!("{name}\n").as_bytes(),
        &folder.join(format!("{kind}.current")),
        Some(0o600),
        false,
        &mut || Ok(()),
    )?;
    Ok(())
}
fn save(j: &Session, dir: &str, stream: &str, messages: &str, calls: &str, scope: &str) -> Result {
    if !enabled(messages) && !enabled(calls) {
        return Ok(());
    }
    let remote = stream == "1" && !j.protocol.is_empty();
    let mut failed = false;
    for kind in KINDS {
        if !chosen(kind, messages, calls) {
            continue;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let name = format!(
            "{kind}.{}.{}.{}.sbcomm",
            now.as_secs(),
            std::process::id(),
            now.subsec_nanos()
        );
        ui("2", &format!("備份通訊資料: {kind} (SMS／MMS 或通話紀錄)"))?;
        system_overlay(
            "comms",
            if kind == "calls" {
                "通話紀錄"
            } else {
                "簡訊與多媒體訊息"
            },
        );
        let status = if remote {
            let base = backup_directory()?;
            let sent = transfer::generated(j, &base, &format!("communications/{name}"), |out| {
                if phone_io("backup", kind, Stdio::null(), out.into()) != 0 {
                    return Err(invalid());
                }
                Ok(())
            });
            if matches!(sent, Ok(true))
                && matches!(
                    transfer::generated(
                        j,
                        &base,
                        &format!("communications/{kind}.current"),
                        |mut out| writeln!(out, "{name}")
                    ),
                    Ok(true)
                )
            {
                0
            } else {
                1
            }
        } else if save_local(Path::new(dir), kind, &name).is_ok() {
            0
        } else {
            1
        };
        if status != 0 {
            failed = true;
            ui(
                "0",
                &format!("通訊備份失敗: {kind} rc={status}，上次成功索引保留"),
            )?
        } else {
            ui("1", &format!("通訊備份成功: {kind}"))?
        }
    }
    if failed {
        return Err(error("communications export failed"));
    }
    if retention(j, remote, dir, scope, messages, calls).is_err() {
        ui(
            "2",
            if remote {
                "通訊備份已發布，舊世代清理未完成，將於下次重試"
            } else {
                "通訊備份已完成，舊世代清理未完成"
            },
        )?
    }
    Ok(())
}
fn phone_io(op: &str, kind: &str, input: Stdio, output: Stdio) -> i32 {
    let env = crate::native_ui::env;
    let log = env("SPEED_DEBUG_ERR_LOG");
    let Ok(user) = startup::user() else { return 65 };
    telephony_io(
        &[
            env("DEX_APP_PROCESS_BIN"),
            env("DEX_APP_PROCESS_BASE"),
            op.into(),
            kind.into(),
            user,
            if log.is_empty() {
                "/dev/null".into()
            } else {
                log
            },
        ],
        input,
        output,
    )
}
fn import_generation(j: &Session, remote: bool, path: &str, kind: &str) -> Result {
    use super::super::super::workflow;
    use std::io::Seek;
    // Pin the validated generation for both passes. A second GET may
    // otherwise substitute a different file after validation.
    let mut data = if remote {
        let stage = Scope::child(j.root, "generation")?;
        let file = stage.0.join("payload");
        j.download_file(path, &file)?;
        let data = workflow::read_regular(&file)?;
        fs::remove_file(file)?;
        data
    } else {
        workflow::read_regular(Path::new(path))?
    };
    std::thread::scope(|scope| {
        let (input, mut frames) = io::pipe()?;
        let importer = std::thread::Builder::new().spawn_scoped(scope, move || {
            phone_io("restore-session", kind, input.into(), Stdio::null())
        })?;
        // Dex validates the complete first frame before reading the import pass.
        let send = (|| -> Result {
            for _ in 0..2 {
                if remote
                    && (j.failed_transfer()?
                        || transfer::interrupted(j.tmp, "communications_download", path, false)?)
                {
                    return Err(invalid());
                }
                data.rewind()?;
                workflow::frame(&mut data, &mut frames)?;
            }
            Ok(())
        })();
        drop(frames);
        let status = importer.join().map_err(|_| invalid())?;
        send?;
        if status != 0 {
            return Err(invalid());
        }
        Ok(())
    })
}

fn restore(j: &Session, dir: &str, remote: bool, kind: &str, user: &str) -> Result {
    if kind == "messages" && user != "0" {
        match phone_io("probe","messages",Stdio::null(),Stdio::null()){
 0=>(),
 20=>return ui("2",&format!("略過簡訊／MMS 恢復：系統共用資料無法隔離至 user {user}；未寫入，繼續其他項目。")),
 _=>return fail(&format!("簡訊／MMS 恢復前檢查失敗：user {user}，未寫入。"))
 }
    }
    let Ok(name) = index(j, remote, dir, kind) else {
        return fail("通訊備份索引格式錯誤");
    };
    let path = format!("{dir}/{name}");
    if !remote && !present(Path::new(&path)) {
        return Err(invalid());
    }
    ui("2", &format!("檢查通訊備份完整性: {kind}"))?;
    ui(
        "2",
        &format!("合併恢復通訊資料: {kind} (保留既有紀錄，跳過重複)"),
    )?;
    if import_generation(j, remote, &path, kind).is_err() {
        return fail(&format!(
            "通訊恢復中斷: {kind}，可能已有部分紀錄匯入；可重試，既有紀錄不清除"
        ));
    }
    ui("1", &format!("通訊恢復完成: {kind}（已跳過重複紀錄）"))
}
fn selected(j: &Session, list: &str, base: &str, mode: &str, user: &str) -> Result {
    let path = Path::new(list);
    let before = read(path)?;
    let Ok((kinds, rest)) = shell_helpers::communication_rows(&before) else {
        return fail("通訊恢復清單格式錯誤，請使用 @telephony:messages 或 @telephony:calls；尾端說明需以 # 開頭");
    };
    let mut failed = false;
    for kind in KINDS {
        if !kinds.contains(&kind) {
            continue;
        }
        if mode == "plan" {
            continue;
        }
        ui("2", &format!("已選取通訊恢復: {kind}"))?;
        failed |= restore(j, &format!("{base}/communications"), true, kind, user).is_err();
    }
    list_session::commit(path, Some(&before), &rest)?;
    if failed {
        return Err(error("communications import failed"));
    }
    Ok(())
}
fn summary(output: &str) -> Option<[u64; 3]> {
    let mut found = None;
    for row in output.lines() {
        let mut f = row.split_ascii_whitespace();
        if f.next() != Some("WIFI_RESTORE_SUMMARY") {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let mut counts = [0; 3];
        for n in &mut counts {
            let value = f.next()?;
            if !value.bytes().all(|v| v.is_ascii_digit()) {
                return None;
            }
            *n = value.parse().ok()?
        }
        if f.next().is_some() {
            return None;
        }
        found = Some(counts);
    }
    found
}
fn wifi_selected(j: &Session, list: &str, base: &str, mode: &str) -> Result {
    let path = Path::new(list);
    let input = read(path)?;
    if !input.lines().any(shell_helpers::is_wifi_directive_line) {
        return Ok(());
    }
    if mode != "plan" {
        ui("2", "恢復 WiFi 設定（遠端串流）")?;
        let source = j.root.join("network-input");
        let (status, _) = j.download_status(&format!("{base}/wifi/wifi.json"), &source)?;
        if status != 0 {
            session_code(&status.to_string())?;
            return fail("WiFi 恢復失敗：遠端讀取或格式驗證出錯，請查看錯誤紀錄");
        }
        let input = fs::File::open(&source)?;
        fs::remove_file(&source)?;
        restore_networks(j, input)?;
    }
    let mut rest = String::new();
    for row in input
        .lines()
        .filter(|s| !shell_helpers::is_wifi_directive_line(s))
    {
        rest.push_str(row);
        rest.push('\n');
    }
    list_session::commit(path, Some(&input), &rest)?;
    Ok(())
}
fn system_overlay(kind: &str, label: &str) {
    let user = crate::native_ui::env("SB_ROOT_USER");
    if !user.is_empty() && user.bytes().all(|b| b.is_ascii_digit()) {
        crate::native_ui::archive_event(&format!(
            "WEBUI_EVENT OVERLAY_ITEM\t{kind}\t-\t-\t{}\t{user}\n",
            tr(label)
        ));
    }
}
fn save_wifi(j: &Session, dir: &str, exe: &str, base: &str, timeout: &str) -> Result {
    if dir.is_empty() {
        return fail("backup_wifi: 目錄參數為空");
    }
    let folder = Path::new(dir);
    if fs::create_dir_all(folder).is_err() || !folder.symlink_metadata()?.is_dir() {
        return fail_raw(&format!("{}{dir}", tr("無法建立 WiFi 備份目錄: ")));
    }
    ui("", "備份wifi密碼")?;
    system_overlay("wifi", "Wi-Fi 設定");
    let stage = j.root.join("wifi.json");
    let mut command = Command::new(exe);
    command
        .arg(base)
        .arg("com.xayah.dex.NetworkUtil")
        .arg("saveValidatedNetworks")
        .arg(&stage)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    child::parent_guard(&mut command);
    let mut proc = child::OwnedChild::spawn(&mut command)?;
    crate::speedscan::process_helpers::protect_worker(proc.id(), "app_process_oneshot_wifi");
    let secs = timeout.parse::<u32>().unwrap_or(20);
    let rc = match child::wait_checked(&mut proc, Duration::from_secs(secs.into()), || Ok(())) {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            let _ = proc.kill();
            let _ = proc.wait();
            124
        }
        Err(e) => return Err(e),
    };
    if rc == 124 {
        return fail(&format!("wifi備份逾時 {secs}s，已略過，不影響其他備份"));
    }
    if rc != 0 || !present(&stage) {
        return fail(&format!("wifi備份失敗 rc={rc}，已略過，不影響其他備份"));
    }
    publish_file::publish(&stage, &folder.join("wifi.json"), Some(0o600), false, None)?;
    ui("1", "wifi備份成功")?;
    log(&format!("OK: {}", tr("wifi備份")))
}
// Scope the publication to this completed collection. An older wifi.json
// is never sufficient evidence to upload after the new collection failed.
fn standalone_wifi(
    j: &Session,
    root: &str,
    exe: &str,
    base: &str,
    timeout: &str,
    stream: &str,
    before: &str,
) -> Result {
    let root = Path::new(root);
    if !root.is_absolute() {
        return Err(invalid());
    }
    let streaming = stream == "1" && !j.protocol.is_empty();
    let folder = if streaming {
        j.tmp.join(".stream_stage/wifi")
    } else {
        root.join("wifi")
    };
    transfer::reset_upload(j.tmp)?;
    if let Err(e) = save_wifi(j, text(&folder)?, exe, base, timeout) {
        crate::speedscan::applist_web::tool_result("wifi", serde_json::json!({"reason":"collect"}));
        return Err(e);
    }
    let networks = if std::env::var("SB_NATIVE_TOOL").as_deref() == Ok("wifi") {
        fs::File::open(folder.join("wifi.json"))
            .ok()
            .and_then(|file| {
                serde_json::from_reader::<_, Vec<serde::de::IgnoredAny>>(io::BufReader::new(file))
                    .ok()
            })
            .map(|v| v.len())
    } else {
        None
    };
    let publish = (|| -> Result {
        if !present(&folder.join("wifi.json")) || j.failed_transfer()? {
            return Err(error("WiFi collection incomplete"));
        }
        backup::finish_remote(j, root, None, streaming, "0", true, before)?;
        if j.failed_transfer()? {
            return Err(error("WiFi publication interrupted"));
        }
        Ok(())
    })();
    crate::speedscan::applist_web::tool_result(
        "wifi",
        if publish.is_ok() {
            serde_json::json!({"networks":networks})
        } else {
            serde_json::json!({"reason":"publish"})
        },
    );
    publish?;
    Ok(())
}
fn restore_networks(j: &Session, input: fs::File) -> Result {
    // Both modes use NetworkUtil's stream result contract. A successful
    // process exit alone says nothing about individual networks.
    let env = crate::native_ui::env;
    let out = j.root.join("wifi-summary");
    let mut cmd = Command::new(env("DEX_APP_PROCESS_BIN"));
    cmd.arg(env("DEX_APP_PROCESS_BASE"))
        .args(["com.xayah.dex.NetworkUtil", "restoreNetworks", "-"])
        .stdin(input)
        .stdout(fs::File::create_new(&out)?)
        .stderr(Stdio::inherit());
    child::parent_guard(&mut cmd);
    let mut proc = child::OwnedChild::spawn(&mut cmd)?;
    crate::speedscan::process_helpers::protect_worker(proc.id(), "app_process_oneshot_wifi");
    let status = child::wait_checked(&mut proc, Duration::from_secs(600), || Ok(()))?
        .code()
        .and_then(|v| u8::try_from(v).ok())
        .unwrap_or(1);
    let body = read(&out)?;
    if let Ok(mut log) = fs::OpenOptions::new()
        .append(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(env("SPEEDBACKUP_INFO_LOG"))
    {
        let _ = log.write_all(body.as_bytes());
    }
    if let Some([networks, unsupported, failed]) = summary(&body) {
        crate::speedscan::applist_web::tool_result(
            "recover_wifi",
            serde_json::json!({"networks":networks,"unsupported":unsupported,"failed":failed}),
        );
    }
    if status != 0 {
        session_code(&status.to_string())?;
        return fail("WiFi 恢復失敗或部分項目不支援，請查看錯誤紀錄");
    }
    let Some([n, unsupported, failed]) = summary(&body) else {
        return fail("WiFi 恢復失敗：缺少項目結果，請查看錯誤紀錄");
    };
    let partial = unsupported != 0 || failed != 0;
    ui(
        if partial { "0" } else { "1" },
        &format!("WiFi 恢復摘要：成功={n}，不支援={unsupported}，失敗={failed}"),
    )?;
    if partial {
        return Err(error("partial wifi import"));
    }
    ui("1", "WiFi 恢復完成")?;
    Ok(())
}
fn missing_wifi() -> Result {
    crate::speedscan::applist_web::tool_result(
        "recover_wifi",
        serde_json::json!({"reason":"missing"}),
    );
    fail("找不到 Wi-Fi 備份檔 wifi.json")
}
fn wifi_local(j: &Session, dir: &str) -> Result {
    let path = Path::new(dir);
    if !path.is_dir() {
        if std::env::var("SB_NATIVE_TOOL").as_deref() == Ok("recover_wifi") {
            return missing_wifi();
        }
        return ui_raw("0", &format!("{dir}{}", tr("不存在，Wi-Fi 無法恢復")));
    }
    let file = path.join("wifi.json");
    if !file.is_file() {
        if std::env::var("SB_NATIVE_TOOL").as_deref() == Ok("recover_wifi") {
            return missing_wifi();
        }
        return ui("", "wifi.json遺失");
    }
    ui("", "恢復wifi密碼")?;
    let input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0x800)
        .open(file)?;
    if !input.metadata()?.is_file() {
        return Err(invalid());
    }
    restore_networks(j, input)
}
pub(super) fn local(j: &Session, dir: &str, m: &str, c: &str, user: &str) -> Result {
    let mut failed = false;
    for kind in KINDS {
        if chosen(kind, m, c) && Path::new(dir).join(format!("{kind}.current")).is_file() {
            failed |= restore(j, dir, false, kind, user).is_err()
        }
    }
    if failed {
        return Err(error("local communications import failed"));
    }
    Ok(())
}
pub(super) fn backup_system(
    j: &Session,
    root: &Path,
    wifi_dir: &Path,
    stream: bool,
    wifi: &str,
) -> Result {
    let env = crate::native_ui::env;
    let networks = if matches!(wifi, "0" | "false" | "False" | "FALSE") {
        ui("3", "WiFi備份已關閉，略過")
    } else {
        save_wifi(
            j,
            text(wifi_dir)?,
            &env("DEX_APP_PROCESS_BIN"),
            &env("DEX_APP_PROCESS_BASE"),
            &env("WIFI_BACKUP_TIMEOUT"),
        )
    };
    let communications = save(
        j,
        text(&root.join("communications"))?,
        if stream { "1" } else { "0" },
        &env("backup_messages"),
        &env("backup_calllogs"),
        &env("_SELECTION_CONFIRMED_KIND"),
    );
    networks.and(communications)
}
pub(super) fn remote_tail(
    j: &Session,
    selection: Option<(&str, &str)>,
    root: &str,
    wifi: &str,
    messages: &str,
    calls: &str,
) -> Result<u8> {
    let user = startup::user()?;
    if user != crate::unixsock::root_daemon_client::current_user()
        || crate::native_ui::env("CLASSPATH") != connection::tool("classes.dex")?
    {
        return Err(invalid());
    }
    if !startup::running()? {
        return Ok(130);
    }
    let (stream, list, base) = match selection {
        Some((plan, base)) => ("1", format!("{plan}.system"), base),
        None => ("0", String::new(), ""),
    };
    let args = [
        stream.into(),
        list,
        base.into(),
        root.into(),
        root.into(),
        wifi.into(),
        messages.into(),
        calls.into(),
        user,
    ];
    let result = j.isolated("restore-system", |scope| restore_system(scope, &args));
    match result {
        Ok(()) => Ok(0),
        Err(e) => {
            log(&format!("RESTORE_SYSTEM_TAIL_FAILED kind={:?}", e.kind()))?;
            Ok(1)
        }
    }
}
pub(super) fn restore_system(j: &Session, args: &[String]) -> Result {
    let [stream, list, base, root, entry, wifi, m, c, user] = args else {
        return Err(invalid());
    };
    if stream == "1" {
        let plan = Path::new(list);
        if !plan.is_file() {
            return Ok(());
        }
        let networks = wifi_selected(j, list, base, "");
        let communications = selected(j, list, base, "", user);
        let cleanup = fs::remove_file(plan);
        return networks.and(communications).and(cleanup);
    }
    let root = Path::new(root);
    let networks = if wifi == "1"
        && !Path::new(entry).join("app_details.json").is_file()
        && root.join("wifi/wifi.json").is_file()
    {
        wifi_local(j, text(&root.join("wifi"))?)
    } else {
        Ok(())
    };
    networks.and(local(j, text(&root.join("communications"))?, m, c, user))
}
pub(super) fn run(j: &mut Session, args: &[String]) -> Result {
    let [op, rest @ ..] = args else {
        return Err(invalid());
    };
    match (op.as_str(), rest) {
        ("save", [dir, stream, m, c, scope]) => save(j, dir, stream, m, c, scope),
        ("prune", [mode, dir, scope, m, c]) => retention(j, mode == "remote", dir, scope, m, c),
        ("selected", [list, base, mode, user]) => selected(j, list, base, mode, user),
        ("wifi-selected", [list, base, mode]) => wifi_selected(j, list, base, mode),
        ("wifi-save", [parent, entry, exe, base, timeout, stream, keep]) => {
            let dest = transfer::Destination::standalone(j, parent, entry, stream == "1", keep)?;
            standalone_wifi(j, &dest.root, exe, base, timeout, stream, &dest.before)
        }
        ("wifi-local", [dir]) => wifi_local(j, dir),
        ("local", [dir, m, c, user]) => local(j, dir, m, c, user),
        ("restore", args) => restore_system(j, args),
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wifi_requires_one_complete_summary() {
        assert_eq!(
            summary("note\nWIFI_RESTORE_SUMMARY 0 1 2\n"),
            Some([0, 1, 2])
        );
        for body in [
            "",
            "WIFI_RESTORE_SUMMARY 1 0",
            "WIFI_RESTORE_SUMMARY 1 0 0\nWIFI_RESTORE_SUMMARY 0 1 2",
            "WIFI_RESTORE_SUMMARY 1 -1 0",
        ] {
            assert_eq!(summary(body), None)
        }
    }
    #[test]
    fn keep_current_and_previous_epoch() {
        let list = [1, 2, 2, 3]
            .iter()
            .enumerate()
            .map(|(i, e)| format!("communications/calls.{e}.1.{i}.sbcomm"))
            .collect::<Vec<_>>();
        assert_eq!(
            restore_helpers::prune_generations("calls", "calls.3.1.3.sbcomm", &list),
            vec![list[0].as_str()]
        );
    }
}

/// Dedicated stream applet. The payload never enters a String or a UI pipe.
/// TelephonyUtil.restoreSession validates the first frame and imports the second.
pub(crate) fn telephony(args: &[String]) -> i32 {
    telephony_io(args, Stdio::inherit(), Stdio::inherit())
}

pub(super) fn validate_download(kind: &str, payload: &Path) -> Result {
    let input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(payload)?;
    if !input.metadata()?.is_file() {
        return Err(invalid());
    }
    let get = |key| std::env::var(key).map_err(io::Error::other);
    let args = [
        get("DEX_APP_PROCESS_BIN")?,
        get("DEX_APP_PROCESS_BASE")?,
        "validate".into(),
        kind.into(),
        startup::user()?,
        get("SPEED_DEBUG_ERR_LOG")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "/dev/null".into()),
    ];
    let rc = telephony_io(&args, input.into(), Stdio::null());
    if rc != 0 {
        return Err(error(&format!("telephony validation failed rc={rc}")));
    }
    Ok(())
}

fn telephony_io(args: &[String], input: Stdio, output: Stdio) -> i32 {
    let [exe, base, op, kind, user, log_path] = args else {
        return 2;
    };
    if !matches!(
        op.as_str(),
        "validate" | "restore-session" | "backup" | "probe"
    ) || !KINDS.contains(&kind.as_str())
        || user.parse::<u32>().is_err()
    {
        return 2;
    }
    let mut cmd = Command::new(exe);
    cmd.arg(base)
        .arg("com.xayah.dex.TelephonyUtil")
        .args([op, kind, user])
        .stdin(input)
        .stdout(output)
        .stderr(Stdio::piped());
    child::parent_guard(&mut cmd);
    let mut proc = match child::OwnedChild::spawn(&mut cmd) {
        Ok(child) => child,
        Err(e) => {
            let _ = writeln!(io::stderr(), "telephony: {e}");
            return 1;
        }
    };
    let Some(mut pipe) = proc.stderr.take() else {
        return 1;
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if std::thread::Builder::new()
        .spawn(move || {
            let mut saved = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match std::io::Read::read(&mut pipe, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => saved
                        .extend_from_slice(&buf[..n.min(65536usize.saturating_sub(saved.len()))]),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            let _ = tx.send(saved);
        })
        .is_err()
    {
        return 1;
    }
    crate::speedscan::process_helpers::protect_worker(proc.id(), "app_process_telephony");
    let limit = if op == "probe" { 30 } else { 1800 };
    let signals = [child::SignalWake::controller_fd()];
    let rc = match child::wait_events(&mut proc, Duration::from_secs(limit), &signals, || {
        if child::SignalWake::received() != 0 {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        Ok(())
    }) {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            let message =
                format!("TELEPHONY_WORKER_FAILED op={op} kind={kind} timeoutSec={limit} error={e}");
            let _ = writeln!(io::stderr(), "{message}");
            if log_path != "/dev/null" {
                if let Ok(mut file) = speedbackup_native_rs::open_diagnostic_log(log_path) {
                    if let Ok(bytes) = rx.recv_timeout(Duration::from_millis(200)) {
                        let _ = file.write_all(&bytes);
                    }
                    let _ = writeln!(file, "{message}");
                }
            }
            return match e.kind() {
                io::ErrorKind::TimedOut => 124,
                io::ErrorKind::Interrupted => 130,
                _ => 1,
            };
        }
    };
    let diagnostics = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    if log_path != "/dev/null" && !diagnostics.is_empty() {
        if let Ok(mut file) = speedbackup_native_rs::open_diagnostic_log(log_path) {
            let _ = file.write_all(&diagnostics);
        }
    }
    if rc == 0 {
        return 0;
    }
    let diag = String::from_utf8_lossy(&diagnostics);
    let message = if diag.contains("TELEPHONY_ERROR_CODE=SHARED_MESSAGES_PROVIDER") {
        if op == "probe" {
            return 20;
        }
        format!("通訊操作停止：此系統的簡訊／MMS 為共用資料，無法當作 user {user} 的獨立資料恢復。")
    } else if diag.contains("TELEPHONY_ERROR_CODE=PROVIDER_USER_MISMATCH") {
        format!("通訊操作停止：系統未提供 user {user} 的獨立 Provider，不會改用其他使用者資料。")
    } else if diag.contains("TELEPHONY_ERROR_CODE=USER_LOCKED_OR_STOPPED") {
        format!("通訊操作停止：請先啟動並解鎖 user {user}。")
    } else if diag.contains("TELEPHONY_ERROR_CODE=USER_NOT_FOUND") {
        format!("通訊操作停止：user {user} 不存在。")
    } else {
        format!("通訊操作失敗：{kind} {op} rc={rc}，請查看錯誤紀錄。")
    };
    let _ = writeln!(io::stderr().lock(), "{}", tr(&message));
    rc
}

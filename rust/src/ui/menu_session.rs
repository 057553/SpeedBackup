//! The same catalog drives displayed choices, metadata and dispatch.
use super::{err, random_hex, serve_menu, session_text, ui_error};
use crate::speedscan::restore_helpers;
use std::{
    fs,
    io::{self, Write},
    os::unix::{fs::DirBuilderExt, io::FromRawFd},
    path::{Path, PathBuf},
};
type Item = (&'static str, &'static str);
const BACKUP: &[Item] = &[
    ("backup", "備份應用"),
    ("backup_update_apk", "備份已更新應用"),
    ("backup_media", "備份自定義資料夾"),
    ("wifi", "備份WiFi"),
    ("remote_network_diagnostics", "進階網路診斷"),
    ("upload_current_backup", "單獨上傳當前備份"),
    ("delete_remote_uninstalled_apps", "刪除遠端已卸載應用"),
    ("remote_download_restore", "從遠端非串流恢復（先下載）"),
    ("remote_stream_restore", "從遠端串流恢復(不佔本機)"),
    ("Stats_Dispatch", "目前備份統計"),
    (
        "Json_refresh_menu",
        "重生現有備份JSON(保留Size/版本/時間/SSAID)",
    ),
    ("Edit_remote_backups", "備份管理"),
    ("Edit_backup_settings", "備份設定"),
    ("Debug_logs", "日誌"),
    ("_select_local_backup", "本地恢復"),
    ("check_file", "壓縮檔完整性檢查"),
    ("Check_json", "JSON結構檢查"),
    ("convert", "轉換文件夾名稱"),
    ("speedtest_open", "速度測試"),
    ("_schedule_configure", "排程備份"),
];
const RESTORE: &[Item] = &[
    ("Restore", "恢復備份"),
    ("ssaid_mode", "僅恢復包含ssaid應用(含數據)"),
    ("ssaid_mode_1", "僅恢復包含SSAID應用的App狀態(不含數據)"),
    ("Restore3", "恢復自定義資料夾"),
    ("recover_wifi", "恢復wifi"),
    ("check_file", "壓縮檔完整性檢查"),
    ("Check_json", "JSON結構檢查"),
    (
        "Json_refresh_menu",
        "重生現有備份JSON(保留Size/版本/時間/SSAID)",
    ),
    ("convert", "轉換文件夾名稱"),
    ("Edit_restore_settings", "恢復設定"),
    ("Debug_logs", "日誌"),
    ("Edit_remote_backups", "備份管理"),
    ("speedtest_open", "速度測試"),
];
fn catalog(mode: &str) -> io::Result<&'static [Item]> {
    match mode {
        "backup" => Ok(BACKUP),
        "restore" => Ok(RESTORE),
        _ => Err(err("invalid menu mode")),
    }
}
pub(super) fn card_choice(local: bool, choice: &str) -> bool {
    let catalog = if local { RESTORE } else { BACKUP };
    choice
        .parse::<usize>()
        .ok()
        .and_then(|v| v.checked_sub(1))
        .and_then(|i| catalog.get(i))
        .is_some_and(|x| {
            matches!(x.0, "backup" | "backup_update_apk") || super::web_console::short_action(x.0)
        })
}
#[test]
fn backup_picker_handoff_skips_log() {
    assert!(card_choice(false, "1"));
    assert!(card_choice(false, "2"));
    assert!(!card_choice(false, "0"));
    assert!(!card_choice(false, "6"));
}
fn action(mode: &str, n: &str) -> io::Result<()> {
    let i = n
        .parse::<usize>()
        .ok()
        .and_then(|v| v.checked_sub(1))
        .ok_or_else(|| err("invalid choice"))?;
    let (id, title) = catalog(mode)?.get(i).ok_or_else(|| err("invalid action"))?;
    println!("{id}\t{}", session_text(title));
    Ok(())
}
fn value(s: &str, manager: bool) -> String {
    let line = s
        .replace('\n', if manager { "\u{2028}" } else { " " })
        .replace(['\r', '\t'], " ");
    if line.trim().is_empty() {
        "未知".into()
    } else {
        line
    }
}
fn field(s: &str) -> io::Result<&str> {
    if s.contains(['\n', '\r', '\t']) {
        return Err(err("invalid menu field"));
    }
    Ok(s)
}
const INFO: &[Item] = &[
    ("script-path", "後端工作目錄"),
    ("script-version", "後端版本"),
    ("manager", "管理器"),
    ("brand", "品牌"),
    ("model", "型號"),
    ("storage", "閃存"),
    ("processor", "處理器"),
    ("memory", "記憶體"),
    ("os", "系統"),
    ("android", "Android"),
    ("kernel", "核心"),
    ("selinux", "SELinux"),
    ("storage-namespace", "掛載環境"),
    ("user", "目前使用者"),
    ("runtime", "執行時間"),
    ("uptime", "開機時間"),
    ("sleep", "深度睡眠"),
];
fn manifest(args: &[String]) -> io::Result<(String, usize)> {
    let [mode, title, labels, zero, info, nav, remote, role, desc, conf, extra @ ..] = args else {
        return Err(err("invalid menu arguments"));
    };
    let menu = catalog(mode)?;
    let main = info == "1";
    if !matches!(
        info.as_str(),
        "0" | "1" | "page" | "local-sets" | "multi" | "input" | "confirm"
    ) || !matches!(role.as_str(), "action" | "back")
        || !remote.bytes().all(|b| b.is_ascii_digit() || b == b' ')
    {
        return Err(err("invalid menu options"));
    }
    let labels: Vec<&str> = if main {
        menu.iter().map(|i| i.1).collect()
    } else {
        labels.split('\n').collect()
    };
    let title = title.replace(['\n', '\t', '\r'], " ");
    let mut out = String::new();
    let mut row = |line: String| {
        out.push_str(&line);
        out.push('\n')
    };
    row(if title.is_empty() {
        "選擇操作".into()
    } else {
        title
    });
    if main {
        row("MODE\tidle-main\t1".into())
    }
    if !desc.is_empty() {
        row(format!("DESCRIPTION\tdetail\t{}", field(desc)?))
    }
    row(format!("CONFIG\t{mode}\t{}", field(conf)?));
    for (i, label) in labels.iter().enumerate() {
        if label.trim().is_empty() {
            return Err(err("empty menu item"));
        }
        let n = i + 1;
        row(format!("CHOICE\t{n}\t{}", field(label)?));
        if info == "local-sets" {
            row(format!("UI\t{n}\t1"))
        }
    }
    row(format!("CHOICE\t0\t{}", field(zero)?));
    row(format!("ROLE\t0\t{role}"));
    for id in nav
        .split_ascii_whitespace()
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
    {
        row(format!("UI\t{id}\t1"))
    }
    if info == "local-sets" {
        row("VIEW\tlocal-restore\tsets".into())
    }
    if !matches!(info.as_str(), "1" | "page" | "local-sets") {
        row("MODE\tprompt\t1".into())
    }
    if matches!(info.as_str(), "multi" | "input" | "confirm") {
        row(format!("MODE\t{info}\t1"))
    }
    if !remote.is_empty() || main {
        row(format!("HEALTH\tmode\t{mode}"))
    }
    for id in remote.split_ascii_whitespace() {
        row(format!("REMOTE\t{id}\tconnected"))
    }
    if main {
        let [entry, picker, needed, leaf, visited, language, resume, values @ ..] = extra else {
            return Err(err("missing device data"));
        };
        if entry == "2" && picker == "1" {
            row("VIEW\tlocal-restore\tfrom-sets".into())
        }
        if needed == "1" {
            row("VIEW\trestore-picker\t1".into())
        }
        if !leaf.is_empty() && !leaf.contains('/') && !leaf.chars().any(char::is_control) {
            row(format!("VIEW\tbackup-leaf\t{leaf}"))
        }
        let ids = menu.iter().map(|v| v.0.to_owned()).collect::<Vec<_>>();
        row(restore_helpers::menu_metadata(mode, &ids)?
            .trim_end_matches('\n')
            .to_owned());
        if visited == "1" {
            row("VIEW\tpage\tactions".into())
        }
        if language == "1" {
            row("VIEW\tpage\tsettings".into())
        }
        if !resume.is_empty() {
            row(format!("VIEW\tresume\t{}", field(resume)?))
        }
        if values.len() != INFO.len() {
            return Err(err("device information fields"));
        }
        // show-boottime returns a second labelled line when suspend data is
        // available. Split it before value() flattens the manifest fields.
        let boot = &values[INFO
            .iter()
            .position(|p| p.0 == "uptime")
            .ok_or_else(|| err("uptime"))?];
        let (uptime, sleep) = boot
            .split_once("深度睡眠:")
            .map_or((boot.as_str(), ""), |(up, rest)| {
                (up.trim_end(), rest.trim())
            });
        for ((id, label), raw) in INFO.iter().zip(values) {
            let v = match *id {
                "uptime" => uptime,
                "sleep" if raw.is_empty() => sleep,
                _ => raw.as_str(),
            };
            if *id != "sleep" || !v.is_empty() {
                row(format!(
                    "INFOID\t{id}\t{label}\t{}",
                    value(v, *id == "manager")
                ))
            }
        }
    }
    Ok((out, labels.len()))
}
struct Workspace(PathBuf);
impl Drop for Workspace {
    fn drop(&mut self) {
        for file in ["input", "result"] {
            let _ = fs::remove_file(self.0.join(file));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
fn validate(receipt: &str, info: &str, n: usize) -> io::Result<()> {
    let mut lines = receipt.split_terminator('\n');
    let choice = lines.next().ok_or_else(|| err("empty receipt"))?;
    let valid = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|v| v.is_ascii_digit())
            && s.parse::<usize>().is_ok_and(|v| v <= n)
    };
    let good = match info {
        "input" => !choice.chars().any(char::is_control),
        "multi" => {
            choice.bytes().all(|v| v == b' ' || v.is_ascii_digit())
                && choice.split_ascii_whitespace().next().is_some()
                && choice.split_ascii_whitespace().all(valid)
        }
        "1" if choice == "terminal" => true,
        _ => valid(choice),
    };
    if !good || lines.count() > 4 {
        return Err(err("invalid menu receipt"));
    }
    Ok(())
}
// The controller waits for EOF as well as the menu process. Its dup2 to
// fd 4 clears CLOEXEC; restore it before any scan, probe or helper can start.
fn private_receipt(fd: i32) -> io::Result<()> {
    unsafe extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    let flags = unsafe { fcntl(fd, 1) };
    if flags < 0 || unsafe { fcntl(fd, 2, flags | 1) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn run(args: &[String]) -> io::Result<i32> {
    if let [action_id, mode, n] = args {
        if action_id == "--action" {
            action(mode, n)?;
            return Ok(0);
        }
    }
    let [_, prefix, inputs @ ..] = args else {
        return Err(err("invalid menu"));
    };
    private_receipt(4)?;
    let (rc, receipt) = open(prefix, inputs, true)?;
    if rc == 0 {
        unsafe extern "C" {
            fn dup(fd: i32) -> i32;
        }
        let fd = unsafe { dup(4) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe { fs::File::from_raw_fd(fd) }.write_all(receipt.as_bytes())?;
    }
    Ok(rc)
}
pub(crate) fn choose(root: &Path, title: &str, items: &[String]) -> io::Result<Option<usize>> {
    use crate::native_ui::env;
    if items.is_empty()
        || items
            .iter()
            .any(|s| s.trim().is_empty() || s.contains(['\n', '\r', '\t']))
        || !env("SPEEDBACKUP_SCHEDULE_ID").is_empty()
    {
        return Err(err("invalid interactive selection"));
    }
    let mode = env("_menu_mode");
    let inputs = [
        if mode.is_empty() {
            "backup".into()
        } else {
            mode
        },
        session_text(title),
        items.join("\n"),
        session_text("返回"),
        "0".into(),
        String::new(),
        String::new(),
        "action".into(),
        env("_SPEEDBACKUP_WEB_DESCRIPTION"),
        env("conf_path"),
    ];
    let prefix = root.join("web-menu");
    super::ui_event("menu-open", "begin");
    let result = open(
        prefix.to_str().ok_or_else(|| err("menu path"))?,
        &inputs,
        false,
    );
    super::ui_event(
        "menu-close",
        &format!("rc={}", result.as_ref().map_or(65, |r| r.0)),
    );
    let (rc, receipt) = result?;
    if rc != 0 {
        return Ok(None);
    }
    choice_index(&receipt, items.len())
}
fn choice_index(receipt: &str, count: usize) -> io::Result<Option<usize>> {
    let index = receipt
        .lines()
        .next()
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|n| *n <= count)
        .ok_or_else(|| err("menu index"))?;
    Ok(index.checked_sub(1))
}
#[test]
fn receipt_index_is_bounded() -> io::Result<()> {
    assert_eq!(choice_index("0", 2)?, None);
    assert_eq!(choice_index("2\nweb", 2)?, Some(1));
    assert!(choice_index("3", 2).is_err());
    assert!(choice_index("-1", 2).is_err());
    Ok(())
}
fn open(prefix: &str, inputs: &[String], announce: bool) -> io::Result<(i32, String)> {
    let (body, count) = manifest(inputs)?;
    let path = Path::new(prefix);
    if !path.is_absolute()
        || !path
            .parent()
            .is_some_and(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir()))
    {
        return Err(err("invalid run directory"));
    }
    let name = format!("{prefix}.{}", &random_hex()?[..8]);
    fs::DirBuilder::new().mode(0o700).create(&name)?;
    let _work = Workspace(PathBuf::from(&name));
    let input = format!("{name}/input");
    let result = format!("{name}/result");
    fs::write(&input, body)?;
    let rc = serve_menu(&[input, result.clone(), "--open".into()], announce)?;
    if rc == 0 {
        let receipt = super::read(Path::new(&result))?.0;
        validate(&receipt, &inputs[4], count)?;
        return Ok((rc, receipt));
    }
    Ok((rc, String::new()))
}
pub(super) fn entry(args: &[String]) -> i32 {
    super::ui_event("menu-open", "begin");
    match run(args) {
        Ok(rc) => {
            super::ui_event("menu-close", &format!("rc={rc}"));
            rc
        }
        Err(e) => {
            ui_error("menu", &e.to_string());
            65
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_survives_in_menu_but_not_exec() -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let (reader, mut writer) = io::pipe()?;
        let fd = writer.as_raw_fd();
        unsafe extern "C" {
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        }
        assert_eq!(unsafe { fcntl(fd, 2, 0) }, 0);
        private_receipt(fd)?;
        assert_eq!(unsafe { fcntl(fd, 1) } & 1, 1);
        writer.write_all(b"selection")?;
        drop(writer);
        assert_eq!(io::read_to_string(reader)?, "selection");
        Ok(())
    }
    #[test]
    fn catalogs() -> io::Result<()> {
        for (mode, n) in [("backup", 20), ("restore", 13)] {
            let mut args = [
                mode,
                "主選單",
                "",
                "返回",
                "1",
                "",
                "",
                "back",
                "",
                "/data/test/backup_settings.conf",
                "2",
                "1",
                "1",
                "Backup_tar_0",
                "1",
                "0",
                "",
            ]
            .map(String::from)
            .to_vec();
            let values = [
                "path",
                "version",
                "manager",
                "brand",
                "model",
                "disk",
                "soc",
                "ram",
                "os",
                "api",
                "linux",
                "enforcing",
                "mount",
                "user",
                "time",
                "boot",
                "",
            ];
            args.extend(values.map(str::to_owned));
            let (body, count) = manifest(&args)?;
            assert_eq!(count, n);
            let rows: Vec<_> = body
                .lines()
                .filter(|line| line.starts_with("INFOID\t"))
                .collect();
            assert_eq!(rows.len(), 16);
            assert_eq!(rows[9], "INFOID\tandroid\tAndroid\tapi");
            assert_eq!(rows[10], "INFOID\tkernel\t核心\tlinux");
            assert_eq!(rows[11], "INFOID\tselinux\tSELinux\tenforcing");
            assert_eq!(rows[15], "INFOID\tuptime\t開機時間\tboot");
            let mut with_sleep = args.clone();
            let index = with_sleep.len() - 2;
            with_sleep[index] =
                "4天 6小時 30分鐘 1秒\n 深度睡眠:3天 4小時 24分鐘 3秒 (74.5%)".into();
            let (split, _) = manifest(&with_sleep)?;
            assert!(split
                .lines()
                .any(|l| l == "INFOID\tuptime\t開機時間\t4天 6小時 30分鐘 1秒"));
            assert!(split
                .lines()
                .any(|l| l == "INFOID\tsleep\t深度睡眠\t3天 4小時 24分鐘 3秒 (74.5%)"));
            super::super::Menu::parse(&body)?;
            assert_eq!(
                catalog(mode)?
                    .iter()
                    .map(|p| p.0)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                n
            );
        }
        assert!(validate("13\n", "1", 13).is_ok());
        assert!(validate("14\n", "1", 13).is_err());
        assert!(validate("1 5\n", "multi", 4).is_err());
        assert_eq!(value("a\nb", true), "a\u{2028}b");
        Ok(())
    }
}

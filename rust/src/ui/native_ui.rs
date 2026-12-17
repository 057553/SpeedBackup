//! Shared display boundary. Message parameters are already localized; never
//! convert caller-owned paths, application names, or protocol payloads.
use crate::speedscan::terminal_text as tr;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
pub(crate) const OP_START: &str = "SPEEDBACKUP_OPERATION_BOOT_MS";
static PROCESS_START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

pub(crate) fn init_timer() {
    PROCESS_START.get_or_init(std::time::Instant::now);
}

// Android arm64 CLOCK_BOOTTIME is shared across worker processes and includes suspend.
pub(crate) fn boot_ms() -> u64 {
    unsafe extern "C" {
        fn clock_gettime(id: i32, ts: *mut i64) -> i32;
    }
    let mut t = [0i64; 2];
    if unsafe { clock_gettime(7, t.as_mut_ptr()) } != 0 {
        return 0;
    }
    t[0] as u64 * 1000 + t[1] as u64 / 1_000_000
}
fn batch_seconds(start: &str, now: u64, fallback: u64) -> u64 {
    start
        .parse::<u64>()
        .ok()
        .filter(|&t| t > 0 && t <= now)
        .map_or(fallback, |t| (now - t) / 1000)
}
pub(crate) fn operation_seconds(fallback: Option<std::time::Instant>) -> u64 {
    batch_seconds(
        &env(OP_START),
        boot_ms(),
        fallback
            .or_else(|| PROCESS_START.get().copied())
            .map_or(0, |t| t.elapsed().as_secs()),
    )
}
#[test]
fn batch_timer_resets_and_handles_missing_or_future_stamp() {
    assert_eq!(batch_seconds("1110", 22555, 3), 21);
    assert_eq!(batch_seconds("22110", 22555, 3), 0);
    for stamp in ["", "0", "23000", "bad"] {
        assert_eq!(batch_seconds(stamp, 22555, 3), 3);
    }
}

pub(crate) fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

// Never pass through arbitrary backend text. Only the three numeric sizes may vary.
fn capacity_summary(text: &str) -> bool {
    fn size(token: &str) -> bool {
        let Some((n, unit)) = token.split_once(' ') else {
            return false;
        };
        let Some((whole, fraction)) = n.split_once('.') else {
            return false;
        };
        matches!(unit, "B" | "KB" | "MB" | "GB" | "TB" | "PB" | "EB")
            && (1..=40).contains(&whole.len())
            && fraction.len() == 2
            && whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
    }
    let Some(body) = text
        .strip_prefix(&tr("恢復空間不足，已停止。所選資料預估需要 "))
        .and_then(|t| t.strip_suffix(&tr("。請減少勾選項目或釋放空間後再試。")))
    else {
        return false;
    };
    let Some((need, rest)) = body.split_once(&tr("，目標分割區可用 ")) else {
        return false;
    };
    let Some((free, deficit)) = rest.split_once(&tr("，還差 ")) else {
        return false;
    };
    size(need) && size(free) && size(deficit)
}
#[test]
fn capacity_reason_preserves_only_numeric_preflight_details() {
    let line=tr("恢復空間不足，已停止。所選資料預估需要 27.57 GB，目標分割區可用 25.84 GB，還差 1.73 GB。請減少勾選項目或釋放空間後再試。");
    assert_eq!(reason(&line), Some(line.clone()));
    assert!(!capacity_summary(&line.replace("25.84", "secret")));
    assert!(!capacity_summary(&format!("{line} extra")));
}
fn reason(text: &str) -> Option<String> {
    if text.starts_with('恢') && capacity_summary(text) {
        return Some(text.to_owned());
    }
    for literal in EXACT {
        if text == *literal || text == tr(literal) {
            return Some(tr(literal));
        }
    }
    RULES
        .iter()
        .find(|(patterns, _)| {
            patterns
                .iter()
                .any(|p| text.contains(p) || (!p.is_ascii() && text.contains(&tr(p))))
        })
        .map(|(_, reason)| tr(reason))
}
// Verification summaries already have a localized, specific failure reason.
pub(crate) fn record_first(path: &str, message: &str) -> io::Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    file.try_lock().map_err(io::Error::other)?;
    // A concurrent fork can keep a duplicate descriptor until exec. Release
    // the shared open-file-description lock explicitly before returning.
    let result = file.metadata().and_then(|meta| {
        if meta.is_file() && meta.len() == 0 {
            writeln!(file, "{message}")?;
        }
        Ok(())
    });
    result.and(file.unlock())
}
#[test]
fn first_failure_preserves_reason_and_rejects_symlink() -> io::Result<()> {
    let base = std::env::temp_dir().join(format!("sb-reason-{}", std::process::id()));
    fs::create_dir(&base)?;
    let reason = base.join("reason");
    let alias = base.join("alias");
    let result = (|| {
        record_first(&reason.to_string_lossy(), "primary")?;
        record_first(&reason.to_string_lossy(), "secondary")?;
        std::os::unix::fs::symlink(&reason, &alias)?;
        assert!(record_first(&alias.to_string_lossy(), "other").is_err());
        assert_eq!(fs::read_to_string(&reason)?, "primary\n");
        Ok(())
    })();
    fs::remove_dir_all(base)?;
    result
}
pub(crate) fn record(path: &str, text: &str) {
    if path.is_empty() {
        return;
    }
    let Some(msg) = reason(text) else { return };
    if let Ok(mut out) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)
    {
        let _ = writeln!(out, "{msg}");
    }
}
pub(crate) fn rgb(text: &str, level: &str, worker: &str, colors: [&str; 3]) -> String {
    let color = match level {
        "elapsed" => "188",
        "warning" => "220",
        "0" => "197",
        "1" => "121",
        "2" => colors[2],
        "3" => colors[1],
        _ => colors[0],
    };
    let prefix = if worker.is_empty() {
        String::new()
    } else {
        format!("[{worker}] ")
    };
    format!("\x1b[38;5;{color}m {prefix}{text}\x1b[0m\n")
}
// Only legacy display input has backslash escapes. Native data is literal.
fn escapes(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            result.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => result.push('\n'),
            Some('r') => result.push('\r'),
            Some('t') => result.push('\t'),
            Some('e' | 'E') => result.push('\x1b'),
            Some('\\') => result.push('\\'),
            Some('a') => result.push('\x07'),
            Some('b') => result.push('\x08'),
            Some('v') => result.push('\x0b'),
            Some('f') => result.push('\x0c'),
            Some(ch) => {
                result.push('\\');
                result.push(ch)
            }
            None => result.push('\\'),
        }
    }
    result
}
pub(crate) fn display(args: &[String]) -> i32 {
    match args {
        [path, text] => record(path, text),
        [path, text, level, worker, a, b, c] => {
            if level == "0" {
                record(path, text)
            }
            let frame = rgb(&escapes(text), level, worker, [a, b, c]);
            if io::stdout().lock().write_all(frame.as_bytes()).is_err() {
                return 125;
            }
        }
        _ => return 2,
    }
    0
}
fn prompt(
    title: &str,
    yes: &str,
    no: &str,
    mode: &str,
    conf: &str,
    detail: &str,
) -> Option<String> {
    if yes.trim().is_empty()
        || [yes, no, mode, conf, detail]
            .iter()
            .any(|v| v.contains(['\t', '\n', '\r']))
    {
        return None;
    }
    let title = if title.is_empty() {
        tr("選擇操作")
    } else {
        title.replace(['\t', '\n', '\r'], " ")
    };
    let no = if no.is_empty() {
        tr("返回")
    } else {
        no.into()
    };
    let mut input = format!("{title}\n");
    if !detail.is_empty() {
        input += &format!("DESCRIPTION\tdetail\t{detail}\n")
    }
    input+=&format!("CONFIG\t{mode}\t{conf}\nCHOICE\t1\t{yes}\nCHOICE\t0\t{no}\nROLE\t0\taction\nMODE\tprompt\t1\n");
    Some(input)
}
struct MenuDir(std::path::PathBuf);
impl Drop for MenuDir {
    fn drop(&mut self) {
        for name in ["input", "result"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
pub(crate) fn ask(args: &[String]) -> i32 {
    binary_choice(args, true)
}
pub(crate) fn binary_choice(args: &[String], announce: bool) -> i32 {
    use std::os::unix::fs::DirBuilderExt;
    let [root, title, yes, no, mode, conf, detail] = args else {
        return 2;
    };
    if !env("SPEEDBACKUP_SCHEDULE_ID").is_empty() || !Path::new(root).is_absolute() {
        return 65;
    }
    let Some(data) = prompt(title, yes, no, mode, conf, detail) else {
        return 65;
    };
    let dir = Path::new(root).join(format!("web-menu.{}", std::process::id()));
    if fs::DirBuilder::new().mode(0o700).create(&dir).is_err() {
        return 65;
    }
    let scratch = MenuDir(dir);
    let input = scratch.0.join("input");
    let output = scratch.0.join("result");
    if OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(&input)
        .and_then(|mut f| f.write_all(data.as_bytes()))
        .is_err()
    {
        return 65;
    }
    let rc = crate::speedscan::applist_web::prompt_menu(
        &[
            input.display().to_string(),
            output.display().to_string(),
            "--open".into(),
        ],
        announce,
    );
    if rc != 0 {
        return rc;
    }
    match fs::read_to_string(output)
        .ok()
        .and_then(|s| s.lines().next()?.parse::<u8>().ok())
    {
        Some(1) => 0,
        Some(0) => 64,
        _ => 65,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn display_data() {
        assert_eq!(
            rgb("a\\n", "0", "worker", ["", "", ""]),
            "\x1b[38;5;197m [worker] a\\n\x1b[0m\n"
        );
        assert_eq!(escapes(r"a\nb\\c"), "a\nb\\c");
        assert!(!reason("HTTP 401 /secret").is_none_or(|v| v.contains("secret")));
        assert!(reason("private path").is_none());
    }
    #[test]
    fn binary_prompt() {
        assert!(prompt("a\nb", "yes", "no", "backup", "/conf", "")
            .is_some_and(|v| v.starts_with("a b\n") && v.ends_with("MODE\tprompt\t1\n")));
        assert!(prompt("a", "y\nCHOICE", "no", "backup", "", "").is_none());
    }
}
const EXACT: &[&str] = &[
    "備份來源已變更，請重新選擇",
    "備份來源已變更，已取消刪除",
    "無法核對選取的本地備份與索引，尚未刪除任何備份。",
    "無法準備更新後的備份索引封存，尚未刪除任何備份。",
    "本地備份刪除未能確認完成。若留有交易紀錄，下次存取此備份目錄時會嘗試復原。",
];
const RULES: &[(&[&str], &str)] = &[
    (
        &["remote_type 未設定", "未設定遠端類型"],
        "尚未設定遠端類型；請返回「備份設定」，選擇 SMB 或 WebDAV，填寫對應地址並儲存後重試。",
    ),
    (
        &["遠端地址未設定", "遠端位址未設定"],
        "尚未設定有效的遠端地址；請到「備份設定」確認所選協定及對應地址，儲存後重試。",
    ),
    (
        &["remote_url 必須", "remote_url 是 smb://", "未知遠程類型"],
        "遠端類型與地址格式不符；請確認 WebDAV 使用 http:// 或 https://，SMB 使用 smb://。",
    ),
    (
        &[
            "認證失敗",
            "认证失败",
            "認證資訊不可用",
            "HTTP 401",
            "LOGON_FAILURE",
        ],
        "遠端認證失敗；請確認帳號與密碼，儲存設定後重試。",
    ),
    (
        &[
            "權限不足",
            "權限拒絕",
            "Permission denied",
            "ACCESS_DENIED",
            "HTTP 403",
        ],
        "存取權限不足；請確認本機 Root 授權或遠端帳號對目標目錄的讀寫權限。",
    ),
    (
        &["凍結守護失去資料一致性保證"],
        "無法確認 App 在讀取期間維持凍結，已停止本輪備份。",
    ),
    (
        &["WiFi 備份格式檢查失敗"],
        "已儲存的 Wi-Fi 設定未通過格式驗證，已保留上次成功的備份。",
    ),
    (
        &["JSON結構損壞或格式錯誤"],
        "有備份 JSON 未通過格式檢查，請捲動查看對應的檔案。",
    ),
    (
        &["WiFi 恢復失敗或部分項目不支援"],
        "部分 Wi-Fi 設定無法還原，請捲動查看相容性或還原錯誤。",
    ),
    (
        &["串流 Media metadata 準備失敗"],
        "無法讀取自訂資料夾的遠端備份資訊，本次無法還原該資料夾。",
    ),
    (
        &["恢復未完成：", ":remote_missing"],
        "遠端缺少所選 App 的資料封存檔，還原未完成。",
    ),
    (
        &["恢復未完成：guard_unsafe"],
        "無法確認 App 已停止寫入，本次未套用其還原資料。",
    ),
    (
        &["恢復未完成：", "不會套用此應用 AppState"],
        "App 資料還原未完成，已略過套用該 App 的狀態設定。",
    ),
    (
        &["空間不足", "No space left on device"],
        "儲存空間不足；請確認本機及遠端可用空間，釋放空間後重試。",
    ),
    (
        &[
            "連線失敗",
            "连接失败",
            "連線逾時",
            "連線／LAN 路由",
            "Connection refused",
            "timed out",
        ],
        "無法連線至遠端；請確認網路、伺服器狀態、地址與連接埠後重試。",
    ),
    (
        &["無法讀取遠端設定"],
        "無法讀取目前入口的遠端設定；請返回「備份設定」檢查並重新儲存。",
    ),
    (
        &["無法驗證本輪選定的遠端位置"],
        "無法驗證本輪選定的遠端位置，請確認連線設定。",
    ),
    (
        &["自動地址未確認"],
        "尚未確認自動發現的設備地址；請重新選擇設備並完成連線設定。",
    ),
    (
        &[
            "No such file or directory",
            "STATUS_OBJECT_PATH_NOT_FOUND",
            "STATUS_BAD_NETWORK_NAME",
        ],
        "找不到所需檔案、目錄或共享；請確認備份路徑與遠端共享名稱仍然有效。",
    ),
    (
        &["Read-only file system"],
        "目標儲存空間為唯讀；請選擇可寫入的路徑後重試。",
    ),
    (
        &["應用清單是符號連結"],
        "應用清單是符號連結，無法安全編輯；請在設定中選擇一般清單檔案後重試。",
    ),
    (
        &["原生介面管理未正常完成"],
        "應用或設定編輯畫面未正常完成；請返回選單重試，若仍失敗請提供除錯包。",
    ),
];

fn notification(fields: &[String], text: &str) -> Option<String> {
    let [kind, max, current, owner, language, package, log, dir, throttle] = fields else {
        return None;
    };
    let (event, channel, total, progress, indef, ongoing, auto, once) = match kind.as_str() {
        "progress" => (
            "PROGRESS",
            "progress",
            max.as_str(),
            current.as_str(),
            "0",
            "1",
            "0",
            "1",
        ),
        "indeterminate" => ("PROGRESS", "progress", "0", "0", "1", "1", "0", "1"),
        "info" => ("INFO", "result", "0", "0", "0", "0", "1", "1"),
        name if name.starts_with("OPERATION_") && name.ends_with("_FINISH") => {
            (name, "completion", "0", "0", "0", "0", "1", "0")
        }
        _ => return None,
    };
    let args = [
        event, channel, total, progress, indef, ongoing, auto, once, owner, language, package, log,
        dir, throttle,
    ]
    .map(String::from);
    speedbackup_native_rs::handoff::batch(&args, text)
}
/// Send through the active daemon without using stdout (session transport).
pub(crate) fn session_notify(kind: &str, total: &str, current: &str, text: &str) {
    if !env("SPEEDBACKUP_SCHEDULE_ID").is_empty()
        || !matches!(env("notification_enable").as_str(), "" | "1")
    {
        return;
    }
    let socket = env("SB_ROOT_SOCKET");
    if socket.is_empty() {
        return;
    }
    fn setting(name: &str, default: &str) -> String {
        let value = env(name);
        if value.is_empty() {
            default.to_owned()
        } else {
            value
        }
    }
    let owner = format!(
        "{}:{}",
        setting("SPEEDBACKUP_RUN_TMPDIR", &env("TMPDIR")),
        env("_SPEEDBACKUP_OPERATION_OWNER")
    );
    let fields = [
        kind.into(),
        total.into(),
        current.into(),
        owner,
        setting("SPEEDBACKUP_UI_LANGUAGE", &setting("SCRIPT_LANG", "TW")),
        env("SPEEDBACKUP_NOTIFY_PACKAGE"),
        env("SPEED_DEBUG_MAIN_LOG"),
        env("SPEED_DEBUG_RUN_DIR"),
        setting("SPEEDBACKUP_NOTIFY_THROTTLE_MS", "500"),
    ];
    if let Some(body) = notification(&fields, text) {
        // Best effort. The notification may already have been accepted on timeout.
        let _ = crate::unixsock::notify(&socket, &body);
    }
}
pub(crate) fn notify(args: &[String]) -> i32 {
    let [socket, fields @ ..] = args else {
        return 1;
    };
    let Some(body) = notification(fields, &env("SPEEDBACKUP_BATCH_TEXT")) else {
        return 1;
    };
    match crate::unixsock::notify(socket, &body) {
        Ok(code) => {
            if writeln!(io::stdout().lock(), "{code}").is_ok() {
                0
            } else {
                1
            }
        }
        Err(2) => 1,
        Err(_) => 125,
    }
}
#[test]
fn progress_fields() {
    let mut fields = ["progress", "10", "3", "owner", "TW", "", "", "", "500"].map(String::from);
    assert!(notification(&fields, "a\nb")
        .is_some_and(|v| v.contains("TEXT|a b\n") && v.contains("PROGRESS|10|3|0\n")));
    fields[1] = "1\nEND".into();
    assert!(notification(&fields, "").is_none());
    fields[0] = "OPERATION_BACKUP_FINISH".into();
    assert!(notification(&fields, "").is_some_and(|v| v.contains("OPERATION_ID|owner\n")));
}

// The foreground controller's stdout is the request/reply protocol. Only
// the dedicated inherited descriptor may carry console output. TTY writes
// still go through the owner's existing pause/resume and drop barrier.
struct Console {
    terminal: bool,
    file: fs::File,
    colors: [String; 3],
    failure: String,
    package: String,
    worker: String,
    debug: bool,
}
static CONSOLE: std::sync::OnceLock<Console> = std::sync::OnceLock::new();

pub(crate) fn bind_console() -> io::Result<()> {
    use std::os::fd::FromRawFd;
    static BIND: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _binding = BIND
        .lock()
        .map_err(|_| io::Error::other("UI lock poisoned"))?;
    if CONSOLE.get().is_some() {
        return Err(io::Error::other("duplicate UI binding"));
    }
    let target = env("SPEEDBACKUP_SESSION_OUTPUT");
    if !matches!(target.as_str(), "tty" | "console") {
        return Ok(());
    }
    extern "C" {
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    }
    // F_SETFD, FD_CLOEXEC: do not leak the console into tar or dex.
    if unsafe { fcntl(3, 2, 1i32) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the launcher passed an owned, open fd 3 to this process.
    let file = unsafe { fs::File::from_raw_fd(3) };
    let package = if env("LOCAL_POOL_JOB_DIR").is_empty() {
        String::new()
    } else {
        env("LOCAL_WORKER_PKG")
    };
    let worker = match env("LOCAL_WORKER_UI_NAME") {
        v if !package.is_empty() && !v.is_empty() => v,
        _ => package.clone(),
    };
    CONSOLE
        .set(Console {
            terminal: target == "tty",
            file,
            colors: [("rgb_a", "220"), ("rgb_b", "51"), ("rgb_c", "213")].map(|(key, default)| {
                let v = env(key);
                if v.is_empty() {
                    default.into()
                } else {
                    v
                }
            }),
            failure: env("_UI_FAILURE_FILE"),
            package,
            worker,
            debug: env("SPEED_DEBUG_ENABLE") == "1",
        })
        .map_err(|_| io::Error::other("duplicate UI binding"))
}
static REDRAW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn redraw(line: &str, pending: bool) {
    if let Some(c) = CONSOLE.get() {
        let frame = format!("\r\x1b[K{line}{}", if pending { "" } else { "\x1b[K\n" });
        if crate::eventwait::tty_session::output(&c.file, frame.as_bytes(), true, false).is_ok() {
            REDRAW.store(pending, std::sync::atomic::Ordering::Release);
        }
    }
}
pub(crate) fn clear() {
    if REDRAW.swap(false, std::sync::atomic::Ordering::AcqRel) {
        if let Some(c) = CONSOLE.get() {
            let _ = crate::eventwait::tty_session::output(&c.file, b"\r\x1b[K", true, false);
        }
    }
}
impl Console {
    fn write(&self, frame: &str, required: bool) -> io::Result<()> {
        clear();
        if self.terminal {
            crate::eventwait::tty_session::output(&self.file, frame.as_bytes(), false, required)
        } else {
            (&self.file).write_all(frame.as_bytes())
        }
    }
}
pub(crate) fn required(text: &str) -> io::Result<()> {
    let c = CONSOLE.get().ok_or(io::ErrorKind::NotConnected)?;
    let frame = rgb(
        text,
        "2",
        &c.worker,
        c.colors.each_ref().map(String::as_str),
    );
    if c.debug {
        let _ = crate::speedscan::session_log(&format!("MSG: {text}"));
    }
    c.write(&frame, true)
}
pub(crate) fn plain(text: &str) -> io::Result<()> {
    let c = CONSOLE.get().ok_or(io::ErrorKind::NotConnected)?;
    c.write(&format!("{text}\n"), false)
}
pub(crate) fn paired_status(
    messages: [&str; 2],
    log: impl Fn(&str) -> io::Result<()>,
) -> io::Result<bool> {
    let Some(c) = CONSOLE.get() else {
        return Ok(false);
    };
    let mut frame = String::new();
    for msg in messages {
        if c.debug {
            log(&format!("MSG: {msg}"))?;
        }
        frame.push_str(&rgb(
            msg,
            "1",
            &c.worker,
            c.colors.each_ref().map(String::as_str),
        ));
    }
    let _ = c.write(&frame, false);
    Ok(true)
}
pub(crate) fn archive_event(line: &str) {
    if let Some(console) = CONSOLE.get().filter(|c| !c.terminal) {
        let _ = console.write(line, false);
    }
}
pub(crate) fn console_line(
    template: bool,
    level: &str,
    text: &str,
    log: impl FnOnce(&str) -> io::Result<()>,
) -> io::Result<bool> {
    let Some(c) = CONSOLE.get() else {
        return Ok(false);
    };
    if level == "0" {
        record(&c.failure, text)
    }
    if c.debug {
        let prefix = if c.package.is_empty() {
            String::new()
        } else {
            format!("[{}] ", c.package)
        };
        log(&format!("MSG: {prefix}{text}"))?;
    }
    let rendered;
    let text = if template {
        rendered = text.replace("\\n", "\n");
        &rendered
    } else {
        text
    };
    let frame = rgb(
        text,
        level,
        &c.worker,
        c.colors.each_ref().map(String::as_str),
    );
    // Optional display failure must not abort the backup controller.
    let _ = c.write(&frame, false);
    Ok(true)
}

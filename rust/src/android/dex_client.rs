//! One-shot app_process client. Keep binary stdout untouched and keep
//! structured Dex diagnostics out of both machine replies and stderr.
use crate::{
    native_ui::{env, rgb},
    speedscan::{command_lifecycle::parent_guard, terminal_text as tr},
};
use std::{
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    os::unix::{fs::OpenOptionsExt, process::ExitStatusExt},
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

fn explain(s: &str) -> String {
    if matches!(s, "" | "-") {
        return tr("無詳細原因");
    }
    REASONS
        .iter()
        .find(|(keys, _)| keys.iter().any(|v| s.contains(v)))
        .map_or_else(|| s.into(), |(_, v)| tr(v))
}
fn message<'a>(line: &'a str, ctx: &str) -> Option<(&'a str, String)> {
    let mut words = line.split_ascii_whitespace();
    let first = words.next()?;
    if line.contains("FAILED_SKIP") {
        let get = |p: &str| {
            line.split_ascii_whitespace()
                .find_map(|v| v.strip_prefix(p))
                .unwrap_or("")
        };
        let why = get("reason=");
        let label = match first {
            "PACKAGE_UID_FAILED_SKIP" => "讀取 UID 失敗：",
            "PACKAGE_LABEL_FAILED_SKIP" => "讀取應用名稱失敗：",
            "INSTALL_SOURCE_FAILED_SKIP" => "讀取安裝來源診斷失敗：",
            "APPOPS_SCOPE_PACKAGE_FAILED_SKIP" => "讀取 AppOps scope 失敗：",
            _ => "",
        };
        let msg = match first {
            "FORCE_STOP_FAILED_SKIP" => tr("停止應用失敗，已略過"),
            _ if label.is_empty() => {
                let mut m = tr("dex 操作略過：") + first;
                if !why.is_empty() {
                    m += &tr(" 原因=");
                    m += &explain(why)
                }
                m
            }
            _ => tr(label) + &explain(why),
        };
        return Some((get("package="), msg));
    }
    if first == "APPOPS_SCOPE_DETAIL_OK" {
        return Some((
            "dex",
            tr("AppOps scope detail 批量讀取完成：") + line.strip_prefix(first)?.trim_start(),
        ));
    }
    let second = words.next().unwrap_or("");
    let event = words.next().unwrap_or("");
    let value = words.next().unwrap_or("");
    let extra = words.next();
    let rest = || {
        line.split_once(&format!(" {event} "))
            .map_or("", |(_, tail)| tail)
    };
    if first == "INSTALL_METHOD" {
        let msg = match METHODS.iter().find(|(key, _)| *key == event) {
            Some((_, label)) if event.starts_with("installer_context_") => tr(label) + rest(),
            Some((_, label)) => tr(label),
            None => tr("安裝流程：") + event,
        };
        return Some((second, msg));
    }
    let msg = match second {
        "INSTALL_SESSION" => match event {
            "totalBytes" => format!("{}{value} bytes", tr("APK 總大小：")),
            "wrote" => format!(
                "{}{value} {}",
                tr("已寫入 APK："),
                extra.map(|v| format!("({v} bytes)")).unwrap_or_default()
            ),
            "packageFound" => {
                tr("安裝完成，已找到套件 versionCode=")
                    + &extra.map(String::from).unwrap_or_else(|| tr("未知"))
            }
            "failed" | "sourceVerifyFailed" => {
                tr(if event == "failed" {
                    "安裝流程失敗："
                } else {
                    "安裝後來源驗證呼叫失敗："
                }) + &explain(if value.is_empty() { "UNKNOWN" } else { value })
            }
            "failureCode" => format!("{}{value}（{}）", tr("安裝失敗代碼："), explain(value)),
            "failureHint" => tr("安裝失敗提示：") + &explain(rest()),
            "warnArchiveUnreadable"
                if value.starts_with("split_config.") && value.ends_with(".apk") =>
            {
                return None
            }
            "warnArchiveUnreadable" => tr("警告：APK 無法讀取 ") + value,
            "warnMixedPackages" | "warnMixedVersionCodes" | "warnMixedSignatures" => {
                let label = match event {
                    "warnMixedPackages" => "警告：APK 組合內含多個 package（",
                    "warnMixedVersionCodes" => "警告：APK 組合 versionCode 不一致（",
                    _ => "警告：APK 組合簽章不一致（",
                };
                tr(label) + value + &tr(" 種）")
            }
            _ if ["sessionInfo", "SessionParams", "params"]
                .iter()
                .any(|p| event.starts_with(p)) =>
            {
                return None
            }
            _ => match SESSION.iter().find(|(key, _, _)| *key == event) {
                Some((_, label, whole)) => tr(label) + if *whole { rest() } else { value },
                None => tr("安裝 session：") + event + " " + rest(),
            },
        },
        "INSTALL_DIAG" => match event {
            "installer" | "installing" | "initiating" | "updateOwner" | "updateOwnerApi" => {
                let key = if event.starts_with("updateOwner") {
                    "update owner：".into()
                } else {
                    format!("{event}=")
                };
                key + if value.is_empty() { "null" } else { value }
            }
            "packageSourceName" => {
                tr("來源類型：")
                    + &SOURCES
                        .iter()
                        .find(|(key, _)| *key == value)
                        .map_or_else(|| value.to_owned(), |(_, v)| tr(v))
            }
            "versionCode" => tr("目前版本碼：") + value,
            "versionName" => tr("目前版本名稱：") + value,
            "signingSha256" => tr("目前簽章 SHA-256：") + value,
            "splitCount" => tr("split 數量：") + value,
            "playStoreInstalled"
            | "playServicesInstalled"
            | "playStoreEnabled"
            | "playServicesEnabled" => format!(
                "{event}={}",
                match value {
                    "true" | "TRUE" | "1" => tr("是"),
                    "false" | "FALSE" | "0" => tr("否"),
                    _ => value.into(),
                }
            ),
            _ => return None,
        },
        _ => {
            return match ctx {
                "NetworkUtil:restoreNetworks" => line
                    .strip_suffix(" restored")
                    .map(|s| ("WiFi", tr("已還原網路：") + s))
                    .or_else(|| {
                        line.strip_suffix(" not exists!")
                            .map(|s| ("WiFi", tr("還原失敗：檔案不存在 ") + s))
                    }),
                "NotificationUtil:notify" if line.contains("Failed") || line.contains("failed") => {
                    Some(("NotificationUtil", tr("通知工具失敗：") + line))
                }
                _ => None,
            }
        }
    };
    Some((first, msg))
}

fn append(path: &str, line: &[u8]) {
    if path.is_empty() {
        return;
    }
    if let Some(parent) = Path::new(path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let result = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)
        .and_then(|mut file| file.write_all(line));
    if let Err(e) = result {
        static WARN: std::sync::Once = std::sync::Once::new();
        WARN.call_once(|| eprintln!("dex diagnostic log: {e}"));
    }
}
fn human(data: &[u8]) -> bool {
    data.windows(7).any(|v| v == b" HUMAN ")
}
fn errors(reader: impl BufRead) -> io::Result<()> {
    let (diagnostic, cmd, err) = (
        env("SPEED_DEBUG_DEX_HUMAN_LOG"),
        env("SPEED_DEBUG_CMD_LOG"),
        env("SPEED_DEBUG_ERR_LOG"),
    );
    for line in reader.split(b'\n') {
        let mut data = line?;
        if data.is_empty() {
            continue;
        }
        data.push(b'\n');
        if human(&data) {
            append(&diagnostic, &data)
        } else if data == b"HTTP 0\n"
            || [
                b"SELinux: Loaded file context".as_slice(),
                b"SELinux: Skipping restorecon",
                b"running as uid=",
            ]
            .iter()
            .any(|v| data.starts_with(v))
        {
            append(&cmd, &data)
        } else if err.is_empty() || err == "/dev/null" {
            let _ = io::stderr().write_all(&data);
        } else {
            append(&err, &data)
        }
    }
    Ok(())
}
fn display(mut reader: impl BufRead, args: &[String]) -> io::Result<()> {
    let ctx = args
        .windows(2)
        .find(|v| v[0].starts_with("com.xayah.dex."))
        .map(|v| format!("{}:{}", v[0].rsplit('.').next().unwrap_or(""), v[1]))
        .unwrap_or_default();
    let log = env("SPEED_DEBUG_DEX_HUMAN_LOG");
    let terminal = env("SPEED_DEBUG_DEX_TRANSLATE_TERMINAL") == "1";
    let translate = env("SPEED_DEBUG_DEX_TRANSLATE") != "0" && (terminal || !log.is_empty());
    let offset = env("SPEEDBACKUP_TZ_OFFSET_SEC").parse::<i64>().unwrap_or(0) % 86400;
    let mut out = io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if translate {
            if let Ok(text) = std::str::from_utf8(&line) {
                if let Some((pkg, msg)) = message(text.trim_end_matches(['\r', '\n']), &ctx) {
                    let now = (SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64
                        + offset)
                        .rem_euclid(86400);
                    let label = if pkg.is_empty() { "dex" } else { pkg };
                    let value = format!("{label} {msg}");
                    append(
                        &log,
                        format!(
                            "[{:02}:{:02}:{:02}] {value}\n",
                            now / 3600,
                            now / 60 % 60,
                            now % 60
                        )
                        .as_bytes(),
                    );
                    if terminal {
                        out.write_all(rgb(&value, "2", "", ["", "", &env("rgb_c")]).as_bytes())?
                    }
                }
            }
        }
        if !human(&line) {
            out.write_all(&line)?
        }
    }
    out.flush()
}

pub(crate) fn protect() {
    extern "C" {
        fn setpriority(which: i32, who: u32, priority: i32) -> i32;
    }
    let score = "/proc/self/oom_score_adj";
    if fs::read_to_string(score)
        .ok()
        .and_then(|v| v.trim().parse::<i32>().ok())
        .is_some_and(|v| v > -900)
    {
        let _ = fs::write(score, b"-900\n");
    }
    if fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|v| {
            v.rsplit_once(") ")?
                .1
                .split_whitespace()
                .nth(16)?
                .parse::<i32>()
                .ok()
        })
        .is_some_and(|v| v > -5)
    {
        // SAFETY: PRIO_PROCESS, zero denotes only this worker; children inherit.
        unsafe {
            setpriority(0, 0, -5);
        }
    }
}
fn invoke(args: &[String]) -> io::Result<i32> {
    use std::os::unix::process::CommandExt;
    let [mode, bin, base, rest @ ..] = args else {
        return Ok(2);
    };
    if mode == "filter" {
        display(io::stdin().lock(), rest)?;
        return Ok(0);
    }
    if bin.is_empty() || base.is_empty() || env("CLASSPATH").is_empty() {
        return Ok(1);
    }
    let argv = if rest
        .first()
        .is_some_and(|x| x == "/system/bin" || x == base)
    {
        &rest[1..]
    } else {
        rest
    };
    if argv.is_empty() {
        return Ok(2);
    }
    protect();
    let mut cmd = Command::new(bin);
    cmd.arg(base).args(argv);
    parent_guard(&mut cmd);
    if mode == "exec" {
        return Err(cmd.exec());
    }
    if !matches!(mode.as_str(), "raw" | "display") {
        return Ok(2);
    }
    if mode == "display" {
        cmd.stdout(Stdio::piped());
        if env("_dex_debug") == "1" {
            if let Some(op) = argv.iter().find(|op| {
                [
                    "getInstalled",
                    "getPackage",
                    "setDisplay",
                    "restoreAppState",
                    "verifyAppState",
                    "getInstallSourceInfo",
                    "installSessionCreate",
                    "installSessionCommit",
                    "appOpsScopeDetail",
                ]
                .iter()
                .any(|p| op.starts_with(p))
            }) {
                append(
                    &format!("{}/dex_call.log", env("SPEED_DEBUG_RUN_DIR")),
                    format!("{op}\n").as_bytes(),
                )
            }
        }
    }
    let mut child = cmd.stderr(Stdio::piped()).spawn()?;
    let Some(stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Ok(1);
    };
    let drain = match std::thread::Builder::new().spawn(move || errors(BufReader::new(stderr))) {
        Ok(thread) => thread,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    let result = child
        .stdout
        .take()
        .map(|stdout| display(BufReader::new(stdout), argv))
        .transpose();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    match drain.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("dex stderr read: {e}"),
        Err(_) => eprintln!("dex stderr worker failed"),
    }
    result?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}
pub(crate) fn run(args: &[String]) -> i32 {
    match invoke(args) {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("dex client: {e}");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn events() {
        assert!(message(
            "pkg INSTALL_SESSION failureCode INSTALL_FAILED_VERSION_DOWNGRADE",
            ""
        )
        .is_some_and(|(p, v)| p == "pkg" && v.contains(&tr("版本降級被系統阻擋"))));
        assert!(message(
            "pkg INSTALL_SESSION warnArchiveUnreadable split_config.foo.apk",
            ""
        )
        .is_none());
        assert!(
            message("INSTALL_METHOD com.x installer_context_ok 測試資料夾", "")
                .is_some_and(|(_, s)| s.ends_with("測試資料夾"))
        );
        assert!(message("WiFi 名稱 restored", "NetworkUtil:restoreNetworks")
            .is_some_and(|(_, s)| s.ends_with("WiFi 名稱")));
        assert!(human(b"foo HUMAN bar"));
        assert!(!human(b"HUMAN_PATH"));
        assert!(message("pkg INSTALL_DIAG packageSourceName store", "")
            .is_some_and(|(_, s)| s.contains(&tr("商店安裝"))));
    }
}
const REASONS: &[(&[&str], &str)] = &[
    (
        &["VERSION_DOWNGRADE", "INSTALL_FAILED_VERSION_DOWNGRADE"],
        "版本降級被系統阻擋",
    ),
    (
        &["UPDATE_INCOMPATIBLE", "INSTALL_FAILED_UPDATE_INCOMPATIBLE"],
        "簽名或既有安裝版本不相容",
    ),
    (
        &["MISSING_SPLIT", "INSTALL_FAILED_MISSING_SPLIT"],
        "缺少必要 split APK",
    ),
    (
        &["NO_MATCHING_ABIS", "INSTALL_FAILED_NO_MATCHING_ABIS"],
        "ABI 架構不相容",
    ),
    (
        &[
            "INSUFFICIENT_STORAGE",
            "INSTALL_FAILED_INSUFFICIENT_STORAGE",
        ],
        "儲存空間不足",
    ),
    (
        &["INVALID_APK", "INSTALL_PARSE_FAILED"],
        "APK 無效或解析失敗",
    ),
    (
        &["LOW_TARGET_SDK", "INSTALL_FAILED_DEPRECATED_SDK_VERSION"],
        "targetSdk 過低被系統阻擋",
    ),
    (&["SecurityException", "Security"], "權限不足或被系統拒絕"),
    (
        &["NameNotFoundException", "NameNotFound"],
        "找不到套件或該使用者未安裝",
    ),
    (
        &["IllegalArgumentException", "IllegalArgument"],
        "參數格式或值不正確",
    ),
    (
        &["InvocationTargetException", "ReflectiveOperationException"],
        "隱藏 API 反射呼叫失敗",
    ),
    (&["NullPointerException"], "系統回傳空值導致操作失敗"),
];
const SOURCES: &[(&str, &str)] = &[
    ("PACKAGE_SOURCE_STORE", "商店安裝"),
    ("store", "商店安裝"),
    ("PACKAGE_SOURCE_LOCAL_FILE", "本機檔案安裝"),
    ("local", "本機檔案安裝"),
    ("PACKAGE_SOURCE_DOWNLOADED_FILE", "下載檔案安裝"),
    ("downloaded", "下載檔案安裝"),
    ("PACKAGE_SOURCE_OTHER", "其他來源"),
    ("other", "其他來源"),
    ("PACKAGE_SOURCE_UNSPECIFIED", "未指定來源"),
    ("unspecified", "未指定來源"),
    ("", "未指定來源"),
    ("null", "未指定來源"),
];
const METHODS: &[(&str, &str)] = &[
    ("hybrid_installer_pm", "安裝方式：混合安裝來源 pm"),
    ("hybrid_installer_pm_success", "混合安裝來源commit成功"),
    ("hybrid_installer_pm_failed", "混合安裝來源commit失敗"),
    (
        "hybrid_installer_pm_source_deferred",
        "混合安裝來源驗證延後到批量驗證",
    ),
    (
        "hybrid_installer_pm_source_mismatch",
        "混合安裝來源不完整，準備回退",
    ),
    ("installer_context_ok", "Play 安裝來源有效："),
    ("installer_context_pm_only", "Play 安裝來源僅用於 pm -i："),
    ("installer_context_skip", "略過Play 安裝來源："),
    (
        "pm_fallback_after_dex_failed",
        "dex 安裝失敗，已回退 pm 安裝",
    ),
    (
        "pm_install_single_legacy_try",
        "安裝方式：pm install 單 APK（legacy已停用）",
    ),
    (
        "pm_install_single_session_first_try",
        "安裝方式：pm install session 單 APK",
    ),
    (
        "pm_install_single_session_all_sdk_try",
        "安裝方式：pm install session 單 APK",
    ),
    (
        "pm_install_single_session_first_fallback_legacy",
        "單 APK session 失敗，legacy pm install 已停用",
    ),
    (
        "pm_install_single_session_no_legacy",
        "單 APK session 失敗，legacy pm install 已停用",
    ),
    (
        "pm_install_single_parse_session_fallback",
        "pm install 解析失敗，改用單 APK session fallback",
    ),
    (
        "pm_install_single_no_session_fallback",
        "pm install 非解析失敗，不做 session fallback",
    ),
    (
        "pm_install_session_single_try",
        "安裝方式：單 APK session fallback",
    ),
    ("pm_install_session_single", "單 APK session 安裝開始"),
    (
        "pm_install_session_single_success",
        "單 APK session 安裝成功",
    ),
    (
        "pm_install_session_single_failed",
        "單 APK session 安裝失敗",
    ),
    (
        "pm_install_session_single_fallback_legacy",
        "單 APK session 失敗，回退 legacy pm install",
    ),
    ("pm_install", "安裝方式：pm install 單 APK"),
    (
        "pm_install_create",
        "安裝方式：pm install-create split session",
    ),
];
const SESSION: &[(&str, &str, bool)] = &[
    ("options", "安裝 session 參數：", true),
    ("apkCount", "APK 檔案數：", false),
    ("installerContext", "安裝呼叫來源 context：", false),
    ("sessionId", "已建立安裝 session：", false),
    ("committed", "已提交安裝 session：", false),
    (
        "packageNotFoundAfterWait",
        "安裝提交後等待逾時，仍未找到套件",
        false,
    ),
    ("warnNonApkFile", "警告：略過非 APK 檔案 ", false),
    (
        "warnUnknownOption",
        "警告：未知 installSession 選項 ",
        false,
    ),
    (
        "warnUnknownInstallFlag",
        "警告：系統不支援 install flag ",
        false,
    ),
    (
        "warnUnknownClearInstallFlag",
        "警告：系統不支援清除 install flag ",
        false,
    ),
    (
        "warnInstallFlagsUnsupported",
        "警告：此系統不支援反射設定 installFlags：",
        false,
    ),
    (
        "warnParamUnsupported",
        "警告：此系統不支援 session 參數 ",
        false,
    ),
    (
        "warnPackageMismatch",
        "警告：APK package 與目標套件不一致：",
        true,
    ),
    ("warnArchiveCheckFailed", "警告：APK 預檢失敗：", true),
    ("archive", "APK 預檢：", true),
    ("installFlagAdd", "加入 install flag：", false),
    ("installFlagClear", "清除 install flag：", false),
    ("installFlags", "installFlags：", true),
    ("permissionState", "權限預設狀態：", false),
];

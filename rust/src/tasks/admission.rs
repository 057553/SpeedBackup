//! Foreground admission. All checks finish before a worker is scheduled,
// the installation policy is changed or any restore target is cleared.
use super::*;
use crate::{
    native_ui::env,
    speedscan::{process_helpers::missing_caps, SPEEDSCAN_CAPABILITIES},
    unixsock::root_daemon_client as root,
};

#[derive(Debug, PartialEq)]
enum Battery {
    Ready,
    Invalid,
    Low(u8),
}
fn classify(raw: &str) -> Battery {
    let mut fields = raw.lines().next().unwrap_or("").split('\t');
    let level = fields.next().unwrap_or("");
    let Some(level) = level
        .parse::<u8>()
        .ok()
        .filter(|n| *n <= 100 && level.bytes().all(|b| b.is_ascii_digit()))
    else {
        return Battery::Invalid;
    };
    if level > 15 || fields.next() == Some("true") {
        Battery::Ready
    } else {
        Battery::Low(level)
    }
}

pub(super) fn battery() -> Result {
    let socket = env("SB_ROOT_SOCKET");
    let client = root::Client { socket: &socket };
    let Ok(reply) = client.args("hiddenapi", "backupBatteryState", &[]) else {
        return log("BATTERY_STATE_UNAVAILABLE policy=legacy_unknown_continue");
    };
    if reply.code != 0 {
        return log("BATTERY_STATE_UNAVAILABLE policy=legacy_unknown_continue");
    }
    let level = match classify(&String::from_utf8_lossy(&reply.body)) {
        Battery::Ready => return Ok(()),
        Battery::Invalid => return log("BATTERY_STATE_INVALID"),
        Battery::Low(level) => level,
    };
    let warning = format!("電量{level}%太低且未充電");
    match env("low_battery_mode").as_str() {
        "1" => ui(
            "0",
            &format!(
                r"{warning}\n 為防止備份檔案或是恢復因低電量強制關機導致檔案損毀\n 請連接充電器後備份"
            ),
        )?,
        "2" => return ui("0", &format!("{warning}；依低電量提示設定繼續執行")),
        _ => {
            if !env("SPEEDBACKUP_SCHEDULE_ID").is_empty() {
                ui("0", &format!("排程遇到需要使用者確認的步驟：{warning}"))?;
                session_code("65")?;
                return Err(error("scheduled battery confirmation unavailable"));
            }
            if confirm(
                &format!("{warning}，繼續可能造成備份或恢復損毀"),
                "繼續",
                "退出",
            )? {
                return Ok(());
            }
        }
    }
    session_code("2")?;
    Err(error("low battery"))
}

fn native(j: &Session, action: &str) -> Result {
    let required = env("SPEEDBACKUP_SPEEDSCAN_REQUIRED_CAPS");
    let missing = missing_caps(&required, SPEEDSCAN_CAPABILITIES);
    if !env("SPEED_DEBUG_RUN_DIR").is_empty() && j.debug.is_absolute() && j.debug.is_dir() {
        let _ = crate::speedscan::publish_file::publish_bytes_guarded(
            SPEEDSCAN_CAPABILITIES.as_bytes(),
            &j.debug.join("speedscan_capabilities_runtime.txt"),
            Some(0o600),
            false,
            &mut || Ok(()),
        );
    }
    if required.trim().is_empty() || !missing.is_empty() {
        log(&format!("SPEEDSCAN_CAPABILITIES_FAIL stage=runtime_contract reason=missing_required missing={missing} action={action}"))?;
        ui(
            "0",
            &format!("Rust speedscan capability 契約不匹配，已中止應用{action}"),
        )?;
        ui("3", &format!("缺少 capability：{missing}"))?;
        return Err(error("required capabilities unavailable"));
    }
    log(&format!("SPEEDSCAN_CAPABILITIES_OK stage=runtime_contract required=main action={action} bin={} no_exact_version=1",env("filepath")))
}
pub(super) fn admit(j: &Session, action: &str) -> Result<bool> {
    battery()?;
    let debug = !env("SPEED_DEBUG_RUN_DIR").is_empty();
    let direct = match j.isolated("admission", |scope| {
        native(scope, action)?;
        appstate_run::capabilities(scope, &env("EVENT_UNIXSOCK_BIN"), debug, Some(action))
    }) {
        Ok(direct) => direct,
        Err(e) => {
            session_code("2")?;
            ui("0", &format!("備份工具能力檢查失敗，已中止應用{action}"))?;
            return Err(e);
        }
    };
    let socket = env("SB_ROOT_SOCKET");
    let user = root::current_user();
    let _ = guard::quiesce(&[
        "audio".into(),
        socket.clone(),
        user.clone(),
        env("_AUDIO_PLAYBACK_FILE"),
        env("_ROOT_DAEMON_PID_FILE"),
        String::new(),
        String::new(),
    ]);
    if !matches!(
        env("SPEEDBACKUP_PROCESS_OBSERVER_DIRECT_STATUS").as_str(),
        "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
    ) {
        let _ = guard::observer_record(
            &root::Client { socket: &socket },
            &user,
            "",
            Path::new(&env("SPEED_DEBUG_RUN_DIR")),
            &format!("action_foreground_{action}"),
        );
    }
    let _ = j.isolated("foreground", |scope| {
        appstate_run::facts(scope, "foreground", "", action, debug)
    });
    Ok(direct)
}

#[test]
fn power_and_runtime_gate() {
    assert_eq!(classify("15\tfalse\n"), Battery::Low(15));
    assert_eq!(classify("0\tfalse"), Battery::Low(0));
    assert_eq!(classify("15\ttrue"), Battery::Ready);
    assert_eq!(classify("16\tfalse"), Battery::Ready);
    assert_eq!(classify("unknown"), Battery::Invalid);
    assert_eq!(classify("+5\ttrue"), Battery::Invalid);
    assert_eq!(
        missing_caps(
            "speedscan.restore_summary.v1 speedscan.absent.v1",
            SPEEDSCAN_CAPABILITIES
        ),
        "speedscan.absent.v1"
    );
}

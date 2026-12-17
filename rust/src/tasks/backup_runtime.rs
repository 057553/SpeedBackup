//! Display lease, countdown and volume-key lifetime for a foreground job.
use super::*;
use crate::native_ui::env;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
fn setting(key: &str, default: &str) -> String {
    let value = env(key);
    if value.is_empty() {
        default.into()
    } else {
        value
    }
}
pub(super) fn config(j: &Session, flags: Option<(&str, &str)>, paths: &str) -> Result {
    let line = |k: &str, v: &str| ui_raw("1", &format!(" {}:{v}", tr(k)));
    ui("1", "設定詳細:")?;
    line("壓縮方式", &env("Compression_method"))?;
    if let Some((flags, black)) = flags {
        let count = |s: &str| {
            format!(
                "{}{}",
                s.lines()
                    .filter(|s| crate::speedscan::backup_helpers::is_noncomment_nonempty(s))
                    .count(),
                tr("個")
            )
        };
        let on = |index| {
            if flags.as_bytes().get(index) == Some(&b'1') {
                "true"
            } else {
                "false"
            }
        };
        line("備份模式", on(0))?;
        line("黑名單模式", on(1))?;
        line("黑名單", &count(black))?;
        line("白名單", &count(&env("whitelist")))?;
        line("自定義目錄備份", on(2))?;
        line("存在進程忽略備份", on(4))?;
        line("關閉螢幕", on(3))?;
    } else {
        for path in paths.lines().filter(|p| clean(p)) {
            line("自定義路徑", path)?;
        }
        line("關閉螢幕", &env("setDisplayPowerMode"))?;
    }
    line("通知欄", &env("notification_enable"))?;
    if !j.protocol.is_empty() {
        line("遠端類型", &j.protocol)?;
        let url = Endpoint::current()?.raw;
        let addr = url.split(['?', '#']).next().unwrap_or_default();
        line("遠端位址", addr.rsplit('@').next().unwrap_or_default())?;
        line("保留本地檔", &env("remote_keep_local"))?;
    }
    Ok(())
}
fn countdown(web: bool) -> Result {
    let end = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs()
        + 4;
    if !web {
        ui("2", "即將進入備份/恢復期間螢幕關閉邏輯。")?;
        ui("1", "喚醒螢幕：短按音量上；再次關閉螢幕：短按音量下。")?;
        ui("0", "不要按電源鍵：真正鎖屏可能干擾備份/恢復。")?;
    }
    for n in (0..=3).rev() {
        if web {
            crate::native_ui::archive_event(&format!("WEBUI_EVENT DISPLAY_SLEEP {end} {n}\n"));
        } else if n > 0 {
            ui("2", &format!("螢幕將在 {n} 秒後關閉"))?;
        }
        if n > 0 {
            thread::sleep(Duration::from_secs(1));
        }
    }
    Ok(())
}
fn timeout(tmp: &Path, start: bool) -> bool {
    let mut args = vec![
        env("SB_ROOT_SOCKET"),
        if start { "start" } else { "finish" }.into(),
        tmp.to_string_lossy().into_owned(),
        env("SPEEDBACKUP_DISPLAY_SETTINGS_GET_TIMEOUT_MS"),
        env("SPEEDBACKUP_DISPLAY_SETTINGS_PUT_TIMEOUT_MS"),
        setting("_DISPLAY_TIMEOUT_REQUESTED_MS", "2147483647"),
    ];
    if start {
        args.extend([
            setting("_DISPLAY_TIMEOUT_FALLBACK_MS", "15000"),
            setting("_DISPLAY_TIMEOUT_SAME_AS_REQUESTED_POLICY", "fallback"),
        ]);
    }
    crate::android_settings::dispatch(&args).is_ok()
}
fn wait_display(command: &mut Command, timeout: Duration) -> Result {
    use crate::speedscan::command_lifecycle::{wait_checked, OwnedChild};
    let mut child = OwnedChild::spawn(command)?;
    match wait_checked(&mut child, timeout, || Ok(())) {
        Ok(status) if status.success() => Ok(()),
        Ok(_) => Err(invalid()),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(io::ErrorKind::TimedOut.into())
        }
    }
}

#[test]
fn display_fallback_exit_and_timeout() -> Result {
    let now = std::time::Instant::now();
    wait_display(
        Command::new("/system/bin/sh").args(["-c", "exit 0"]),
        Duration::from_secs(5),
    )?;
    assert!(now.elapsed() < Duration::from_secs(2));
    assert!(wait_display(
        Command::new("/system/bin/sh").args(["-c", "exit 1"]),
        Duration::from_secs(5)
    )
    .is_err());
    let now = std::time::Instant::now();
    let error = wait_display(
        Command::new("/system/bin/sleep").arg("5"),
        Duration::from_millis(80),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(now.elapsed() < Duration::from_secs(2));
    Ok(())
}

fn power(mode: &str) -> Result {
    match crate::unixsock::root_daemon_client::display_power(mode)? {
        0 => Ok(()),
        125 => {
            let mut command =
                Command::new(setting("DEX_APP_PROCESS_BIN", "/system/bin/app_process"));
            crate::speedscan::command_lifecycle::parent_guard(&mut command);
            command
                .env("CLASSPATH", connection::tool("classes.dex")?)
                .args([
                    &setting("DEX_APP_PROCESS_BASE", "/system/bin"),
                    "com.xayah.dex.HiddenApiUtil",
                    "setDisplayPowerMode",
                    mode,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            wait_display(&mut command, Duration::from_secs(5))
        }
        _ => Err(invalid()),
    }
}
pub(in super::super) struct Screen {
    tmp: PathBuf,
    active: bool,
    dark: bool,
    pending: Option<JoinHandle<Result>>,
    watcher: Option<Child>,
    display_events: Option<JoinHandle<()>>,
}
impl Screen {
    pub(in super::super) fn start(tmp: &Path, enabled: bool, overlap: bool) -> Self {
        let mut s = Self {
            tmp: tmp.into(),
            active: timeout(tmp, true),
            dark: false,
            pending: None,
            watcher: None,
            display_events: None,
        };
        if !s.active {
            let _ = ui("0", "設置無操作息屏時間失敗。");
        } else if enabled {
            let web = !env("SPEEDBACKUP_CONSOLE_DIR").is_empty();
            if overlap && web {
                s.pending = thread::Builder::new().spawn(|| countdown(true)).ok();
            }
            if s.pending.is_none() && countdown(web).is_ok() {
                s.dim();
            }
        }
        s
    }
    pub(super) fn ready(&mut self) {
        if self
            .pending
            .take()
            .is_some_and(|h| matches!(h.join(), Ok(Ok(()))))
        {
            self.dim();
        }
    }
    fn state(&self) -> PathBuf {
        self.tmp.join(".speedbackup_display_volume_watcher")
    }
    fn watch(&self, mode: &str) -> Result<Child> {
        let mut command = Command::new("/proc/self/exe");
        crate::speedscan::command_lifecycle::parent_guard(&mut command);
        command
            .arg0("eventwait")
            .arg("volume-watch")
            .arg(self.state())
            .arg(mode)
            .arg(connection::tool("classes.dex")?)
            .arg(setting("DEX_APP_PROCESS_BIN", "/system/bin/app_process"))
            .arg(setting("DEX_APP_PROCESS_BASE", "/system/bin"))
            .arg(setting("SPEED_DEBUG_MAIN_LOG", "/dev/null"))
            .arg(env("SPEEDBACKUP_TZ_OFFSET_SEC"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        fs::File::create_new(self.state())?;
        let mut child = command.spawn().inspect_err(|_| {
            let _ = unlink(&self.state());
        })?;
        // Never darken the display before the volume-up listener is armed.
        let ready = child.stdout.as_mut().is_some_and(|output| {
            use speedbackup_native_rs::{poll, PollFd, POLLIN};
            use std::io::Read;
            use std::os::fd::AsRawFd;
            let mut fd = PollFd {
                fd: output.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            let mut byte = [0u8; 1];
            (unsafe { poll(&mut fd, 1, 1000) }) == 1
                && fd.revents == POLLIN
                && output.read_exact(&mut byte).is_ok()
                && byte == [b'1']
        });
        if !ready {
            let _ = unlink(&self.state());
            let _ = child.kill();
            let _ = child.wait();
            return Err(invalid());
        }
        Ok(child)
    }
    fn dim(&mut self) {
        let mode = setting("SPEEDBACKUP_FAKE_DARK_DISPLAY_MODE", "0");
        match self.watch(&mode) {
            Ok(child) => self.watcher = Some(child),
            Err(_) => {
                let _ = log("DISPLAY_VOLUME_WATCH_SKIP reason=watcher_unavailable");
                return;
            }
        }
        let marker = self.tmp.join(".display_power_restore_pending");
        if fs::File::create_new(&marker)
            .and_then(|f| f.sync_all())
            .is_err()
        {
            let _ = log("DISPLAY_POWER_SKIP reason=recovery_marker");
            return;
        }
        self.dark = true;
        if power(&mode).is_err() {
            let _ = log("DISPLAY_POWER_MODE_SET failed");
        } else {
            emit_dark(mode != "2");
        }
        if let Some(mut stream) = self.watcher.as_mut().and_then(|child| child.stdout.take()) {
            self.display_events = thread::Builder::new()
                .spawn(move || {
                    use std::io::Read;
                    let mut b = [0u8; 1];
                    while stream.read_exact(&mut b).is_ok() {
                        match b[0] {
                            b'D' => emit_dark(true),
                            b'L' => emit_dark(false),
                            _ => {}
                        }
                    }
                })
                .ok();
        }
    }
}
fn emit_dark(dark: bool) {
    crate::native_ui::archive_event(if dark {
        "WEBUI_EVENT DISPLAY_DARK 1\n"
    } else {
        "WEBUI_EVENT DISPLAY_DARK 0\n"
    });
}
impl Drop for Screen {
    fn drop(&mut self) {
        if let Some(h) = self.pending.take() {
            let _ = h.join();
        }
        if let Some(mut child) = self.watcher.take() {
            let _ = unlink(&self.state());
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(h) = self.display_events.take() {
            let _ = h.join();
        }
        if self.dark {
            emit_dark(false);
            if power("2").is_err() {
                let _ = log("DISPLAY_POWER_RESTORE_FAILED");
            } else {
                let _ = unlink(&self.tmp.join(".display_power_restore_pending"));
            }
        }
        let defer = setting("SPEEDBACKUP_DISPLAY_RESTORE_AFTER_DEBUG_PACK", "1") == "1"
            && env("SPEED_DEBUG_PACKED") != "1"
            && Path::new(&env("SPEED_DEBUG_RUN_DIR")).is_dir();
        if self.active && !defer && !timeout(&self.tmp, false) {
            let _ = log("DISPLAY_TIMEOUT_RESTORE_FAILED");
        }
    }
}

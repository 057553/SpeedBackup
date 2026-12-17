//! Direct RootDaemon and cgfreezer calls. Token journals survive worker loss.
use super::super::super::shell_helpers as helpers;
use super::*;
use crate::io_trace::IoTrace;
use crate::unixsock::root_daemon_client as root;
use std::os::unix::fs::FileTypeExt;

const OBS: &str = ".speedbackup_process_observer_tokens";
const NET: &str = ".speedbackup_uid_netblock_tokens";
const CG: &str = ".speedbackup_cgroup_freezer_tokens";
const BATCH: &str = ".speedbackup_process_observer_batch_tokens";
const PKGS: &str = ".speedbackup_process_observer_batch_pkgs";
fn check(b: bool) -> Result {
    if b {
        Ok(())
    } else {
        Err(invalid())
    }
}
fn enabled(s: &str) -> bool {
    matches!(
        s,
        "1" | "true" | "TRUE" | "on" | "ON" | "yes" | "YES" | "enable" | "ENABLE"
    )
}
fn disabled(s: &str) -> bool {
    matches!(
        s,
        "0" | "false" | "FALSE" | "off" | "OFF" | "no" | "NO" | "disable" | "DISABLE"
    )
}
fn setting(key: &str) -> Result<String> {
    let (name, default) = match key {
        "user" => return Ok(root::current_user()),
        "combined" => ("SPEEDBACKUP_WCHAN_COMBINED_QUERY", "1"),
        "refreeze-ms" => ("SPEEDBACKUP_CGROUP_FREEZER_WCHAN_REFREEZE_TIMEOUT_MS", ""),
        "thaw-ms" => ("SPEEDBACKUP_CGROUP_FREEZER_WCHAN_THAW_TIMEOUT_MS", ""),
        "after-sweep" => ("SPEEDBACKUP_CGROUP_FREEZER_SWEEP_AFTER_CLEAN_STOP", ""),
        "log" => ("SPEEDBACKUP_PROCESS_OBSERVER_LOG_MODE", ""),
        "policy" => ("SPEEDBACKUP_PROCESS_OBSERVER_POLICY", "smart"),
        "action" => ("SPEEDBACKUP_PROCESS_OBSERVER_ACTION", ""),
        "hard" => ("SPEEDBACKUP_CGROUP_FAST_SETTLE_PACKAGES", ""),
        "netmode" => ("SPEEDBACKUP_UID_NETBLOCK_MODE", "netpolicy"),
        "verify-start" => ("SPEEDBACKUP_PROCESS_OBSERVER_START_STATUS_VERIFY", ""),
        "verify-stop" => ("SPEEDBACKUP_PROCESS_OBSERVER_STOP_STATUS_VERIFY", ""),
        "cap-gate" => ("SPEEDBACKUP_PROCESS_OBSERVER_BATCH_CAP_GATE", ""),
        "stream" => ("_RESTORE_STREAM", ""),
        "wide" => ("SPEEDBACKUP_RESTORE_GUARD_SESSION_ALLOW_WIDE_COMPARE", ""),
        "home-on" => ("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_HOME", ""),
        "ime-on" => ("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_IME", ""),
        "direct" => ("SPEEDBACKUP_RESTORE_GUARD_SESSION_DIRECT_DEX", ""),
        _ => return Err(invalid()),
    };
    Ok(std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.into()))
}
fn debug<'a>(j: &'a Session) -> &'a Path {
    if j.debug.is_dir() {
        j.debug
    } else {
        j.tmp
    }
}
fn optional(p: &Path) -> Result<String> {
    match read(p).optional_at("guard.read", p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        v => v,
    }
}
fn remove(p: &Path) -> Result {
    match fs::remove_file(p).optional_at("guard.unlink", p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        v => v,
    }
}
fn replace(j: &Session, path: &Path, content: &str) -> Result {
    check(path.parent() == Some(j.tmp))?;
    if content.is_empty() {
        remove(path)?
    } else {
        crate::speedscan::publish_file::publish_journal(content.as_bytes(), path)
            .at("guard.journal.publish", path)?;
    }
    // A completed rename is visible even if the directory flush fails.
    // Retry without publishing a second token. A persistent I/O failure
    // must stop admission before the launcher can depend on this journal.
    let sync = || File::open(j.tmp).and_then(|dir| dir.sync_all());
    if let Err(error) = sync() {
        crate::io_trace::report("guard.directory.sync", &j.tmp.to_string_lossy(), &error);
        if let Err(retry) = sync() {
            if !matches!(retry.raw_os_error(), Some(22 | 95)) {
                return Err(retry).at("guard.journal.visible_not_durable", path);
            }
        }
    }
    Ok(())
}
fn append(j: &Session, path: &Path, rows: &str) -> Result {
    let mut raw = optional(path)?;
    check(raw.is_empty() || raw.ends_with('\n'))?;
    raw.push_str(rows);
    replace(j, path, &raw)
}
fn without(raw: &str, col: usize, keys: &BTreeSet<&str>) -> String {
    raw.split_inclusive('\n')
        .filter(|line| {
            !line
                .trim_end_matches('\n')
                .split('\t')
                .nth(col)
                .is_some_and(|v| keys.contains(v))
        })
        .collect()
}
fn prune(j: &Session, path: &Path, keys: &BTreeSet<&str>) -> Result {
    let raw = optional(path)?;
    let next = without(&raw, 0, keys);
    if raw != next {
        replace(j, path, &next)?
    }
    Ok(())
}
fn progress(n: usize, total: usize, title: &str, tag: &str) -> Result {
    progress_step(true, [&n.to_string(), &total.to_string(), title, tag])?;
    Ok(())
}
fn valid(v: &str) -> bool {
    !v.is_empty() && clean(v) && !v.contains('\t')
}
#[path = "../android/audio_playback.rs"]
pub(super) mod audio_playback;
#[path = "freezer_transaction.rs"]
mod freezer_transaction;
pub(crate) use freezer_transaction::operation_result as read_result;
#[path = "guard_lifecycle.rs"]
mod guard_lifecycle;
#[path = "guard_policy.rs"]
mod guard_policy;
use freezer_transaction::{operation_result, Start};
fn record(out: &Path, op: &str, state: &str) -> Result<Vec<String>> {
    operation_result(&read(out)?, op, state)
}
fn control(command: &str, out: &Path) -> Result<u8> {
    let socket = startup::guard_socket()?;
    Ok(root::control(socket, command, text(out)?))
}
fn safe_name(s: &str) -> String {
    s.chars()
        .map(|c| if "/\\ :\t\r\n".contains(c) { '_' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || "._+-".contains(*c))
        .take(96)
        .collect()
}
fn log_path(dir: &Path, legacy: bool, pkg: &str, entry: &str, stage: &str) -> PathBuf {
    if legacy {
        return dir.join(format!(
            "process_observer_{}_{}_{}.log",
            safe_name(pkg),
            safe_name(entry),
            safe_name(stage)
        ));
    }
    let kind = [stage, entry]
        .iter()
        .find_map(|s| {
            if s.contains("restore") {
                Some("restore")
            } else if s.contains("backup") {
                Some("backup")
            } else {
                None
            }
        })
        .unwrap_or("other");
    dir.join(format!("process_observer_{kind}_app_scope.log"))
}
fn env_value(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}
fn self_package(pkg: &str) -> Result<bool> {
    Ok(match pkg {
        "bin.mt.plus" | "bin.mt.plus.canary" => true,
        "com.termux" => {
            env_value("_SPEEDBACKUP_RESTORE_ACTIVE") != "1"
                || env_value("SPEEDBACKUP_TERMUX_NONHOST") != "1"
                || !crate::speedscan::terminal_host::runtime_paths_safe()
        }
        _ => false,
    })
}
#[derive(Default)]
struct Roles {
    home: String,
    ime: String,
    dangerous: bool,
}
impl Roles {
    fn load(j: &Session, restore: bool) -> Result<Self> {
        if !restore {
            return Ok(Self::default());
        }
        Ok(Self {
            home: if disabled(&setting("home-on")?) {
                String::new()
            } else {
                appstate_run::protected_role(j, "home")?
            },
            ime: if disabled(&setting("ime-on")?) {
                String::new()
            } else {
                appstate_run::protected_role(j, "ime")?
            },
            dangerous: enabled(&env_value(
                "SPEEDBACKUP_RESTORE_HOME_IME_ALLOW_DANGEROUS_GUARD",
            )),
        })
    }
    fn target(&self, p: &str) -> bool {
        p == self.home || p == self.ime
    }
    fn guarded(&self, p: &str) -> bool {
        !self.dangerous && (self.target(p) || guard_policy::home_or_ime(p))
    }
    fn skip(&self, p: &str) -> bool {
        guard_policy::critical(p)
            || self.guarded(p)
            || (!self.dangerous && p == "com.sec.android.app.launcher")
    }
}
struct Policy {
    legacy: bool,
    policy: String,
    action: String,
    hard: String,
}
impl Policy {
    fn load() -> Result<Self> {
        Ok(Self {
            legacy: matches!(setting("log")?.as_str(), "legacy" | "per-app" | "package"),
            policy: setting("policy")?,
            action: setting("action")?,
            hard: setting("hard")?,
        })
    }
    fn action(
        &self,
        pkg: &str,
        restore: bool,
        batch: bool,
        fast: bool,
        roles: &Roles,
    ) -> Result<String> {
        let listed = self.hard.split_whitespace().any(|v| v == pkg);
        let aggressive = guard_policy::hard(
            pkg,
            !fast && env_value("_SPEEDBACKUP_RESTORE_ACTIVE") == "1",
        ) || pkg.starts_with("com.baidu.input")
            || listed;
        if restore
            && (if fast {
                aggressive
            } else {
                roles.guarded(pkg)
                    || (pkg != "com.baidu.netdisk" && (aggressive || roles.target(pkg)))
            })
        {
            return Ok("cgroup-freeze".into());
        }
        if guard_policy::never(pkg) {
            return Ok("monitor".into());
        }
        if !self.action.is_empty() {
            return Ok(self.action.clone());
        }
        Ok(match self.policy.as_str() {
            "monitor" | "log" | "off" | "none" | "disable" => self.policy.clone(),
            _ if batch && restore => "guard-stop:nologd".into(),
            _ => "guard-stop".into(),
        })
    }
}
fn inactive(action: &str) -> bool {
    matches!(action, "" | "none" | "off" | "disable")
}
fn acquire(
    j: &Session,
    pkg: &str,
    label: &str,
    entry: &str,
    stage: &str,
    scope: &str,
) -> Result<Option<String>> {
    if pkg.is_empty() || self_package(pkg)? {
        return Ok(None);
    }
    let net = scope == "net";
    let (action, path, op, key) = if net {
        (
            setting("netmode")?,
            debug(j).join(format!(
                "uid_netblock_{}_{}.log",
                safe_name(pkg),
                safe_name(stage)
            )),
            "uidnet-start",
            NET,
        )
    } else {
        let policy = Policy::load()?;
        let action = policy.action(
            pkg,
            stage == "restore_app_scope",
            false,
            false,
            &Roles::load(j, stage == "restore_app_scope")?,
        )?;
        if inactive(&action) {
            return Ok(None);
        }
        if enabled(&setting("verify-start")?) {
            let _ = observe_guard(j, pkg, &format!("{stage}_{scope}_before_start"), true);
        }
        (
            action,
            log_path(debug(j), policy.legacy, pkg, entry, stage),
            "observer-start",
            OBS,
        )
    };
    let path = text(&path)?;
    check(
        [pkg, entry, stage, path, &action].iter().all(|s| valid(s))
            && clean(label)
            && !label.contains('\t'),
    )?;
    let out = j.root.join("start");
    let rc = root::hidden(
        if net {
            "uidNetBlockStart"
        } else {
            "processObserverStart"
        },
        &[&root::current_user(), pkg, &action, path],
        &out,
    )?;
    let success = if rc == 0 {
        record(&out, op, "ok").ok()
    } else {
        None
    };
    let acquired = success.is_some();
    let fields = match success {
        Some(v) => v,
        None if net => {
            let f = record(&out, op, "failed")?;
            check(f[6] == "false" && f[7] == "false" && f[8] == setting("user")? && f[9] == pkg)?;
            f
        }
        None => return Err(invalid()),
    };
    let token = &fields[0];
    check(token.parse::<u32>().is_ok_and(|n| n > 0))?;
    let row = if net {
        format!("{token}\t{pkg}\t{label}\t{stage}\t{path}\n")
    } else {
        format!("{token}\t{pkg}\t{label}\t{entry}\t{stage}\t{path}\t{scope}\n")
    };
    if let Err(e) = append(j, &j.tmp.join(key), &row) {
        let _ = release(j, key, token, pkg, entry, "journal-failure");
        return Err(e);
    }
    if !acquired {
        if release(j, key, token, pkg, entry, "start-failure").is_err() {
            return fail("網路阻斷啟動失敗，保留復原記錄").map(|_| None);
        }
        return fail("網路阻斷啟動失敗，已復原").map(|_| None);
    }
    Ok(Some(token.clone()))
}

use std::cell::RefCell;

#[derive(Default)]
struct Held {
    observer: Option<String>,
    freezer: Option<String>,
    net: Option<String>,
    paused: bool,
}

fn skip_ordinary(direct: bool, status: impl FnOnce() -> Option<(bool, bool)>) -> bool {
    direct && status().is_some_and(|(_, alive)| !alive)
}
#[test]
fn idle_admission_requires_explicit_observer_evidence() {
    assert!(skip_ordinary(true, || Some((false, false))));
    assert!(!skip_ordinary(true, || Some((false, true))));
    assert!(!skip_ordinary(true, || None));
    assert!(!skip_ordinary(false, || Some((false, false))));
}
pub(super) struct BackupGuard<'a> {
    j: &'a Session<'a>,
    pkg: &'a str,
    label: &'a str,
    marker: PathBuf,
    restore: bool,
    provider_respawn: bool,
    run: String,
    held: RefCell<Held>,
    released: std::cell::Cell<bool>,
    uncertain: std::cell::Cell<bool>,
}
impl<'a> BackupGuard<'a> {
    pub(super) fn open(j: &'a Session<'a>, pkg: &'a str, label: &'a str) -> Result<Self> {
        check(
            !pkg.is_empty()
                && pkg
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._".contains(&c)),
        )?;
        let marker = j.tmp.join(format!(
            ".app_local_read_released_{}",
            pkg.replace('.', "_")
        ));
        remove(&marker)?;
        let mut run = env_value("SPEEDBACKUP_RUN_TMPDIR");
        if run.is_empty() {
            run = text(j.tmp)?.to_owned()
        }
        check(Path::new(&run).is_absolute())?;
        Ok(Self {
            j,
            pkg,
            label,
            marker,
            restore: false,
            provider_respawn: false,
            run,
            held: Default::default(),
            released: Default::default(),
            uncertain: Default::default(),
        })
    }
    pub(super) fn owns(&self, pkg: &str) -> bool {
        self.pkg == pkg && !self.released.get()
    }
    pub(super) fn frozen(&self) -> bool {
        self.held.borrow().freezer.is_some()
    }
    fn batch(&self) -> Result<Option<(String, String)>> {
        let inherited = env_value("PROCESS_OBSERVER_BATCH_ACTIVE") == "1";
        let path = |key: &str, name: &str| {
            let raw = env_value(key);
            if inherited && !raw.is_empty() {
                PathBuf::from(raw)
            } else {
                self.j.tmp.join(name)
            }
        };
        let state = path("PROCESS_OBSERVER_BATCH_STATE", BATCH);
        let packages = path("PROCESS_OBSERVER_BATCH_PKGS", PKGS);
        if !optional(&state)?.is_empty()
            && optional(&packages)?
                .lines()
                .any(|l| l.split('\t').next() == Some(self.pkg))
        {
            Ok(Some((text(&state)?.into(), text(&packages)?.into())))
        } else {
            Ok(None)
        }
    }
    pub(super) fn policy(&self, freeze: &str, net: &str) -> Result<String> {
        let role = |kind: &str| appstate_run::protected_role(self.j, kind);
        let flags = guard_policy::classify(&[
            self.pkg.into(),
            if self.restore { "1" } else { "0" }.into(),
            role("home")?,
            role("ime")?,
            env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_HOME"),
            env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_IME"),
            env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_PACKAGES"),
            env_value("SPEEDBACKUP_PROCESS_OBSERVER_HIGH_RISK_PACKAGES"),
            freeze.into(),
            env_value("SPEEDBACKUP_UID_NETBLOCK"),
            net.into(),
        ])
        .ok_or_else(invalid)?;
        Ok(flags)
    }
    fn app<'b>(&self, socket: &'b str, user: &'b str, verify: &'b str) -> Package<'b>
    where
        'a: 'b,
    {
        Package {
            client: root::Client { socket },
            user,
            name: self.pkg,
            verify: if verify.is_empty() { "700" } else { verify },
        }
    }
    pub(super) fn freeze(&self, ordinary: bool, fast: bool) -> Result {
        let j = self.j;
        if self_package(self.pkg)? || self.frozen() {
            return Ok(());
        }
        if !env_value("_AUDIO_PLAYBACK_FILE").is_empty()
            && audio_playback::Playback::default().blocks(self.pkg)?
        {
            return Ok(());
        }
        let checkpoint = |old, phase| {
            crate::speedscan::daemon_health::TaskFence::check(old, false, false, phase, || {
                startup::running().unwrap_or(false)
            })
        };
        let prior = if !env_value("SB_ROOT_SOCKET").is_empty()
            && !env_value("SPEEDBACKUP_RUN_TMPDIR").is_empty()
        {
            Some(checkpoint(None, "before_freeze")?)
        } else {
            None
        };
        startup::ensure_root(j.tmp, false)?;
        if let Some(old) = prior {
            check(checkpoint(Some(old), "freeze_admission")? == old)?;
        }
        let user = root::current_user();
        check(user == startup::user()?)?;
        let socket = env_value("SB_ROOT_SOCKET");
        let app = self.app(&socket, &user, "");
        let direct = !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_DIRECT_STATUS"));
        let mut event = String::from("-1");
        if ordinary {
            if skip_ordinary(direct, || app.live()) {
                return Ok(());
            }
        } else if direct {
            let delay = barrier_delay(
                fast,
                &env_value(if fast {
                    "SPEEDBACKUP_CGROUP_FAST_SETTLE_BARRIER_MS"
                } else {
                    "SPEEDBACKUP_PROCESS_OBSERVER_TOP_BARRIER_MS"
                }),
            );
            if let Some(raw) = app.barrier(
                if self.restore {
                    "cgroup_freezer_start_restore_app_scope"
                } else {
                    "cgroup_freezer_start_backup_app_scope"
                },
                j.debug,
                env_value("SPEED_DEBUG_DEEP") == "1",
                delay,
            ) {
                if let Some(value) =
                    foreground(&raw, &user, self.pkg).and_then(|f| f.pids.split(',').next())
                {
                    event = value.into()
                }
            }
        }
        check(crate::unixsock::guard_pin::run(&socket, &self.run) == 0)?;
        let (stage, mode) = if self.restore {
            let roles = Roles::load(j, true)?;
            let protect = guard_policy::frozen_writer(self.pkg, &roles.home, &roles.ime);
            (
                "restore_app_scope",
                if protect && legacy_ime(self.pkg, &roles.home, &roles.ime) {
                    "respawn-guard"
                } else if protect {
                    "protect-writes"
                } else if self.provider_respawn {
                    "respawn-guard"
                } else {
                    ""
                },
            )
        } else {
            ("backup_app_scope", "")
        };
        let token = j.isolated("app-freeze", |job| {
            freeze_token(job, self.pkg, self.label, stage, &event, mode)
        })?;
        self.held.borrow_mut().freezer = token;
        Ok(())
    }
    pub(super) fn stop_app(&self) -> Result<bool> {
        check(!self.released.get())?;
        if self.frozen() || self_package(self.pkg)? {
            return Ok(true);
        }
        if !env_value("_AUDIO_PLAYBACK_FILE").is_empty()
            && audio_playback::Playback::default().blocks(self.pkg)?
        {
            return Ok(false);
        }
        let user = root::current_user();
        check(user == startup::user()?)?;
        let socket = env_value("SB_ROOT_SOCKET");
        let timeout = env_value("SPEEDBACKUP_FORCE_STOP_VERIFY_TIMEOUT_MS");
        let app = self.app(&socket, &user, &timeout);
        let id = user.parse::<u32>().map_err(|_| invalid())?;
        if startup::ensure_root(self.j.tmp, false).is_ok() {
            if enabled(&env_value("SPEEDBACKUP_KILL_APP_TOP_STATUS_VERIFY")) {
                let _ = observe_guard(self.j, self.pkg, "kill_app_before", true);
            }
            match app.live() {
                Some((false, _)) => return Ok(true),
                Some((true, _)) => {
                    if app.force_stop() && app.gone(id, 50, 450) {
                        ui("1", "事件瞬殺成功")?;
                        return Ok(true);
                    }
                    let mode = env_value("SPEEDBACKUP_LIVE_APP_PAUSE_MODE");
                    let mode = if mode.is_empty() {
                        env_value("SPEEDBACKUP_LIVE_APP_PAUSE")
                    } else {
                        mode
                    };
                    if matches!(
                        mode.as_str(),
                        "1" | "true" | "TRUE" | "yes" | "YES" | "auto" | "pause" | "PAUSE"
                    ) && !guard_policy::never(self.pkg)
                        && !self.held.borrow().paused
                        && crate::cgfreezer::guard_pause::run(&[
                            "pause".into(),
                            self.run.clone(),
                            self.pkg.into(),
                            user,
                        ]) == 0
                    {
                        self.held.borrow_mut().paused = true;
                        ui("2", "事件瞬殺失敗，已改用暫停進程")?;
                        return Ok(true);
                    }
                }
                None => (),
            }
        }
        ui("0", "事件瞬殺失敗")?;
        if self.restore {
            ui_raw(
                "0",
                &format!("{}{}", self.label, tr(" 停止後又被喚醒，已略過此項恢復")),
            )?;
        } else {
            ui_raw(
                "2",
                &format!(
                    "{}{}",
                    self.label,
                    tr(" 停止後又被喚醒，繼續封裝並記錄凍結異常")
                ),
            )?;
        }
        Ok(false)
    }
    pub(super) fn watch(&self, net: bool) -> Result {
        if self_package(self.pkg)? {
            return Ok(());
        }
        let watch =
            !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_GUARD")) && self.batch()?.is_none();
        if !net && !watch {
            return Ok(());
        }
        startup::ensure_root(self.j.tmp, false)?;
        let stage = if self.restore {
            "restore_app_scope"
        } else {
            "backup_app_scope"
        };
        let start = |kind| {
            self.j.isolated("app-observer", |job| {
                acquire(job, self.pkg, self.label, "app", stage, kind)
            })
        };
        if net {
            match start("net") {
                Ok(token) => self.held.borrow_mut().net = token,
                Err(e) => {
                    log(&format!(
                        "BACKUP_NET_GUARD_FAILED pkg={} kind={:?}",
                        self.pkg,
                        e.kind()
                    ))?;
                }
            }
        }
        if watch {
            self.held.borrow_mut().observer = start("app")?;
        }
        Ok(())
    }
    pub(super) fn finish(&self, early: bool) -> Result {
        if self.released.get() {
            return Ok(());
        }
        // The daemon may have consumed a subset of tokens before losing
        // its reply. Only the durable recovery journal may select them again.
        check(!self.uncertain.get())?;
        let mut held = self.held.borrow_mut();
        if early
            && (held.paused
                || !matches!(
                    env_value("SPEEDBACKUP_GUARD_RELEASE_DEX").as_str(),
                    "" | "1"
                ))
        {
            return Ok(());
        }
        let (batch, packages) = if self.restore { None } else { self.batch()? }
            .unwrap_or_else(|| ("-".into(), "-".into()));
        if early
            || held.observer.is_some()
            || held.freezer.is_some()
            || held.net.is_some()
            || batch != "-"
        {
            let rc = guard_lifecycle::run(&[
                text(self.j.tmp)?.into(),
                env_value("SB_ROOT_SOCKET"),
                root::current_user(),
                env_value("_ROOT_DAEMON_PID_FILE"),
                connection::tool("classes.dex")?,
                env_value("_ROOT_DAEMON_START_LOCK"),
                format!("{}/rootdex.pid", env_value("_DEX_WATCHDOG_DIR")),
                "app".into(),
                self.pkg.into(),
                held.observer.clone().unwrap_or_else(|| "0".into()),
                held.freezer.clone().unwrap_or_else(|| "0".into()),
                held.net.clone().unwrap_or_else(|| "0".into()),
                "-".into(),
                batch,
                packages,
                if early {
                    text(&self.marker)?.into()
                } else {
                    "-".into()
                },
            ]);
            if rc != 0 {
                self.uncertain.set(true);
                // Writer reaping already succeeded at this point. The pause
                // journal is independent of the observer/freezer receipt.
                if self.restore
                    && held.paused
                    && crate::cgfreezer::guard_pause::run(&[
                        "resume".into(),
                        self.run.clone(),
                        self.pkg.into(),
                    ]) == 0
                {
                    held.paused = false;
                }
                let _ = release_failure(Path::new(&self.run), self.pkg);
                return Err(invalid());
            }
            held.observer = None;
            held.freezer = None;
            held.net = None;
        }
        if held.paused {
            check(
                crate::cgfreezer::guard_pause::run(&[
                    "resume".into(),
                    self.run.clone(),
                    self.pkg.into(),
                ]) == 0,
            )?;
            held.paused = false;
        }
        if early {
            // Acknowledged tokens are already retired. A missing receipt
            // prevents early completion, but must not replay those tokens.
            check(
                self.marker.symlink_metadata()?.is_file()
                    && release_marker(&read(&self.marker)?, self.pkg),
            )?;
            let _ = log(&format!(
                "APP_LOCAL_READ_RELEASE_DONE app={} package={} remoteResponsePending=1",
                self.label, self.pkg
            ));
        }
        self.released.set(true);
        Ok(())
    }
}
fn release_marker(body: &str, pkg: &str) -> bool {
    let mut lines = body.lines();
    lines.next().and_then(|line| line.strip_prefix("package=")) == Some(pkg)
        && lines.next() == Some("released=1")
        && lines.next().is_none()
}
#[test]
fn early_release_requires_exact_package_and_receipt() {
    assert!(release_marker("package=org.app\nreleased=1\n", "org.app"));
    for value in [
        "",
        "package=org.app\n",
        "package=org.app2\nreleased=1",
        "package=org.app\nreleased=1\nreleased=0",
    ] {
        assert!(!release_marker(value, "org.app"));
    }
}
fn release_failure(root: &Path, pkg: &str) -> Result {
    use std::os::unix::fs::OpenOptionsExt;
    check(root.is_absolute() && root.symlink_metadata()?.is_dir())?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(".cgroup_freezer_warning"))?;
    writeln!(f, "reason=backup_worker_release_unconfirmed\npackage={pkg}")?;
    f.sync_all()
        .trace("guard.sync", ".cgroup_freezer_warning")?;
    fs::File::open(root)?.sync_all()
}
impl Drop for BackupGuard<'_> {
    fn drop(&mut self) {
        // Only the restore finalizer or the batch recovery barrier may
        // release these tokens after dirty writers have been reaped.
        if self.restore {
            return;
        }
        if self.finish(false).is_err() {
            let _ = release_failure(Path::new(&self.run), self.pkg);
            let _ = log(&format!(
                "BACKUP_GUARD_RELEASE_FAILED pkg={} action=recover-journal",
                self.pkg
            ));
        }
        if self.held.borrow().paused {
            let _ = crate::cgfreezer::guard_pause::run(&[
                "resume".into(),
                self.run.clone(),
                self.pkg.into(),
            ]);
        }
        let _ = remove(&self.marker);
    }
}

fn app_watched(rows: &str, pkg: &str) -> bool {
    rows.lines().any(|row| {
        let mut parts = row.split('\t');
        parts
            .next()
            .is_some_and(|t| t.parse::<u32>().is_ok_and(|v| v > 0))
            && parts.next() == Some(pkg)
            && parts.nth(4) == Some("app")
    })
}
#[test]
fn payload_reuse_needs_matching_app_token() {
    let rows="17\torg.app\tApp\tapp\tbackup_app_scope\t/log\tapp\n18\torg.other\tOther\tuser\tbackup-dir-local\t/log\tpayload\n";
    assert!(app_watched(rows, "org.app"));
    assert!(!app_watched(rows, "org.ap"));
    assert!(!app_watched(rows, "org.other"));
    assert!(!app_watched(
        "0\torg.app\t-\tapp\tstage\t/log\tapp",
        "org.app"
    ));
}
pub(super) struct PayloadObserver<'a> {
    job: &'a Session<'a>,
    pkg: &'a str,
    entry: &'a str,
    token: Option<String>,
}
impl<'a> PayloadObserver<'a> {
    pub(super) fn start(
        job: &'a Session<'a>,
        pkg: &'a str,
        label: &str,
        entry: &'a str,
        stage: &str,
    ) -> Self {
        let mut guard = Self {
            job,
            pkg,
            entry,
            token: None,
        };
        if pkg.is_empty() || disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_GUARD")) {
            return guard;
        }
        let outcome = job.isolated("payload-observer", |j| {
            if app_watched(&optional(&j.tmp.join(OBS))?, pkg) {
                return Ok(None);
            }
            let batch = env_value("PROCESS_OBSERVER_BATCH_PKGS");
            let path = if env_value("PROCESS_OBSERVER_BATCH_ACTIVE") == "1" && !batch.is_empty() {
                PathBuf::from(batch)
            } else {
                j.tmp.join(PKGS)
            };
            if (env_value("PROCESS_OBSERVER_BATCH_ACTIVE") == "1"
                || !optional(&j.tmp.join(BATCH))?.is_empty())
                && optional(&path)?
                    .lines()
                    .any(|row| row.split('\t').next() == Some(pkg))
            {
                return Ok(None);
            }
            startup::ensure_root(j.tmp, false)?;
            acquire(j, pkg, label, entry, stage, "payload")
        });
        match outcome {
            Ok(token) => guard.token = token,
            Err(e) => {
                let _ = log(&format!(
                    "PAYLOAD_OBSERVER_START_FAILED pkg={pkg} stage={stage} kind={:?}",
                    e.kind()
                ));
            }
        }
        guard
    }
    pub(super) fn stop(&mut self, code: u8) {
        let Some(token) = self.token.take() else {
            return;
        };
        let result = self.job.isolated("payload-stop", |j| {
            release(
                j,
                OBS,
                &token,
                self.pkg,
                self.entry,
                &format!("payload-rc-{code}"),
            )
        });
        if result.is_err() {
            let _ = log(&format!(
                "PAYLOAD_OBSERVER_STOP_FAILED pkg={} recovery=journal",
                self.pkg
            ));
        }
    }
}
impl Drop for PayloadObserver<'_> {
    fn drop(&mut self) {
        self.stop(125)
    }
}

fn freezer_call(cmd: &str, params: &[&str]) -> Result<(u8, String)> {
    let socket = std::env::var("SB_ROOT_SOCKET").map_err(io::Error::other)?;
    let args = params.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let reply = root::Client { socket: &socket }
        .args("hiddenapi", cmd, &args)
        .map_err(|_| invalid())?;
    Ok((
        reply.code,
        String::from_utf8(reply.body).map_err(io::Error::other)?,
    ))
}

fn freezer_version(line: &str) -> &'static str {
    match member(line, "backend") {
        Some("v1") => " v1",
        Some("v2") => " v2",
        Some("v2+v1" | "v1+v2") => " v2+v1",
        _ => "",
    }
}

#[test]
fn only_report_known_freezer_versions() {
    for (field, expected) in [
        ("backend=v1", " v1"),
        ("backend=v2", " v2"),
        ("backend=v2+v1", " v2+v1"),
        ("backend=v1+v2", " v2+v1"),
        ("", ""),
        ("backend=", ""),
        ("backend=none", ""),
        ("backend=other", ""),
        ("backend=v2+other", ""),
        ("backend=v3", ""),
        ("backend=v1 backend=v2", ""),
    ] {
        let line = format!("CGROUP_FREEZER_SUMMARY stage=start {field} checked=1");
        assert_eq!(freezer_version(&line), expected);
    }
}

fn freezer_log(raw: &str, stage: &str) {
    let persistent = std::env::var("_CGROUP_FREEZER_BATCH_SESSION_ACTIVE").as_deref() == Ok("1");
    for line in raw.lines().filter(|s| {
        [
            "CGROUP_FREEZER_SUMMARY",
            "CGROUP_FREEZE_START_OK",
            "CGROUP_FREEZE_STOP_OK",
            "CGROUP_FREEZE_NATIVE_HELPER_SCAN",
            "CGROUP_FREEZE_DAEMON_ENSURE",
            "CGROUP_FREEZE_SCOPE",
        ]
        .iter()
        .any(|prefix| s.starts_with(prefix))
    }) {
        if persistent && line.starts_with("CGROUP_FREEZE_NATIVE_HELPER_SCAN") {
            let _ = log(&line.replace(
                " daemonPersistent=false",
                " daemonSessionPersistent=true daemonPersistentSource=batch-session",
            ));
        } else {
            let _ = log(line);
        }
    }
    if !matches!(stage, "backup_app_scope" | "restore_app_scope") {
        return;
    }
    let Some(line) = raw
        .lines()
        .rev()
        .find(|s| s.contains("CGROUP_FREEZER_SUMMARY stage=start"))
    else {
        return;
    };
    let count = |key| {
        member(line, key)
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(0)
    };
    if count("checked") == 0 {
        return;
    }
    let backend = freezer_version(line);
    if count("failed") == 0 && count("frozenCount") > 0 {
        let _ = ui("1", &format!("事件cgroup{backend}成功"));
    } else {
        let _ = ui("0", &format!("事件cgroup{backend}失敗"));
    }
}
fn verify_freezer(j: &Session, pkg: &str, phase: &str, expect: &str) {
    if !matches!(wchan(j, pkg, phase, expect), Ok(true))
        && expect != "any"
        && !disabled(
            &std::env::var("SPEEDBACKUP_CGROUP_FREEZER_WCHAN_CORRECTIVE").unwrap_or_default(),
        )
    {
        let limit =
            std::env::var("SPEEDBACKUP_CGROUP_FREEZER_WCHAN_CORRECTIVE_MAX").unwrap_or_default();
        let _ = corrective(j, pkg, phase, expect, &limit);
    }
}
fn freezer_journal(j: &Session, change: impl FnOnce(&Path) -> Result) -> Result {
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(j.tmp.join(".cgroup-journal.lock"))?;
    check(lock.metadata()?.is_file())?;
    lock.lock()?;
    change(&j.tmp.join(CG))
}
fn rollback_freezer(j: &Session, token: &str, user: &str, pkg: &str) {
    // After a lost bind acknowledgement the pump is unavailable. Never call
    // back into it, and never thaw a whole package to undo a single start.
    if freezer_transaction::release(token, user, pkg, true, freezer_call, |_| {}).is_ok() {
        let _ = freezer_journal(j, |path| prune(j, path, &BTreeSet::from([token])));
    }
}
fn end_freezer(
    j: &Session,
    token: &str,
    reason: &str,
    pkg: &str,
    stage: &str,
    confirmed: bool,
) -> Result {
    if !confirmed {
        verify_freezer(j, pkg, &format!("before_freeze_stop_{reason}"), "frozen");
    }
    freezer_transaction::release(
        token,
        &root::current_user(),
        pkg,
        stage == "backup_app_scope",
        |cmd, args| {
            let reply = freezer_call(cmd, args)?;
            freezer_log(&reply.1, "");
            Ok(reply)
        },
        |expected| verify_freezer(j, pkg, &format!("after_freeze_stop_{reason}"), expected),
    )?;
    // Leave unconfirmed tokens for the cleanup pass.
    freezer_journal(j, |path| prune(j, path, &BTreeSet::from([token])))
}
fn freeze_timeout(default: u32) -> String {
    std::env::var("SPEEDBACKUP_CGROUP_FREEZER_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(default)
        .min(60_000)
        .to_string()
}
pub(super) fn backup_risk(pkg: &str) -> bool {
    guard_policy::hard(pkg, false)
        || guard_policy::listed(
            &env_value("SPEEDBACKUP_PROCESS_OBSERVER_HIGH_RISK_PACKAGES"),
            pkg,
        )
}

fn barrier_required(enabled: &str, risk: bool, entry: &str) -> bool {
    risk && !disabled(enabled) && matches!(entry, "data" | "user" | "user_de")
}
#[test]
fn stable_barrier_applies_only_to_risky_mutable_data() {
    for entry in ["user", "user_de", "data"] {
        assert!(barrier_required("", true, entry));
        assert!(!barrier_required("off", true, entry));
        assert!(!barrier_required("1", false, entry));
    }
    assert!(!barrier_required("1", true, "apk"));
    assert!(!barrier_required("1", true, "media"));
}

thread_local! {
    static STABLE_APP:std::cell::RefCell<Option<(u32,String,std::time::Instant)>>=const{std::cell::RefCell::new(None)};
}

pub(super) fn archive_barrier(
    j: &Session,
    pkg: &str,
    entry: &str,
    retry: bool,
    frozen: bool,
) -> Result<bool> {
    if pkg.is_empty() {
        return Ok(true);
    }
    let risk = backup_risk(pkg);
    let wait = barrier_required(
        &env_value("SPEEDBACKUP_HARD_QUIESCE_STABLE_WAIT"),
        risk,
        entry,
    );
    if !retry && !wait {
        return Ok(true);
    }
    let held = wait && frozen;
    let user = startup::user()?;
    check(
        user == root::current_user()
            && pkg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_')),
    )?;
    let id = user.parse::<u32>().map_err(|_| invalid())?;
    let socket = env_value("SB_ROOT_SOCKET");
    let verify = env_value("SPEEDBACKUP_FORCE_STOP_VERIFY_TIMEOUT_MS");
    let app = Package {
        client: root::Client { socket: &socket },
        user: &user,
        name: pkg,
        verify: if verify.is_empty() { "700" } else { &verify },
    };
    let can_stop = (retry || !held)
        && (env_value("_AUDIO_PLAYBACK_FILE").is_empty()
            || !audio_playback::Playback::default().blocks(pkg)?)
        && startup::ensure_root(j.tmp, false).is_ok();
    if retry {
        log(&format!(
            "TAR_CHANGED_RETRY_QUIESCE pkg={pkg} entry={entry}"
        ))?;
        if can_stop {
            let direct = !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_DIRECT_STATUS"));
            let stopped = app.stop_receipt(direct).is_some();
            log(&format!("FORCE_STOP_BEST_EFFORT pkg={pkg} label=tar_changed_retry_quiesce accepted={stopped}"))?;
        }
    }
    if held {
        let phase = if retry {
            "tar_changed_retry"
        } else {
            "before_tar"
        };
        if refresh_freezer(pkg, entry, phase).is_err() {
            return Ok(false);
        }
    } else if wait && can_stop {
        let ms = env_value("SPEEDBACKUP_HARD_QUIESCE_STABLE_MS")
            .parse::<i64>()
            .ok()
            .filter(|v| *v >= 0)
            .unwrap_or(2500);
        let ttl = env_value("SPEEDBACKUP_HARD_QUIESCE_STABLE_CACHE_TTL_MS")
            .parse::<u64>()
            .unwrap_or(600000);
        let recent = STABLE_APP.with(|s| {
            s.borrow().as_ref().is_some_and(|(u, p, t)| {
                *u == id && p == pkg && ttl > 0 && t.elapsed().as_millis() <= ttl as u128
            })
        });
        match app.stable(id, ms, recent) {
            0 => STABLE_APP
                .with(|s| s.replace(Some((id, pkg.to_owned(), std::time::Instant::now())))),
            10 => None,
            _ => STABLE_APP.with(|s| s.take()),
        };
    }
    if retry {
        let delay = env_value("SPEEDBACKUP_TAR_CHANGED_RETRY_SLEEP")
            .parse::<u64>()
            .unwrap_or(1);
        let start = std::time::Instant::now();
        while let Some(left) = std::time::Duration::from_secs(delay).checked_sub(start.elapsed()) {
            if !startup::running()? {
                return Ok(false);
            }
            std::thread::sleep(left.min(std::time::Duration::from_millis(100)));
        }
    }
    Ok(true)
}
fn refresh_freezer(pkg: &str, entry: &str, phase: &str) -> Result {
    let (code, raw) = freezer_call(
        "cgroupFreezeRefreshPrimary",
        &[
            &root::current_user(),
            pkg,
            &format!("tools-{phase}-{entry}"),
            &freeze_timeout(1000),
        ],
    )?;
    check(code == 0)?;
    let skipped = operation_result(&raw, "cgroup-refresh", "skipped").is_ok();
    check(skipped || operation_result(&raw, "cgroup-refresh", "ok").is_ok())?;
    let _ = log(&format!(
        "CGROUP_FREEZER_APP_REFRESH pkg={pkg} phase={phase} skipped={skipped}"
    ));
    Ok(())
}
fn freeze_token(
    j: &Session,
    pkg: &str,
    label: &str,
    stage: &str,
    event: &str,
    mode: &str,
) -> Result<Option<String>> {
    check(
        valid(pkg)
            && pkg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
            && valid(stage)
            && clean(label)
            && !label.contains('\t'),
    )?;
    let user = root::current_user();
    let pid = event
        .parse::<i32>()
        .ok()
        .filter(|p| *p > 1)
        .unwrap_or(-1)
        .to_string();
    let timeout = freeze_timeout(1500);
    let mut params = vec![user.as_str(), pkg, &pid, &timeout, stage];
    if !mode.is_empty() {
        check(stage == "restore_app_scope" && matches!(mode, "protect-writes" | "respawn-guard"))?;
        params.push(mode);
    }
    let (rc, raw) = freezer_call("cgroupFreezeStart", &params)?;
    let result = freezer_transaction::start(rc, &raw, stage == "backup_app_scope");
    let action = match result {
        Ok(Start::Skipped) => return Ok(None),
        Ok(action) => action,
        Err(e) => {
            freezer_log(&raw, stage);
            return Err(e);
        }
    };
    let (token, kind) = match action {
        Start::Active(t) => (t, "active"),
        Start::Idle(t) => (t, "idle"),
        Start::Recovery(t) => (t, "recovery"),
        Start::Skipped => return Ok(None),
    };
    // Journal ownership before publishing the token to the launcher.
    if let Err(e) = freezer_journal(j, |path| {
        append(j, path, &format!("{token}\t{pkg}\t{label}\t{stage}\n"))
    }) {
        rollback_freezer(j, &token, &user, pkg);
        return Err(e);
    }
    if kind == "recovery" {
        freezer_log(&raw, stage);
        // A failed start may still own a live lease. Only the exact token
        // can undo it. Keep its journal row unless the daemon confirms release.
        rollback_freezer(j, &token, &user, pkg);
        return Err(invalid());
    }
    freezer_log(&raw, stage);
    verify_freezer(j, pkg, &format!("after_freeze_start_{stage}"), "frozen");
    Ok(Some(token))
}
fn release(j: &Session, key: &str, token: &str, pkg: &str, entry: &str, reason: &str) -> Result {
    if token.is_empty() {
        return Ok(());
    }
    let out = j.root.join("stop");
    match key {
        CG => {
            return end_freezer(j, token, reason, pkg, entry, false);
        }
        NET => {
            let mut restored = false;
            let user = root::current_user();
            for recover in [false, true] {
                let rc = if recover {
                    root::hidden("uidNetBlockRestorePackage", &[&user, pkg], &out)?
                } else {
                    root::hidden("uidNetBlockStop", &[token, &user, pkg], &out).unwrap_or(125)
                };
                if rc == 0 {
                    if let Ok(v) = record(&out, "uidnet-stop", "ok") {
                        if (recover || v[0] == token) && v[6] == "true" && v[7] == "true" {
                            restored = true;
                            break;
                        }
                    }
                }
            }
            check(restored)?;
        }
        OBS => {
            let rc = root::hidden(
                "processObserverStop",
                &[token, &root::current_user(), pkg],
                &out,
            )?;
            let verdict = super::super::super::process_helpers::observer_verdict(
                &read(&out)?,
                &rc.to_string(),
            );
            let skip = matches!(
                reason,
                "exit_cleanup" | "restore_post_appstate_done" | "restore_post_appstate_final"
            ) || ((matches!(
                reason,
                "backup_app_scope_done" | "backup_local_read_complete"
            ) || reason.starts_with("payload-rc-"))
                && !enabled(&setting("verify-stop")?));
            if !skip {
                let _ = observe_guard(j, pkg, &format!("{reason}_{entry}_after_stop"), true);
            }
            log(&format!(
                "PROCESS_OBSERVER_STOP pkg={pkg} reason={reason} verdict={verdict}"
            ))?;
            match verdict {
                "RETAIN" => return Err(invalid()),
                "DEFER" => return Ok(()),
                _ => {}
            }
        }
        _ => return Err(invalid()),
    }
    prune(j, &j.tmp.join(key), &BTreeSet::from([token]))
}
fn release_all(j: &Session, kind: &str, reason: &str) -> Result {
    let (key, title, tag) = match kind {
        "observer" => (OBS, "ProcessObserver", "process_observer_stop_all"),
        "net" => (NET, "網路阻斷", "uid_netblock_stop_all"),
        "cgroup" => (CG, "cgroup freezer", "cgroup_freezer_stop_all"),
        _ => return Err(invalid()),
    };
    let path = j.tmp.join(key);
    let raw = optional(&path)?;
    let total = raw.lines().count();
    if total == 0 {
        return Ok(());
    }
    progress(0, total, &format!("正在解除 {title}"), tag)?;
    let mut failed = false;
    for (i, line) in raw.lines().enumerate() {
        let f: Vec<_> = line.split('\t').collect();
        if f.len() < 4 || !valid(f[0]) {
            failed = true;
            continue;
        }
        progress(i + 1, total, &format!("解除 {title} {}", f[2]), tag)?;
        if release(j, key, f[0], f[1], f[3], reason).is_err() {
            failed = true
        }
    }
    check(!failed && optional(&path)?.is_empty())
}
fn batch_verified(fields: &[String], requested: usize) -> bool {
    let n = |i: usize| fields.get(i).and_then(|v| v.parse::<usize>().ok());
    requested > 0
        && n(1) == Some(requested)
        && n(2).and_then(|v| v.checked_add(n(3)?)) == Some(requested)
        && n(4) == Some(0)
        && n(5) == Some(0)
        && fields.get(6).is_some_and(|s| s == "true")
        && fields.get(7).is_some_and(|s| s == "true")
}
pub(super) fn skip_playing(j: &Session, pkg: &str, label: &str, operation: &str) -> Result {
    let env = crate::native_ui::env;
    let user = startup::user()?;
    ui_raw("2", &format!("{label}{}", tr("：應用音訊播放中，忽略處理")))?;
    j.accounting.add_audio(&format!("{label} ({pkg})\n"))?;
    log(&format!(
        "APP_AUDIO_SKIP package={pkg} user={user} state=playing operation={operation}"
    ))?;
    let batch = j.tmp.join(BATCH);
    let pkgs = j.tmp.join(PKGS);
    if !present(&batch)
        || !optional(&pkgs)?
            .lines()
            .any(|l| l.split('\t').next() == Some(pkg))
    {
        return Ok(());
    }
    let rc = guard_lifecycle::run(&[
        text(j.tmp)?.into(),
        env("SB_ROOT_SOCKET"),
        user,
        env("_ROOT_DAEMON_PID_FILE"),
        connection::tool("classes.dex")?,
        env("_ROOT_DAEMON_START_LOCK"),
        format!("{}/rootdex.pid", env("_DEX_WATCHDOG_DIR")),
        "observer".into(),
        pkg.into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "-".into(),
        text(&batch)?.into(),
        text(&pkgs)?.into(),
        "-".into(),
    ]);
    if rc != 0 {
        log(&format!("APP_AUDIO_RELEASE_DEFERRED package={pkg} rc={rc}"))?;
    }
    Ok(())
}

pub(super) fn backup_warning(j: &Session) -> Result {
    use std::os::unix::fs::OpenOptionsExt;
    let run = env_value("SPEEDBACKUP_RUN_TMPDIR");
    let root = if run.is_empty() {
        j.tmp
    } else {
        Path::new(&run)
    };
    let Some(marker) = [
        ".cgroup_freezer_tainted",
        ".cgroup_attempt_failed",
        ".cgroup_freezer_warning",
    ]
    .iter()
    .map(|name| root.join(name))
    .find(|path| path.symlink_metadata().is_ok_and(|m| m.is_file())) else {
        return Ok(());
    };
    log(&format!(
        "BACKUP_FREEZER_WARNING marker={} archivePolicy=continue",
        marker.display()
    ))?;
    ui(
        "2",
        "備份時凍結守護曾異常，來源一致性未驗證。封裝及提交結果請見備份摘要。",
    )?;
    let dir = env_value("SPEED_DEBUG_RUN_DIR");
    if Path::new(&dir).symlink_metadata().is_ok_and(|m| m.is_dir()) {
        if let (Ok(input), Ok(mut file)) = (
            fs::File::open(marker),
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(Path::new(&dir).join("freezer_warning.txt")),
        ) {
            let _ = std::io::copy(&mut std::io::Read::take(input, 65536), &mut file);
        }
        if !Path::new(&dir).join("freezer-system-warning.log").exists() {
            crate::speedscan::crash_diagnostics::run(&[
                "freezer".into(),
                dir,
                String::new(),
                "warning".into(),
            ]);
        }
    }
    Ok(())
}

pub(super) struct BackupBatch<'a> {
    j: &'a Session<'a>,
    owned: bool,
}
impl<'a> BackupBatch<'a> {
    pub(super) fn open(j: &'a Session<'a>) -> Self {
        let owned = env_value("PROCESS_OBSERVER_BATCH_ACTIVE") != "1";
        let mode = env_value("SPEEDBACKUP_CGROUP_FREEZER");
        if !disabled(&mode) && mode != "none" && owned {
            let started = std::time::Instant::now();
            let result = j.isolated("backup-prewarm", |job| {
                let socket = startup::guard_socket()?;
                startup::ensure_root(j.tmp, false)?;
                if env_value("CGROUP_FREEZER_CLEANUP_STALE_DONE") != "1" {
                    let ttl = env_value("SPEEDBACKUP_CGROUP_FREEZER_CLEANUP_TTL_MS")
                        .parse::<u64>()
                        .unwrap_or(0);
                    let status = root::hidden(
                        "cgroupFreezeCleanupStale",
                        &["startup-recover", &ttl.to_string()],
                        &job.root.join("cleanup"),
                    );
                    log(&format!(
                        "CGROUP_FREEZER_CLEANUP_STALE_ONCE rc={} ttlMs={ttl}",
                        status.unwrap_or(125)
                    ))?;
                }
                if env_value("_CGROUP_FREEZER_BATCH_SESSION_ACTIVE") != "1" {
                    daemon(
                        job,
                        "backup-batch",
                        socket,
                        &env_value("SPEEDBACKUP_CGROUP_FREEZER_CAP_RETRY_MAX"),
                        true,
                    )?;
                }
                Ok(())
            });
            let _ = log(&format!(
                "BACKUP_PHASE_TIMING phase=freezer-session rc={} elapsedMs={} clock=monotonic",
                u8::from(result.is_err()),
                started.elapsed().as_millis()
            ));
        }
        Self { j, owned }
    }
    pub(super) fn active(&self) -> bool {
        !self.owned || !matches!(optional(&self.j.tmp.join(BATCH)),Ok(body) if body.is_empty())
    }
    pub(super) fn stop(&self) -> Result {
        if self.owned && self.active() {
            self.j
                .isolated("batch-release", |j| stop_batch(j, "", false))?;
        }
        Ok(())
    }
}
impl Drop for BackupBatch<'_> {
    fn drop(&mut self) {
        if self.stop().is_err() {
            let _ = log("BACKUP_BATCH_RELEASE_FAILED action=recover-journal");
        }
    }
}

fn stop_batch(j: &Session, pkg: &str, _notify: bool) -> Result {
    let path = j.tmp.join(BATCH);
    let pkgs = j.tmp.join(PKGS);
    let raw = optional(&path)?;
    let full = pkg.is_empty();
    let selected: Vec<_> = raw
        .lines()
        .filter(|l| !l.is_empty() && (full || l.split('\t').nth(1) == Some(pkg)))
        .collect();
    let n = selected.len();
    if n > 0 {
        let subset = j.root.join("subset");
        let summary = debug(j).join("process_observer_batch_stop_summary.tsv");
        let (input, report) = if full {
            remove(&summary)?;
            progress(0, n, "正在解除批量喚醒守護", "process_observer_batch_stop")?;
            (text(&path)?, text(&summary)?)
        } else {
            fs::write(&subset, selected.join("\n") + "\n")?;
            (text(&subset)?, "")
        };
        let out = j.root.join("batch-stop");
        let user = root::current_user();
        let mut args = vec![input, &user];
        if !report.is_empty() {
            args.push(report)
        }
        check(root::hidden("processObserverBatchStop", &args, &out)? == 0)?;
        if !report.is_empty() {
            speedbackup_native_rs::wait_stable_quiet(Path::new(report), "80", 1200);
        }
        let fields = record(&out, "observer-batch-stop", "ok")?;
        check(batch_verified(&fields, n))?;
        let keys = selected
            .iter()
            .filter_map(|s| s.split('\t').next())
            .collect();
        prune(j, &j.tmp.join(OBS), &keys)?;
        if full {
            progress(n, n, "批量喚醒守護已解除", "process_observer_batch_stop")?
        }
    }
    let keys = BTreeSet::from([pkg]);
    let remaining = if full {
        String::new()
    } else {
        without(&raw, 1, &keys)
    };
    if remaining.is_empty() {
        remove(&pkgs)?;
        replace(j, &path, "")?;
    } else {
        replace(j, &pkgs, &without(&optional(&pkgs)?, 0, &keys))?;
        replace(j, &path, &remaining)?;
    }
    Ok(())
}

fn capabilities(j: &Session, direct: bool) -> Result<bool> {
    if !direct {
        if disabled(&setting("cap-gate")?) {
            return Ok(true);
        }
    }
    let mut path = j.debug.join("appstate_capabilities.json");
    if !present(&path) {
        let input = j.root.join("input");
        fs::write(&input, "{}\n")?;
        path = j.root.join("cap");
        if root::application("capabilities", text(&input)?, text(&path)?, "")?.0 != 0 {
            return Ok(false);
        }
    }
    let supported =
        present(&path) && super::super::super::profile::guard_capability(&read(&path)?, direct);
    Ok(supported)
}
fn batch_result(j: &Session, out: &Path, mode: &str, rc: u8) -> Result<bool> {
    let state = j.tmp.join(BATCH);
    let draft = j.root.join("tokens");
    let n = helpers::observer_parse_batch_start(out, &draft, mode)?;
    if n == 0 {
        return Ok(false);
    }
    let tokens = read(&draft)?;
    replace(j, &state, &tokens)?;
    append(j, &j.tmp.join(OBS), &tokens)?;
    let op = if mode == "restore_action" {
        "observer-restore-start"
    } else {
        "observer-batch-start"
    };
    let accepted = rc == 0 && record(out, op, "ok").is_ok_and(|v| v.get(2) == Some(&n.to_string()));
    if !accepted {
        // Do not retry a partially successful direct start until all acquired
        // tokens have been accounted for. Preserve journals on failed rollback.
        stop_batch(j, "", mode != "backup")?;
        return Ok(false);
    }

    log(&format!(
        "PROCESS_OBSERVER_BATCH_START scope={mode} started={n}"
    ))?;
    Ok(true)
}
fn work_name(line: &str) -> &str {
    let trimmed = line.trim();
    let Some(rest) = trimmed.strip_prefix(['!', '！']) else {
        return trimmed;
    };
    rest.strip_prefix("play")
        .filter(|s| s.starts_with(char::is_whitespace))
        .unwrap_or(rest)
        .trim()
}
fn staged_identity(path: &Path) -> Option<(String, String)> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let data = fs::read_to_string(path).ok()?;
    super::super::super::profile::regen_identity(&data).ok()
}
#[test]
fn roles_distinguish_wide_restore_from_scoped_freeze() {
    let mut roles = Roles {
        home: "test.home".into(),
        ime: "test.ime".into(),
        dangerous: false,
    };
    for p in [
        "test.home",
        "test.ime",
        "com.google.android.inputmethod.latin",
        "com.miui.home",
        "com.baidu.input.foo",
    ] {
        assert!(roles.guarded(p) && roles.skip(p));
    }
    assert!(roles.skip("com.sec.android.app.launcher"));
    assert!(!roles.skip("test.ordinary"));
    roles.dangerous = true;
    assert!(!roles.skip("test.ime"));
    assert!(roles.skip("com.android.providers.contacts"));
}
fn from_selection(
    j: &Session,
    input: &str,
    restore: bool,
    blacklist: &str,
) -> Result<Vec<(String, String)>> {
    let blocked: std::collections::HashSet<_> = blacklist.split('\n').collect();
    let mut out = Vec::new();
    for line in input
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with(['#', '＃']))
    {
        if !restore {
            if line.starts_with(['!', '！']) {
                continue;
            }
            let Some((name, rest)) = line.split_once(' ') else {
                continue;
            };
            let pkg = rest.split(' ').next().unwrap_or("");
            if valid(pkg) && valid(name) && !blocked.contains(pkg) {
                out.push((pkg.into(), name.into()))
            }
            continue;
        }
        let name = work_name(line);
        if !valid(name) || name.contains('/') || matches!(name, "." | "..") {
            continue;
        }
        let path = j
            .tmp
            .join(".restore_stage")
            .join(name)
            .join("app_details.json");
        if let Some((label, pkg)) = staged_identity(&path) {
            out.push((pkg, if label.is_empty() { name.into() } else { label }));
            continue;
        }
        if let Some(row) = super::super::super::restore_helpers::session_identity(name) {
            out.push(row)
        }
    }
    Ok(out)
}
fn direct_policy(policy: &str, home: bool, ime: bool, termux: bool, hard: &str) -> String {
    let mut out = format!(
        "{policy};home={};ime={};termux_nonhost={}",
        u8::from(home),
        u8::from(ime),
        u8::from(termux)
    );
    let csv = hard
        .split([' ', ',', ';'])
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    if !csv.is_empty() {
        out.push_str(";hard=");
        out.push_str(&csv)
    }
    out
}
pub(super) fn observe(j: &Session, restore: bool, input: &str, blacklist: &str) -> Result {
    let flag = if restore {
        "SPEEDBACKUP_RESTORE_GUARD_SESSION"
    } else {
        "SPEEDBACKUP_PROCESS_OBSERVER_BATCH_GUARD"
    };
    if disabled(&env_value(flag)) || env_value("PROCESS_OBSERVER_BATCH_ACTIVE") == "1" {
        return Ok(());
    }
    if !restore
        && (input.trim().is_empty()
            || !enabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_BATCH_FULL_LIST")))
    {
        return Ok(());
    }
    j.isolated("observer", |session| {
        batch(session, restore, input, blacklist)
    })
}
fn batch(j: &Session, restore: bool, input: &str, blacklist: &str) -> Result {
    if disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_GUARD")) || !capabilities(j, false)? {
        return Ok(());
    }
    let state = j.tmp.join(BATCH);
    let pkgs = j.tmp.join(PKGS);
    if present(&state) {
        return log("PROCESS_OBSERVER_BATCH_RETAIN previous tokens still pending");
    }
    let policy = Policy::load()?;
    let mut candidates = vec![];
    let mut selected = false;
    let roles = Roles::load(j, restore)?;
    let home = &roles.home;
    let ime = &roles.ime;
    let out = j.root.join("reply");
    if restore {
        let stream = setting("stream")? == "1";
        let mut cmp = j.tmp.join(".restore_package_compare_map.tsv");
        if !present(&cmp) {
            cmp = j.debug.join("restore_package_compare_map.tsv")
        }
        if stream {
            ui("3", "正在比對已選應用的守護清單")?;
            log(&format!(
                "PROGRESS_HINT tag=restore_guard_selection msg={}",
                tr("正在比對已選應用的守護清單")
            ))?;
            let subset = j.root.join("subset-map");
            if present(&cmp)
                && !input.trim().is_empty()
                && helpers::restore_select_compare(&cmp, &subset, &input).is_ok()
                && present(&subset)
            {
                cmp = subset;
                selected = true
            }
        }
        let use_map = present(&cmp)
            && if stream {
                selected
            } else {
                enabled(&setting("wide")?)
                    || helpers::restore_compare_scope_ok(&cmp, &input)?.0 == 0
            };
        let allow = roles.dangerous;
        let home_on = !disabled(&setting("home-on")?);
        let ime_on = !disabled(&setting("ime-on")?);
        if use_map {
            let filtered = j.root.join("filtered");
            let termux = env_value("SPEEDBACKUP_TERMUX_NONHOST") == "1"
                && crate::speedscan::terminal_host::runtime_paths_safe();
            let (kept, skipped, _, _) =
                helpers::restore_filter_compare_map(&cmp, &filtered, &home, &ime, termux)?;
            log(&format!(
                "RESTORE_GUARD_SESSION_FILTER kept={kept} skipped={skipped}"
            ))?;
            if kept == 0 {
                return Ok(());
            }
            if !policy.legacy
                && policy.action.is_empty()
                && !disabled(&setting("direct")?)
                && capabilities(j, true)?
            {
                let opts = direct_policy(
                    &policy.policy,
                    allow && home_on,
                    allow && ime_on,
                    termux,
                    &policy.hard,
                );
                let facts = debug(j).join("restore_session_facts.tsv");
                remove(&facts)?;
                remove(&pkgs)?;
                let rc = root::hidden(
                    "processObserverRestoreSessionStart",
                    &[
                        &root::current_user(),
                        text(&filtered)?,
                        text(&pkgs)?,
                        &opts,
                        text(&debug(j).join("process_observer_restore_app_scope.log"))?,
                        "-",
                        "-",
                        text(&facts)?,
                    ],
                    &out,
                )?;
                if rc == 0 {
                    speedbackup_native_rs::wait_stable_quiet(&facts, "80", 1200);
                }
                if batch_result(j, &out, "restore_action", rc)? {
                    return Ok(());
                }
            }
            let pairs = j.root.join("pairs");
            helpers::restore_compare_dedupe_pkgs(&filtered, &pairs)?;
            for row in read(&pairs)?.lines() {
                if let Some((pkg, label)) = row.split_once('\t') {
                    candidates.push((
                        pkg.to_owned(),
                        if label.is_empty() {
                            pkg.to_owned()
                        } else {
                            label.to_owned()
                        },
                    ))
                }
            }
        }
    }
    let fast = !candidates.is_empty();
    if !fast && !selected {
        candidates = from_selection(j, input, restore, blacklist)?
    }
    let mut spec = String::new();
    let mut names = String::new();
    let total = candidates.len();
    let stage = if restore {
        "restore_session"
    } else {
        "backup_batch_scope"
    };
    for (idx, (pkg, label)) in candidates.iter().enumerate() {
        if restore && idx % 10 == 0 {
            progress(idx, total, "正在準備批量恢復守護", "restore_guard_prepare")?
        }
        if !valid(pkg) || !valid(label) || self_package(pkg)? {
            continue;
        }
        if restore && roles.skip(pkg) {
            continue;
        }
        let mut action = policy.action(pkg, restore, true, fast, &roles)?;
        if fast && roles.target(pkg) && action != "cgroup-freeze" {
            action = "monitor".into()
        }
        if inactive(&action) {
            continue;
        }
        let path = log_path(debug(j), policy.legacy, pkg, label, stage);
        check(valid(text(&path)?) && valid(&action))?;
        spec.push_str(&format!("{pkg}\t{label}\t{action}\t{}\n", text(&path)?));
        names.push_str(&format!("{pkg}\t{label}\n"));
    }
    if restore && total > 0 {
        progress(
            total,
            total,
            "正在準備批量恢復守護",
            "restore_guard_prepare",
        )?
    }
    if names.is_empty() {
        return Ok(());
    }
    let path = j.root.join("spec");
    fs::write(&path, spec)?;
    replace(j, &pkgs, &names)?;
    if restore {
        ui("3", "正在啟用已準備的批量恢復守護")?;
        log(&format!(
            "PROGRESS_HINT tag=restore_guard_start msg={}",
            tr("正在啟用已準備的批量恢復守護")
        ))?;
    }
    let rc = root::hidden(
        "processObserverBatchStart",
        &[&root::current_user(), text(&path)?],
        &out,
    )?;
    if !batch_result(j, &out, if restore { "restore" } else { "backup" }, rc)? {
        remove(&pkgs)?;
        return log("PROCESS_OBSERVER_BATCH_GUARD_SKIP reason=unconfirmed-start");
    }
    Ok(())
}
const SECTIONS: [&str; 4] = ["STATUS", "STATS", "STATS_DETAIL", "LAST_ERROR"];
fn split_sections(raw: &str) -> Result<Vec<String>> {
    let mut lines = raw.lines();
    let mut parts = vec![];
    for section in SECTIONS {
        let prefix = format!("CGFREEZER_DAEMON_{section}");
        check(
            lines.next()
                == Some(format!("CGFREEZER_DAEMON_DIAGNOSTICS_BEGIN section={section}").as_str()),
        )?;
        let first = lines.next().ok_or_else(invalid)?;
        check(first.starts_with(&format!("{prefix} ")))?;
        let mut body = format!("{first}\n");
        let mut worker = false;
        loop {
            let line = lines.next().ok_or_else(invalid)?;
            body.push_str(line);
            body.push('\n');
            if line.starts_with(&format!("{prefix}_END ")) {
                break;
            }
            if line.starts_with("CGFREEZER_DAEMON_LAST_WORKER_ERROR ") {
                check(section == "LAST_ERROR" && !worker)?;
                worker = true
            } else {
                check(line.starts_with(&format!("{prefix}_ROW ")))?
            }
        }
        check(
            lines.next()
                == Some(format!("CGFREEZER_DAEMON_DIAGNOSTICS_END section={section}").as_str()),
        )?;
        parts.push(body);
    }
    check(lines.next().is_none())?;
    Ok(parts)
}
// Status and diagnostics are read-only snapshots. Keep STOP receipts on disk.
#[derive(Default)]
struct Snapshot(Vec<u8>);
impl std::io::Write for Snapshot {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > 8 * 1024 * 1024 - self.0.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn snapshot_accepts_chunked_utf8_and_bounds_growth() -> io::Result<()> {
    use std::io::Write;
    let mut buf = Snapshot::default();
    for part in "就緒".as_bytes().chunks(2) {
        buf.write_all(part)?;
    }
    assert_eq!(buf.0, "就緒".as_bytes());
    buf.0.resize(8 * 1024 * 1024, 0);
    assert_eq!(
        buf.write(b"x").err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidData)
    );
    Ok(())
}
fn query_snapshot(command: &str) -> Result<(u8, String)> {
    let mut reply = Snapshot::default();
    let code = root::control_into(startup::guard_socket()?, command, &mut reply);
    let body = String::from_utf8(reply.0)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
        .trace("guard.decode", "cgfreezer")?;
    Ok((code, body))
}
fn diagnostics(j: &Session, reason: &str) -> Result<String> {
    let mut snapshot = String::new();
    let start = std::time::Instant::now();
    let parts = if let (0, raw) = query_snapshot("DIAGNOSTICS")? {
        split_sections(&raw).ok()
    } else {
        None
    };
    let safe: String = reason
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c) || ('一'..='龥').contains(c))
        .take(80)
        .collect();
    for (i, cmd) in SECTIONS.iter().enumerate() {
        let (rc, raw) = if let Some(v) = &parts {
            (0, v[i].clone())
        } else {
            query_snapshot(cmd)?
        };
        let flat: String = raw
            .replace('\n', "|")
            .replace(['\r', '\x1c', '\0'], " ")
            .chars()
            .take(900)
            .collect();
        if i == 0 && parts.is_some() {
            snapshot = flat.clone();
        }
        log(&format!(
            "CGROUP_FREEZER_DAEMON_{cmd} reason={reason} rc={rc} out={flat}"
        ))?;
        if !raw.is_empty() && j.debug.is_dir() {
            let p = j
                .debug
                .join(format!("cgroup_freezer_daemon_{cmd}_{safe}.txt"));
            if let Ok(mut file) = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .custom_flags(
                    speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
                )
                .mode(0o600)
                .open(p)
            {
                let _ = file.write_all(raw.as_bytes());
            }
        }
    }
    log(&format!("CGROUP_FREEZER_DAEMON_DIAGNOSTICS_TIMING reason={reason} requests={} sections=4 totalMs={}",if parts.is_some(){1}else{5},start.elapsed().as_millis()))?;
    Ok(snapshot)
}
fn freezer_caps(out: &Path) -> Result<bool> {
    let caps = std::env::var("SPEEDBACKUP_CGROUP_FREEZER_REQUIRED_CAPS")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cgroup-v2-uid-root-fallback".to_owned());
    Ok(
        super::super::super::process_helpers::cmd_cgfreezer_caps_ok(&[text(out)?.into(), caps])
            == 0,
    )
}
fn socket_identity(socket: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(socket)
        .optional_at("guard.socket.stat", Path::new(socket))
        .ok()?;
    m.file_type().is_socket().then_some((m.dev(), m.ino()))
}
fn sweep_daemon(socket: &str) -> Result {
    crate::eventwait::stream_wait::sweep_freezer(
        socket,
        &std::env::var("SPEEDBACKUP_CGROUP_FREEZER_PROCESS_SWEEP_TIMEOUT_MS").unwrap_or_default(),
    )
}
fn preflight_freezer(j: &Session, socket: &str, force: bool) -> Result {
    let Some(id) = socket_identity(socket) else {
        return Ok(());
    };
    check(startup::guard_socket()? == socket)?;
    let out = j.root.join("preflight");
    if !force && control("CAPS", &out)? == 0 && freezer_caps(&out)? {
        return Ok(());
    }
    if socket_identity(socket) != Some(id) {
        return Ok(());
    }
    let rc = root::stop_freezer(socket, text(&out)?, None, || {
        socket_identity(socket) == Some(id)
    });
    check(rc != 74)?;
    let stopped = rc == 0
        && optional(&out)
            .ok()
            .and_then(|s| pid(&s))
            .is_some_and(|n| crate::eventwait::stream_wait::wait_service(n, socket));
    if !stopped {
        check(socket_identity(socket).is_none_or(|current| current == id))?;
        sweep_daemon(socket)?;
    }
    if socket_identity(socket) == Some(id) {
        remove(Path::new(socket))?
    }
    Ok(())
}
pub(super) fn restore_prewarm(job: &Session) -> Result {
    daemon(
        job,
        "restore-batch",
        startup::guard_socket()?,
        &env_value("SPEEDBACKUP_CGROUP_FREEZER_CAP_RETRY_MAX"),
        true,
    )
}
fn daemon(j: &Session, reason: &str, socket: &str, max: &str, _native: bool) -> Result {
    let mut existing = reason == "backup-batch"
        && fs::symlink_metadata(socket)
            .optional_at("guard.socket.stat", Path::new(socket))
            .is_ok_and(|m| m.file_type().is_socket());
    if !existing {
        preflight_freezer(j, socket, false)?;
    }
    let out = j.root.join("ensure");
    let mut attempt = 1;
    while attempt <= max.parse::<u32>().unwrap_or(1).clamp(1, 2) {
        let ensured = root::hidden("cgroupFreezeDaemonEnsure", &[reason], &out)? == 0
            && record(&out, "cgroup-daemon-ensure", "ok").is_ok();
        let caps = ensured && freezer_caps(&out)?;
        if existing {
            existing = false;
            let raw = optional(&out)?;
            if !caps
                || !raw.lines().any(|l| l.starts_with("CGFREEZER_DAEMON_CAPS "))
                || !raw.lines().any(|l| {
                    l.starts_with("CGROUP_FREEZE_DAEMON_ENSURE ok=true ")
                        && format!("{l} ").contains(&format!(
                            " socket={socket} helloBefore=true started=false viaDaemon=true "
                        ))
                })
            {
                preflight_freezer(j, socket, false)?;
                continue;
            }
        }
        check(ensured)?;
        if caps {
            check(
                crate::unixsock::guard_pin::run(&env_value("SB_ROOT_SOCKET"), text(j.tmp)?) == 0,
            )?;
            freezer_log(&optional(&out)?, "");
            if let Err(e) = diagnostics(j, &format!("batch_begin_{reason}")) {
                log(&format!("CGROUP_FREEZER_DIAGNOSTICS_ERROR {e}"))?
            }
            return Ok(());
        }
        preflight_freezer(j, socket, true)?;
        attempt += 1;
    }
    Err(invalid())
}

fn pid_list(s: &str) -> bool {
    s.split(',')
        .all(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}
fn wchan_pass(raw: &str, expected: &str, rc: u8) -> bool {
    if expected == "any" {
        return true;
    }
    let Some(summary) = raw
        .lines()
        .rev()
        .find(|s| s.contains("CGFREEZER_WCHAN_DONE ") || s.contains("CGFREEZER_WCHAN_UID_DONE "))
    else {
        return false;
    };
    let get = |k: &str| {
        summary
            .split_whitespace()
            .rev()
            .filter_map(|v| v.split_once('='))
            .find(|(key, _)| *key == k)
            .map(|(_, v)| v)
    };
    rc == 0
        && (get("ok") == Some("true")
            || (get("outcome") == Some("skipped")
                && get("checked") == Some("0")
                && get("mismatch") == Some("0")))
}
fn evidence(j: &Session, tag: &str, phase: &str, pkg: &str, raw: &str) {
    if !j.debug.is_dir() || raw.is_empty() {
        return;
    }
    let path = j.debug.join(format!(
        "cgroup_{tag}_{}_{}.txt",
        safe_name(phase),
        safe_name(pkg)
    ));
    if let Ok(mut f) = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .mode(0o600)
        .open(path)
    {
        let _ = f.write_all(raw.as_bytes());
    }
}
fn wchan(j: &Session, pkg: &str, phase: &str, expect: &str) -> Result<bool> {
    if disabled(&std::env::var("SPEEDBACKUP_CGROUP_FREEZER_WCHAN_CONFIRM").unwrap_or_default()) {
        return Ok(true);
    }
    let out = j.root.join("wchan");
    let user = setting("user")?;
    let combined = matches!(
        phase,
        "before_freeze_stop_backup_local_read_complete"
            | "after_freeze_stop_backup_local_read_complete"
    ) && setting("combined")? == "1";
    let mut response = None;
    if combined && root::hidden("processObserverWchan", &[&user, pkg, expect], &out)? == 0 {
        let raw = read(&out)?;
        let prefix =
            format!("PROCESS_OBSERVER_WCHAN_READY user={user} package={pkg} expect={expect} pids=");
        if let Some(pids) = raw.lines().rev().find_map(|s| s.strip_prefix(&prefix)) {
            if pids == "none" {
                return Ok(true);
            }
            if pid_list(pids) && raw.lines().any(|s| s.starts_with("CGFREEZER_WCHAN_DONE ")) {
                response = Some((0, raw))
            }
        }
    }
    let (rc, raw) = if let Some(reply) = response {
        reply
    } else {
        let pids = observe_guard(j, pkg, "wchan_confirm", false)?;
        if pids.is_empty() {
            return Ok(true);
        }
        check(pid_list(&pids))?;
        query_snapshot(&format!("WCHAN_PID_LIST {user} {pids} {expect}"))?
    };
    evidence(j, "wchan", phase, pkg, &raw);
    let pass = wchan_pass(&raw, expect, rc);
    log(&format!(
        "CGROUP_WCHAN_CONFIRM phase={phase} pkg={pkg} expected={expect} rc={rc} ok={pass}"
    ))?;
    Ok(pass)
}
fn corrective(j: &Session, pkg: &str, phase: &str, expect: &str, max: &str) -> Result {
    let freeze = expect == "frozen";
    if phase.starts_with("before_freeze_stop_")
        || !matches!(expect, "frozen" | "thawed" | "not-frozen")
    {
        return Ok(());
    }
    let max = max.parse::<usize>().unwrap_or(1).min(2);
    if max == 0 {
        return Ok(());
    }
    let ms = setting(if freeze { "refreeze-ms" } else { "thaw-ms" })?
        .parse::<u32>()
        .unwrap_or(700)
        .min(60_000);
    check(
        pkg.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
    )?;
    let out = j.root.join("corrective");
    for i in 1..=max {
        let name = format!("{phase}_attempt{i}");
        log(&format!(
            "CGROUP_WCHAN_CORRECTIVE_BEGIN phase={phase} pkg={pkg} expected={expect} attempt={i}"
        ))?;
        remove(&out)?;
        if freeze {
            if !env_value("CGROUP_FREEZER_APP_TOKEN").is_empty()
                && env_value("CGROUP_FREEZER_APP_PKG") == pkg
            {
                let _ = refresh_freezer(pkg, "wchan_corrective", &name);
            } else {
                let user = setting("user")?;
                control(&format!("FREEZE_PKG {pkg} {user} {ms}"), &out)?;
                evidence(j, "wchan_corrective_freeze", &name, pkg, &optional(&out)?);
            }
        } else {
            let uid =
                crate::speedscan::restore_package_maps::inventory::lookup_value(j.tmp, "uid", pkg);
            if let Some(uid) = uid.ok().and_then(|s| s.parse::<u32>().ok()) {
                control(&format!("THAW_UID {uid} {ms}"), &out)?;
                evidence(j, "wchan_corrective_thaw", &name, pkg, &optional(&out)?);
            }
            root::hidden(
                "cgroupFreezeRestorePackage",
                &[&root::current_user(), pkg],
                &out,
            )?;
            evidence(j, "wchan_corrective_restore", &name, pkg, &optional(&out)?);
        }
        if wchan(j, pkg, &format!("after_corrective_{name}"), expect)? {
            return Ok(());
        }
    }
    Err(invalid())
}
fn pid(raw: &str) -> Option<u32> {
    raw.split_whitespace().find_map(|field| {
        field
            .strip_prefix("pid=")?
            .parse::<u32>()
            .ok()
            .filter(|n| *n > 1 && *n <= i32::MAX as u32)
    })
}
fn exit_verified(raw: &str) -> bool {
    raw.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("CGFREEZER_DAEMON_EXIT")
            && words.next() == Some("ok=true")
            && line.split_whitespace().any(|s| s == "activeChildren=0")
            && line.split_whitespace().any(|s| s == "cleanupVerified=true")
    })
}
#[test]
#[ignore = "requires an isolated root-owned Android TMPDIR and deployed cgfreezer"]
fn freezer_exit_churn() -> std::io::Result<()> {
    use std::process::{Command, Stdio};
    let dir = std::env::temp_dir().join(format!("probe-{}", std::process::id()));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let sock = dir.join("cg.sock");
    let path = sock.to_str().ok_or(std::io::ErrorKind::InvalidInput)?;
    let out = dir.join("receipt");
    let mut misses = 0;
    for i in 0..500 {
        let mut child = Command::new(speedbackup_native_rs::host_path!(
            "/.speedbackup/tools/speednative"
        ))
        .args(["cgfreezer", "daemon", path])
        .env(
            "SPEEDBACKUP_FREEZER_OWNER_PID",
            std::process::id().to_string(),
        )
        .stdout(Stdio::null())
        .spawn()?;
        let id = child.id();
        for _ in 0..1000 {
            if socket_identity(path).is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let inode = socket_identity(path);
        let mut info = Vec::new();
        let s = root::control_into(path, "DIAGNOSTICS", &mut info);
        let status = pid(&String::from_utf8_lossy(&info));
        let rc = root::stop_freezer(
            path,
            out.to_str().ok_or(std::io::ErrorKind::InvalidInput)?,
            Some(id),
            || socket_identity(path) == inode,
        );
        if rc != 0 {
            let _ = child.kill();
            let _ = child.wait();
        }
        assert_eq!(rc, 0);
        let reaper = std::thread::spawn(move || child.wait());
        let raw = std::fs::read_to_string(&out)?;
        let gone = crate::eventwait::stream_wait::wait_service(id, path);
        let live = socket_identity(path).is_some();
        let ok = reaper
            .join()
            .map_err(|_| std::io::ErrorKind::Other)??
            .success();
        if !(ok
            && s == 0
            && status == Some(id)
            && gone
            && !live
            && pid(&raw) == status
            && exit_verified(&raw))
        {
            misses += 1;
            if misses < 6 {
                eprintln!("miss i={i} id={id} ok={ok} status={status:?} s={s} gone={gone} live={live} raw={raw}");
            }
        }
    }
    std::fs::remove_dir_all(dir)?;
    assert_eq!(misses, 0);
    Ok(())
}
fn shutdown(j: &Session, reason: &str, socket: &str) -> Result {
    let path = Path::new(socket);
    let Some(original) = socket_identity(socket) else {
        let flag = |s| std::env::var(s).as_deref() == Ok("1");
        return if flag("_CGROUP_FREEZER_BATCH_SESSION_ACTIVE")
            || flag("SPEEDBACKUP_CGROUP_FREEZER_SWEEP_ON_NO_SOCKET")
            || std::env::var("_CGROUP_FREEZER_BATCH_SESSION_REASON").is_ok_and(|s| !s.is_empty())
            || j.tmp.join(".cgroup_integrity_pin").is_file()
            || j.tmp.join(".cgfreezer_stop_pending").is_file()
        {
            sweep_daemon(socket)
        } else {
            Ok(())
        };
    };
    check(startup::guard_socket()? == socket)?;
    let snapshot = diagnostics(j, &format!("before_final_stop_{reason}")).unwrap_or_default();
    let used = reason == "normal_finish"
        && snapshot.starts_with("CGFREEZER_DAEMON_STATUS ok=true pid=")
        && pid(&snapshot).is_some();
    let status = if used {
        pid(&snapshot)
    } else {
        if let Ok((0, raw)) = query_snapshot("STATUS") {
            pid(&raw)
        } else {
            None
        }
    };
    let out = j.root.join("exit");
    check(socket_identity(socket).is_none_or(|id| id == original))?;
    check(startup::guard_socket()? == socket)?;
    let rc = root::stop_freezer(socket, text(&out)?, status, || {
        socket_identity(socket) == Some(original)
    });
    if rc == 74 {
        return Err(error("freezer identity changed before stop"));
    }
    let raw = optional(&out).unwrap_or_default();
    let stopped = pid(&raw);
    let wait = stopped
        .or(status)
        .map(|n| n.to_string())
        .unwrap_or_default();
    let gone = stopped
        .or(status)
        .is_some_and(|n| crate::eventwait::stream_wait::wait_service(n, socket));
    let current = socket_identity(socket);
    check(current.is_none() || current == Some(original))?;
    let live = current.is_some();
    let receipt = exit_verified(&raw);
    let confirmed = rc == 0 && gone && !live && stopped.is_some() && stopped == status && receipt;
    let _=log(&format!("CGROUP_FREEZER_DAEMON_FINAL_STOP reason={reason} rc={rc} pid={wait} confirmed={confirmed} snapshot={used} gone={gone} live={live} receipt={receipt} stopped={stopped:?} status={status:?}"));
    if !confirmed || setting("after-sweep")? == "1" {
        sweep_daemon(socket)?;
        if socket_identity(socket) == Some(original) {
            remove(path)?
        }
    }
    Ok(())
}

// Decisions here are consumed by both the launcher and task controllers.
// A failed live-state query must never count as evidence that a package is gone.
fn member<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let mut fields = line
        .split_ascii_whitespace()
        .filter_map(|v| v.split_once('='))
        .filter(|v| v.0 == name);
    let value = fields.next()?.1;
    if fields.next().is_some() {
        None
    } else {
        Some(value)
    }
}
fn matching<'a>(body: &'a str, kind: &str, user: &str, package: &str) -> Option<&'a str> {
    body.lines().rev().find(|s| {
        s.split_ascii_whitespace().next() == Some(kind)
            && member(s, "package") == Some(package)
            && member(s, "user") == Some(user)
    })
}

#[derive(Debug, PartialEq)]
struct Foreground<'a> {
    active: bool,
    top: bool,
    alive: bool,
    pids: &'a str,
}
fn foreground<'a>(body: &'a str, user: &str, pkg: &str) -> Option<Foreground<'a>> {
    let row = matching(body, "PROCESS_OBSERVER_FOREGROUND", user, pkg)?;
    let pids = member(row, "alivePids")?;
    let count = member(row, "aliveCount")?.parse::<usize>().ok()?;
    let alive = member(row, "alive")?.parse::<bool>().ok()?;
    if alive != (count != 0)
        || (count == 0 && !pids.is_empty())
        || (count > 0
            && (pids.split(',').count() != count
                || !pid_list(pids)
                || pids
                    .split(',')
                    .any(|p| !p.parse::<i32>().is_ok_and(|v| v > 1))))
    {
        return None;
    }
    Some(Foreground {
        active: member(row, "active")?.parse().ok()?,
        top: member(row, "topTarget")?.parse().ok()?,
        alive,
        pids,
    })
}
#[test]
fn observer_requires_complete_identity_and_pid_count() {
    let s="PROCESS_OBSERVER_FOREGROUND user=10 package=test.pkg active=false topTarget=false alive=true aliveCount=2 alivePids=31,42";
    assert_eq!(
        foreground(s, "10", "test.pkg").map(|v| v.pids),
        Some("31,42")
    );
    for bad in [
        s.replace("Count=2", "Count=1"),
        s.replace("31", "1"),
        s.replace("true", "false"),
        s.replace("user=10", "user=0"),
        format!("{s} alive=true"),
    ] {
        assert!(foreground(&bad, "10", "test.pkg").is_none())
    }
}
fn save_diagnostic(debug: &Path, name: String, body: &[u8]) {
    if debug.is_dir() && !body.is_empty() {
        if let Ok(mut file) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(debug.join(name))
        {
            let _ = file.write_all(body);
        }
    }
}

fn barrier_delay(fast: bool, input: &str) -> u64 {
    let ms = input
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| input.parse::<u64>().ok())
        .flatten();
    if fast {
        ms.unwrap_or(80).min(300)
    } else {
        ms.unwrap_or(300)
    }
}

#[test]
fn barrier_defaults_and_fast_limit() {
    assert_eq!(barrier_delay(true, ""), 80);
    assert_eq!(barrier_delay(true, "400"), 300);
    assert_eq!(barrier_delay(false, "400"), 400);
    assert_eq!(barrier_delay(false, "-1"), 300);
    assert_eq!(barrier_delay(true, "0"), 0);
}

pub(super) fn observer_record(
    client: &root::Client<'_>,
    user: &str,
    pkg: &str,
    debug: &Path,
    stage: &str,
) -> Option<String> {
    let mut args = vec![user.to_owned()];
    let (cmd, name) = if pkg.is_empty() {
        (
            "processObserverTop",
            format!("process_observer_top_{}.txt", safe_name(stage)),
        )
    } else {
        args.push(pkg.to_owned());
        (
            "processObserverForeground",
            format!(
                "process_observer_foreground_{}_{}.txt",
                safe_name(stage),
                safe_name(pkg)
            ),
        )
    };
    let reply = client.args("hiddenapi", cmd, &args).ok()?;
    save_diagnostic(debug, name, &reply.body);
    if reply.code != 0 {
        return None;
    }
    String::from_utf8(reply.body).ok()
}
pub(super) fn archive_processes(j: &Session, pkg: &str) -> Result<(String, u8)> {
    let user = root::current_user();
    let socket = crate::native_ui::env("SB_ROOT_SOCKET");
    if !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_DIRECT_STATUS")) {
        if let Some(raw) = observer_record(
            &root::Client { socket: &socket },
            &user,
            pkg,
            j.debug,
            "tar_error",
        ) {
            if let Some(record) = foreground(&raw, &user, pkg) {
                return Ok((record.pids.replace(',', "\n"), u8::from(!record.active)));
            }
        }
    }
    let fg = match crate::unixsock::foreground_state(&socket, &user, pkg, "") {
        Ok(active) => u8::from(!active),
        Err(_) => 2,
    };
    let mut cmd = std::process::Command::new("/system/bin/dumpsys");
    cmd.args(["activity", "processes"]);
    let mut bytes = Vec::new();
    let mut pids = Vec::new();
    if read_tool(cmd, |chunk| {
        if bytes.len() + chunk.len() > 16 * 1024 * 1024 {
            return Err(invalid());
        }
        bytes.extend_from_slice(chunk);
        Ok(())
    })
    .is_ok()
    {
        let lines = String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        crate::speedscan::process_helpers::write_proc_pids(pkg, &user, &lines, &mut pids)?;
    }
    Ok((String::from_utf8(pids).map_err(io::Error::other)?, fg))
}
fn observe_guard(j: &Session, pkg: &str, stage: &str, top: bool) -> Result<String> {
    check(!disabled(
        &std::env::var("SPEEDBACKUP_PROCESS_OBSERVER_DIRECT_STATUS").unwrap_or_default(),
    ))?;
    let socket = std::env::var("SB_ROOT_SOCKET").map_err(|_| invalid())?;
    let client = root::Client { socket: &socket };
    let user = root::current_user();
    if top {
        let _ = observer_record(&client, &user, "", j.debug, stage);
    }
    let body = observer_record(&client, &user, pkg, j.debug, stage).ok_or_else(invalid)?;
    Ok(foreground(&body, &user, pkg)
        .ok_or_else(invalid)?
        .pids
        .to_owned())
}

enum StopReceipt {
    Gone,
    Accepted,
}
struct Package<'a> {
    client: root::Client<'a>,
    user: &'a str,
    name: &'a str,
    verify: &'a str,
}
impl Package<'_> {
    fn request(&self, command: &str, extra: &[&str]) -> Option<String> {
        let mut args = vec![self.user.to_owned(), self.name.to_owned()];
        args.extend(extra.iter().map(|s| s.to_string()));
        let reply = self.client.args("hiddenapi", command, &args).ok()?;
        if reply.code != 0 {
            return None;
        }
        String::from_utf8(reply.body).ok()
    }
    fn live(&self) -> Option<(bool, bool)> {
        let data = self.request("processObserverForeground", &[])?;
        let status = foreground(&data, self.user, self.name)?;
        Some((status.active, status.alive))
    }
    fn barrier(&self, stage: &str, debug: &Path, deep: bool, delay: u64) -> Option<String> {
        let probe = |suffix: &str| {
            observer_record(
                &self.client,
                self.user,
                self.name,
                debug,
                &format!("{stage}_{suffix}"),
            )
        };
        let before = probe("before")?;
        let status = foreground(&before, self.user, self.name)?;
        if status.active {
            for (key, cmd, prefix) in [
                ("uid", "uidLiveState", "uid_live_state"),
                (
                    "install",
                    "packageInstallSnapshot",
                    "package_install_snapshot",
                ),
                (
                    "restriction",
                    "packageRestrictionSnapshot",
                    "package_restriction_snapshot",
                ),
            ] {
                if key != "uid" && !deep {
                    continue;
                }
                if let Ok(reply) = self.client.args(
                    "hiddenapi",
                    cmd,
                    &[self.user.to_owned(), self.name.to_owned()],
                ) {
                    let name = format!(
                        "{prefix}_{}_{}.txt",
                        safe_name(&format!("{stage}_{key}_before")),
                        safe_name(self.name)
                    );
                    save_diagnostic(debug, name, &reply.body);
                }
            }
            if status.top {
                std::thread::sleep(std::time::Duration::from_millis(delay));
                return probe("after_wait");
            }
        }
        Some(before)
    }
    fn verified_stop(&self, data: &str) -> bool {
        matching(data, "FORCE_STOP_VERIFY", self.user, self.name).is_some_and(|s| {
            member(s, "ok") == Some("true") && member(s, "aliveAfter") == Some("false")
        })
    }
    fn stop_receipt(&self, verify: bool) -> Option<StopReceipt> {
        if verify
            && self
                .request("forceStopPackageVerify", &[self.verify])
                .is_some_and(|data| self.verified_stop(&data))
        {
            return Some(StopReceipt::Gone);
        }
        let result = operation_result(
            &self.request("forceStopPackageBatch", &[])?,
            "force-stop",
            "ok",
        )
        .ok()?;
        (result[8] == self.user && result[9] == self.name).then_some(StopReceipt::Accepted)
    }
    fn force_stop(&self) -> bool {
        self.stop_receipt(true).is_some()
    }
    fn gone(&self, user: u32, ms: i64, slack: i64) -> bool {
        crate::procwait::wait_scan_gone("pkg", self.name, ms.saturating_add(slack), ms, user) == 0
            && self.live() == Some((false, false))
    }
    fn stable(&self, user: u32, ms: i64, recent: bool) -> i32 {
        if ms == 0 {
            return 0;
        }
        if recent && self.gone(user, 0, 0) {
            return 10;
        }
        for slack in [1200, 800] {
            self.force_stop();
            if self.gone(user, ms, slack) {
                return 0;
            }
            if !self.live().is_some_and(|(_, alive)| alive) {
                break;
            }
        }
        1
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Quiesce {
    Inspect,
    Stop,
    Escalate,
    Block,
}
fn settle(mut step: impl FnMut(Quiesce) -> Result<(bool, bool)>) -> Result<bool> {
    use Quiesce::*;
    if step(Inspect)?.0 {
        return Ok(false);
    }
    let (gone, verified) = step(Stop)?;
    if gone {
        return Ok(false);
    }
    let (gone, second) = step(Escalate)?;
    if gone {
        return Ok(false);
    }
    check(verified && second && step(Block)?.0)?;
    Ok(true)
}
#[test]
fn only_verified_respawn_can_hold_an_enablement_lease() {
    for (gone, verified) in [(true, true), (true, false), (false, false), (false, true)] {
        let mut calls = Vec::new();
        let result = settle(|step| {
            calls.push(step);
            Ok(match step {
                Quiesce::Inspect => (false, false),
                Quiesce::Stop => (gone, verified),
                Quiesce::Escalate => (false, true),
                Quiesce::Block => (true, true),
            })
        });
        assert_eq!(result.is_ok(), gone || verified);
        assert_eq!(calls.contains(&Quiesce::Block), !gone && verified);
    }
}
fn restore_token(rows: &str, pkg: &str) -> Result<Option<String>> {
    let mut token = None;
    for row in rows.lines() {
        let mut cols = row.split('\t');
        let id = cols.next().ok_or_else(invalid)?;
        if cols.next() != Some(pkg) {
            continue;
        }
        check(
            token.is_none()
                && id.parse::<u32>().is_ok_and(|v| v > 0)
                && cols.nth(1) == Some("restore_app_scope"),
        )?;
        token = Some(id.to_owned());
    }
    Ok(token)
}
#[test]
fn freezer_adoption_is_exclusive_and_package_bound() -> Result {
    let row = "17\torg.one\tOne\trestore_app_scope\n";
    assert_eq!(restore_token(row, "org.one")?.as_deref(), Some("17"));
    assert_eq!(restore_token(row, "org.other")?, None);
    assert!(restore_token(&row.repeat(2), "org.one").is_err());
    assert!(restore_token(&row.replace("restore", "backup"), "org.one").is_err());
    Ok(())
}

pub(super) fn restore_pool_allowed(j: &Session, pkg: &str) -> Result<bool> {
    if self_package(pkg)? {
        return Ok(false);
    }
    let roles = Roles::load(j, true)?;
    if roles.target(pkg) || guard_policy::home_or_ime(pkg) {
        return Ok(false);
    }
    let flags = guard_policy::classify(&[
        pkg.into(),
        "1".into(),
        roles.home,
        roles.ime,
        env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_HOME"),
        env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_IME"),
        env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_PACKAGES"),
        env_value("SPEEDBACKUP_PROCESS_OBSERVER_HIGH_RISK_PACKAGES"),
        env_value("SPEEDBACKUP_CGROUP_FREEZER"),
        env_value("SPEEDBACKUP_UID_NETBLOCK"),
        env_value("SPEEDBACKUP_UID_NETBLOCK_POLICY"),
    ])
    .ok_or_else(invalid)?;
    Ok(!flags
        .split_ascii_whitespace()
        .any(|v| matches!(v, "protected" | "net" | "global")))
}
// Never cache across an install or across users. A legacy daemon's ordinary
// package snapshot cannot authorize the trim or disable paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProviderProfile {
    Ordinary,
    Guard,
    Protected,
    Unknown,
}

impl ProviderProfile {
    fn needs_quiet_exit(self, previous: bool) -> bool {
        self == Self::Unknown || (!previous && self == Self::Guard)
    }
}

fn provider_profile(data: &str, user: &str, pkg: &str) -> ProviderProfile {
    use ProviderProfile::*;
    let mut fields = data.trim_end_matches(['\r', '\n']).split('\t');
    if fields.next() != Some("PROVIDER_GUARD_V1")
        || fields.next() != Some(user)
        || fields.next() != Some(pkg)
    {
        return Unknown;
    }
    match (fields.next(), fields.next()) {
        (Some("ordinary"), None) => Ordinary,
        (Some("guard"), None) => Guard,
        (Some("protected"), None) => Protected,
        _ => Unknown,
    }
}

impl Package<'_> {
    fn provider_profile(&self) -> ProviderProfile {
        self.request("packageInstallSnapshot", &["--provider-guard"])
            .map(|s| provider_profile(&s, self.user, self.name))
            .unwrap_or(ProviderProfile::Unknown)
    }
}

fn provider_ready_uid(reply: &str, user: &str, pkg: &str, token: &str) -> Option<u32> {
    let value = reply
        .strip_suffix('\n')?
        .strip_prefix(&format!("PROVIDER_READY_V1\t{user}\t{pkg}\t{token}\t"))?;
    let uid = value.parse::<u32>().ok()?;
    (uid.to_string() == value
        && uid / 100000 == user.parse::<u32>().ok()?
        && (10000..=19999).contains(&(uid % 100000)))
    .then_some(uid)
}

#[test]
fn provider_ready_requires_matching_scope() {
    let read = |r| provider_ready_uid(r, "10", "org.app", "71");
    assert_eq!(
        read("PROVIDER_READY_V1\t10\torg.app\t71\t1010001\n"),
        Some(1010001)
    );
    for bad in [
        "NOT_READY\n",
        "PROVIDER_READY_V1\t10\torg.app\t7\t1010001\n",
        "PROVIDER_READY_V1\t10\torg.app\t71\t10001\n",
        "PROVIDER_READY_V1\t10\torg.app\t71\t1001000\n",
        "PROVIDER_READY_V1\t10\torg.app\t71\t1010001\nX\n",
        "PROVIDER_READY_V1\t10\torg.other\t71\t1010001\n",
    ] {
        assert_eq!(read(bad), None);
    }
}

impl Package<'_> {
    fn provider_quiet(&self, token: &str, id: u32, settle: bool) -> bool {
        if !token.parse::<i32>().is_ok_and(|t| t > 0) {
            return false;
        }
        let ready = || {
            let flag = if settle {
                "--provider-settle"
            } else {
                "--provider-ready"
            };
            self.request("packageInstallSnapshot", &[flag, token])
                .and_then(|reply| provider_ready_uid(&reply, self.user, self.name, token))
        };
        if settle
            && crate::procwait::wait_scan_into("pkg", self.name, 0, 0, id, false, &mut io::sink())
                != 0
        {
            return false;
        }
        let Some(uid) = ready() else { return false };
        let Ok(socket) = startup::guard_socket() else {
            return false;
        };
        let command = format!(
            "ATTEMPT_STATUS {} {} {uid} quiet-probe {token}",
            self.user, self.name
        );
        let mut reply = Vec::new();
        // Check both the full exclusive UID and named processes with other
        // UIDs. Bracket the fast scan with readiness receipts. In recovery
        // mode the observer already waited for a full quiet interval.
        root::control_into(socket, &command, &mut reply) == 0
            && reply == b"CGFREEZER_ATTEMPT result=QUIET\n"
            && crate::procwait::wait_scan_into("pkg", self.name, 0, 0, id, false, &mut io::sink())
                == 0
            && (settle || ready() == Some(uid))
    }
}

#[test]
fn provider_facts_are_user_and_package_bound() {
    use ProviderProfile::*;
    for previous in [false, true] {
        assert!(Unknown.needs_quiet_exit(previous));
        assert_eq!(Guard.needs_quiet_exit(previous), !previous);
        assert!(!Ordinary.needs_quiet_exit(previous));
        assert!(!Protected.needs_quiet_exit(previous));
    }
    let read = |s| provider_profile(s, "10", "example.any");
    assert_eq!(read("PROVIDER_GUARD_V1\t10\texample.any\tguard\n"), Guard);
    assert_eq!(
        read("PROVIDER_GUARD_V1\t10\texample.any\tordinary"),
        Ordinary
    );
    assert_eq!(
        read("PROVIDER_GUARD_V1\t10\texample.any\tprotected"),
        Protected
    );
    for bad in [
        "PROVIDER_GUARD_V1\t0\texample.any\tordinary",
        "PROVIDER_GUARD_V1\t10\texample.any.beta\tordinary",
        "PROVIDER_GUARD_V1\t10\texample.any\tordinary\tguard",
        "PROVIDER_GUARD_V1\t10\texample.any\tordinary\nother",
        "PROVIDER_GUARD_V1\t10\texample.any\tunknown",
        "PACKAGE_INSTALL_SNAPSHOT_DONE ok=true",
        "",
    ] {
        assert_eq!(read(bad), Unknown);
    }
}
pub(super) struct RestoreGuard<'a> {
    owner: BackupGuard<'a>,
    pub(super) trimmed: bool,
    defer: bool,
    protected: bool,
}
impl<'a> RestoreGuard<'a> {
    pub(super) fn start(
        j: &'a Session<'a>,
        pkg: &'a str,
        label: &'a str,
        previous: bool,
        confirmed: &str,
        visible: &str,
    ) -> Result<Self> {
        let mut owner = BackupGuard::open(j, pkg, label)?;
        owner.restore = true;
        check(restore_token(&optional(&j.tmp.join(CG))?, pkg)?.is_none())?;
        let roles = Roles::load(j, true)?;
        let flags = owner.policy(
            &env_value("SPEEDBACKUP_CGROUP_FREEZER"),
            &env_value("SPEEDBACKUP_UID_NETBLOCK_POLICY"),
        )?;
        let has = |flag| flags.split_ascii_whitespace().any(|v| v == flag);
        let protected = guard_policy::frozen_writer(pkg, &roles.home, &roles.ime);
        let post = env_value("SPEEDBACKUP_RESTORE_POST_STATE_GUARD");
        let defer = !protected
            && !roles.guarded(pkg)
            && !disabled(&post)
            && post != "none"
            && (has("risk") || has("fast"));
        let user = startup::user()?;
        check(user == root::current_user())?;
        let direct = !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_DIRECT_STATUS"));
        // A newly registered sync provider can start after the first empty
        // process snapshot. Stop it before the destructive clear, never retry
        // a clear whose post-mutation receipt is uncertain.
        let probe_provider = (!previous || has("global") || has("scope"))
            && !protected
            && !roles.target(pkg)
            && !guard_policy::home_or_ime(pkg)
            && !guard_policy::never(pkg)
            && !self_package(pkg)?
            && !disabled(&env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD"));
        let mut profile = ProviderProfile::Ordinary;
        if probe_provider {
            startup::ensure_root(j.tmp, false)?;
            let socket = env_value("SB_ROOT_SOCKET");
            profile = owner.app(&socket, &user, "").provider_profile();
            // An older daemon cannot attest provider metadata. Require a
            // stable exit without granting new freezer or disable privileges.
            if profile == ProviderProfile::Unknown {
                let _ = log(&format!(
                    "RESTORE_PROVIDER_UNKNOWN pkg={pkg} user={user} action=verify_exit"
                ));
            }
            owner.provider_respawn = profile == ProviderProfile::Guard;
        }
        let provider_race = profile.needs_quiet_exit(previous);
        let trimmed = direct
            && !provider_race
            && !self_package(pkg)?
            && !has("protected")
            && owner.batch()?.is_some()
            && startup::ensure_root(j.tmp, false).is_ok()
            && quiesce(&[
                env_value("SB_ROOT_SOCKET"),
                user.clone(),
                pkg.into(),
                "0".into(),
                "trim".into(),
                text(j.debug)?.into(),
                env_value("SPEEDBACKUP_RESTORE_LOW_RISK_GUARD_TRIM"),
                "restore_app_scope".into(),
                "1".into(),
                u8::from(previous).to_string(),
                confirmed.into(),
                visible.into(),
            ]) == 0;
        if trimmed {
            log(&format!("RESTORE_LOW_RISK_GUARD_TRIM_APPLY pkg={pkg}"))?;
        } else {
            let quiet_ime = protected && legacy_ime(pkg, &roles.home, &roles.ime);
            if quiet_ime {
                check(
                    (has("global") || has("scope"))
                        && !disabled(&env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD"))
                        && !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_GUARD")),
                )?;
                let socket = env_value("SB_ROOT_SOCKET");
                let app = owner.app(&socket, &user, "1200");
                // ENOSYS kernels may only admit an idle scope. Stop first,
                // then arm it immediately, before waiting for stable absence.
                check(app.force_stop())?;
            }
            if profile != ProviderProfile::Unknown
                && (has("global") || has("scope") || (provider_race && has("escalate")))
            {
                if let Err(e) = owner.freeze(false, has("fast")) {
                    log(&format!(
                        "RESTORE_FREEZE_UNAVAILABLE pkg={pkg} kind={:?}",
                        e.kind()
                    ))?;
                    check(restore_token(&optional(&j.tmp.join(CG))?, pkg)?.is_none())?;
                }
            }
            let watch = || -> Result<bool> {
                if let Err(e) = owner.watch(has("net")) {
                    log(&format!(
                        "RESTORE_OBSERVER_UNAVAILABLE pkg={pkg} kind={:?}",
                        e.kind()
                    ))?;
                    return Ok(false);
                }
                Ok(true)
            };
            if quiet_ime {
                check(owner.frozen())?;
                let socket = env_value("SB_ROOT_SOCKET");
                let app = owner.app(&socket, &user, "1200");
                let id = user.parse().map_err(io::Error::other)?;
                let rebound = app.live() != Some((false, false));
                let gone = (!rebound || app.force_stop()) && app.gone(id, 100, 1100);
                log(&format!("RESTORE_LEGACY_IME pkg={pkg} pidfd=ENOSYS forceStop=true gone={gone} guarded=true rebound={rebound} packageDisabled=false"))?;
                check(gone)?;
            } else if provider_race {
                // A respawn guard is not a frozen-write lease. Require actual
                // process exit and still perform the normal clear admission.
                let socket = env_value("SB_ROOT_SOCKET");
                let timeout = env_value("SPEEDBACKUP_FORCE_STOP_VERIFY_TIMEOUT_MS");
                let app = owner.app(&socket, &user, &timeout);
                let id = user.parse::<u32>().map_err(io::Error::other)?;
                let watching = watch()?;
                let eligible = watching
                    && profile == ProviderProfile::Guard
                    && !disabled(&env_value("SPEEDBACKUP_RESTORE_GUARD_FASTPATH"))
                    && !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_GUARD"));
                let token = owner.held.borrow().freezer.clone().filter(|_| eligible);
                let fast = token
                    .as_deref()
                    .is_some_and(|t| app.provider_quiet(t, id, false));
                let rc = if fast {
                    0
                } else {
                    restore_wait_observed(
                        &app,
                        id,
                        ["auto", "0", "", "350", "1200", "700"],
                        token.as_deref(),
                        &mut io::sink(),
                        &mut io::sink(),
                    )
                };
                let _=log(&format!("RESTORE_PROVIDER_GUARD fast={fast} pkg={pkg} user={user} cgroupSession={} quietRc={rc} packageDisabled=false", owner.frozen()));
                check(rc == 0)?;
            } else {
                check(owner.stop_app()?)?;
            }
            if !provider_race {
                watch()?;
            }
            if !disabled(&env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD"))
                && !guard_policy::critical(pkg)
            {
                let _ = observe_guard(j, pkg, "restore_app_scope", false);
            }
        }
        Ok(Self {
            owner,
            trimmed,
            defer,
            protected,
        })
    }
    pub(super) fn pooled(
        j: &'a Session<'a>,
        pkg: &'a str,
        label: &'a str,
        trimmed: bool,
    ) -> Result<Self> {
        let mut owner = BackupGuard::open(j, pkg, label)?;
        owner.restore = true;
        let roles = Roles::load(j, true)?;
        let protected = guard_policy::frozen_writer(pkg, &roles.home, &roles.ime);
        Ok(Self {
            owner,
            trimmed,
            defer: false,
            protected,
        })
    }
    pub(super) fn independent(&self) -> bool {
        let h = self.owner.held.borrow();
        !self.protected
            && !h.paused
            && h.freezer.is_none()
            && h.observer.is_none()
            && h.net.is_none()
    }
    pub(super) fn covered(&self) -> Result<bool> {
        Ok(self.owner.batch()?.is_some())
    }
    pub(super) fn protected(&self) -> bool {
        self.protected
    }
    pub(super) fn finalize(&self, pkg: &str, success: bool, probe: bool, wait: bool) -> Result {
        let owner = &self.owner;
        check(owner.owns(pkg))?;
        let user = startup::user()?;
        let id = user.parse::<u32>().map_err(io::Error::other)?;
        let journal = restore_token(&optional(&owner.j.tmp.join(CG))?, pkg)?;
        let mut held = owner.held.borrow_mut();
        if held.freezer.is_some() {
            check(held.freezer == journal)?;
        }
        held.freezer = journal;
        if probe
            && !self.defer
            && !self.protected
            && !self_package(pkg)?
            && !guard_policy::critical(pkg)
            && !disabled(&env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD"))
            && !Roles::load(owner.j, true)?.guarded(pkg)
        {
            let socket = env_value("SB_ROOT_SOCKET");
            let timeout = env_value("SPEEDBACKUP_FORCE_STOP_VERIFY_TIMEOUT_MS");
            let app = owner.app(&socket, &user, &timeout);
            let fast = !disabled(&env_value("SPEEDBACKUP_RESTORE_GUARD_FASTPATH"));
            let args = [
                "SPEEDBACKUP_RESTORE_GUARD_FASTPATH_RECHECK_MS",
                "SPEEDBACKUP_RESTORE_LIVE_GUARD_RECHECK_MS",
                "SPEEDBACKUP_RESTORE_LIVE_GUARD_PROCWAIT_TIMEOUT_MS",
                "SPEEDBACKUP_RESTORE_LIVE_GUARD_KILL_TIMEOUT_MS",
            ]
            .map(env_value);
            let rc = restore_wait(
                &app,
                id,
                [
                    "auto",
                    if fast { "1" } else { "0" },
                    &args[0],
                    &args[1],
                    &args[2],
                    &args[3],
                ],
                &mut io::sink(),
                &mut io::sink(),
            );
            if rc != 0 {
                let _ = log(&format!("RESTORE_FINAL_RECHECK pkg={pkg} rc={rc}"));
            }
            if wait {
                let _ = crate::procwait::wait_scan_into(
                    "pkg",
                    pkg,
                    700,
                    120,
                    id,
                    false,
                    &mut io::sink(),
                );
            }
        }
        // Reap under the same run-directory lock even if a role changed
        // while the streaming worker held the lease. Never thaw on error.
        if Path::new(&owner.run)
            .join(".restore_frozen_uid_dirty")
            .try_exists()?
            && crate::speedscan::process_helpers::frozen(&[owner.run.clone(), user, pkg.into()])
                != 0
        {
            operation_problem("restore_old_process_exit_unconfirmed")?;
            return Err(invalid());
        }
        if success && self.defer {
            // Leave journals intact for post_state::after_state, which
            // checks the whole watch set after the AppState queue drains.
            held.freezer = None;
            held.observer = None;
            held.net = None;
        }
        drop(held);
        owner.finish(false)
    }
}
// Only ENOSYS for our own process selects the old-kernel path. Never use a
// numeric PID to signal a process or authorize writes to a live IME.
fn legacy_ime(pkg: &str, home: &str, ime: &str) -> bool {
    use std::os::fd::{FromRawFd, OwnedFd};
    if pkg != ime || pkg == home || guard_policy::never(pkg) || pkg.is_empty() {
        return false;
    }
    match speedbackup_native_rs::pidfd_open(std::process::id() as i32) {
        Ok(fd) => {
            // SAFETY: the probe returned a fresh descriptor owned by this call.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            false
        }
        Err(e) => e.raw_os_error() == Some(38),
    }
}
pub(super) fn has_restore_token(pkg: &str) -> Result<bool> {
    let run = PathBuf::from(env_value("SPEEDBACKUP_RUN_TMPDIR"));
    check(run.is_absolute())?;
    Ok(restore_token(&optional(&run.join(CG))?, pkg)?.is_some())
}
pub(super) enum WriterPolicy {
    Normal,
    Frozen(String),
    QuietIme(String, String),
}
pub(super) fn writer_policy(
    tmp: &Path,
    debug: &Path,
    user: &str,
    pkg: &str,
    label: &str,
    entry: &str,
) -> Result<WriterPolicy> {
    check(user == startup::user()? && user == root::current_user() && !self_package(pkg)?)?;
    let run = env_value("SPEEDBACKUP_RUN_TMPDIR");
    let tmp = if run.is_empty() { tmp } else { Path::new(&run) };
    check(tmp.is_absolute())?;
    let scratch = Scope::child(tmp, "restore-admit")?;
    let j = Session {
        tmp,
        work: tmp,
        debug,
        root: &scratch.0,
        protocol: String::new(),
        dir: String::new(),
        accounting: Default::default(),
        sizes: Default::default(),
        roots: Default::default(),
        restore_docs: Default::default(),
        resume: Default::default(),
        dav_delete: Default::default(),
    };
    let roles = Roles::load(&j, true)?;
    if !guard_policy::frozen_writer(pkg, &roles.home, &roles.ime) {
        return Ok(WriterPolicy::Normal);
    }
    let socket = startup::guard_socket()?;
    if legacy_ime(pkg, &roles.home, &roles.ime) {
        let token = restore_token(&optional(&tmp.join(CG))?, pkg)?.ok_or_else(invalid)?;
        return Ok(WriterPolicy::QuietIme(socket.into(), token));
    }
    let mut owner = BackupGuard::open(&j, pkg, label)?;
    owner.restore = true;
    let flags = owner.policy(&env_value("SPEEDBACKUP_CGROUP_FREEZER"), "")?;
    let can_freeze = flags
        .split_ascii_whitespace()
        .any(|v| matches!(v, "global" | "scope"));
    for attempt in 1..=2 {
        let held = restore_token(&optional(&tmp.join(CG))?, pkg)?.is_some();
        let action = if held {
            if refresh_freezer(pkg, entry, &format!("restore_frozen_pre_clear_{attempt}")).is_ok() {
                "refresh"
            } else {
                "refresh_failed"
            }
        } else if can_freeze {
            if owner.freeze(false, true).is_ok() {
                "request"
            } else {
                "request_failed"
            }
        } else {
            "policy_skip"
        };
        let token = restore_token(&optional(&tmp.join(CG))?, pkg)?.is_some();
        let rc = if token {
            Some(root::hidden(
                "verifyUidFrozen",
                &[user, pkg],
                &j.root.join("verified"),
            )?)
        } else {
            None
        };
        let _=log(&format!("RESTORE_UID_FROZEN_CHECK pkg={pkg} user={user} payload={entry} attempt={attempt} action={action} allowed={can_freeze} token={token} verify={rc:?}"));
        if rc == Some(0) {
            log(&format!("RESTORE_UID_FROZEN_VERIFIED pkg={pkg} user={user} payload={entry} attempt={attempt}"))?;
            return Ok(WriterPolicy::Frozen(socket.into()));
        }
    }
    let _ = log(&format!(
        "RESTORE_UID_FROZEN_FAILED pkg={pkg} user={user} payload={entry} action=abort"
    ));
    Err(invalid())
}
pub(super) fn clear_policy(pkg: &str, protected: bool) -> &'static str {
    if protected {
        "frozen"
    } else if guard_policy::critical(pkg) {
        "critical"
    } else if !disabled(&env_value("SPEEDBACKUP_RESTORE_GUARD_FASTPATH"))
        && !disabled(&env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD"))
    {
        "probe"
    } else {
        "quiet"
    }
}
pub(super) fn before_clear(
    tmp: &Path,
    debug: &Path,
    pkg: &str,
    user: &str,
    action: &str,
) -> Result<bool> {
    check(startup::user()? == user && root::current_user() == user && !self_package(pkg)?)?;
    let id = user.parse::<u32>().map_err(io::Error::other)?;
    let root = PathBuf::from(env_value("SPEEDBACKUP_RUN_TMPDIR"));
    check(root.is_absolute() && tmp.is_absolute())?;
    let tmp = root.as_path();
    let scratch = Scope::child(tmp, "restore-guard")?;
    let j = Session {
        tmp,
        work: tmp,
        debug,
        root: &scratch.0,
        protocol: String::new(),
        dir: String::new(),
        accounting: Default::default(),
        sizes: Default::default(),
        roots: Default::default(),
        restore_docs: Default::default(),
        resume: Default::default(),
        dav_delete: Default::default(),
    };
    let roles = Roles::load(&j, true)?;
    if guard_policy::critical(pkg)
        || roles.guarded(pkg)
        || disabled(&env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD"))
    {
        check(action != "block")?;
        return Ok(false);
    }
    if !env_value("_AUDIO_PLAYBACK_FILE").is_empty()
        && audio_playback::Playback::default().blocks(pkg)?
    {
        return Err(invalid());
    }
    let socket = env_value("SB_ROOT_SOCKET");
    let verify = env_value("SPEEDBACKUP_FORCE_STOP_VERIFY_TIMEOUT_MS");
    let app = Package {
        client: root::Client { socket: &socket },
        user,
        name: pkg,
        verify: if verify.is_empty() { "700" } else { &verify },
    };
    let scan = |ms, stable| {
        crate::procwait::wait_scan_into("pkg", pkg, ms, stable, id, false, &mut io::sink())
    };
    let direct = !disabled(&env_value("SPEEDBACKUP_PROCESS_OBSERVER_DIRECT_STATUS"));
    let block = || -> Result<bool> {
        check(!roles.target(pkg) && !guard_policy::home_or_ime(pkg) && !guard_policy::never(pkg))?;
        // Escalation is rare. Re-read live ownership before a possible
        // enablement change, even for an app previously admitted as ordinary.
        let profile = app.provider_profile();
        if profile != ProviderProfile::Ordinary {
            let reason = if profile == ProviderProfile::Unknown {
                "RESTORE_PROVIDER_UNKNOWN"
            } else {
                "RESTORE_PROVIDER_UNSAFE"
            };
            let _ = log(&format!(
                "{reason} pkg={pkg} user={user} action=abort packageDisabled=false"
            ));
            return Err(invalid());
        }
        crate::speedscan::run_scope::blocks::begin(&root, user, pkg, || {
            app.stop_receipt(direct).is_some() && scan(1500, 120) == 0
        })?;
        let _ = log(&format!("RESTORE_BLOCK_QUIET pkg={pkg} user={user}"));
        Ok(true)
    };
    if action == "block" {
        return block();
    }
    check(matches!(action, "stop" | "external"))?;
    let fast = !disabled(&env_value("SPEEDBACKUP_RESTORE_GUARD_FASTPATH"));
    if action == "external" || !fast {
        let args = [
            "SPEEDBACKUP_RESTORE_GUARD_FASTPATH_RECHECK_MS",
            "SPEEDBACKUP_RESTORE_LIVE_GUARD_RECHECK_MS",
            "SPEEDBACKUP_RESTORE_LIVE_GUARD_PROCWAIT_TIMEOUT_MS",
            "SPEEDBACKUP_RESTORE_LIVE_GUARD_KILL_TIMEOUT_MS",
        ]
        .map(env_value);
        check(
            restore_wait(
                &app,
                id,
                [
                    "auto",
                    if fast { "1" } else { "0" },
                    &args[0],
                    &args[1],
                    &args[2],
                    &args[3],
                ],
                &mut io::sink(),
                &mut io::sink(),
            ) == 0,
        )?;
        return Ok(false);
    }
    settle(|step| {
        use Quiesce::*;
        let gone = |rc| match rc {
            0 => Ok(true),
            124 => Ok(false),
            _ => Err(invalid()),
        };
        match step {
            Inspect => return Ok((gone(scan(0, 0))?, false)),
            Block => return Ok((block()?, true)),
            Stop => (),
            Escalate => {
                let flags = guard_policy::classify(&[
                    pkg.into(),
                    "1".into(),
                    roles.home.clone(),
                    roles.ime.clone(),
                    env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_HOME"),
                    env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_DEFAULT_IME"),
                    env_value("SPEEDBACKUP_CGROUP_FAST_SETTLE_PACKAGES"),
                    env_value("SPEEDBACKUP_PROCESS_OBSERVER_HIGH_RISK_PACKAGES"),
                    env_value("SPEEDBACKUP_CGROUP_FREEZER"),
                    env_value("SPEEDBACKUP_UID_NETBLOCK"),
                    env_value("SPEEDBACKUP_UID_NETBLOCK_POLICY"),
                ])
                .ok_or_else(invalid)?;
                let held = optional(&tmp.join(CG))?
                    .lines()
                    .any(|row| row.split('\t').nth(1) == Some(pkg));
                if !held && flags.split_ascii_whitespace().any(|v| v == "escalate") {
                    let pin = startup::guard_socket()?;
                    daemon(
                        &j,
                        "restore-respawn",
                        pin,
                        &env_value("SPEEDBACKUP_CGROUP_FREEZER_CAP_RETRY_MAX"),
                        true,
                    )?;
                    freeze_token(&j, pkg, pkg, "restore_app_scope", "-1", "respawn-guard")?;
                }
            }
        }
        let verified = matches!(app.stop_receipt(direct), Some(StopReceipt::Gone));
        Ok((gone(scan(1000, 120))?, verified))
    })
}

fn restore_wait(
    app: &Package<'_>,
    id: u32,
    args: [&str; 6],
    report: &mut dyn std::io::Write,
    kill_log: &mut impl std::io::Write,
) -> i32 {
    restore_wait_observed(app, id, args, None, report, kill_log)
}

fn restore_wait_observed(
    app: &Package<'_>,
    id: u32,
    [mode, fast, short, normal, timeout, kill]: [&str; 6],
    provider_token: Option<&str>,
    report: &mut dyn std::io::Write,
    kill_log: &mut impl std::io::Write,
) -> i32 {
    let package = app.name;
    let mut scan = |kind: &str, pkg: &str, ms, stable, user| {
        crate::procwait::wait_scan_into(kind, pkg, ms, stable, user, false, report)
    };
    let fast = fast == "1";
    let quiet = if fast {
        short.parse::<u32>().unwrap_or(80).min(180)
    } else {
        normal.parse::<u32>().unwrap_or(180)
    };
    let timeout = timeout.parse::<u32>().unwrap_or(700).max(quiet);
    let kill = kill.parse::<u32>().unwrap_or(700);
    let force = match mode {
        "auto" => true,
        "process_only" | "default_home_process_kill" => false,
        _ => return 2,
    };
    for pass in 0..2 {
        match scan("pkg", package, 0, 0, id) {
            0 if fast && pass == 0 => return 0,
            0 => (),
            124 => {
                if force {
                    app.force_stop();
                }
                match scan("pkg", package, 0, 0, id) {
                    0 => (),
                    124 => {
                        crate::cgfreezer::with_cgfreezer_output(kill_log, || {
                            crate::cgfreezer::cmd_kill_package(package, id as i32, -1, kill.into())
                        });
                    }
                    _ => return 1,
                }
            }
            _ => return 1,
        }
        if pass == 0
            && quiet == 350
            && provider_token.is_some_and(|t| app.provider_quiet(t, id, true))
        {
            let _ = log(&format!("RESTORE_PROVIDER_EVENT_QUIET pkg={package}"));
            return 0;
        }
        match scan("pkg", package, timeout.into(), quiet.into(), id) {
            0 => return 0,
            124 => (),
            _ => return 1,
        }
    }
    124
}
#[path = "../storage/post_state.rs"]
mod post_state;
pub(super) use post_state::after_state;
pub(crate) fn quiesce(args: &[String]) -> i32 {
    if let [op, params @ ..] = args {
        if op == "audio" {
            return audio_playback::run(params);
        }
        if op == "policy" {
            let Some(flags) = guard_policy::classify(params) else {
                return 2;
            };
            println!("{flags}");
            return 0;
        }
        if op == "lifecycle" {
            return guard_lifecycle::run(params);
        }
    }
    if let [op, socket, limit] = args {
        if op == "sweep" {
            return if crate::eventwait::stream_wait::sweep_freezer(socket, limit).is_ok() {
                0
            } else {
                1
            };
        }
    }
    let [socket, user, package, verify, kind, rest @ ..] = args else {
        return 2;
    };
    let Ok(id) = user.parse::<u32>() else {
        return 2;
    };
    if package.is_empty()
        || !package
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_'))
    {
        return 2;
    }
    let app = Package {
        client: root::Client { socket },
        user,
        name: package,
        verify,
    };
    match (kind.as_str(), rest) {
        ("trim", [debug, facts @ ..]) if guard_policy::new_install(facts) => {
            let Some(data) = observer_record(
                &app.client,
                user,
                package,
                Path::new(debug),
                "restore_lowrisk_guard_trim_probe",
            ) else {
                return 2;
            };
            match foreground(&data, user, package) {
                Some(Foreground {
                    active: false,
                    top: false,
                    alive: false,
                    pids: "",
                }) => 0,
                Some(_) => 1,
                None => 2,
            }
        }
        ("force-stop", [direct]) if id <= i32::MAX as u32 => {
            match app.stop_receipt(direct == "1") {
                Some(StopReceipt::Gone) => 0,
                Some(StopReceipt::Accepted) => 10,
                None => 1,
            }
        }
        ("restore", [mode, fast, short, normal, timeout, kill]) if id <= i32::MAX as u32 => {
            restore_wait(
                &app,
                id,
                [mode, fast, short, normal, timeout, kill],
                &mut std::io::stdout(),
                &mut std::io::stdout(),
            )
        }
        ("foreground", [stage, debug]) | ("barrier", [stage, debug, _, _, _]) => {
            let body = match rest {
                [_, _, deep, fast, delay] => app.barrier(
                    stage,
                    Path::new(debug),
                    deep == "1",
                    barrier_delay(fast == "1", delay),
                ),
                _ => observer_record(&app.client, user, package, Path::new(debug), stage),
            };
            let Some(body) = body else {
                return 2;
            };
            let Some(status) = foreground(&body, user, package) else {
                return 2;
            };
            println!(
                "{} {} {} {}",
                status.active, status.top, status.alive, status.pids
            );
            0
        }
        ("top", [stage, debug]) => {
            let Some(body) = observer_record(&app.client, user, "", Path::new(debug), stage) else {
                return 2;
            };
            println!(
                "{}",
                body.split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .take(700)
                    .collect::<String>()
            );
            0
        }
        ("stable", [ms, now, stamp, ttl]) => {
            let ms = ms.parse::<i64>().ok().filter(|n| *n >= 0).unwrap_or(2500);
            let ttl = ttl.parse::<u64>().unwrap_or(600000);
            let recent = now
                .parse::<u64>()
                .ok()
                .zip(stamp.parse().ok())
                .and_then(|(n, s)| n.checked_sub(s))
                .is_some_and(|age| ttl > 0 && age <= ttl);
            app.stable(id, ms, recent)
        }
        ("prepare", []) => {
            match app.live() {
                Some((false, _)) => return 10,
                Some((true, _)) => (),
                None => return 125,
            }
            if app.force_stop() && app.gone(id, 50, 450) {
                0
            } else {
                11
            }
        }
        _ => 2,
    }
}

#[test]
fn foreground_members_match_exact_user_and_pkg() {
    let body="PROCESS_OBSERVER_FOREGROUND user=0 package=me.app active=false alive=false\nPROCESS_OBSERVER_FOREGROUND user=10 package=me.app active=true alive=true\n";
    let line = matching(body, "PROCESS_OBSERVER_FOREGROUND", "0", "me.app").expect("target row");
    assert_eq!(member(line, "alive"), Some("false"));
    assert!(matching(body, "PROCESS_OBSERVER_FOREGROUND", "0", "me").is_none());
    assert_eq!(member("alive=true alive=false", "alive"), None);
}
pub(super) fn run(j: &Session, args: &[String]) -> Result {
    let [mode, rest @ ..] = args else {
        return Err(invalid());
    };
    match (mode.as_str(), rest) {
        ("freeze-stop", [token, reason, pkg, stage, confirmed]) => {
            end_freezer(j, token, reason, pkg, stage, confirmed == "1")
        }
        ("freeze-refresh", [pkg, entry, phase]) => refresh_freezer(pkg, entry, phase),
        ("pre-stop", [pkg, reason, label, stage]) => {
            let token = std::env::var("CGROUP_FREEZER_APP_TOKEN").unwrap_or_default();
            check(valid(&token) && valid(pkg) && valid(reason) && clean(label) && clean(stage))?;
            let phase = format!("before_freeze_stop_{reason}");
            // No second freeze is allowed once release has started. Keep the
            // diagnostic result, then let the caller release the observer.
            let rc = u8::from(!matches!(wchan(j, pkg, &phase, "frozen"), Ok(true)));
            log(&format!("CGROUP_WCHAN_PRESTOP_BEFORE_OBSERVER token={token} reason={reason} pkg={pkg} label={label:?} stage={stage:?} rc={rc}"))
        }
        ("shutdown", [reason, path]) => shutdown(j, reason, path),

        ("stop", [kind, token, reason, pkg, entry]) => release(
            j,
            if kind == "net" { NET } else { OBS },
            token,
            pkg,
            entry,
            reason,
        ),
        ("recover", [reason]) => {
            let mut complete = stop_batch(j, "", true).is_ok();
            for kind in ["observer", "cgroup", "net"] {
                if release_all(j, kind, reason).is_err() {
                    complete = false;
                }
            }
            check(complete)
        }
        ("all", [kind, reason]) => release_all(j, kind, reason),
        ("batch", [kind]) => {
            let blacklist = if kind == "restore" {
                String::new()
            } else {
                descriptor_lines(SessionInput::Extra)?
            };
            batch(
                j,
                kind == "restore",
                &descriptor_lines(SessionInput::Selection)?,
                &blacklist,
            )
        }
        ("batch-stop", [pkg]) => stop_batch(j, pkg, true),
        ("diagnostics", [reason, _]) => diagnostics(j, reason).map(drop),
        ("daemon", [reason, socket, max]) => daemon(j, reason, socket, max, false),
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn only_verified_absence_for_exact_target_counts() {
        let app = super::Package {
            client: super::root::Client { socket: "" },
            user: "10",
            name: "com.app",
            verify: "700",
        };
        let receipt = "FORCE_STOP_VERIFY ok=true user=10 package=com.app aliveAfter=false";
        assert!(app.verified_stop(receipt));
        for invalid in [
            "user=0 package=com.app",
            "user=10 package=com.app2",
            "package=com.app",
            "user=10 user=10 package=com.app",
        ] {
            assert!(!app.verified_stop(&receipt.replace("user=10 package=com.app", invalid)));
        }
        assert!(!app.verified_stop(&receipt.replace("false", "true")));
    }

    use super::*;
    #[test]
    fn guard_receipt_rejects_duplicate_and_invalid_counts() {
        let row =
            "SBRESULT\t1\tobserver-start\tok\t0\t1\t2\t2\t0\t0\t0\ttrue\tfalse\t0\torg.test\n";
        assert!(operation_result(row, "observer-start", "ok").is_ok());
        for bad in [
            row.repeat(2),
            row.replace("\t2\t", "\t02\t"),
            row.replace("false", "yes"),
            row.replace("org.test", "a/b"),
        ] {
            assert!(operation_result(&bad, "observer-start", "ok").is_err());
        }
    }
    #[test]
    fn verify_wait_and_stop() {
        assert!(!wchan_pass("CGFREEZER_WCHAN_DONE ok=true", "frozen", 1));
        assert!(wchan_pass(
            "CGFREEZER_WCHAN_DONE ok=false outcome=skipped checked=0 mismatch=0",
            "frozen",
            0
        ));
        assert!(!wchan_pass(
            "CGFREEZER_WCHAN_DONE ok=false checked=1 mismatch=1",
            "thawed",
            0
        ));
        assert!(!pid_list("12,,13"));
        assert!(!exit_verified(
            "CGFREEZER_DAEMON_EXIT ok=true pid=22 activeChildren=0"
        ));
        assert!(exit_verified(
            "CGFREEZER_DAEMON_EXIT ok=true pid=22 activeChildren=0 cleanupVerified=true"
        ));
    }
    #[test]
    fn journal_removal_is_exact() {
        assert_eq!(
            without("1\tone\n11\ttwo\n", 0, &BTreeSet::from(["1"])),
            "11\ttwo\n"
        );
        assert_eq!(
            without("1\tone\n2\tone\n3\ttwo\n", 1, &BTreeSet::from(["one"])),
            "3\ttwo\n"
        );
    }
    #[test]
    fn stop_requires_complete_recovery() {
        let mut fields: Vec<_> = "-:3:1:2:0:0:true:true:0:-"
            .split(':')
            .map(String::from)
            .collect();
        assert!(batch_verified(&fields, 3));
        assert!(!batch_verified(&fields, 2));
        for i in 1..=7 {
            let old = std::mem::replace(&mut fields[i], "-".into());
            assert!(!batch_verified(&fields, 3));
            fields[i] = old
        }
    }
    #[test]
    fn direct_scope_and_names() {
        assert_eq!(
            work_name("！play   Demo [com.example]"),
            "Demo [com.example]"
        );
        assert_eq!(
            direct_policy("smart", false, false, true, " a.b,;c.d "),
            "smart;home=0;ime=0;termux_nonhost=1;hard=a.b,c.d"
        );
        assert_eq!(safe_name("a/b :c"), "a_b__c");
    }
    #[test]
    fn diagnostics_are_all_or_nothing() -> Result {
        let mut raw = String::new();
        for s in SECTIONS {
            raw.push_str(&format!("CGFREEZER_DAEMON_DIAGNOSTICS_BEGIN section={s}\nCGFREEZER_DAEMON_{s} ok\nCGFREEZER_DAEMON_{s}_END ok\nCGFREEZER_DAEMON_DIAGNOSTICS_END section={s}\n"))
        }
        assert_eq!(split_sections(&raw)?.len(), 4);
        assert!(split_sections(&raw.replace("STATUS_END", "STATS_END")).is_err());
        assert!(split_sections(&(raw + "unexpected\n")).is_err());
        Ok(())
    }
}

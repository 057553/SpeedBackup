//! Release the whole restore session only after the app-state batch.
//! A guard token is evidence of ownership, never authorization to stop
//! arbitrary packages. Re-evaluate exclusions on the main controller.
use super::*;
use crate::speedscan::{process_helpers, shell_helpers::restore_guard_rows};

fn pending(dir: &Path) -> Result<BTreeSet<(String, String)>> {
    restore_guard_rows(
        &dir.join(".speedbackup_cgroup_freezer_tokens"),
        &dir.join(".speedbackup_process_observer_tokens"),
        &dir.join(".speedbackup_uid_netblock_tokens"),
    )
}
#[derive(Debug, PartialEq)]
enum Action {
    Skip,
    Frozen,
    Ordinary(bool),
}
fn action(p: &str, roles: &Roles, fast_list: &str, risk_list: &str) -> Result<Action> {
    if !process_helpers::is_valid_android_pkg(p) {
        return Err(invalid());
    }
    if roles.guarded(p) || guard_policy::critical(p) {
        return Ok(Action::Skip);
    }
    let flags = guard_policy::classify(
        &[
            p,
            "1",
            &roles.home,
            &roles.ime,
            "1",
            "1",
            fast_list,
            risk_list,
            "auto",
            "1",
            "smart",
        ]
        .map(String::from),
    )
    .ok_or_else(invalid)?;
    let has = |key: &str| flags.split_ascii_whitespace().any(|s| s == key);
    if !has("fast") && !has("risk") {
        return Ok(Action::Skip);
    }
    if (p.starts_with("com.android.launcher")
        || matches!(
            p,
            "com.google.android.apps.nexuslauncher"
                | "com.miui.home"
                | "com.sec.android.app.launcher"
                | "com.oppo.launcher"
                | "com.coloros.launcher"
                | "com.huawei.android.launcher"
                | "com.vivo.launcher"
        ))
        && !has("home")
    {
        return Ok(Action::Skip);
    }
    let other_ime = !roles.ime.is_empty()
        && roles.ime != "__unset__"
        && !roles.target(p)
        && (p == "com.google.android.inputmethod.latin"
            || p.starts_with("com.baidu.input")
            || p.starts_with("com.sohu.inputmethod.sogou"));
    if !other_ime && (roles.target(p) || guard_policy::home_or_ime(p)) {
        return Ok(Action::Frozen);
    }
    Ok(Action::Ordinary(has("fast")))
}
fn stop(
    job: &Session,
    pkg: &str,
    action: Action,
    reason: &str,
    playback: &mut audio_playback::Playback,
) -> Result {
    let user = root::current_user();
    let fast_settle = match action {
        Action::Skip => return Ok(()),
        Action::Frozen => {
            let dir = env_value("SPEEDBACKUP_RUN_TMPDIR");
            if Path::new(&dir)
                .join(".restore_frozen_uid_dirty")
                .try_exists()?
            {
                check(process_helpers::frozen(&[dir, user, pkg.into()]) == 0)?;
            }
            return Ok(());
        }
        Action::Ordinary(settle) => settle,
    };
    if !env_value("_AUDIO_PLAYBACK_FILE").is_empty() && playback.blocks(pkg)? {
        return Ok(());
    }
    let id = user.parse::<u32>().map_err(|_| invalid())?;
    if id > i32::MAX as u32 {
        return Err(invalid());
    }
    let socket = env_value("SB_ROOT_SOCKET");
    if socket.is_empty() {
        return Err(invalid());
    }
    let verify = env_value("SPEEDBACKUP_FORCE_STOP_VERIFY_TIMEOUT_MS");
    let app = Package {
        client: root::Client { socket: &socket },
        user: &user,
        name: pkg,
        verify: if verify.is_empty() { "700" } else { &verify },
    };
    let fast = !disabled(&env_value("SPEEDBACKUP_RESTORE_GUARD_FASTPATH"));
    if !fast {
        let delay = env_value(if fast_settle {
            "SPEEDBACKUP_CGROUP_FAST_SETTLE_BARRIER_MS"
        } else {
            "SPEEDBACKUP_PROCESS_OBSERVER_TOP_BARRIER_MS"
        });
        let _ = app.barrier(
            &format!("restore_post_state_kill_{reason}"),
            job.debug,
            env_value("SPEED_DEBUG_DEEP") == "1",
            barrier_delay(fast_settle, &delay),
        );
    }
    let mut scan = Vec::new();
    let mut kills = Vec::new();
    let rc = restore_wait(
        &app,
        id,
        [
            "auto",
            if fast { "1" } else { "0" },
            &env_value("SPEEDBACKUP_RESTORE_GUARD_FASTPATH_RECHECK_MS"),
            &env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD_RECHECK_MS"),
            &env_value("SPEEDBACKUP_RESTORE_LIVE_GUARD_PROCWAIT_TIMEOUT_MS"),
            &env_value("SPEEDBACKUP_NATIVE_KILL_TIMEOUT_MS"),
        ],
        &mut scan,
        &mut kills,
    );
    if let Ok(mut out) = fs::OpenOptions::new()
        .append(true)
        .open(env_value("SPEED_DEBUG_CMD_LOG"))
    {
        let _ = out.write_all(&scan).and_then(|_| out.write_all(&kills));
    }
    check(rc == 0)
}
fn sweep(job: &Session, rows: BTreeSet<(String, String)>, reason: &str) -> Result {
    let roles = Roles::load(job, true)?;
    let fast_list = setting("hard")?;
    let high = env_value("SPEEDBACKUP_PROCESS_OBSERVER_HIGH_RISK_PACKAGES");
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();
    for (pkg, label) in rows {
        if !seen.insert(pkg.clone()) || self_package(&pkg)? {
            continue;
        }
        let op = action(&pkg, &roles, &fast_list, &high)?;
        if op != Action::Skip {
            targets.push((pkg, label, op));
        }
    }
    let total = targets.len();
    let tag = "restore_post_kill_before_thaw";
    let mut playback = audio_playback::Playback::default();
    let mut failed = false;
    for (n, (pkg, label, op)) in targets.into_iter().enumerate() {
        let _ = progress(n, total, &format!("正在終止高風險 App 舊進程 {label}"), tag);
        if let Err(e) = stop(job, &pkg, op, reason, &mut playback) {
            failed = true;
            let _ = log(&format!(
                "RESTORE_POST_STATE_KILL_FAILED package={pkg} reason={reason} error={e}"
            ));
        }
        let _ = progress(
            n + 1,
            total,
            &format!("高風險 App 舊進程處理完成 {label}"),
            tag,
        );
    }
    check(!failed)
}
pub(in super::super) fn after_state(job: &Session, final_pass: bool) -> Result<bool> {
    // A lost batch receipt leaves token ownership unknown. Do not even
    // repeat the pre-release sweep. The durable journal owns recovery.
    if job.restore_docs.release_uncertain.get() {
        return Ok(false);
    }
    let reason = if final_pass {
        "restore_post_appstate_final"
    } else {
        "restore_post_appstate_done"
    };
    let switch = env_value("SPEEDBACKUP_RESTORE_POST_STATE_GUARD");
    let enabled = !disabled(&switch) && switch != "none";
    let rows = pending(job.tmp);
    let release = present(&job.tmp.join(BATCH))
        || job.tmp.join(".pause.lock").exists()
        || !matches!(&rows,Ok(v) if v.is_empty());
    let mut success = rows.is_ok();
    if release {
        let _ = ui("3", "正在釋放恢復守護，AppState/SSAID 已處理完成");
        let _ = log(&format!(
            "PROGRESS_HINT tag=restore_guard_release msg={}",
            tr("正在釋放恢復守護，AppState/SSAID 已處理完成")
        ));
        if enabled {
            if let Ok(rows) = rows {
                success = sweep(job, rows, reason).is_ok();
            }
        }
    }
    if release && finish(job, reason).is_err() {
        operation_problem("restore_guard_release_failed")?;
        return Ok(false);
    }
    Ok(success && pending(job.tmp).is_ok_and(|v| v.is_empty()))
}
fn release_once(uncertain: &std::cell::Cell<bool>, run: impl FnOnce() -> i32) -> Result<i32> {
    check(!uncertain.replace(true))?;
    let rc = run();
    if matches!(rc, 0 | 75) {
        uncertain.set(false);
    }
    Ok(rc)
}
#[test]
fn ambiguous_batch_reply_is_not_replayed() -> Result {
    use std::cell::Cell;
    for rc in [1, 5, 74, 125] {
        let pending = Cell::new(false);
        let calls = Cell::new(0);
        let send = || {
            calls.set(calls.get() + 1);
            rc
        };
        assert_eq!(release_once(&pending, send)?, rc);
        assert!(release_once(&pending, send).is_err());
        assert_eq!(calls.get(), 1);
    }
    let pending = Cell::new(false);
    assert_eq!(release_once(&pending, || 75)?, 75);
    assert_eq!(release_once(&pending, || 0)?, 0);
    Ok(())
}
fn finish(job: &Session, reason: &str) -> Result {
    startup::start(job.tmp)?;
    let tmp = text(job.tmp)?;
    let args = [
        tmp.into(),
        env_value("SB_ROOT_SOCKET"),
        startup::user()?,
        env_value("_ROOT_DAEMON_PID_FILE"),
        connection::tool("classes.dex")?,
        env_value("_ROOT_DAEMON_START_LOCK"),
        format!("{}/rootdex.pid", env_value("_DEX_WATCHDOG_DIR")),
        "all".into(),
        "-".into(),
        "0".into(),
        "0".into(),
        "0".into(),
        "-".into(),
        text(&job.tmp.join(BATCH))?.into(),
        text(&job.tmp.join(PKGS))?.into(),
        "-".into(),
    ];
    let rc = release_once(&job.restore_docs.release_uncertain, || {
        guard_lifecycle::run(&args)
    })?;
    if job.tmp.join(".pause.lock").try_exists()? {
        check(crate::cgfreezer::guard_pause::run(&["recover".into(), tmp.into()]) == 0)?;
    }
    match rc {
        0 => Ok(()),
        75 => super::run(job, &["recover".into(), reason.into()]),
        _ => Err(invalid()),
    }
}
#[test]
fn policy_skips_short_lived_roles_and_unlisted_packages() -> Result {
    let roles = Roles {
        home: "org.test.home".into(),
        ime: "org.test.ime".into(),
        dangerous: false,
    };
    for p in [
        "org.test.home",
        "org.test.ime",
        "com.google.android.inputmethod.latin",
        "com.miui.home",
    ] {
        assert_eq!(action(p, &roles, p, p)?, Action::Skip);
    }
    assert_eq!(action("org.test.other", &roles, "", "")?, Action::Skip);
    assert_eq!(
        action("org.test.other", &roles, "org.test.other", "")?,
        Action::Ordinary(true)
    );
    assert_eq!(
        action("org.test.other", &roles, "", "org.test.other")?,
        Action::Ordinary(false)
    );
    Ok(())
}

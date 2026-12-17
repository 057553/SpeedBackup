//! One restore transaction from the validated selection through the final report.
use super::*;
use crate::native_ui::env;

fn prepare(job: &Session, raw: &str, root: &str, user: &str) -> Result {
    // Role facts and package maps have disjoint outputs. Join both before
    // touching HOME/IME protection, the freezer or the observer.
    let tmp = job.tmp;
    let started = Instant::now();
    let (roles, packages) = speedbackup_native_rs::read_pair(
        || inventory::roles(tmp, root, user),
        || inventory::prefetch(tmp, raw),
    )?;
    log(&format!(
        "RESTORE_INVENTORY_JOIN elapsedMs={} roles={} packages={}",
        started.elapsed().as_millis(),
        roles.is_ok(),
        packages.is_ok()
    ))?;
    match roles {
        Ok(roles) => {
            if roles.len() == 6 {
                let _ = job
                    .restore_docs
                    .roles
                    .set([roles[0].clone(), roles[3].clone()]);
            }
        }
        Err(_) => log("RESTORE_FRAMEWORK_FACTS_PREFETCH_SKIP reason=unavailable")?,
    }
    if packages.is_err() {
        log("RESTORE_PACKAGE_FACTS_PREFETCH_SKIP reason=unavailable")?;
    }
    ui("3", "正在準備批量恢復守護")?;
    if let Err(e) = guard::restore_prewarm(job) {
        log(&format!("RESTORE_FREEZER_PREWARM_SKIP error={e}"))?;
    }
    if let Err(e) = guard::observe(job, true, raw, "") {
        log(&format!("RESTORE_GUARD_BATCH_UNAVAILABLE error={e}"))?;
    }
    Ok(())
}

pub(super) fn flush(job: &Session) -> Result {
    if !present(&job.tmp.join(".batch_appstate_ndjson")) {
        return Ok(());
    }
    startup::start(job.tmp)?;
    appstate_run::flush(job, &env("APPSTATE_RESTORE_CHUNK_SIZE"))
}

#[derive(Debug, PartialEq)]
enum Tail {
    Space,
    Transport(u8),
    System,
}
fn tail(space: bool, fatal: u8) -> Tail {
    if space {
        Tail::Space
    } else if fatal != 0 {
        Tail::Transport(fatal)
    } else {
        Tail::System
    }
}
#[test]
fn system_writes_require_space_and_transport() {
    assert_eq!(tail(true, 126), Tail::Space);
    assert_eq!(tail(false, 126), Tail::Transport(126));
    assert_eq!(tail(false, 0), Tail::System);
}
#[derive(Debug, PartialEq)]
struct Plan {
    parallel: bool,
    steps: u8,
    resume: bool,
}
fn plan(
    count: usize,
    stream: bool,
    single: bool,
    ssaid: bool,
    pool: &str,
    media: bool,
    wifi: bool,
    communications: bool,
) -> Plan {
    Plan {
        parallel: !stream && count > 1 && matches!(pool, "2" | "3"),
        steps: 2 + u8::from(media) + u8::from(wifi) + u8::from(communications),
        resume: !single && count > 0 && !ssaid,
    }
}
#[test]
fn workflow_admission() {
    assert_eq!(
        plan(2, false, false, false, "2", true, true, true),
        Plan {
            parallel: true,
            steps: 5,
            resume: true
        }
    );
    assert_eq!(
        plan(2, true, false, false, "3", false, true, false),
        Plan {
            parallel: false,
            steps: 3,
            resume: true
        }
    );
    assert_eq!(
        plan(1, false, true, false, "2", false, false, false),
        Plan {
            parallel: false,
            steps: 2,
            resume: false
        }
    );
    assert!(!plan(1, false, false, true, "3", true, false, true).resume);
    assert!(!plan(0, false, false, false, "3", false, false, false).resume);
}

pub(super) fn workflow(job: &Session, args: &[String]) -> Result {
    let [base, entry, mode, _, subdir, user, ssaid, _, _, _, target, owner, pool, wifi, messages, calls] =
        args
    else {
        return Err(invalid());
    };
    if installer::recover(job, user).is_err() {
        return fail("無法復原前次安裝驗證設定，已停止恢復");
    }
    admission::admit(job, "恢復")?;
    for name in ["hma", "thanox"] {
        if let Err(error) = super::config_sweep(name) {
            crate::io_trace::report("restore.config.sweep", name, &error);
        }
    }
    let enabled = |s: &str| matches!(s, "1" | "true");
    restore_selection::select(job, &args[..10], |selected| {
        let count = selected.count;
        let p = plan(
            count,
            mode == "1",
            selected.single.is_some(),
            ssaid == "true",
            pool,
            selected.media,
            wifi == "true",
            enabled(messages) || enabled(calls),
        );
        if count != 0 && installer::prepare(job).is_err() {
            return fail("無法保存或套用安裝設定，已停止恢復");
        }
        if p.resume {
            job.begin_resume("restore", &format!("{base}:{mode}:{subdir}"), &selected.raw)?;
        }
        // A stale queue can apply a previous restore's permissions to the wrong run.
        crate::speedscan::publish_file::publish_bytes_guarded(
            b"",
            &job.tmp.join(".batch_appstate_ndjson"),
            Some(0o600),
            false,
            &mut || Ok(()),
        )?;
        let total = count.to_string();
        let steps = p.steps.to_string();
        crate::native_ui::archive_event(&format!("WEBUI_EVENT RESTORE_PLAN\t{total}\t{steps}"));
        if count > 0 && !p.parallel {
            app_notice(job, 1, count)?;
        }
        if selected.single.is_none() && job.debug.is_absolute() && job.debug.is_dir() {
            let _ = crate::speedscan::publish_file::publish_bytes_guarded(
                format!("{}\n", selected.raw).as_bytes(),
                &job.debug.join("restore_effective_order.txt"),
                Some(0o600),
                false,
                &mut || Ok(()),
            );
        }
        let (label, package) = selected.single.unwrap_or_default();
        let root = if selected.staged_media {
            job.tmp.join(".restore_stage/Media")
        } else {
            Path::new(base).join("Media")
        };
        let list = job.tmp.join(".restore_stage/mediaList.txt");
        let args = [
            "1".into(),
            total,
            base.clone(),
            entry.clone(),
            mode.clone(),
            selected.recovery,
            user.clone(),
            owner.clone(),
            label,
            package,
            target.clone(),
            text(&root)?.into(),
            text(&list)?.into(),
        ];
        execute(
            job,
            &args,
            selected.media,
            p.steps,
            Some((
                &selected.raw,
                &selected.remaining,
                p.parallel.then_some(pool.as_str()),
            )),
        )
    })
}
pub(super) fn run(job: &Session, args: &[String]) -> Result {
    execute(
        job,
        args,
        backup::switch(&env("media_recovery"), false)?,
        2,
        None,
    )
}
fn execute(
    job: &Session,
    args: &[String],
    allow_media: bool,
    steps: u8,
    rows: Option<(&str, &[u128], Option<&str>)>,
) -> Result {
    let [_, count, base, entry, mode, _, user, _, single, _, target, media_root, media_list] = args
    else {
        return Err(invalid());
    };
    let stream = mode == "1";
    let mut media_run = MediaRun::default();
    let started = Instant::now();
    let screen = backup::runtime::Screen::start(
        job.tmp,
        backup::switch(&env("setDisplayPowerMode"), false)?,
        false,
    );
    let deferred = timeline_session::Batch::begin()?;
    let result = (|| -> Result {
        let count = count.parse::<usize>().map_err(io::Error::other)?;
        let input;
        let (raw, remaining, limit) = match rows {
            Some(v) => v,
            None => {
                input = descriptor_lines(SessionInput::Selection)?;
                (input.as_str(), &[][..], None)
            }
        };
        prepare(job, raw, target, user)?;
        if count > 0 {
            apps(job, &args[..10], raw, remaining, limit)?;
        }
        Ok(())
    })();
    let interrupted = result.is_err();
    let mut failed = interrupted;
    if let Err(e) = result {
        let _ = log(&format!("RESTORE_BATCH_FAILED kind={:?}", e.kind()));
    }
    // Even a rejected row must drain all prior writers before releasing any guard.
    if job.tmp.join(".restore_frozen_uid_dirty").try_exists()?
        && crate::speedscan::process_helpers::frozen(&[
            text(job.tmp)?.into(),
            user.clone(),
            String::new(),
        ]) != 0
    {
        operation_problem("restore_old_process_exit_unconfirmed")?;
        return Err(invalid());
    }
    log(&format!(
        "RESTORE_APP_LOOP seconds={}",
        started.elapsed().as_secs()
    ))?;
    crate::native_ui::archive_event(&format!(
        "WEBUI_EVENT OVERLAY_ITEM\ttail\t1/{steps}\t-\t{}\t{user}",
        tr("批量套用權限與 SSAID")
    ));
    ui(
        "3",
        "開始批量恢復權限/AppOps/電池/SSAID，恢復守護 session 將在批量處理後統一釋放",
    )?;
    failed |= flush(job).is_err();
    if let Err(e) = crate::speedscan::run_scope::blocks::release_all(job.tmp) {
        failed = true;
        operation_problem("restore_block_release_failed")?;
        log(&format!("RESTORE_BLOCK_RELEASE_FAILED error={e}"))?;
        ui("0", "未能復原應用啟用狀態，收尾時將再次嘗試。")?;
    }
    let released = guard::after_state(job, false)?;
    failed |= !released;
    if deferred.pending() && !released {
        operation_problem("timeline_guards_not_released")?;
        ui("0", "時間軸未重試：恢復守護尚未正常釋放。")?;
        failed = true;
    } else if deferred.pending() {
        failed |= deferred.retry(job).is_err();
    }
    drop(deferred);
    if !job.restore_docs.space.get()
        && !interrupted
        && single.is_empty()
        && allow_media
        && !job.failed_transfer()?
    {
        failed |= media(
            job,
            &[
                base.clone(),
                media_root.clone(),
                mode.clone(),
                media_list.clone(),
                "106".into(),
            ],
            &mut media_run,
        )
        .is_err();
    }
    ui("3", "正在確認恢復後處理與守護狀態")?;
    let rc = if stream && !job.protocol.is_empty() && job.failed_transfer()? {
        126
    } else {
        0
    };
    let mut why = match job.transfer_reason().as_str() {
        "遠端檔案長度與清單不符" => "遠端檔案長度與清單不符",
        "遠端下載中斷" => "遠端下載中斷",
        _ => "遠端連線變更／中斷",
    }
    .to_owned();
    if rc != 0 {
        ui("0", &format!("遠端串流還原停止：{why}"))?;
        log(&format!(
            "REMOTE_STREAM_RESTORE_FASTFAIL_END rc={rc} reason={why}"
        ))?;
    }
    failed |= flush(job).is_err();
    failed |= !guard::after_state(job, true)?;
    let fatal = match tail(media_run.space || job.restore_docs.space.get(), rc) {
        Tail::Space => {
            why = "本機可用空間不足或無法確認".into();
            1
        }
        Tail::Transport(code) => code,
        Tail::System if interrupted || media_run.cancelled => {
            why = "應用恢復流程中斷，未執行後續寫入".into();
            1
        }
        Tail::System => {
            let (list, wifi, messages, calls) = match job.restore_docs.plan.get() {
                Some(p) => (
                    p.list.clone(),
                    p.wifi.clone(),
                    p.messages.clone(),
                    p.calls.clone(),
                ),
                None => (
                    env("_restore_system_list"),
                    if env("_DOWNLOAD_WIFI_SELECTED") == "0" {
                        "0"
                    } else {
                        "1"
                    }
                    .into(),
                    env("restore_messages"),
                    env("restore_calllogs"),
                ),
            };
            let system = [
                mode.clone(),
                list,
                env("_RESTORE_SUBDIR"),
                base.clone(),
                entry.clone(),
                wifi,
                messages,
                calls,
                user.clone(),
            ];
            if system_session::restore_system(job, &system).is_err() {
                why = "WiFi／通訊恢復失敗，App 流程已完成".into();
                1
            } else {
                0
            }
        }
    };
    drop(screen);
    let media = media_run.failures.to_string();
    let skips = u8::from(media_run.space).to_string();
    let state = &job.restore_docs;
    if state.cleanup.get() {
        operation_problem("restore_cleanup_failed")?;
    }
    let elapsed = backup::display::elapsed(
        &tr(if single.is_empty() {
            "批量恢復總流程"
        } else {
            "單獨恢復總流程"
        }),
        crate::native_ui::operation_seconds(Some(started)),
    );
    let f = state.failures.borrow();
    let other = u8::from(failed || f.other || state.cleanup.get()).to_string();
    report(&[
        fatal.to_string(),
        why,
        f.items.to_string(),
        f.apps.to_string(),
        f.names.join("、"),
        media,
        other,
        skips,
        elapsed,
    ])
}

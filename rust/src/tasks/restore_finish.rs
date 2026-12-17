//! One finalisation path for foreground and ordered pool results.
use super::*;
use crate::native_ui::env;
use crate::speedscan::workflow;

pub(super) fn queue(job: &Session, pkg: &str, label: &str, meta: &Path) -> Result {
    ui("1", "加入統一AppState恢復佇列")?;
    let result = super::super::appstate_run::enqueue(
        job,
        &[
            text(meta)?.into(),
            label.into(),
            pkg.into(),
            env("SB_ROOT_USER"),
            "1".into(),
        ],
    );
    if result.is_err() {
        ui_raw(
            "0",
            &format!("{label} {}", tr("AppState資料缺失或無法轉換，略過狀態恢復")),
        )?;
    }
    result
}

fn enabled(s: &str) -> bool {
    matches!(
        s,
        "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON" | "enable" | "ENABLE"
    )
}

#[derive(Debug, PartialEq)]
enum FinalCheck {
    Trimmed,
    Session,
    Check,
    CheckWait,
    Frozen,
    Exclusive,
}
impl FinalCheck {
    fn policy(trimmed: bool, session: bool, frozen: bool, check: bool, wait: bool) -> Self {
        if trimmed {
            Self::Trimmed
        } else if session {
            if !check {
                Self::Session
            } else if wait {
                Self::CheckWait
            } else {
                Self::Check
            }
        } else if frozen {
            Self::Frozen
        } else {
            Self::Exclusive
        }
    }
    fn detail(&self) -> &'static str {
        match self {
            Self::Trimmed => "lowrisk-guard-trim-session-keep",
            Self::Session => "session-keep-skip-final-check",
            Self::Check => "session-keep-final-check-skip-procwait",
            Self::CheckWait => "session-keep-final-check-procwait=pkg-gone",
            Self::Frozen | Self::Exclusive => "procwait=pkg-gone",
        }
    }
}

pub(super) fn complete(
    job: &Session,
    lease: &guard::RestoreGuard<'_>,
    items: &Payloads,
    next: Option<prefetch::Plan>,
    pending: &mut Option<prefetch::Slot>,
    pooled: bool,
) -> Result<bool> {
    let (label, pkg) = (items.label, items.pkg);
    if !workflow::valid_package(pkg) {
        return Err(invalid());
    }
    let meta = items.dir.join("app_details.json");
    let meta = meta.as_path();
    let failed = items.failures != 0;
    if failed {
        operation_problem("restore_entry_failed")?;
        job.restore_docs
            .failed(label, items.failures, "payload_failed", !pooled)?;
    }
    if job.debug.is_absolute() && job.debug.is_dir() && !job.debug.is_symlink() {
        // path2/path3 already include the selected Android user.
        let debug = job.debug;
        let scan = |scope: &str, key: &str| -> Option<String> {
            let root = PathBuf::from(env(key));
            if !root.is_absolute() {
                return None;
            }
            let path = root.join(pkg);
            if !path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                return None;
            }
            let out = debug.join(format!(
                "restore_tree_facts_{pkg}_{scope}_{}.tsv",
                std::process::id()
            ));
            if out.try_exists().unwrap_or(true) {
                return None;
            }
            let mut report = Vec::new();
            let code =
                crate::speedscan::facts_into(path.to_str()?, Some(out.to_str()?), &mut report);
            Some(format!("RESTORE_PERF_TIMING tag=speedscan_tree_facts package={pkg} stage={scope} rc={code} summary={}",String::from_utf8_lossy(&report).trim()))
        };
        if let Ok((ce, de)) =
            speedbackup_native_rs::read_pair(|| scan("user", "path2"), || scan("user_de", "path3"))
        {
            for row in [ce, de].into_iter().flatten() {
                let _ = log(&row);
            }
        }
    }
    let started = Instant::now();
    if !failed && next.is_some() && !job.failed_transfer()? {
        *pending = next.and_then(|plan| plan.start(job).ok());
    }

    let outcome = if failed {
        ui_raw(
            "0",
            &format!("{label} {}", tr("資料恢復未完成，已跳過 AppState")),
        )?;
        "skipped_payload_failed"
    } else if queue(job, pkg, label, meta).is_ok() {
        "queued"
    } else {
        "skipped"
    };
    if outcome == "skipped" {
        job.restore_docs.other();
    }
    log(&format!(
        "RESTORE_PERF_TIMING tag=appstate_queue package={pkg} result={outcome} elapsedMs={}",
        started.elapsed().as_millis()
    ))?;
    let policy = FinalCheck::policy(
        lease.trimmed,
        lease.covered()?,
        lease.protected(),
        enabled(&env("SPEEDBACKUP_RESTORE_SESSION_PER_APP_FINAL_CHECK")),
        enabled(&env("SPEEDBACKUP_RESTORE_SESSION_PER_APP_PROCWAIT")),
    );
    let start = Instant::now();
    {
        let probe = matches!(
            policy,
            FinalCheck::Exclusive | FinalCheck::Check | FinalCheck::CheckWait
        );
        lease.finalize(pkg, !failed, probe, policy != FinalCheck::Check)?;
    }
    log(&format!(
        "RESTORE_PERF_TIMING tag=guard_final_release package={pkg} detail={} elapsedMs={}",
        policy.detail(),
        start.elapsed().as_millis()
    ))?;
    if pkg == "com.google.android.apps.maps" {
        let folder = meta.parent().ok_or_else(invalid)?;
        if let Err(e) =
            timeline_session::app(job, label, folder, None, env("_RESTORE_STREAM") == "1")
        {
            log(&format!("TIMELINE_RESTORE_FAILED error={e}"))?;
            job.restore_docs.other();
            operation_problem("timeline_restore_failed")?;
            return Ok(false);
        }
    }
    let dir = job.resume_dir();
    if outcome == "queued" && !dir.is_empty() && !job.failed_transfer()? {
        let user = startup::user()?;
        if workflow::save_resume_receipt(
            Path::new(&dir),
            pkg,
            meta,
            "restored",
            &format!("user:{user}"),
            "",
        )
        .is_err()
        {
            log(&format!(
                "OPERATION_RESUME_RECORD_FAILED kind=restore package={pkg}"
            ))?;
        }
    }
    Ok(outcome == "queued")
}

pub(super) fn failures(dir: &Path, status: u8) -> Result<u32> {
    use std::io::Read;
    if status != 0 || !dir.symlink_metadata()?.is_dir() {
        return Err(invalid());
    }
    let mut buf = String::new();
    workflow::read_regular(&dir.join("payload.result"))?
        .take(12)
        .read_to_string(&mut buf)?;
    let value = buf.strip_suffix('\n').ok_or_else(invalid)?;
    let count = value.parse::<u32>().map_err(io::Error::other)?;
    if value != count.to_string() || count > i32::MAX as u32 {
        return Err(invalid());
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pool_status_overrides_premature_success() -> Result {
        let dir = Scope::child(&std::env::temp_dir(), "restore-drain")?;
        let file = dir.0.join("payload.result");
        assert!(failures(&dir.0, 0).is_err());
        fs::write(&file, "0\n")?;
        assert_eq!(failures(&dir.0, 0)?, 0);
        assert!(failures(&dir.0, 143).is_err());
        fs::write(&file, "2\n")?;
        assert_eq!(failures(&dir.0, 0)?, 2);
        for bad in ["1", "-1\n", "0\n0\n", "00\n", "4294967295\n"] {
            fs::write(&file, bad)?;
            assert!(failures(&dir.0, 0).is_err());
        }
        Ok(())
    }
    #[test]
    fn final_check_never_adds_procwait_to_frozen_scope() {
        use FinalCheck::*;
        for (trim, session, frozen, check, wait, expected) in [
            (true, true, false, true, true, Trimmed),
            (false, true, false, false, true, Session),
            (false, true, false, true, false, Check),
            (false, true, false, true, true, CheckWait),
            (false, false, true, true, true, Frozen),
            (false, false, false, false, false, Exclusive),
        ] {
            assert_eq!(
                FinalCheck::policy(trim, session, frozen, check, wait),
                expected
            );
        }
    }
}

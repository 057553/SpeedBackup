//! Restore run-scoped framework state before releasing its journals.
//! A stale run must never borrow the active daemon's environment.
use super::{private, require, run_dir};
use crate::{pm_process, unixsock::root_daemon_client::Client};
use std::{io, path::Path, process::Command, time::Duration};
const RELEASE: [&str; 4] = [
    "processObserverBatchCleanupStale",
    "appWakeBlockCleanupStale",
    "uidNetBlockCleanupStale",
    "cgroupFreezeCleanupStale",
];

fn clean(body: &str) -> bool {
    if body.trim().is_empty()
        || [
            "_FAILED",
            "_REJECTED",
            "stateRetained=true",
            "stateDeleted=false",
        ]
        .iter()
        .any(|v| body.contains(v))
    {
        return false;
    }
    !["fail=", "failed=", "failures="].iter().any(|key| {
        body.match_indices(key).any(|(i, _)| {
            body[i + key.len()..]
                .bytes()
                .take_while(u8::is_ascii_digit)
                .any(|b| b != b'0')
        })
    })
}
fn accepted(body: &str) -> bool {
    super::super::remote_ops::read_result(body, "run-state-cleanup", "ok").is_ok_and(|fields| {
        fields.get(6).is_some_and(|s| s == "true") && fields.get(7).is_some_and(|s| s == "true")
    })
}
fn request(client: &Client<'_>, op: &str, args: &[String]) -> io::Result<String> {
    let reply = client
        .args("hiddenapi", op, args)
        .map_err(|rc| io::Error::other(format!("daemon rc={rc}")))?;
    require(reply.code == 0)?;
    String::from_utf8(reply.body).map_err(|_| io::ErrorKind::InvalidData.into())
}
fn restore(mut invoke: impl FnMut(&str) -> io::Result<String>, debug: &str) -> io::Result<()> {
    let mut success = true;
    for op in RELEASE {
        let result = invoke(op);
        let ok = result.as_ref().is_ok_and(|body| clean(body));
        let text = result.unwrap_or_else(|e| format!("request_failed={e}"));
        if op == "cgroupFreezeCleanupStale"
            && !debug.is_empty()
            && private(Path::new(debug)).is_ok()
        {
            let path = Path::new(debug).join("cgroup_lock_metrics.log");
            let _ = super::super::publish_file::publish_bytes_guarded(
                text.as_bytes(),
                &path,
                Some(0o600),
                false,
                &mut || Ok(()),
            );
        }
        println!(
            "TMPDIR_ROOT_STATE_CLEANUP_CMD cmd={op} ok={ok} out={}",
            text.replace(['\r', '\n'], " ")
                .chars()
                .take(900)
                .collect::<String>()
        );
        success &= ok;
    }
    require(success)
}
pub(super) fn execute(root: &Path, args: &[String]) -> io::Result<()> {
    run_dir(root)?;
    let [mode, reason, socket, bin, base, debug] = args else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let client = Client { socket };
    let guards = (|| match mode.as_str() {
        "normal" => {
            let data = request(&client, "runStateCleanup", std::slice::from_ref(reason))?;
            for line in data.lines() {
                println!("RUN_STATE_CLEANUP {line}");
            }
            require(accepted(&data))
        }
        "rescue" => restore(
            |op| request(&client, op, &[reason.clone(), "0".into()]),
            debug,
        ),
        "stale" => {
            require(
                std::env::var_os("SPEEDBACKUP_RUN_TMPDIR").as_deref() == Some(root.as_os_str()),
            )?;
            require(std::env::var_os("CLASSPATH").is_some_and(|cp| !cp.is_empty()))?;
            crate::dex_client::protect();
            restore(
                |op| {
                    let mut command = Command::new(bin);
                    command.arg(base).args([
                        "com.xayah.dex.HiddenApiUtil",
                        op,
                        "startup-recover",
                        "0",
                    ]);
                    let (code, data, complete) =
                        pm_process::capture_command(command, Duration::from_secs(120))?;
                    require(complete && code == 0)?;
                    String::from_utf8(data).map_err(|_| io::ErrorKind::InvalidData.into())
                },
                "",
            )
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    })();
    if !matches!(mode.as_str(), "normal" | "rescue" | "stale")
        || mode == "stale"
            && std::env::var_os("SPEEDBACKUP_RUN_TMPDIR").as_deref() != Some(root.as_os_str())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Recovery of an independently disabled package must survive a Dex failure.
    guards.and(super::blocks::release_all(root))
}
#[test]
fn all_releases_attempted_and_any_failure_retains_state() {
    let mut seen = Vec::new();
    let result = restore(
        |op| {
            seen.push(op.to_string());
            Ok(if op == RELEASE[1] {
                "failed=01"
            } else {
                "failures=0"
            }
            .to_string())
        },
        "",
    );
    assert!(result.is_err());
    assert_eq!(seen, RELEASE);
    for text in [
        "",
        "stateRetained=true",
        "STATE_REJECTED",
        "stateDeleted=false",
        "fail=2",
        "failures=010",
    ] {
        assert!(!clean(text));
    }
    assert!(!accepted("success"));
}

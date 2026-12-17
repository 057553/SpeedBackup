//! Admission belongs to the requested operation. No shell round trip is
//! necessary to reuse the root daemon or coordinate its startup lock.
use super::*;
use crate::{native_ui::env, unixsock::root_daemon_client as daemon};
use std::os::unix::fs::FileTypeExt;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Requirement {
    None,
    Optional,
    Required,
}

fn requirement(mode: &str, fields: &[String]) -> Requirement {
    use Requirement::*;
    let action = fields.first().map(String::as_str).unwrap_or("");
    match (mode, action) {
        ("restore-task", "custom") | ("backup-task", "media") | ("system", "wifi-save") => Optional,
        ("transfer", "download" | "restore-download")
        | ("backup-task", "workflow")
        | ("restore-task", "workflow" | "select" | "states")
        | ("list", "restore" | "generate")
        | ("manual", _)
        | ("local", "orphans")
        | ("prescan", "catalog") => Required,
        ("metadata-index", _)
            if fields.get(1).is_some_and(|s| s == "remote-refresh")
                && fields.get(3).is_some_and(|s| s == "icons") =>
        {
            Required
        }
        ("guard", "shutdown" | "diagnostics") | ("appstate-run", "enqueue" | "explain") => None,
        ("guard", _) | ("appstate-run", _) => Required,
        _ => None,
    }
}
fn prewarm(freezer: &str, disabled: &str) -> bool {
    disabled != "1"
        && !matches!(
            freezer.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off" | "disable" | "none"
        )
}
// One controller per process. The extractor is a fresh process and must
// validate the same Android user before it accepts any write admission.
// These entries have no launcher requests. Their stdin ends after the private
// endpoint snapshot. Their parent lifetime is guarded by PR_SET_PDEATHSIG.
pub(super) fn standalone(mode: &str, fields: &[String]) -> bool {
    // Index operations carry a tools directory before the verb.
    let action = fields
        .get(usize::from(mode == "metadata-index"))
        .map(String::as_str)
        .unwrap_or("");
    match mode {
        "local" | "local-delete" | "stats" | "catalog" | "selected" | "manual" => true,
        "transfer" => matches!(
            action,
            "upload"
                | "recover"
                | "inventory"
                | "benchmark"
                | "reconcile"
                | "current"
                | "restore-download"
                | "download"
                | "pack"
        ),
        "metadata-index" => matches!(
            action,
            "check" | "refresh" | "remote-refresh" | "fetch" | "stream-stage"
        ),
        "prescan" => matches!(action, "device-list" | "catalog" | "collapse" | "selection"),
        "list" => action == "generate",
        "appstate-run" => matches!(action, "foreground" | "facts"),
        "backup-task" => matches!(action, "apps" | "workflow" | "media"),
        "restore-task" => matches!(
            action,
            "states"
                | "custom"
                | "local-worker"
                | "workflow"
                | "apps"
                | "batch"
                | "media"
                | "report"
                | "media-prepare"
        ),
        "guard" => matches!(
            action,
            "freeze-refresh" | "freeze-stop" | "stop" | "shutdown" | "recover"
        ),
        "payload-report" | "system" | "cleanup" => true,
        _ => false,
    }
}
pub(super) fn direct() -> bool {
    CONFIG.get().is_some_and(|c| c.direct)
}
struct Context {
    direct: bool,
    user: String,
    cached_leaf: String,
    cancel: PathBuf,
    stopped: bool,
    guard: Option<String>,
}
static CONFIG: std::sync::OnceLock<Context> = std::sync::OnceLock::new();
fn freezer_path(files: &Path, base: &Path, run: &Path, socket: &Path) -> Option<String> {
    if !files.is_absolute()
        || (base != files.join(".r/t") && base != files.join(".speedbackup_tmp"))
    {
        return None;
    }
    let valid = |path: &Path| {
        path.parent() == Some(base)
            && path
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|v| v.starts_with(".run_") && v.len() > 5)
    };
    if !valid(run) {
        return None;
    }
    let expected = run.join("cg.sock");
    if !socket.as_os_str().is_empty() && socket != expected {
        return None;
    }
    expected.to_str().map(str::to_owned)
}
fn user_id(s: &str) -> Result<String> {
    if s.is_empty() {
        return Ok("0".into());
    }
    if !s.bytes().all(|c| c.is_ascii_digit()) || s.parse::<u32>().is_err() {
        return Err(invalid());
    }
    Ok(s.into())
}
impl Context {
    fn load(mode: &str, fields: &[String], tmp: &Path) -> Result<Self> {
        let files = PathBuf::from(env("SPEEDBACKUP_FILES"));
        let mut base = PathBuf::from(env("SPEEDBACKUP_TMP_BASE"));
        if base.as_os_str().is_empty() {
            base = files.join(".r/t");
        }
        let run = env("SPEEDBACKUP_RUN_TMPDIR");
        let root = if run.is_empty() { tmp } else { Path::new(&run) };
        if !root.is_absolute() {
            return Err(invalid());
        }
        let fresh = matches!(
            (mode, fields.first().map(String::as_str)),
            ("backup-task", Some("workflow" | "media")) | ("system", Some("wifi-save"))
        );
        Ok(Self {
            direct: standalone(mode, fields),
            user: user_id(&env("user"))?,
            cancel: root.join(".restore-stream-cancel"),
            stopped: env("SPEEDBACKUP_STOP_REQUESTED") == "1",
            cached_leaf: if fresh {
                String::new()
            } else {
                env("_BACKUP_DIRNAME_CACHED")
            },
            guard: freezer_path(
                &files,
                &base,
                Path::new(&env("SPEEDBACKUP_RUN_TMPDIR")),
                Path::new(&env("SPEEDBACKUP_CGROUP_FREEZER_SOCKET")),
            ),
        })
    }
}
// A closed launcher or a cancellation marker vetoes publication. Never
// consume a reply intended for a concurrent transport/validation request.
fn live(fd: i32, marker: &Path) -> Result<bool> {
    use speedbackup_native_rs::{poll, PollFd};
    let mut state = PollFd {
        fd,
        events: 0,
        revents: 0,
    };
    loop {
        // SAFETY: state is a valid one-element array, poll never owns fd.
        let rc = unsafe { poll(&mut state, 1, 0) };
        if rc >= 0 {
            if rc != 0 {
                return Ok(false);
            }
            break;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    let Some(root) = marker.parent() else {
        return Ok(false);
    };
    Ok(root.is_dir()
        && matches!(marker.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound))
}
pub(super) fn cancel_events() -> Result<(i32, speedbackup_native_rs::event_condition::PathWake)> {
    let c = CONFIG.get().ok_or_else(invalid)?;
    Ok((
        if c.direct { 3 } else { 0 },
        speedbackup_native_rs::event_condition::PathWake::new(&[&c.cancel]),
    ))
}
pub(super) fn running() -> Result<bool> {
    let c = CONFIG.get().ok_or_else(invalid)?;
    if c.stopped {
        return Ok(false);
    }
    live(if c.direct { 3 } else { 0 }, &c.cancel)
}
#[test]
fn cancelled_or_detached_controller_never_publishes() -> Result {
    use std::os::fd::AsRawFd;
    let root = Scope::child(&std::env::temp_dir(), "test-cancelled")?;
    let marker = root.0.join(".restore-stream-cancel");
    let (reader, mut writer) = io::pipe()?;
    let fd = reader.as_raw_fd();
    writer.write_all(b"reply pending\n")?;
    assert!(live(fd, &marker)?);
    fs::write(&marker, b"")?;
    assert!(!live(fd, &marker)?);
    fs::remove_file(&marker)?;
    assert!(live(fd, &marker)?);
    drop(writer);
    assert!(!live(fd, &marker)?);
    Ok(())
}
pub(super) fn user() -> Result<String> {
    CONFIG.get().map(|c| c.user.clone()).ok_or_else(invalid)
}
pub(super) fn leaf() -> Result<String> {
    CONFIG
        .get()
        .map(|c| c.cached_leaf.clone())
        .ok_or_else(invalid)
}
pub(super) fn guard_socket() -> Result<&'static str> {
    CONFIG
        .get()
        .and_then(|c| c.guard.as_deref())
        .ok_or_else(invalid)
}
#[test]
fn controller_rejects_cross_run_freezer_and_invalid_users() -> Result {
    let files = Path::new("/data/a");
    let base = files.join(".r/t");
    let run = base.join(".run_one");
    assert_eq!(
        freezer_path(files, &base, &run, Path::new("")).as_deref(),
        Some("/data/a/.r/t/.run_one/cg.sock")
    );
    assert!(freezer_path(files, &base, &run, &base.join(".run_other/cg.sock")).is_none());
    assert!(freezer_path(files, &base, &base.join("../.run_bad"), Path::new("")).is_none());
    assert_eq!(user_id("")?, "0");
    assert_eq!(user_id("10")?, "10");
    for bad in ["-1", "1/0", "1\n", "4294967296"] {
        assert!(user_id(bad).is_err())
    }
    Ok(())
}

/// Only an independent snapshot may overlap the boot handshake. Keep
/// daemon and watchdog ownership on the session thread.
pub(super) fn with_snapshot<T: Send>(
    tmp: &Path,
    read: impl Fn() -> T + Sync,
) -> Result<(T, Result)> {
    speedbackup_native_rs::read_pair(read, || start(tmp))
}
pub(super) fn start(tmp: &Path) -> Result {
    ensure_root(tmp, false)
}
pub(super) fn ensure_root(tmp: &Path, recheck: bool) -> Result {
    use crate::speedscan::process_helpers::protect_worker;
    let socket = env("SB_ROOT_SOCKET");
    if !tmp.is_absolute() || !Path::new(&socket).is_absolute() {
        return Err(invalid());
    }
    if !recheck
        && env("_ROOT_DAEMON_READY") == "1"
        && fs::symlink_metadata(&socket).is_ok_and(|m| m.file_type().is_socket())
    {
        return Ok(());
    }
    // Rechecking a lost transport is not a cold start. Do not let
    // root-ensure retire a busy owner on the read-only retry path.
    if recheck && Path::new(&env("_ROOT_DAEMON_PID_FILE")).is_file() {
        return crate::speedscan::daemon_health::TaskFence::check(
            None,
            false,
            true,
            "task_query",
            || running().unwrap_or(false),
        )
        .map(drop);
    }
    let pool = !env("LOCAL_POOL_JOB_DIR").is_empty()
        || !matches!(env("LOCAL_POOL_ACTIVE").as_str(), "" | "0");
    let native = connection::tool("speednative")?;
    let dex = connection::tool("classes.dex")?;
    let owner = env("SPEEDBACKUP_MAIN_PID");
    let pid_file = env("_ROOT_DAEMON_PID_FILE");
    let lock = env("_ROOT_DAEMON_START_LOCK");
    let app = env("DEX_APP_PROCESS_BIN");
    let base = env("DEX_APP_PROCESS_BASE");
    if !owner.parse::<u32>().is_ok_and(|v| v > 1)
        || [&pid_file, &lock, &app, &base]
            .iter()
            .any(|s| !Path::new(s).is_absolute())
    {
        return Err(invalid());
    }
    let enable = prewarm(
        &env("SPEEDBACKUP_CGROUP_FREEZER"),
        &env("SPEEDBACKUP_ROOT_DAEMON_PREWARM_DISABLE"),
    );
    let configure = |cmd: &mut std::process::Command| {
        cmd.env("CLASSPATH", &dex)
            .env("SPEEDBACKUP_FILEOPS_NATIVE", &native)
            .env(
                "SPEEDBACKUP_NATIVE_PREWARM_ENABLED",
                if enable { "1" } else { "0" },
            );
    };
    let debug = PathBuf::from(env("SPEED_DEBUG_RUN_DIR"));
    let err = if env("SPEED_DEBUG_ENABLE") == "1" && debug.is_absolute() && debug.is_dir() {
        debug.join("root_daemon_stderr.log")
    } else {
        PathBuf::from("/dev/null")
    };
    let out = tmp.join(".speedbackup_root_daemon_out");
    let startup = daemon::start(
        &[
            socket.clone(),
            lock,
            pid_file.clone(),
            text(&out)?.into(),
            text(&err)?.into(),
            app,
            base,
            owner.clone(),
            env("_helper_session"),
            if pool { "1" } else { "0" }.into(),
        ],
        configure,
    )
    .map_err(|_| error("root daemon startup failed"))?;
    if let daemon::Startup::Started(pid) = startup {
        protect_worker(pid, "root_daemon");
        match crate::unixsock::supervise_root(
            Path::new(&env("_DEX_WATCHDOG_DIR")),
            &pid_file,
            &socket,
            &owner,
            configure,
        ) {
            Ok(Some(pid)) => protect_worker(pid, "rootdex_watchdog"),
            Ok(None) => (),
            Err(_) => log("ROOT_WATCHDOG_UNAVAILABLE")?,
        }
    }
    Ok(())
}
pub(super) fn prepare(mode: &str, fields: &[String], tmp: &Path) -> Result {
    CONFIG
        .set(Context::load(mode, fields, tmp)?)
        .map_err(|_| invalid())?;
    let action = fields.first().map(String::as_str).unwrap_or("");
    let dex = match (mode, action) {
        ("prescan", "catalog" | "selection")
        | ("transfer", "download" | "restore-download")
        | ("restore-task", "workflow" | "batch" | "select")
        | ("backup-task", "workflow" | "batch" | "select") => true,
        ("system", op) => op != "prune",
        _ => false,
    };
    if dex && env("CLASSPATH") != connection::tool("classes.dex")? {
        return Err(error("Dex path changed before session startup"));
    }
    if matches!(
        (mode, action),
        ("backup-task", _) | ("transfer", "archive" | "pack") | ("restore-task", "extract")
    ) {
        let tag = env("TAR_OOM_TAG");
        crate::speedscan::process_helpers::protect_worker(
            std::process::id(),
            if tag.is_empty() { "tar_child" } else { &tag },
        );
    }
    match requirement(mode, fields) {
        Requirement::Required => start(tmp),
        Requirement::Optional => {
            if start(tmp).is_err() {
                log("ROOT_DAEMON_OPTIONAL_UNAVAILABLE")?;
            }
            Ok(())
        }
        Requirement::None => Ok(()),
    }
}

#[test]
fn scope_does_not_start_another_daemon_during_teardown() {
    for (mode, action, expected) in [
        ("backup-task", "workflow", Requirement::Required),
        ("backup-task", "media", Requirement::Optional),
        ("guard", "shutdown", Requirement::None),
        ("guard", "daemon", Requirement::Required),
        ("restore-task", "extract", Requirement::None),
        ("restore-task", "workflow", Requirement::Required),
        ("appstate-run", "enqueue", Requirement::None),
        ("transfer", "restore-download", Requirement::Required),
    ] {
        assert!(requirement(mode, &[action.into()]) == expected);
    }
    assert!(
        requirement(
            "metadata-index",
            &[
                "/tools".into(),
                "remote-refresh".into(),
                "leaf".into(),
                "icons".into()
            ]
        ) == Requirement::Required
    );
    assert!(prewarm("auto", "0") && !prewarm("off", "0") && !prewarm("auto", "1"));
}

#[test]
fn management_and_catalog_do_not_request_launcher_services() {
    for mode in [
        "local",
        "local-delete",
        "selected",
        "manual",
        "stats",
        "catalog",
    ] {
        assert!(standalone(mode, &[]));
    }
    for action in [
        "upload",
        "recover",
        "inventory",
        "benchmark",
        "reconcile",
        "current",
    ] {
        assert!(standalone("transfer", &[action.into()]));
    }
    assert!(standalone("restore-task", &["workflow".into()]));
    assert!(!standalone("restore-task", &["extract".into()]));
    for mode in ["guard", "metadata-index"] {
        assert!(!standalone(mode, &["workflow".into()]));
    }
    assert!(standalone("transfer", &["restore-download".into()]));
    for action in ["check", "refresh", "remote-refresh", "fetch"] {
        assert!(standalone(
            "metadata-index",
            &["/tools".into(), action.into()]
        ));
    }
    assert!(standalone(
        "metadata-index",
        &["check".into(), "stream-stage".into()]
    ));
    for op in ["workflow", "media", "apps"] {
        assert!(standalone("backup-task", &[op.into()]));
    }
    assert!(standalone("restore-task", &["custom".into()]));
    assert!(standalone("list", &["generate".into()]));
    for action in ["restore", "wifi-local", "wifi-save"] {
        assert!(standalone("system", &[action.into()]));
    }
    assert!(standalone("appstate-run", &["foreground".into()]));
    assert!(standalone("appstate-run", &["facts".into()]));
    assert!(standalone("prescan", &["selection".into()]));
    for action in ["catalog", "collapse", "device-list"] {
        assert!(standalone("prescan", &[action.into()]));
    }
}

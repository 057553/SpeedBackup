//! Each foreground controller owns its route monitor. The reader never
//! touches the launcher's request channel or waits for the foreground loop.
use super::*;
use crate::{
    native_ui::env,
    speedscan::remote_link::{self, tcp_trace::Trace},
};
use std::{
    cell::RefCell,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
};

// A short-lived upload borrows the UI watcher if available. Otherwise the
// controller owns the existing remote-health worker until upload reconciliation.
struct OwnedHealth {
    process: crate::speedscan::command_lifecycle::OwnedChild,
    scope: Scope,
}
impl Drop for OwnedHealth {
    fn drop(&mut self) {
        let _ = crate::speedscan::remote_health::event(&self.scope.0, "stop");
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match self.process.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if std::time::Instant::now() < end => {
                    std::thread::sleep(std::time::Duration::from_millis(20))
                }
                _ => {
                    let _ = self.process.kill();
                    let _ = self.process.wait();
                    break;
                }
            }
        }
    }
}
thread_local! {static HEALTH:RefCell<Option<OwnedHealth>>=const{RefCell::new(None)};}
fn own_health(j: &Session) -> Result<String> {
    use crate::speedscan::command_lifecycle::{parent_guard, OwnedChild};
    use std::{
        os::unix::{fs::FileTypeExt, process::CommandExt},
        process::{Command, Stdio},
    };
    let conf = env("conf_path");
    if !Path::new(&conf).is_absolute() {
        return Err(invalid());
    }
    let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let scope = Scope::child(
        j.tmp,
        &format!("health-{}", nonce.get(..8).ok_or_else(invalid)?),
    )?;
    let dir = text(&scope.0)?.to_owned();
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg0("speedscan")
        .args([
            "remote-health",
            "watch",
            &conf,
            &dir,
            &std::process::id().to_string(),
        ])
        .env("SPEEDBACKUP_REMOTE_HEALTH_DIR", &dir)
        .env("SPEEDBACKUP_DEX_HEALTH_SOCKET", env("SB_ROOT_SOCKET"))
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    parent_guard(&mut cmd);
    let mut owned = OwnedHealth {
        process: OwnedChild::spawn(&mut cmd)?,
        scope,
    };
    crate::speedscan::process_helpers::protect_worker(owned.process.id(), "remote_health");
    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(3) {
        if owned.process.try_wait()?.is_some() || !startup::running()? {
            break;
        }
        if present(&owned.scope.0.join("state"))
            && owned
                .scope
                .0
                .join("events")
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_socket())
        {
            drop(HEALTH.with_borrow_mut(|slot| slot.replace(owned)));
            return Ok(dir);
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    Err(error("remote health unavailable"))
}

struct Monitor {
    cancel: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
}
impl Monitor {
    fn stop(&mut self) -> Result {
        self.cancel.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().map_err(|_| error("network monitor join"))??;
        }
        Ok(())
    }
}
impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[derive(Default)]
struct Route {
    active: bool,
    monitor: Option<Monitor>,
    trace: Option<Trace>,
    flag: PathBuf,
    host: String,
    iface: String,
    peer: String,
}
thread_local! {static ACTIVE:RefCell<Route>=RefCell::new(Route::default());}

pub(super) fn diagnostics() -> (String, String, String, String, PathBuf) {
    ACTIVE.with_borrow(|r| {
        if r.host.is_empty() {
            return (
                env("_SB_TCP_DIR"),
                env("_SB_LINK_HOST"),
                env("_SB_LINK_IFACE"),
                env("_SB_LINK_PEER"),
                env("REMOTE_NETWATCH_FLAG").into(),
            );
        }
        let dir = r
            .trace
            .as_ref()
            .and_then(Trace::active)
            .and_then(Path::to_str)
            .unwrap_or_default();
        (
            dir.into(),
            r.host.clone(),
            r.iface.clone(),
            r.peer.clone(),
            r.flag.clone(),
        )
    })
}
fn stop_reader() -> Result {
    let monitor = ACTIVE.with_borrow_mut(|r| r.monitor.take());
    if let Some(mut m) = monitor {
        m.stop()?
    }
    Ok(())
}
fn stop() -> Result {
    let result = stop_reader();
    let mut route = ACTIVE.with_borrow_mut(std::mem::take);
    if let Some(mut trace) = route.trace.take() {
        let report = trace.status();
        let status = report
            .split_whitespace()
            .find_map(|p| p.strip_prefix("status="))
            .unwrap_or("unknown");
        let owned = trace.active().is_some();
        let (state, code) = match trace.close() {
            Err(_) => ("remove_failed", 1),
            Ok(()) if owned => ("removed", 0),
            _ => ("not_started", 0),
        };
        log(&format!(
            "TCP_TRACE_END status={state} init={status} rc={code}"
        ))?;
    }
    result
}
fn watch_reader(
    j: &Session,
    host: &str,
    key: &str,
    peer: &str,
    flag: &Path,
    health: &Path,
) -> Result<Monitor> {
    let tmp = j.tmp.to_owned();
    let protocol = j.protocol.clone();
    let host = host.to_owned();
    let key = key.to_owned();
    let peer = peer.to_owned();
    let health = health.to_owned();
    let flag = flag.to_owned();
    let cancel = Arc::new(AtomicBool::new(false));
    let signal = cancel.clone();
    let worker = std::thread::Builder::new()
        .name("route-monitor".into())
        .spawn(move || {
            let cancelled = || signal.load(Ordering::Acquire);
            let result = remote_link::observe_until(
                &host,
                &key,
                &peer,
                text(&flag)?,
                text(&health)?,
                &cancelled,
            );
            // stop_reader joins this thread before a new route can start. Keep an
            // observed route failure fatal even if stop races the return from observe.
            if matches!(result, Ok(0)) || (cancelled() && result.is_err()) {
                return Ok(());
            }
            if let Err(e) = result {
                let _ = crate::speedscan::publish_file::publish_bytes_guarded(
                    format!("host={host}\nbefore={key}\nevent=WATCH_FAILED error={e}\n").as_bytes(),
                    &flag,
                    Some(0o600),
                    false,
                    &mut || Ok(()),
                );
            }
            let mark = crate::eventwait::stream_state::mark(
                &tmp.join(".remote_stream_fatal"),
                &format!("netwatch:{host}"),
                "126",
                "0",
                "Original LAN route or monitor unavailable",
                &crate::speedscan::debug_archive::local_stamp().unwrap_or_default(),
            );
            if !cancelled() && !matches!(mark, Ok(false)) {
                connection::stop_transport(&tmp, &protocol, &health)?;
            }
            mark.map(drop)
        })?;
    Ok(Monitor {
        cancel,
        worker: Some(worker),
    })
}

pub(in crate::speedscan::remote_ops::session) fn start(
    j: &Session,
    kind: &str,
    host: &str,
) -> Result {
    let scoped = matches!(kind, "stats" | "restore" | "download");
    let bind = matches!(kind, "stream" | "restore");
    if !scoped && !matches!(kind, "stream" | "normal") {
        return Err(invalid());
    }
    stop_reader()?;
    if scoped {
        super::reset_stream(j)?;
    }
    let (iface, key, peer) = remote_link::initial(host, text(j.tmp)?)?.unwrap_or_default();
    let link = Endpoint::current()?;
    let (_, port) = crate::speedscan::remote_control::endpoint(&j.protocol, &link.url)?;
    let reuse = kind == "stream"
        && ACTIVE.with_borrow(|r| {
            r.trace
                .as_ref()
                .is_some_and(|t| t.matches(&j.protocol, port))
        });
    if !reuse {
        stop()?;
        if kind == "stream" {
            let owner = env("SPEEDBACKUP_MAIN_PID");
            let id = if j.protocol == "webdav" {
                env("_SB_DAV_TRACE_ID")
            } else {
                format!("sb_{owner}_{}", std::process::id())
            };
            if let Some(trace) = Trace::begin(&owner, &id, &j.protocol, port) {
                log(&trace.status())?;
                ACTIVE.with_borrow_mut(|r| r.trace = Some(trace));
            }
        }
    }

    if !link.pin.is_empty() && (!bind || iface.is_empty()) {
        unpin(j, &link.health)?;
        connection::update(|link| link.pin.clear())?;
    }
    let mut flag = PathBuf::new();
    let mut bound = None;
    let mut pin = String::new();
    let mut monitor = None;
    if iface.is_empty() {
        log(&format!("REMOTE_NETWATCH_SKIP reason=no_lan host={host}"))?;
    } else if bind {
        use std::os::unix::fs::FileTypeExt;
        let dir = if link
            .health
            .join("events")
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_socket())
            && crate::speedscan::remote_health::private(&link.health).is_ok()
            && std::os::unix::net::UnixDatagram::unbound()?
                .connect(link.health.join("control"))
                .is_ok()
        {
            text(&link.health)?.to_owned()
        } else {
            own_health(j)?
        };
        if !Path::new(&dir).is_absolute() || Path::new(&dir).parent() != Some(j.tmp) {
            return Err(invalid());
        }
        crate::speedscan::remote_health::private(Path::new(&dir))?;
        if !link.pin.is_empty() && link.health != Path::new(&dir) {
            unpin(j, &link.health)?;
        }
        bound = Some(PathBuf::from(&dir));
        let mode = if link.automatic { "auto" } else { "manual" };
        pin = remote_link::bind_transfer(
            &env("conf_path"),
            &dir,
            &env("SPEEDBACKUP_MAIN_PID"),
            mode,
            host,
            &iface,
            &peer,
        )
        .inspect_err(|_| {
            let _ = unpin(j, Path::new(&dir));
        })?;
    } else {
        flag = j.tmp.join(format!(
            ".remote_netwatch_event_{}_{}",
            std::process::id(),
            fs::read_to_string("/proc/sys/kernel/random/uuid")?.trim()
        ));
        monitor = Some(watch_reader(j, host, &key, &peer, &flag, &link.health)?);
    }
    let report_host = if iface.is_empty() { "" } else { host };
    connection::update(|link| {
        if let Some(dir) = &bound {
            link.health = dir.clone();
        }
        link.flag = flag.clone();
        link.pin = pin.clone();
        if link.pin.is_empty() {
            link.iface.clear();
            link.peer.clear();
        } else {
            link.iface = iface.clone();
            link.peer = peer.clone();
        }
    })
    .inspect_err(|_| {
        if let Some(dir) = &bound {
            let _ = unpin(j, dir);
        }
    })?;
    ACTIVE.with_borrow_mut(|r| {
        r.active = true;
        r.host = report_host.to_owned();
        r.iface = iface;
        r.peer = peer;
        r.flag = flag;
        r.monitor = monitor;
    });
    Ok(())
}

fn claim(tmp: &Path, flag: &Path) -> Result<bool> {
    use std::os::unix::fs::OpenOptionsExt;
    if flag.parent() != Some(tmp)
        || !flag
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with(".remote_netwatch_event_"))
        || !present(flag)
    {
        return Ok(false);
    }
    let path = format!("{}.reported", text(flag)?);
    match fs::OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(path)
    {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}
fn unpin(j: &Session, health: &Path) -> Result {
    if health.parent() != Some(j.tmp) {
        return Err(invalid());
    }
    match health.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(_) => (),
    }
    crate::speedscan::remote_health::private(health)?;
    for item in ["transfer-peer", "transfer-active"] {
        if let Err(e) = fs::remove_file(health.join(item)) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e);
            }
        }
    }
    Ok(())
}
fn release(j: &Session, files: &Path, share: &str) -> Result {
    let link = Endpoint::current()?;
    if !link.pin.is_empty() {
        unpin(j, &link.health)?;
        connection::update(|link| link.pin.clear())?;
    }
    if files.is_absolute()
        && files
            .join(".speedbackup/upload-cleanup")
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir())
    {
        if !present(&link.flag) && !present(&j.tmp.join(".remote_stream_fatal")) {
            let validated = !share.is_empty() && share == link.url;
            if staged_upload::reconcile(j, files, validated).is_err() {
                let _ = log("REMOTE_CLEANUP_DEFERRED");
            }
        }
        if smb_runtime::schedule_pending(files, text(j.tmp)?, &j.protocol).is_err() {
            let _ = log("REMOTE_CLEANUP_SCHEDULE_FAILED");
        }
    }
    if claim(j.tmp, &link.flag)? {
        ui(
            "0",
            "遠端操作期間偵測到 LAN 路由／位址變更；本次傳輸結果請以協議返回值與校驗為準",
        )?;
        let _ = crate::speedscan::debug_archive::remote_log_source(
            j.debug,
            "remote_netwatch.log",
            Some(text(&link.flag)?),
            "===== REMOTE LAN CHANGE =====",
        );
    }
    Ok(())
}
pub(super) fn recover(j: &Session, files: &Path, share: &str) -> Result {
    if files != Path::new(&env("SPEEDBACKUP_FILES")) {
        return Err(invalid());
    }
    release(j, files, share)
}
pub(in crate::speedscan::remote_ops::session) fn finish(j: &Session) -> Result {
    let _health = HEALTH.with_borrow_mut(Option::take);
    let active = ACTIVE.with_borrow(|r| r.active);
    let result = stop();
    if active {
        release(
            j,
            Path::new(&env("SPEEDBACKUP_FILES")),
            &Endpoint::current()?.share,
        )?;
    }
    result
}
#[cfg(test)]
#[test]
fn report_once_for_regular_run_local_events() -> Result {
    let dir = Scope::child(&std::env::temp_dir(), "route-watch-test")?;
    let flag = dir.0.join(".remote_netwatch_event_12_a");
    fs::write(&flag, "changed")?;
    assert!(!claim(&dir.0.join("other"), &flag)?);
    assert!(claim(&dir.0, &flag)?);
    assert!(!claim(&dir.0, &flag)?);
    let other = dir.0.join(".remote_netwatch_event_12_b");
    std::os::unix::fs::symlink(&flag, &other)?;
    assert!(!claim(&dir.0, &other)?);
    Ok(())
}

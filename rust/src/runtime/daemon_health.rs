//! Observe authenticated local daemon handshakes and lifecycle events; only failed core probes use a timer.
use super::command_lifecycle::{CancelEvent, OwnedChild};
use serde_json::{json, Value};
use speedbackup_native_rs::{
    inotify_add_watch, inotify_init1, poll, read, PollFd, O_CLOEXEC, O_NONBLOCK, POLLIN,
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
pub struct Watch(Arc<CancelEvent>);
impl Drop for Watch {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
struct Death {
    fd: OwnedFd,
    pid: i32,
    start_time: String,
    _child: Option<OwnedChild>,
}
struct Daemon {
    dirty: bool,
    name: &'static str,
    record: bool,
    kind: &'static str,
    path: PathBuf,
    key: Option<(u64, u64)>,
    pid: Option<Death>,
    state: Value,
}
fn remaining(until: Instant, cap: u64) -> io::Result<Duration> {
    until
        .checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .map(|v| v.min(Duration::from_millis(cap)))
        .ok_or(io::ErrorKind::TimedOut.into())
}
fn handshake(path: &Path, rust: bool) -> io::Result<(Death, f64)> {
    handshake_until(path, rust, Instant::now() + Duration::from_millis(2400))
}
fn handshake_until(path: &Path, rust: bool, until: Instant) -> io::Result<(Death, f64)> {
    let mut stream = crate::unixsock::connect_unix_socket_timeout(
        path.to_str().ok_or(io::ErrorKind::InvalidInput)?,
        Some(remaining(until, 800)?),
    )?;
    #[repr(C)]
    struct Cred {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    unsafe extern "C" {
        fn getsockopt(
            fd: i32,
            level: i32,
            opt: i32,
            value: *mut std::ffi::c_void,
            len: *mut u32,
        ) -> i32;
    }
    let mut cred = Cred {
        pid: 0,
        uid: 1,
        gid: 1,
    };
    let mut len = std::mem::size_of::<Cred>() as u32;
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,
            17,
            &mut cred as *mut _ as _,
            &mut len,
        )
    } != 0
        || len != std::mem::size_of::<Cred>() as u32
        || cred.uid != 0
        || cred.pid <= 1
    {
        return Err(io::Error::other("peer identity"));
    }
    // Open before the handshake so a death during reply cannot yield stale green.
    let pid = observe_pid(cred.pid)?;
    // Only the authenticated request/reply, not connect, pid observation or UI refresh.
    let started = Instant::now();
    stream.set_write_timeout(Some(remaining(until, 800)?))?;
    stream.write_all(if rust { b"PING\n" } else { b"ping\n" })?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut bytes = Vec::new();
    let deadline = until.min(started + Duration::from_millis(800));
    let mut chunk = [0u8; 4097];
    while bytes.len() < chunk.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let room = chunk.len() - bytes.len();
        let n = stream.read(&mut chunk[..room])?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let text = String::from_utf8_lossy(&bytes);
    let valid = if rust {
        text.starts_with("CGFREEZER_DAEMON_PONG ok=true ")
    } else {
        text.starts_with("RESULT 0 OK\n") && text.lines().last() == Some("PONG")
    };
    if bytes.len() > 4096 || !valid {
        return Err(io::Error::other("handshake"));
    }
    Ok((pid, elapsed_ms))
}
fn observe_pid(pid: i32) -> io::Result<Death> {
    // Capture identity only after opening the pidfd. A reused PID cannot
    // inherit this fd; polling after the stat read detects the original death.
    let before = identity(pid).ok_or_else(|| io::Error::other("process identity"))?;
    let death: io::Result<Death> = match speedbackup_native_rs::pidfd_open(pid) {
        Ok(fd) => Ok(Death {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            pid,
            start_time: String::new(),
            _child: None,
        }),
        Err(_) => {
            // Existing eventwait provides the old-kernel compatibility backend.
            use std::process::{Command, Stdio};
            let executable = std::env::current_exe()?;
            // libtest cannot dispatch the multicall eventwait applet. As in the
            // discovery test, stage the actual release beside the test binary.
            #[cfg(test)]
            let executable = executable.with_file_name("speednative");
            let mut command = Command::new(executable);
            command
                .args([
                    "eventwait",
                    "pid-exit",
                    &pid.to_string(),
                    "0",
                    "daemon-health",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            super::command_lifecycle::parent_guard(&mut command);
            let mut child = OwnedChild::spawn(&mut command)?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("process events"))?;
            Ok(Death {
                fd: stdout.into(),
                pid,
                start_time: String::new(),
                _child: Some(child),
            })
        }
    };
    let mut death: Death = death?;
    let start = identity(pid).ok_or_else(|| io::Error::other("process exited"))?;
    let mut event = PollFd {
        fd: death.fd.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    };
    if start != before || unsafe { poll(&mut event, 1, 0) } != 0 {
        return Err(io::Error::other("process exited during observation"));
    }
    death.start_time = start;
    Ok(death)
}
fn identity(pid: i32) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = speedbackup_native_rs::proc_stat::split(&text)?.1;
    if rest.starts_with("Z ") || rest.starts_with("X ") || rest.starts_with("x ") {
        return None;
    }
    rest.split_whitespace().nth(19).map(str::to_owned)
}
pub fn register_process(name: &str, pid: u32) -> io::Result<()> {
    let Some(run) = std::env::var_os("SPEEDBACKUP_RUN_TMPDIR") else {
        return Ok(());
    };
    let start = identity(pid as i32).unwrap_or_default();
    register_identity(Path::new(&run), name, pid, &start)
}
// Hold the same stable lock across publication and compare/unlink.
// The atomically replaced receipt inode itself is not a suitable lock.
fn registration_lock(base: &Path) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(base.join(".health-registration.lock"))?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.lock()?;
    Ok(file)
}
pub(crate) fn register_identity(base: &Path, name: &str, pid: u32, start: &str) -> io::Result<()> {
    let _lock = registration_lock(base)?;
    super::publish_file::publish_bytes_guarded(
        format!("{pid} {start}\n").as_bytes(),
        &base.join(format!(".health-service-{name}")),
        Some(0o600),
        false,
        &mut || Ok(()),
    )
    .map(|_| ())
}
// A clean stop may retire only its own (pid,start) registration.
pub(crate) fn retire_service(name: &str, pid: &str, start: &str) {
    let Some(run) = std::env::var_os("SPEEDBACKUP_RUN_TMPDIR") else {
        return;
    };
    let base = PathBuf::from(run);
    if !base.is_absolute() || start.is_empty() {
        return;
    }
    let Ok(_lock) = registration_lock(&base) else {
        return;
    };
    let path = base.join(format!(".health-service-{name}"));
    if fs::read_to_string(&path).is_ok_and(|s| s.trim() == format!("{pid} {start}")) {
        let _ = fs::remove_file(path);
    }
}
pub(crate) fn retire_self(name: &str) {
    let pid = std::process::id();
    if let Some(tick) = identity(pid as i32) {
        retire_service(name, &pid.to_string(), &tick);
    }
}
fn record_handshake(path: &Path) -> io::Result<Death> {
    let text = fs::read_to_string(path)?;
    let mut fields = text.split_whitespace();
    let pid: i32 = fields
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|p| *p > 1)
        .ok_or_else(|| io::Error::other("pid"))?;
    let start = fields.next().ok_or_else(|| io::Error::other("start"))?;
    let death = observe_pid(pid)?;
    if identity(pid).as_deref() != Some(start) {
        return Err(io::Error::other("process exited"));
    }
    Ok(death)
}
fn aggregate(daemons: &[Daemon]) -> Value {
    let mut data = json!({});
    for kind in ["rust", "dex", "services"] {
        let mut components = Vec::new();
        let mut failures = Vec::new();
        let mut pending = false;
        for d in daemons.iter().filter(|d| d.kind == kind) {
            // Keep optional services visible, but do not let an inactive service
            // turn the existing Rust/Dex summary into a false failure.
            if d.record && d.key.is_none() {
                components.push(json!({"name":d.name,"status":"idle","reason":"not_started","verification":"process"}));
                continue;
            }
            let status = d.state["status"].as_str().unwrap_or("checking");
            components.push(json!({"name":d.name,"status":status,"reason":d.state["reason"],"pid":d.pid.as_ref().map(|p|p.pid),"startTime":d.pid.as_ref().map(|p|p.start_time.as_str()),"verification":if d.record{"process"}else{"handshake"},"handshakeRttMs":if !d.record&&status=="ready"{d.state["handshakeRttMs"].clone()}else{Value::Null}}));
            if status == "offline" {
                failures.push(
                    json!({"name":d.name,"reason":d.state["reason"],"attempt":d.state["attempt"]}),
                );
            } else if status != "ready" {
                pending = true;
            }
        }
        data[kind] = json!({"status":if !failures.is_empty(){"offline"}else if pending{"checking"}else{"ready"},"reason":if failures.is_empty(){""}else{"component_failed"},"components":components,"failures":failures});
    }
    data
}
fn clear_offline_hint(dir: &Path) {
    let incident = dir.join("core-offline");
    if let Err(e) = fs::remove_file(incident) {
        if e.kind() != io::ErrorKind::NotFound {
            diagnostic(json!({"event":"core_hint_remove_failed","errno":e.raw_os_error()}));
        }
    }
}

fn publish(dir: &Path, daemons: &[Daemon]) -> io::Result<()> {
    let data = aggregate(daemons);
    // Read by workers only at task boundaries. A failed check is a hint,
    // never authorization to replace either endpoint.
    let incident = dir.join("core-offline");
    if daemons
        .iter()
        .any(|d| !d.record && d.state["status"] == "offline")
    {
        let _ = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(incident);
    } else {
        clear_offline_hint(dir);
    }
    let bytes = serde_json::to_vec(&data)?;
    super::publish_file::publish_bytes_guarded(
        &bytes,
        &dir.join("daemons.json"),
        Some(0o600),
        false,
        &mut || Ok(()),
    )
    .map(|_| ())
}
pub fn start(dir: &Path) -> io::Result<Watch> {
    let cancel = Arc::new(CancelEvent::new()?);
    let flag = cancel.clone();
    let dir = dir.to_owned();
    let endpoints = [
        ("rust", "cgfreezer", "SPEEDBACKUP_CGROUP_FREEZER_SOCKET"),
        ("dex", "RootDaemon", "SPEEDBACKUP_DEX_HEALTH_SOCKET"),
    ];
    let mut daemons = endpoints
        .into_iter()
        .map(|(kind, name, env)| Daemon {
            dirty: true,
            name,
            record: false,
            kind,
            path: std::env::var_os(env).map(PathBuf::from).unwrap_or_default(),
            key: None,
            pid: None,
            state: json!({"status":"idle","reason":"not_started"}),
        })
        .collect::<Vec<_>>();
    let run_dir = std::env::var_os("SPEEDBACKUP_RUN_TMPDIR");
    for (kind, name, tag) in [
        ("rust", "File broker", "file_broker"),
        ("rust", "TTY relay", "ui_relay"),
        ("rust", "netwatch", "netwatch_native"),
        ("rust", "Console service", "console"),
        ("dex", "WebDAV daemon", "webdav_daemon"),
        ("dex", "Root watchdog", "rootdex_watchdog"),
        ("dex", "WebDAV watchdog", "webdav_watchdog"),
        ("dex", "Wi-Fi watcher", "wifi_watcher"),
        ("services", "Health monitor", "remote_health"),
        ("services", "Network event reader", "netwatch_reader"),
        ("services", "SMB publisher", "smbclient_publisher"),
    ] {
        let path = run_dir
            .as_ref()
            .map(|r| PathBuf::from(r).join(format!(".health-service-{tag}")))
            .unwrap_or_default();
        daemons.push(Daemon {
            dirty: true,
            name,
            record: true,
            kind,
            path,
            key: None,
            pid: None,
            state: json!({"status":"idle","reason":"not_started"}),
        });
    }
    std::thread::Builder::new()
        .name("daemon-health-events".into())
        .spawn(move || {
            if let Err(error) = run(&dir, flag, daemons) {
                clear_offline_hint(&dir);
                diagnostic(json!({"event":"monitor_stopped","errno":error.raw_os_error(),"error":error.kind().to_string()}));
                eprintln!("DAEMON_HEALTH_FAILED {error}");
                let value = snapshot(&dir, false);
                let _ = super::publish_file::publish_bytes_guarded(
                    value.to_string().as_bytes(),
                    &dir.join("daemons.json"),
                    Some(0o600),
                    false,
                    &mut || Ok(()),
                );
            }
        })?;
    Ok(Watch(cancel))
}
fn diagnostic(event: Value) {
    let Some(dir) = std::env::var_os("SPEED_DEBUG_RUN_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    else {
        return;
    };
    let Ok(mut file) = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(dir.join("daemon_health.log"))
    else {
        return;
    };
    if file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() < 1048576)
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let _ = file.write_all(format!("[DEBUG] DAEMON_HEALTH epochMs={now} {event}\n").as_bytes());
    }
}

#[derive(Default)]
struct Retry {
    failures: u32,
    due: Option<Instant>,
}
impl Retry {
    fn update(&mut self, failed: bool) {
        if !failed {
            *self = Self::default();
            return;
        }
        self.failures = self.failures.saturating_add(1);
        let delay = match self.failures {
            1 => 250,
            2 => 1000,
            3 => 3000,
            4 => 10000,
            5 => 30000,
            _ => 60000,
        };
        self.due = Some(Instant::now() + Duration::from_millis(delay));
    }
}
fn refresh_daemon(d: &mut Daemon) {
    let key = fs::symlink_metadata(&d.path)
        .ok()
        .map(|m| (m.dev(), m.ino()));
    if d.dirty || key != d.key {
        d.dirty = false;
        d.key = key;
        d.pid = None;
        d.state = if key.is_none() {
            if !d.record && (d.state["status"] == "ready" || d.state["status"] == "offline") {
                json!({"status":"offline","reason":"process_exited"})
            } else {
                json!({"status":"idle","reason":"not_started"})
            }
        } else {
            match if d.record {
                record_handshake(&d.path).map(|pid| (pid, None))
            } else {
                handshake(&d.path, d.kind == "rust").map(|(pid, ms)| (pid, Some(ms)))
            } {
                Ok((pid, ms)) => {
                    d.pid = Some(pid);
                    json!({"status":"ready","reason":"","handshakeRttMs":ms})
                }
                Err(e) => {
                    json!({"status":"offline","errno":e.raw_os_error(),"error":e.to_string().chars().take(100).collect::<String>(),"reason":if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::TimedOut){"timeout"}else if d.record{"process_exited"}else{"handshake_failed"}})
                }
            }
        };
    }
}
fn run(dir: &Path, cancel: Arc<CancelEvent>, mut daemons: Vec<Daemon>) -> io::Result<()> {
    let fd = unsafe { inotify_init1(O_CLOEXEC | O_NONBLOCK) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let ino = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut watches = Vec::new();
    for d in &daemons {
        if let Some(parent) = d.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            use std::os::unix::ffi::OsStrExt;
            let name = std::ffi::CString::new(parent.as_os_str().as_bytes())?;
            let wd = unsafe {
                inotify_add_watch(
                    fd,
                    name.as_ptr(),
                    0x100 | 0x200 | 0x80 | 0x40 | 0x400 | 0x800 | 4 | 0x20000000,
                )
            };
            if wd < 0 {
                return Err(io::Error::last_os_error());
            }
            watches.push((
                wd,
                d.path
                    .file_name()
                    .ok_or(std::io::ErrorKind::InvalidData)?
                    .as_bytes()
                    .to_vec(),
            ));
        }
    }
    let dir_name = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes())?;
    let refresh_watch =
        unsafe { inotify_add_watch(fd, dir_name.as_ptr(), 0x100 | 0x80 | 8 | 0x20000000) };
    if refresh_watch < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut retries: Vec<Retry> = daemons.iter().map(|_| Retry::default()).collect();
    let mut refresh = true;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Ok(());
        }
        if refresh {
            for (d, retry) in daemons.iter_mut().zip(&mut retries) {
                let before = d.state.clone();
                let previous_pid = d.pid.as_ref().map(|p| p.pid);
                let forced = d.dirty;
                refresh_daemon(d);
                if d.record || (!forced && before == d.state) {
                    continue;
                }
                let failed = d.state["status"] == "offline";
                let prior = retry.failures;
                retry.update(failed);
                if failed {
                    d.state["attempt"] = json!(retry.failures);
                }
                if (failed && (prior < 5 || retry.failures.is_multiple_of(10)))
                    || before["status"] != d.state["status"]
                    || previous_pid != d.pid.as_ref().map(|p| p.pid)
                {
                    diagnostic(
                        json!({"component":d.name,"previousPid":previous_pid,"pid":d.pid.as_ref().map(|p|p.pid),"probe":d.state,"previousFailures":prior,"inode":d.key}),
                    );
                }
            }
            publish(dir, &daemons)?;
            refresh = false;
        }
        let mut fds = vec![
            PollFd {
                fd: ino.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: cancel.fd(),
                events: POLLIN,
                revents: 0,
            },
        ];
        let mut indices = Vec::new();
        for (i, d) in daemons.iter().enumerate() {
            if let Some(pid) = &d.pid {
                indices.push((i, fds.len()));
                fds.push(PollFd {
                    fd: pid.fd.as_raw_fd(),
                    events: POLLIN,
                    revents: 0,
                });
            }
        }
        let timeout = retries
            .iter()
            .filter_map(|r| r.due)
            .min()
            .map(|t| {
                t.saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(60000) as i32
                    + 1
            })
            .unwrap_or(-1);
        if unsafe { poll(fds.as_mut_ptr(), fds.len() as _, timeout) } < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        if fds[1].revents != 0 {
            return Ok(());
        }
        for (d, retry) in daemons.iter_mut().zip(&retries) {
            if retry.due.is_some_and(|t| Instant::now() >= t) {
                d.dirty = true;
                refresh = true;
            }
        }
        for (i, n) in indices {
            if fds[n].revents != 0 {
                if !daemons[i].record {
                    diagnostic(
                        json!({"component":daemons[i].name,"event":"process_exited","pid":daemons[i].pid.as_ref().map(|p|p.pid),"poll":fds[n].revents}),
                    );
                    daemons[i].dirty = true;
                }
                daemons[i].pid = None;
                daemons[i].state = json!({"status":"offline","reason":"process_exited"});
                refresh = true;
            }
        }
        if fds[0].revents != 0 {
            let mut buf = [0u8; 8192];
            loop {
                let n = unsafe { read(fd, buf.as_mut_ptr() as _, buf.len()) };
                if n < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if error.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    return Err(error);
                }
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "inotify closed",
                    ));
                }
                let mut offset = 0;
                while offset + 16 <= n as usize {
                    let wd = i32::from_ne_bytes(
                        buf[offset..offset + 4]
                            .try_into()
                            .map_err(|_| std::io::ErrorKind::InvalidData)?,
                    );
                    let len = u32::from_ne_bytes(
                        buf[offset + 12..offset + 16]
                            .try_into()
                            .map_err(|_| std::io::ErrorKind::InvalidData)?,
                    ) as usize;
                    if offset + 16 + len > n as usize {
                        break;
                    }
                    let name = &buf[offset + 16..offset + 16 + len];
                    let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(name.len())];
                    if wd == refresh_watch && name == b"daemon-refresh" {
                        for d in &mut daemons {
                            d.dirty = true;
                        }
                        refresh = true;
                    }
                    if wd < 0 {
                        for d in &mut daemons {
                            d.dirty = true;
                        }
                        refresh = true;
                    } else if watches
                        .iter()
                        .any(|(watch, file)| *watch == wd && file == name)
                    {
                        for d in &mut daemons {
                            if d.path
                                .file_name()
                                .is_some_and(|f| f.as_encoded_bytes() == name)
                            {
                                d.dirty = true;
                            }
                        }
                        refresh = true;
                    }
                    offset += 16 + len;
                }
            }
        }
    }
}
// Only the idle main menu owns this permit. Close serializes with a
// pending repair before the controller can dispatch a job or hand off.
#[derive(Default)]
pub(crate) struct IdleRepair(Arc<std::sync::Mutex<Option<Instant>>>);
impl Drop for IdleRepair {
    fn drop(&mut self) {
        if let Ok(mut permit) = self.0.lock() {
            *permit = None;
        }
    }
}
fn failing(view: &Value, group: &str, name: &str) -> bool {
    view["daemons"][group]["failures"]
        .as_array()
        .is_some_and(|rows| {
            rows.iter()
                .any(|r| r["name"] == name && r["attempt"].as_u64().unwrap_or(0) >= 3)
        })
}
impl IdleRepair {
    pub(crate) fn open() -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(Instant::now()))))
    }
    pub(crate) fn observer(&self) -> impl Fn(&Value) + Send + 'static {
        let flag = self.0.clone();
        move |view| {
            let dex = failing(view, "dex", "RootDaemon");
            let cg = failing(view, "rust", "cgfreezer")
                && view["daemons"]["dex"]["components"]
                    .as_array()
                    .is_some_and(|rows| {
                        rows.iter()
                            .any(|r| r["name"] == "RootDaemon" && r["status"] == "ready")
                    });
            if !dex && !cg {
                return;
            }
            let Ok(mut permit) = flag.try_lock() else {
                return;
            };
            if !permit.is_some_and(|t| Instant::now() >= t) {
                return;
            }
            *permit = Some(Instant::now() + Duration::from_secs(30));
            drop(permit);
            let gate = flag.clone();
            if let Err(error)=std::thread::Builder::new().name("idle-repair".into()).spawn(move || {
                // Keep Drop as the handoff barrier. A worker that lost the permit cannot repair.
                let Ok(permit)=gate.lock() else {return};
                if permit.is_none(){return;}
            let result = repair(dex);
            diagnostic(
                json!({"event":"idle_repair","component":if dex {"RootDaemon"}else{"cgfreezer"},
                "result":result.as_ref().copied().unwrap_or("failed"),"errno":result.err().and_then(|e|e.raw_os_error())}),
            );
            }){ diagnostic(json!({"event":"idle_repair_spawn_failed","errno":error.raw_os_error()})); }
        }
    }
}
fn repair(dex: bool) -> io::Result<&'static str> {
    // Idle menu budget includes spawning the repair CLI. TaskFence supplies its own deadline.
    repair_until(dex, Instant::now() + Duration::from_millis(3000))
}
fn repair_until(dex: bool, until: Instant) -> io::Result<&'static str> {
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    let run = PathBuf::from(env("SPEEDBACKUP_RUN_TMPDIR"));
    let owner = env("SPEEDBACKUP_MAIN_PID");
    let socket = env("SB_ROOT_SOCKET");
    let pid_file = env("_ROOT_DAEMON_PID_FILE");
    let watchdog = run.join(".speedbackup_dex_watchdog");
    if !run.is_absolute()
        || !owner
            .parse::<i32>()
            .is_ok_and(|p| p > 1 && identity(p).is_some())
        || !env("SPEEDBACKUP_SCHEDULE_ID").is_empty()
        || Path::new(&socket) != run.join(".rd.sock")
        || Path::new(&pid_file) != run.join(".speedbackup_root_daemon.pid")
        || Path::new(&env("SPEEDBACKUP_CGROUP_FREEZER_SOCKET")) != run.join("cg.sock")
        || run.join(".pause.lock").try_exists()?
    {
        return Ok("scope_skipped");
    }
    if dex {
        // Never invoke root-ensure here: its normal retirement path may stop a
        // busy server. Re-arm only the session's existing locked supervisor.
        let pid = fs::read_to_string(&pid_file)?
            .trim()
            .parse::<u32>()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if pid <= 1
            || identity(pid as i32).is_some()
            || (Path::new(&format!("/proc/{pid}")).try_exists()?
                && !fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
                    speedbackup_native_rs::proc_stat::split(&s).is_some_and(|(_, r)| {
                        matches!(r.split_whitespace().next(), Some("Z" | "X" | "x"))
                    })
                }))
        {
            return Ok("pid_present");
        }
        // The short-lived single-thread CLI owns the watchdog spawn, including
        // the fd snapshot. Reap the CLI here. It never waits for a busy lock.
        remaining(until, 800)?;
        use std::os::unix::process::CommandExt;
        #[cfg(not(test))]
        let program = PathBuf::from("/proc/self/exe");
        #[cfg(test)]
        let program = run.join("speednative");
        use std::process::Stdio;
        let mut child = OwnedChild::spawn(
            std::process::Command::new(program)
                .arg0("speednative")
                .args(["unixsock", "dex-watch", "repair"])
                .arg(&watchdog)
                .args(["rootdex", &pid_file, &socket, &owner])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
        )?;
        let status =
            super::command_lifecycle::wait_checked(&mut child, remaining(until, 2500)?, || Ok(()))?;
        return match status.code() {
            Some(0) => Ok("watchdog_started"),
            Some(3) => Ok("watchdog_present"),
            _ => Err(io::Error::other("watchdog repair unavailable")),
        };
    }
    let mut stream =
        crate::unixsock::connect_unix_socket_timeout(&socket, Some(remaining(until, 800)?))?;
    stream.set_write_timeout(Some(remaining(until, 800)?))?;
    stream.write_all(b"recover-idle-freezer\n")?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut reply = String::new();
    let mut buf = [0; 256];
    while reply.len() < buf.len() {
        stream.set_read_timeout(Some(remaining(until, 2000)?))?;
        let n = stream.read(&mut buf[reply.len()..])?;
        if n == 0 {
            break;
        }
        reply.push_str(
            std::str::from_utf8(&buf[reply.len()..reply.len() + n])
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
    }
    Ok(
        if reply.starts_with("RESULT 0 OK\n") && reply.lines().last() == Some("READY") {
            "child_started"
        } else {
            "child_unconfirmed"
        },
    )
}

// Task checkpoints never retire a peer, reset the integrity pin or replay
// an RPC. Only the caller knows whether its output is still disposable.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct TaskFence {
    root: Option<(u64, u64, i64, i64)>,
    freezer: Option<(u64, u64, i64, i64)>,
}
fn socket_key(path: &Path) -> Option<(u64, u64, i64, i64)> {
    use std::os::unix::fs::FileTypeExt;
    let m = path.symlink_metadata().ok()?;
    m.file_type()
        .is_socket()
        .then(|| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
}
impl TaskFence {
    pub(crate) fn admits_clear(self, initial: Self, held: bool) -> bool {
        self.same_root(initial)
            && (!held || self.freezer.is_some() && self.freezer == initial.freezer)
    }
    // Before destructive clear we still require the original admission.
    // After clear a verified successor may continue only without a lease.
    pub(crate) fn accepts_after_write(self, old: Self, held: bool) -> bool {
        self.root.is_some() && (!held || self.freezer.is_some() && self == old)
    }
    pub(crate) fn same_root(self, other: Self) -> bool {
        self.root.is_some() && self.root == other.root
    }
    pub(crate) fn check(
        previous: Option<Self>,
        frozen: bool,
        force: bool,
        phase: &str,
        live: impl Fn() -> bool,
    ) -> io::Result<Self> {
        let env = |key| std::env::var(key).unwrap_or_default();
        let run = PathBuf::from(env("SPEEDBACKUP_RUN_TMPDIR"));
        let root = PathBuf::from(env("SB_ROOT_SOCKET"));
        let cg = run.join("cg.sock");
        let sample = || Self {
            root: socket_key(&root),
            freezer: if frozen
                || matches!(
                    phase,
                    "restore_admission" | "before_freeze" | "freeze_admission"
                ) {
                socket_key(&cg)
            } else {
                None
            },
        };
        let now = sample();
        let health = PathBuf::from(env("SPEEDBACKUP_REMOTE_HEALTH_DIR"));
        let offline = health.is_absolute() && health.join("core-offline").exists();
        let prewarm = phase == "before_freeze"
            && (offline || !cg.exists())
            && run.join(".cgroup_integrity_pin").is_file();
        if !live() {
            return Err(io::Error::other("task cancelled"));
        }
        if frozen
            && [".cgroup_freezer_tainted", ".cgroup_attempt_failed"]
                .iter()
                .any(|name| run.join(name).try_exists().unwrap_or(true))
        {
            diagnostic(json!({"event":"task_blocked","phase":phase,"reason":"tainted"}));
            return Err(io::Error::other("tainted guard"));
        }
        if !force
            && !offline
            && !prewarm
            && now.root.is_some()
            && (!frozen || now.freezer.is_some())
            && previous.is_none_or(|old| old == now)
        {
            return Ok(now);
        }
        if !run.is_absolute() || root != run.join(".rd.sock") {
            return Err(io::Error::other("unscoped task daemon"));
        }
        let pin = run.join(".cgroup_integrity_pin");
        let mut requested = false;
        let start = Instant::now();
        let until = start + Duration::from_secs(5);
        let mut reason = "unreachable";
        'attempt: for delay in [0, 100, 250, 500, 800, 1000, 1200] {
            if !live() {
                return Err(io::Error::other("task cancelled"));
            }
            for _ in 0..delay / 50 {
                if !live() {
                    return Err(io::Error::other("task cancelled"));
                }
                let Ok(slice) = remaining(until, 50) else {
                    break 'attempt;
                };
                std::thread::sleep(slice);
            }
            if Instant::now() >= until {
                break;
            }
            if !live() {
                return Err(io::Error::other("task cancelled"));
            }
            let before = sample();
            let dex = before.root.is_some() && handshake_until(&root, false, until).is_ok();
            let native =
                !frozen || (before.freezer.is_some() && handshake_until(&cg, true, until).is_ok());
            if dex && native {
                if frozen
                    && [".cgroup_freezer_tainted", ".cgroup_attempt_failed"]
                        .iter()
                        .any(|name| run.join(name).try_exists().unwrap_or(true))
                {
                    reason = "tainted";
                    break;
                }
                if (frozen || pin.try_exists()?)
                    && (!pin.try_exists()?
                        || crate::unixsock::guard_pin::run_until(
                            &env("SB_ROOT_SOCKET"),
                            &env("SPEEDBACKUP_RUN_TMPDIR"),
                            until,
                        ) != 0)
                {
                    reason = "session_mismatch";
                    break;
                }
                if prewarm
                    && !requested
                    && live()
                    && (!cg.exists() || handshake_until(&cg, true, until).is_err())
                {
                    let blocked = [
                        ".cgroup_freezer_tainted",
                        ".cgroup_attempt_failed",
                        ".cgroup_freezer_warning",
                    ]
                    .iter()
                    .any(|name| run.join(name).try_exists().unwrap_or(true));
                    if !blocked {
                        requested = true;
                        let result = repair_until(false, until).unwrap_or("unavailable");
                        diagnostic(json!({"event":"task_prewarm","phase":phase,"result":result}));
                    }
                }
                if before != sample() {
                    continue;
                }
                if frozen && previous.is_some_and(|old| old != before) {
                    reason = "lease_changed";
                    break;
                }
                if !live() {
                    return Err(io::Error::other("task cancelled"));
                }
                diagnostic(
                    json!({"event":"task_recovered","phase":phase,"elapsedMs":start.elapsed().as_millis(),"frozen":frozen}),
                );
                return Ok(before);
            }
            if !requested && delay >= 250 {
                requested = true;
                // A freezer holding a writer/reader lease cannot be recreated
                // as if it still held that lease. Fence the item instead.
                if !dex {
                    let result = repair_until(true, until).unwrap_or("unavailable");
                    diagnostic(json!({"event":"task_watchdog","phase":phase,"result":result}));
                }
            }
            if start.elapsed() >= Duration::from_secs(5) {
                break;
            }
        }
        diagnostic(json!({"event":"task_blocked","phase":phase,"reason":reason,"frozen":frozen}));
        Err(io::Error::other(reason))
    }
}

pub fn snapshot(dir: &Path, alive: bool) -> Value {
    let mut data: Value = fs::read(dir.join("daemons.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    if !alive {
        for key in ["rust", "dex", "services"] {
            let mut components = data[key]["components"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            components.retain(Value::is_object);
            for component in &mut components {
                component["status"] = json!("unknown");
                component["reason"] = json!("monitor_stopped");
                component["pid"] = Value::Null;
                component["startTime"] = Value::Null;
                component["handshakeRttMs"] = Value::Null;
            }
            data[key] = json!({"status":"offline","reason":"monitor_stopped","components":components,"failures":[{"name":"Health monitor","reason":"monitor_stopped"}]});
        }
    }
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restore_admission_requires_the_same_held_freezer() {
        let old = TaskFence {
            root: Some((1, 2, 3, 4)),
            freezer: Some((5, 6, 7, 8)),
        };
        let new = TaskFence {
            freezer: Some((5, 9, 7, 8)),
            ..old
        };
        assert!(old.admits_clear(old, true));
        assert!(!new.admits_clear(old, true));
        assert!(new.admits_clear(old, false));
        assert!(!new.admits_clear(
            TaskFence {
                freezer: None,
                ..old
            },
            true
        ));
        assert!(!old.admits_clear(TaskFence { root: None, ..old }, false));
        let successor = TaskFence {
            root: Some((99, 98, 97, 96)),
            ..old
        };
        assert!(successor.accepts_after_write(old, false));
        assert!(!successor.accepts_after_write(old, true));
        assert!(!successor.admits_clear(old, false));
        assert!(!TaskFence { root: None, ..old }.accepts_after_write(old, false));
    }
    #[test]
    fn retry_is_failure_only_and_closed_menu_revokes_repair() {
        let mut retry = Retry::default();
        for _ in 0..20 {
            retry.update(true);
        }
        assert!(retry
            .due
            .is_some_and(|t| t.duration_since(Instant::now()).as_secs() <= 60));
        retry.update(false);
        assert!(retry.due.is_none());
        assert_eq!(retry.failures, 0);
        let menu = IdleRepair::open();
        let permit = menu.0.clone();
        let check = menu.observer();
        let mut view = json!({"daemons":{"dex":{"failures":[{"name":"RootDaemon","attempt":2}]}}});
        assert!(!failing(&view, "dex", "RootDaemon"));
        view["daemons"]["dex"]["failures"][0]["attempt"] = json!(3);
        assert!(failing(&view, "dex", "RootDaemon"));
        drop(menu);
        check(&view);
        assert!(permit.lock().unwrap().is_none());
    }
    #[test]
    fn monitor_failure_preserves_components_and_marks_all_groups_offline() {
        let dir = std::env::temp_dir().join(format!("sb-review-monitor-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let stale = json!({"services":{"status":"ready","components":[{"name":"SMB publisher","status":"ready","pid":123,"handshakeRttMs":1.25}]}});
        fs::write(dir.join("daemons.json"), stale.to_string()).unwrap();
        let failed = snapshot(&dir, false);
        for kind in ["rust", "dex", "services"] {
            assert_eq!(failed[kind]["status"], "offline");
            assert_eq!(failed[kind]["reason"], "monitor_stopped");
        }
        assert_eq!(failed["services"]["components"][0]["name"], "SMB publisher");
        assert_eq!(failed["services"]["components"][0]["status"], "unknown");
        assert!(failed["services"]["components"][0]["pid"].is_null());
        assert!(failed["services"]["components"][0]["handshakeRttMs"].is_null());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn rtt_is_only_exposed_for_successful_core_handshakes() {
        let mut d = Daemon {
            dirty: false,
            name: "cgfreezer",
            record: false,
            kind: "rust",
            path: PathBuf::new(),
            key: Some((1, 2)),
            pid: None,
            state: json!({"status":"ready","handshakeRttMs":0.125}),
        };
        assert_eq!(
            aggregate(std::slice::from_ref(&d))["rust"]["components"][0]["handshakeRttMs"],
            0.125
        );
        for status in ["offline", "checking", "idle", "unknown"] {
            d.state["status"] = json!(status);
            assert!(
                aggregate(std::slice::from_ref(&d))["rust"]["components"][0]["handshakeRttMs"]
                    .is_null()
            );
        }
        d.state["status"] = json!("ready");
        d.record = true;
        assert!(aggregate(&[d])["rust"]["components"][0]["handshakeRttMs"].is_null());
    }
    #[test]
    fn inactive_optional_is_visible_without_failing_summary() {
        let d = Daemon {
            dirty: false,
            name: "File broker",
            record: true,
            kind: "rust",
            path: PathBuf::new(),
            key: None,
            pid: None,
            state: json!({"status":"offline","reason":"process_exited"}),
        };
        let data = aggregate(&[d]);
        assert_eq!(data["rust"]["status"], "ready");
        assert_eq!(data["rust"]["components"][0]["status"], "idle");
        assert_eq!(data["rust"]["components"][0]["name"], "File broker");
        assert_eq!(data["rust"]["failures"], json!([]));
    }
    #[test]
    fn refresh_missing_core_cannot_keep_green() {
        let mut d = Daemon {
            dirty: true,
            name: "RootDaemon",
            record: false,
            kind: "dex",
            path: PathBuf::new(),
            key: Some((1, 2)),
            pid: None,
            state: json!({"status":"ready","reason":""}),
        };
        refresh_daemon(&mut d);
        assert_eq!(d.state["status"], "offline");
        assert_eq!(d.state["reason"], "process_exited");
    }
    #[test]
    #[ignore = "controlled Android integration fixture"]
    fn lifecycle_aggregate_android() {
        use std::{
            process::{Command, Stdio},
            thread,
            time::{Duration, Instant},
        };
        let base = PathBuf::from(format!(
            "/data/local/tmp/sb-convergence-health-{}",
            std::process::id()
        ));
        fs::create_dir_all(&base).unwrap();
        let dir = base.join("health");
        fs::create_dir_all(&dir).unwrap();
        std::env::set_var("SPEEDBACKUP_RUN_TMPDIR", &base);
        for (key, rust) in [
            ("SPEEDBACKUP_CGROUP_FREEZER_SOCKET", true),
            ("SPEEDBACKUP_DEX_HEALTH_SOCKET", false),
        ] {
            let path = base.join(if rust { "rust.sock" } else { "dex.sock" });
            std::env::set_var(key, &path);
            let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
            thread::spawn(move || {
                // Both sockets fail the initial handshake without changing inode.
                for (attempt, stream) in listener.incoming().enumerate() {
                    let mut stream = stream.unwrap();
                    let mut input = [0u8; 32];
                    let _ = stream.read(&mut input);
                    if attempt == 0 {
                        continue;
                    }
                    let _ = stream.write_all(if rust {
                        b"CGFREEZER_DAEMON_PONG ok=true pid=123\n"
                    } else {
                        b"RESULT 0 OK\n5\nPONG\n"
                    });
                }
            });
        }
        let spawn = || {
            OwnedChild::spawn(
                Command::new("/system/bin/sleep")
                    .arg("120")
                    .stderr(Stdio::null())
                    .stdin(Stdio::null())
                    .stdout(Stdio::null()),
            )
            .unwrap()
        };
        let mut rust = spawn();
        let mut dex = spawn();
        register_process("ui_relay", rust.id()).unwrap();
        register_process("wifi_watcher", dex.id()).unwrap();
        let watch = start(&dir).unwrap();
        let wait = |kind: &str, status: &str, name: Option<&str>| {
            let until = Instant::now() + Duration::from_secs(4);
            loop {
                let data = snapshot(&dir, true);
                if data[kind]["status"] == status
                    && name.is_none_or(|name| {
                        data[kind]["failures"]
                            .as_array()
                            .is_some_and(|f| f.iter().any(|v| v["name"] == name))
                    })
                {
                    break;
                }
                assert!(Instant::now() < until, "expected {kind} {status}: {data}");
                thread::sleep(Duration::from_millis(10));
            }
        };
        wait("rust", "offline", Some("cgfreezer"));
        wait("dex", "offline", Some("RootDaemon"));
        wait("rust", "ready", None);
        wait("dex", "ready", None);
        let data = snapshot(&dir, true);
        assert_eq!(
            ["rust", "dex", "services"]
                .iter()
                .map(|k| data[k]["components"].as_array().unwrap().len())
                .sum::<usize>(),
            13
        );
        assert!(data["rust"]["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["name"] == "TTY relay"
                && v["pid"] == rust.id()
                && v["verification"] == "process"));
        let stopped = snapshot(&dir, false);
        for kind in ["rust", "dex", "services"] {
            for component in stopped[kind]["components"].as_array().unwrap() {
                assert_eq!(component["status"], "unknown");
                assert!(component["pid"].is_null());
            }
        }
        // A rename event must re-read even if dev/inode did not change.
        let record = base.join(".health-service-ui_relay");
        let moved = base.join("record-move");
        fs::write(&record, format!("{} invalid-start\n", rust.id())).unwrap();
        fs::rename(&record, &moved).unwrap();
        fs::rename(&moved, &record).unwrap();
        wait("rust", "offline", Some("TTY relay"));
        register_process("ui_relay", rust.id()).unwrap();
        wait("rust", "ready", None);
        rust.kill().unwrap();
        rust.wait().unwrap();
        wait("rust", "offline", Some("TTY relay"));
        wait("dex", "ready", None);
        rust = spawn();
        register_process("ui_relay", rust.id()).unwrap();
        wait("rust", "ready", None);
        dex.kill().unwrap();
        dex.wait().unwrap();
        wait("dex", "offline", Some("Wi-Fi watcher"));
        wait("rust", "ready", None);
        fs::remove_file(base.join(".health-service-wifi_watcher")).unwrap();
        wait("dex", "ready", None);
        retire_service("ui_relay", "1", "invalid");
        assert!(record.exists());
        retire_service(
            "ui_relay",
            &rust.id().to_string(),
            &identity(rust.id() as i32).unwrap(),
        );
        assert!(!record.exists());
        rust.kill().unwrap();
        rust.wait().unwrap();
        wait("rust", "ready", None);
        let wrong = base.join(".health-service-webdav_daemon");
        fs::write(&wrong, format!("{} invalid-start\n", std::process::id())).unwrap();
        wait("dex", "offline", Some("WebDAV daemon"));
        fs::remove_file(wrong).unwrap();
        wait("dex", "ready", None);
        assert_eq!(snapshot(&dir, false)["rust"]["status"], "offline");
        drop(watch);
        thread::sleep(Duration::from_millis(50));
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    #[ignore = "requires staged classes.dex in a private Android test directory"]
    fn idle_daemon_recovery_android() {
        use std::process::{Command, Stdio};
        let run = std::env::current_dir().unwrap();
        assert!(
            run.parent() == Some(Path::new("/data/local/tmp"))
                && run
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("sbcargo.")
        );
        assert!(run.join("classes.dex").is_file());
        let socket = run.join(".rd.sock");
        let cg = run.join("cg.sock");
        let pid_file = run.join(".speedbackup_root_daemon.pid");
        let owner = std::process::id().to_string();
        for (key, path) in [
            ("CLASSPATH", run.join("classes.dex")),
            ("SPEED_DEBUG_RUN_DIR", run.clone()),
            ("SPEEDBACKUP_RUN_TMPDIR", run.clone()),
            ("SB_ROOT_SOCKET", socket.clone()),
            ("_ROOT_DAEMON_PID_FILE", pid_file.clone()),
            ("SPEEDBACKUP_CGROUP_FREEZER_SOCKET", cg.clone()),
        ] {
            std::env::set_var(key, path);
        }
        std::env::set_var("SPEEDBACKUP_MAIN_PID", &owner);
        std::env::set_var("SPEEDBACKUP_NATIVE_PREWARM_ENABLED", "1");
        let wait = |path: &Path, rust: bool, old: i32| {
            let deadline = Instant::now() + Duration::from_secs(14);
            loop {
                if let Ok((p, _)) = handshake(path, rust) {
                    if p.pid != old {
                        return p;
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "no healthy replacement for {path:?}"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        };
        // Start a peer outside the JVM, then leave its socket behind on SIGKILL.
        let mut inherited = Command::new(run.join("speednative"))
            .args(["cgfreezer", "daemon"])
            .arg(&cg)
            .env("SPEEDBACKUP_FREEZER_OWNER_PID", &owner)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        assert_eq!(wait(&cg, true, 0).pid as u32, inherited.id());
        let mut child = Command::new("/system/bin/app_process")
            .args([
                "/system/bin",
                "com.xayah.dex.SpeedBackupRootDaemon",
                "daemonunix",
                socket.to_str().unwrap(),
                "1800",
                &owner,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        fs::write(&pid_file, child.id().to_string()).unwrap();
        let dex = wait(&socket, false, 0);
        assert_eq!(dex.pid as u32, child.id());
        let peer = wait(&cg, true, 0);
        assert_eq!(peer.pid as u32, inherited.id());
        assert_eq!(repair(false).unwrap(), "child_unconfirmed");
        inherited.kill().unwrap();
        inherited.wait().unwrap();
        assert!(cg.exists());
        // The JVM's asynchronous prewarm can already own the replacement
        // when this request arrives. Require a healthy new peer in both cases.
        let response = repair(false).unwrap();
        assert!(matches!(response, "child_started" | "child_unconfirmed"));
        let first = wait(&cg, true, peer.pid);
        eprintln!("FREEZER_RECOVERY_REPLY {response}");
        eprintln!(
            "STALE_SOCKET_OK inherited={} replacement={}",
            peer.pid, first.pid
        );
        let dir = run.join("real-health");
        fs::create_dir(&dir).unwrap();
        std::env::set_var("SPEEDBACKUP_DEX_HEALTH_SOCKET", &socket);
        std::env::set_var("SPEEDBACKUP_REMOTE_HEALTH_DIR", &dir);
        let _monitor = start(&dir).unwrap();
        let active = TaskFence::check(None, false, true, "backup_begin", || true).unwrap();
        assert!(
            TaskFence::check(Some(active), false, false, "restore_before_clear", || false).is_err()
        );
        let recover = |old: i32| {
            let menu = IdleRepair::open();
            let observe = menu.observer();
            let until = Instant::now() + Duration::from_secs(16);
            loop {
                let data = snapshot(&dir, true);
                if data["dex"]["status"] == "ready"
                    && data["rust"]["status"] == "ready"
                    && data["rust"]["components"][0]["pid"]
                        .as_i64()
                        .is_some_and(|pid| pid != old as i64)
                {
                    let started = Instant::now();
                    drop(menu);
                    eprintln!("IDLE_CLOSE_MS={}", started.elapsed().as_millis());
                    return wait(&cg, true, old);
                }
                assert!(Instant::now() < until, "daemon recovery failed {data}");
                observe(&json!({"daemons":data}));
                std::thread::sleep(Duration::from_millis(80));
            }
        };
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(repair(true).unwrap(), "pid_present");
        assert_eq!(repair(false).unwrap(), "child_unconfirmed");
        assert_eq!(wait(&cg, true, 0).pid, first.pid);
        let cmd = fs::read(format!("/proc/{}/cmdline", first.pid)).unwrap();
        assert!(cmd
            .split(|b| *b == 0)
            .any(|a| a == cg.as_os_str().as_encoded_bytes()));
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
        assert_eq!(
            crate::eventwait::stream_wait::run(&[
                "terminate-job".into(),
                first.pid.to_string(),
                format!("{}:{}", boot.trim(), first.start_time)
            ]),
            0
        );
        std::thread::sleep(Duration::from_millis(400));
        let second = recover(first.pid);
        assert_eq!(wait(&socket, false, 0).pid, dex.pid);
        child.kill().unwrap(); // Deliberately leave a zombie until the watchdog restarts it.
        std::thread::sleep(Duration::from_millis(100));
        let watchdog = run.join(".speedbackup_dex_watchdog");
        fs::create_dir_all(&watchdog).unwrap();
        let lock = fs::File::create(watchdog.join("rootdex.lock")).unwrap();
        lock.lock().unwrap();
        let t = Instant::now();
        assert!(repair(true).is_err());
        assert!(t.elapsed() < Duration::from_secs(1));
        eprintln!("WATCHDOG_BUSY_MS={}", t.elapsed().as_millis());
        drop(lock);
        assert_eq!(repair(true).unwrap(), "watchdog_started");
        let replaced = TaskFence::check(Some(active), false, true, "backup_end", || true).unwrap();
        assert!(!active.same_root(replaced));
        assert!(replaced.accepts_after_write(active, false));
        assert!(!replaced.accepts_after_write(active, true));
        let new = wait(&socket, false, dex.pid);
        assert!(Path::new(&format!("/proc/{}", dex.pid)).exists());
        child.wait().unwrap();
        let third = recover(second.pid);
        assert_eq!(
            crate::unixsock::guard_pin::run(socket.to_str().unwrap(), run.to_str().unwrap()),
            0
        );
        let pinned = TaskFence::check(None, true, true, "restore_before_clear", || true).unwrap();
        assert_eq!(
            TaskFence::check(Some(pinned), true, true, "restore_after_clear", || true).unwrap(),
            pinned
        );
        let pin = run.join(".cgroup_integrity_pin");
        fs::write(&pin, b"invalid-session").unwrap();
        assert!(
            TaskFence::check(Some(pinned), true, true, "restore_after_write", || true).is_err()
        );
        assert_eq!(fs::read(&pin).unwrap(), b"invalid-session");
        fs::remove_file(&pin).unwrap();
        eprintln!("TASK_RECOVERY_OK changed_root=true cancelled=true stale_pin_rejected=true");
        eprintln!(
            "HEAL_OK root={}=>{} freezer={}=>{}=>{}",
            dex.pid, new.pid, first.pid, second.pid, third.pid
        );
        assert!(fs::read_to_string(run.join("daemon_health.log"))
            .unwrap()
            .contains("FREEZER_RECOVERY"));
    }

    #[test]
    #[ignore = "controlled Android integration fixture"]
    fn fixture() {
        let path = std::env::var("SB_TEST_DAEMON_SOCKET").unwrap();
        assert!(path.starts_with("/data/local/tmp/sb-convergence-"));
        let rust = std::env::var("SB_TEST_DAEMON_KIND").unwrap() == "rust";
        let _ = fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut input = [0u8; 32];
                let _ = stream.read(&mut input);
                let _ = stream.write_all(if rust {
                    b"CGFREEZER_DAEMON_PONG ok=true pid=123\n"
                } else {
                    b"RESULT 0 OK\n5\nPONG\n"
                });
            }
        });
        let mut stop = String::new();
        let _ = io::stdin().read_line(&mut stop);
        std::process::exit(0);
    }
}

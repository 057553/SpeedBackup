//! Root-owned job supervisor. The Android Activity is a disposable view, never
//! the owner of the worker or its output pipe. The confirmed restore-result endpoint
//! can request one fixed reboot action; no endpoint accepts arbitrary commands.
use super::*;
#[path = "console_live.rs"]
mod console_live;
#[path = "console_progress.rs"]
mod console_progress;
use std::collections::VecDeque;
use std::os::fd::{FromRawFd, IntoRawFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::sync::{mpsc, Arc, Condvar, Mutex};
fn base_path() -> &'static str {
    speedbackup_native_rs::host_path!("/.speedbackup/console")
}
const CAP: usize = 8 * 1024 * 1024;
unsafe extern "C" {
    fn setsid() -> i32;
    pub(super) fn flock(fd: i32, op: i32) -> i32;
    pub(super) fn getuid() -> u32;
    fn mkfifo(p: *const std::ffi::c_char, m: u32) -> i32;
    fn getsockopt(fd: i32, l: i32, o: i32, v: *mut std::ffi::c_void, n: *mut u32) -> i32;
}
enum OriginRequest<'a> {
    Probe,
    Notification,
    DesktopRebind { peer: u32, start: &'a str },
}

// None means the server could not be reached before any request was written.
// All later errors are terminal for this request, including a lost acknowledgement.
fn origin_request(request: OriginRequest<'_>) -> io::Result<Option<String>> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    let owner = std::process::id().to_string();
    let Some(name) = std::env::var_os("SPEEDBACKUP_WEB_ORIGIN_SOCKET") else {
        return Ok(None);
    };
    let name = name.to_str().ok_or_else(|| err("origin scope"))?;
    if name != format!("sb-web-origin-{owner}-1005-1") {
        return Err(err("origin scope"));
    }
    let stat = fs::read_to_string("/proc/self/stat")?;
    let start =
        speedbackup_native_rs::proc_stat::starttime(&stat).ok_or_else(|| err("origin identity"))?;
    let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
    let mut socket = match UnixStream::connect_addr(&address) {
        Ok(socket) => socket,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e),
    };
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    if root_peer(&socket).is_none() {
        return Err(err("origin peer"));
    }
    match request {
        OriginRequest::Probe => writeln!(socket, "{owner}:{start} PROBE")?,
        OriginRequest::Notification => writeln!(socket, "{owner}:{start} HOST_OPEN")?,
        OriginRequest::DesktopRebind {
            peer,
            start: peer_start,
        } => writeln!(
            socket,
            "{owner}:{start} REBIND_LAUNCHER {peer} {peer}:{peer_start}"
        )?,
    }
    let mut answer = String::new();
    socket.take(161).read_to_string(&mut answer)?;
    if answer.len() > 160 || !answer.ends_with('\n') {
        return Err(err("origin incomplete reply"));
    }
    answer.pop();
    Ok(Some(answer))
}
fn notification_origin_gate() -> io::Result<bool> {
    Ok(origin_request(OriginRequest::Notification)?.as_deref() == Some("OK"))
}

fn console_diagnostic(args: std::fmt::Arguments<'_>) {
    let _ = writeln!(io::stderr().lock(), "{args}");
}

fn rebind_origin(exe: &Path, peer: u32, start: &str) -> Option<String> {
    let timer = Instant::now();
    {
        // The resident Dex validates the foreground launcher, owner, ancestry and task token,
        // including during the interval before Binder reports a dead Activity.
        match origin_request(OriginRequest::DesktopRebind { peer, start }) {
            Ok(Some(reply)) if reply == "OK" => {
                console_diagnostic(format_args!(
                    "CONSOLE_REBIND route=resident success=true elapsed_ms={}",
                    timer.elapsed().as_millis()
                ));
                return None;
            }
            Ok(None) => {}                                 // no send
            Ok(Some(reply)) if reply == "USE_HELPER" => {} // explicit pre-mutation delegation
            result => {
                let reason = match result.as_ref().ok().and_then(Option::as_deref) {
                    Some("DENIED") => "ORIGIN_DENIED",
                    Some(
                        s @ ("SCREEN_LOCKED"
                        | "SCREEN_OFF"
                        | "INVOKER_CHANGED"
                        | "INVOKER_UNAVAILABLE"
                        | "FOREGROUND_ABSENT"
                        | "FOREGROUND_CHANGED"),
                    ) => s,
                    _ => "ORIGIN_ERROR",
                };
                console_diagnostic(format_args!(
                    "CONSOLE_REBIND route=resident success=false reason={reason} elapsed_ms={}",
                    timer.elapsed().as_millis()
                ));
                return Some(reason.to_owned());
            }
        }
    }
    let parent = exe.parent()?;
    match bounded_output(
        Command::new("/system/bin/app_process")
            .current_dir("/")
            .env("CLASSPATH", parent.join("classes.dex"))
            .args([
                "/system/bin",
                "com.xayah.dex.AppListReturn",
                "--rebind-origin",
                &peer.to_string(),
                &format!("{peer}:{start}"),
            ]),
        5,
    ) {
        Ok((status, reply))
            if !status.success()
                && matches!(
                    reply.trim(),
                    "SCREEN_LOCKED"
                        | "SCREEN_OFF"
                        | "INVOKER_CHANGED"
                        | "INVOKER_UNAVAILABLE"
                        | "FOREGROUND_ABSENT"
                        | "FOREGROUND_CHANGED"
                        | "DENIED"
                        | "ERROR"
                ) =>
        {
            let reason = match reply.trim() {
                "DENIED" => "ORIGIN_DENIED",
                "ERROR" => "ORIGIN_ERROR",
                v => v,
            };
            console_diagnostic(format_args!(
                "CONSOLE_REBIND route=helper success=false reason={reason} elapsed_ms={}",
                timer.elapsed().as_millis()
            ));
            return Some(reason.to_owned());
        }
        Ok((status, _)) => {
            console_diagnostic(format_args!(
                "CONSOLE_REBIND route=helper success={} exit={:?} signal={:?} elapsed_ms={}",
                status.success(),
                status.code(),
                status.signal(),
                timer.elapsed().as_millis()
            ));
            if status.signal().is_some() {
                super::super::crash_diagnostics::capture_console();
            }
        }
        Err(e) => console_diagnostic(format_args!(
            "CONSOLE_REBIND route=helper helper_unavailable reason={e} elapsed_ms={}",
            timer.elapsed().as_millis()
        )),
    }
    None
}
fn private(p: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(p)?;
    if !m.is_dir()
        || m.uid() != 0
        || m.mode() & 0o777 != 0o700
        || !speedbackup_native_rs::host_identity(&p)?
    {
        return Err(err("console private directory"));
    }
    Ok(())
}
pub(super) fn detached_menu() -> bool {
    std::env::var("SPEEDBACKUP_CONSOLE_DIR")
        .is_ok_and(|dir| rpc_at(Path::new(&dir), "VIEW_STATUS", 64).is_ok_and(|v| v == "FAILED"))
}
pub(super) fn managed() -> bool {
    std::env::var_os("SPEEDBACKUP_CONSOLE_DIR").is_some_and(|value| {
        let dir = Path::new(&value);
        let base = Path::new(base_path());
        // The supervisor canonicalizes its directory before exporting it.
        // Accept Android's owner-user alias while retaining private-dir validation.
        dir.ancestors()
            .skip(1)
            .any(|parent| speedbackup_native_rs::host_resolved_matches(base, parent))
            && private(dir).is_ok()
    })
}
fn language_lock(dir: &Path) -> io::Result<File> {
    private(dir)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join("language-lock"))?;
    if unsafe { flock(file.as_raw_fd(), 2) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}
pub(super) fn queue_language(dir: &Path, value: &str) -> io::Result<()> {
    let _lock = language_lock(dir)?;
    if !matches!(value, "zh-Hant" | "zh-Hans") {
        return Err(err("invalid language"));
    }
    super::super::publish_file::publish_bytes_guarded(
        value.as_bytes(),
        &dir.join("pending-language"),
        Some(0o600),
        false,
        &mut || private(dir),
    )
    .map(|_| ())
}
pub(super) fn pending_language() -> io::Result<Option<(PathBuf, String, File)>> {
    if !managed() {
        return Ok(None);
    }
    let dir = PathBuf::from(std::env::var("SPEEDBACKUP_CONSOLE_DIR").unwrap_or_default());
    let lock = language_lock(&dir)?;
    let path = dir.join("pending-language");
    let m = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !m.is_file() || m.uid() != 0 || m.len() > 7 {
        return Err(err("invalid language marker"));
    }
    let (value, _) = read(&path)?;
    if !matches!(value.as_str(), "zh-Hant" | "zh-Hans") {
        return Err(err("invalid pending language"));
    }
    Ok(Some((path, value, lock)))
}
fn rpc_at(dir: &Path, line: &str, limit: usize) -> io::Result<String> {
    for attempt in 0..4 {
        private(dir)?;
        let mut s = UnixStream::connect(dir.join("control"))?;
        s.set_read_timeout(Some(Duration::from_secs(if line.starts_with("ICONS\t") {
            2
        } else {
            10
        })))?;
        s.set_write_timeout(Some(Duration::from_secs(2)))?;
        let sent = writeln!(s, "{line}").and_then(|_| s.shutdown(std::net::Shutdown::Write));
        // Unix sockets can deliver the explicit rejection followed by ECONNRESET.
        // Never replay a request whose execution status is ambiguous.
        let mut bytes = Vec::new();
        let received = s.take(limit as u64 + 1).read_to_end(&mut bytes);
        if bytes != b"ERROR busy" {
            sent?;
            received?;
        }
        let result = String::from_utf8(bytes).map_err(|_| err("invalid console reply"))?;
        if result.trim() == "ERROR busy" && attempt < 3 {
            std::thread::sleep(Duration::from_millis(25 << attempt));
            continue;
        }
        if result == "ERROR command" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "legacy console command",
            ));
        }
        if result.is_empty() || result.len() > limit || result.starts_with("ERROR") {
            return Err(err("console control failed"));
        }
        return Ok(result);
    }
    Err(err("console busy"))
}
pub(super) struct Page {
    dir: PathBuf,
    id: String,
    handoff: &'static str,
}
impl Page {
    pub(super) fn register(url: &str, review_output: bool) -> io::Result<Option<Self>> {
        Self::register_policy(url, if review_output { "review" } else { "direct" })
    }
    pub(super) fn register_modal(url: &str) -> io::Result<Option<Self>> {
        Self::register_policy(url, "modal")
    }
    fn register_policy(url: &str, policy: &str) -> io::Result<Option<Self>> {
        if !managed() {
            return Ok(None);
        }
        let dir = PathBuf::from(std::env::var("SPEEDBACKUP_CONSOLE_DIR").unwrap_or_default());
        let id = random_hex()?;
        rpc_at(&dir, &format!("PAGE\t{id}\t{url}\t{}", policy), 64)?;
        // Own DONE immediately, including failures while recording the page.
        let page = Self {
            dir,
            id,
            handoff: "",
        };
        crate::speedscan::publish_file::publish_bytes_guarded(
            format!("{}\n{url}\n", page.id).as_bytes(),
            &page.dir.join("page"),
            Some(0o600),
            false,
            &mut || Ok(()),
        )?;
        Ok(Some(page))
    }
    pub(super) fn return_to_menu(&mut self) {
        self.handoff = "\treturn";
    }
    pub(super) fn cancel_selection(&mut self) {
        self.handoff = "\tselection-cancel";
    }
    pub(super) fn acknowledge_remote_cancel(&mut self) -> bool {
        let accepted = rpc_at(
            &self.dir,
            &format!("DONE\t{}\tremote-manage-cancel", self.id),
            64,
        )
        .is_ok_and(|reply| reply == "CANCELLED");
        if accepted {
            self.id.clear();
        }
        accepted
    }
}
impl Drop for Page {
    fn drop(&mut self) {
        self.finish();
    }
}
impl Page {
    pub(super) fn finish(&mut self) {
        if !self.id.is_empty() {
            if rpc_at(&self.dir, &format!("DONE\t{}{}", self.id, self.handoff), 64).is_ok() {
                self.id.clear();
            }
        }
    }
}
pub(super) fn icons(user: &str, packages: &[&str]) -> io::Result<String> {
    rpc_at(
        Path::new(
            &std::env::var("SPEEDBACKUP_CONSOLE_DIR").map_err(|_| err("console unavailable"))?,
        ),
        &format!("ICONS\t{user}\t{}", packages.join("\t")),
        6 * 1024 * 1024,
    )
}
struct Ui {
    page: Option<(String, String)>,
    modal: bool,
    revision: u64,
    reopen: u64,
    attached: bool,
    stop: bool,
    held: bool,
    seen_page: bool,
    last_output: u64,
    handoff: Option<Instant>,
    notification_reopen: Option<(u64, Instant)>,
    ready_reopen: Option<u64>,
}
impl Ui {
    // Preserve only the existing pixels, never a dead editor URL. Reopen,
    // cancellation and worker completion always remain able to show the console.
    fn returning(&self) -> bool {
        self.handoff
            .is_some_and(|deadline| deadline > Instant::now())
    }
}
struct Output {
    live: console_live::Live,
    bytes: VecDeque<u8>,
    end: u64,
    rc: Option<i32>,
    progress: String,
    revision: u64,
    stop_status: String,
    history_failed: bool,
    tool: Option<ShortTool>,
    operation_outcome: String,
    backup_restore_active: bool,
    failure: Option<(u8, String)>,
    result_notes: Vec<String>,
    restore_receipt: String,
    tracker: console_progress::ConsoleProgress,
}
enum ServerEvent {
    Connection(UiStream),
    Changed,
}
struct Shared {
    dir: PathBuf,
    terminal_nonhost: bool,
    guard: Mutex<(bool, bool)>,
    guard_wake: Condvar,
    view: Mutex<&'static str>,
    view_wake: Condvar,
    history_view: Mutex<Option<u64>>,
    history: Option<File>,
    output: Mutex<Output>,
    wake: Condvar,
    ui_signal: mpsc::SyncSender<()>,
    server_signal: mpsc::SyncSender<ServerEvent>,
    ui: Mutex<Ui>,
    worker: Mutex<Option<String>>,
    stopping: std::sync::atomic::AtomicBool,
}
fn append(s: &Shared, bytes: &[u8]) {
    let mut o = s
        .output
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !o.history_failed {
        if let Some(file) = &s.history {
            if file.write_all_at(bytes, o.end).is_err() {
                o.history_failed = true;
            }
        }
    }
    o.end += bytes.len() as u64;
    o.bytes.extend(bytes);
    let n = o.bytes.len().saturating_sub(CAP);
    o.bytes.drain(..n);
    o.tracker
        .ingest_bytes(bytes, console_progress::proc_uptime_secs());
    s.wake.notify_all();
}
impl Shared {
    fn sync_guard(&self) {
        let output = self
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ui = self
            .ui
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = (output.rc.is_none(), ui.attached);
        let status = if output.rc.is_some() {
            "FINISHED"
        } else if !ui.attached {
            "FAILED"
        } else if ui.ready_reopen == Some(ui.reopen) {
            "READY"
        } else {
            "PENDING"
        };
        let mut view = self
            .view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *view != status {
            *view = status;
            self.view_wake.notify_all();
        }
        let mut guard = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard != next {
            *guard = next;
            self.guard_wake.notify_all();
        }
    }
}
fn drain(mut input: impl Read, s: Arc<Shared>) {
    let mut b = [0; 16384];
    let mut pending = Vec::new();
    loop {
        let n = match input.read(&mut b) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        pending.extend_from_slice(&b[..n]);
        loop {
            match std::str::from_utf8(&pending) {
                Ok(_) => {
                    append(&s, &pending);
                    pending.clear();
                    break;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    if valid > 0 {
                        append(&s, &pending[..valid]);
                        pending.drain(..valid);
                    }
                    if let Some(n) = e.error_len() {
                        append(&s, "�".as_bytes());
                        pending.drain(..n);
                    } else {
                        break;
                    }
                }
            }
        }
    }
    if !pending.is_empty() {
        append(&s, String::from_utf8_lossy(&pending).as_bytes());
    }
}
// Separate progress and log streams: a progress frame must never split a UTF-8
// sequence from stdout. CR frames replace this bounded snapshot, not log rows.
fn progress_snapshot(s: &Shared, line: &str) {
    if let Some(frame) = line.strip_prefix('\x1e') {
        let mut output = s
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if output.tracker.ingest_worker_frame(frame) {
            output.revision += 1;
            s.wake.notify_all();
        }
        return;
    }
    // Strip CSI controls for validation, including split terminal clear frames.
    let mut esc = 0;
    let mut visible = String::new();
    for c in line.chars() {
        match esc {
            1 => {
                esc = if c == '[' { 2 } else { 0 };
            }
            2 => {
                if ('@'..='~').contains(&c) {
                    esc = 0;
                }
            }
            _ => {
                if c == '\x1b' {
                    esc = 1;
                } else if !c.is_control() {
                    visible.push(c);
                }
            }
        }
    }
    if !visible.trim().is_empty()
        || ["\x1b[2K", "\x1b[0K", "\x1b[K"]
            .iter()
            .any(|clear| line.contains(clear))
    {
        let mut o = s
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if o.progress != visible {
            o.tracker
                .ingest_progress(&visible, console_progress::proc_uptime_secs());
            o.progress = visible;
            o.revision += 1;
            s.wake.notify_all();
        }
    }
}
fn complete_progress_bytes(bytes: &[u8]) -> usize {
    let mut offset = 0;
    while let Err(e) = std::str::from_utf8(&bytes[offset..]) {
        offset += e.valid_up_to();
        let Some(invalid) = e.error_len() else {
            return offset;
        };
        offset += invalid;
    }
    bytes.len()
}
#[test]
fn preserves_progress_after_invalid_utf8() {
    assert_eq!(complete_progress_bytes(&[0xe2, 65, 66, 0xe4, 0xb8]), 3);
    assert_eq!(
        complete_progress_bytes(&[0xe2, 65, 66, 0xe4, 0xb8, 0xad]),
        6
    );
}

fn drain_progress(mut input: File, s: Arc<Shared>) {
    let mut b = [0; 16384];
    let mut pending = Vec::new();
    let mut line = String::new();
    loop {
        let n = match input.read(&mut b) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        pending.extend_from_slice(&b[..n]);
        // Keep only an incomplete trailing sequence for the next read.
        let valid = complete_progress_bytes(&pending);
        for c in String::from_utf8_lossy(&pending[..valid]).chars() {
            if c == '\r' || c == '\n' {
                progress_snapshot(&s, &line);
                if c == '\n' && !line.is_empty() {
                    append(&s, format!("{line}\n").as_bytes());
                }
                line.clear();
            } else {
                line.push(c);
                if line.len() > 4096 {
                    line.clear();
                }
            }
        }
        pending.drain(..valid);
        debug_assert!(pending.len() <= 3);
        progress_snapshot(&s, &line);
    }
}
fn b64(b: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let a = c[0] as usize;
        let d = *c.get(1).unwrap_or(&0) as usize;
        let e = *c.get(2).unwrap_or(&0) as usize;
        o.push(T[a >> 2] as char);
        o.push(T[((a & 3) << 4) | (d >> 4)] as char);
        o.push(if c.len() > 1 {
            T[((d & 15) << 2) | (e >> 6)] as char
        } else {
            '='
        });
        o.push(if c.len() > 2 { T[e & 63] as char } else { '=' });
    }
    o
}
// A history page or a ring-buffer reconnect may begin inside an icon record.
fn inside_overlay_icon(file: &File, from: u64) -> io::Result<bool> {
    if from == 0 {
        return Ok(false);
    }
    let mut last = [0];
    file.read_exact_at(&mut last, from - 1)?;
    if last[0] == b'\n' {
        return Ok(false);
    }
    const PREFIX: &[u8] = b"WEBUI_EVENT OVERLAY_ICON\t";
    // Bounded by the shell producer's 64 KiB payload plus package and header.
    let start = from.saturating_sub(65536 + 512);
    let mut before = vec![0; (from - start) as usize];
    file.read_exact_at(&mut before, start)?;
    let line = match before.iter().rposition(|&b| b == b'\n') {
        Some(i) => start + i as u64 + 1,
        None if start == 0 => 0,
        None => return Ok(false),
    };
    let mut header = [0; PREFIX.len()];
    Ok(file.read_at(&mut header, line)? == header.len() && header == PREFIX)
}
// Byte cursors address only the current session archive. At most 64 KiB / 100
// newline-delimited records per call, with UTF-8 boundaries and no shared seek.
fn history_page(s: &Shared, request: &str) -> io::Result<String> {
    let (end, failed) = {
        let o = s
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (o.end, o.history_failed)
    };
    if failed {
        return Err(err("history storage unavailable"));
    }
    let file = s
        .history
        .as_ref()
        .ok_or_else(|| err("history unavailable"))?;
    let (back, cursor) = if request == "tail" {
        (true, end)
    } else if request == "head" {
        (false, 0)
    } else {
        let (mode, value) = request
            .split_once('\t')
            .ok_or_else(|| err("history cursor"))?;
        if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
            return Err(err("history cursor"));
        }
        let at = value.parse::<u64>().map_err(|_| err("history cursor"))?;
        if at > end {
            return Err(err("history cursor"));
        }
        (
            match mode {
                "before" => true,
                "after" => false,
                _ => return Err(err("history direction")),
            },
            at,
        )
    };
    let mut from = if back {
        cursor.saturating_sub(65536)
    } else {
        cursor
    };
    let stop = if back {
        cursor
    } else {
        cursor.saturating_add(65536).min(end)
    };
    let mut bytes = vec![0u8; (stop - from) as usize];
    file.read_exact_at(&mut bytes, from)?;
    if back {
        let mut lines = 0;
        let mut cut = 0;
        for i in (0..bytes.len()).rev() {
            if bytes[i] == b'\n' {
                lines += 1;
                if lines > 100 {
                    cut = i + 1;
                    break;
                }
            }
        }
        if cut == 0 && from > 0 {
            if let Some(i) = bytes.iter().position(|b| *b == b'\n') {
                if i + 1 < bytes.len() {
                    cut = i + 1;
                }
            }
        }
        while cut < bytes.len() && (bytes[cut] & 0xc0) == 0x80 {
            cut += 1;
        }
        from += cut as u64;
        bytes.drain(..cut);
    } else {
        let mut lines = 0;
        let mut keep = bytes.len();
        for (i, b) in bytes.iter().enumerate() {
            if *b == b'\n' {
                lines += 1;
                if lines == 100 {
                    keep = i + 1;
                    break;
                }
            }
        }
        // A history view constructs a new decoder for each page. Prefer a
        // complete last record, keeping partial pages only for very long lines.
        if stop < end && keep == bytes.len() && bytes.last() != Some(&b'\n') {
            if let Some(i) = bytes.iter().rposition(|&b| b == b'\n') {
                keep = i + 1;
            }
        }
        bytes.truncate(keep);
        if let Err(e) = std::str::from_utf8(&bytes) {
            if stop < end && e.error_len().is_none() {
                bytes.truncate(e.valid_up_to());
            }
        }
    }
    let icon_tail = inside_overlay_icon(file, from)?;
    Ok(format!(
        "{{\"iconTail\":{icon_tail},\"from\":{from},\"next\":{},\"total\":{end},\"data\":{}}}",
        from + bytes.len() as u64,
        json(&b64(&bytes))
    ))
}
fn url_valid(url: &str) -> bool {
    let Some((host, token)) = url.strip_prefix("unix://").and_then(|s| s.split_once("/#")) else {
        return false;
    };
    ui_name(host) && token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}
fn root_peer(s: &UnixStream) -> Option<u32> {
    let mut cred = [0u32; 3];
    let mut len = 12u32;
    if unsafe { getsockopt(s.as_raw_fd(), 1, 17, cred.as_mut_ptr().cast(), &mut len) == 0 }
        && len == 12
        && cred[1] == 0
    {
        Some(cred[0])
    } else {
        None
    }
}
fn control(
    listener: UnixListener,
    state: Arc<Shared>,
    icons: mpsc::SyncSender<(String, Vec<String>, mpsc::SyncSender<String>)>,
) {
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for c in listener.incoming() {
        let mut c = match c {
            Ok(stream) => stream,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) =>
            {
                continue
            }
            Err(e) => {
                super::ui_transport_error("console-accept", &e.to_string());
                if matches!(e.raw_os_error(), Some(9 | 22)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        let Some(peer) = root_peer(&c) else {
            continue;
        };
        if active.load(std::sync::atomic::Ordering::Relaxed) >= 8 {
            let _ = c.set_write_timeout(Some(Duration::from_millis(100)));
            let _ = (&c).write_all(b"ERROR busy");
            continue;
        }
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let active = active.clone();
        let state = state.clone();
        let icons = icons.clone();
        std::thread::spawn(move || {
            control_request(&mut c, state, icons, peer);
            active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
        });
    }
}
fn restore_reboot_receipt<'a>(o: &'a Output, u: &Ui, stopping: bool) -> &'a str {
    if !stopping && o.stop_status.is_empty() && !u.modal && !u.stop && (u.held || o.rc.is_some()) {
        &o.restore_receipt
    } else {
        ""
    }
}
fn take_restore_reboot(o: &mut Output, u: &Ui, stopping: bool, receipt: &str) -> bool {
    if receipt.is_empty() || restore_reboot_receipt(o, u, stopping) != receipt {
        return false;
    }
    o.restore_receipt.clear();
    o.revision += 1;
    true
}
#[cfg(not(test))]
fn reboot_device() -> io::Result<()> {
    let mut child = Command::new("/system/bin/svc")
        .args(["power", "reboot"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::spawn(move || {
        if !child.wait().is_ok_and(|s| s.success()) {
            ui_error("restore-reboot", "command_failed");
        }
    });
    Ok(())
}
#[cfg(test)]
fn reboot_device() -> io::Result<()> {
    Ok(())
} // Tests must never reboot their host.

pub(crate) fn short_action(action: &str) -> bool {
    matches!(
        action,
        "Stats_Dispatch"
            | "wifi"
            | "recover_wifi"
            | "Check_json"
            | "remote_network_diagnostics"
            | "convert"
    )
}
#[derive(Default)]
struct ShortTool {
    action: String,
    data: Option<serde_json::Value>,
    code: Option<i32>,
}
impl ShortTool {
    fn snapshot(&self, ready: bool) -> serde_json::Value {
        serde_json::json!({"action":self.action,"code":self.code,"data":if ready{self.data.as_ref()}else{None}})
    }
}
pub(crate) fn tool_event(action: &str, event: &str) {
    if let Ok(dir) = std::env::var("SPEEDBACKUP_CONSOLE_DIR") {
        if short_action(action) && managed() {
            if let Err(e) = rpc_at(Path::new(&dir), &format!("TOOL\t{action}\t{event}"), 128) {
                eprintln!("SHORT_TOOL_EVENT_FAILED action={action} error={e}");
            }
        }
    }
}
pub(crate) fn tool_result(action: &str, mut data: serde_json::Value) {
    if std::env::var("SB_NATIVE_TOOL").as_deref() != Ok(action) {
        return;
    }
    // Bound both the control frame and the APK result. Never truncate a UTF-8 row.
    if let Some(rows) = data.get_mut("items").and_then(|v| v.as_array_mut()) {
        let mut remaining = 768 * 1024usize;
        let shown = rows
            .iter()
            .take_while(|r| {
                if let Some(n) = remaining.checked_sub(r.to_string().len() + 1) {
                    remaining = n;
                    true
                } else {
                    false
                }
            })
            .count();
        let omitted = rows.len() - shown;
        rows.truncate(shown);
        data["omitted"] = omitted.into();
    }
    tool_event(action, &data.to_string())
}
#[test]
fn only_short_actions_use_cards() {
    for a in [
        "Stats_Dispatch",
        "wifi",
        "recover_wifi",
        "Check_json",
        "remote_network_diagnostics",
        "convert",
    ] {
        assert!(short_action(a));
    }
    for a in [
        "backup",
        "Restore",
        "check_file",
        "upload_current_backup",
        "delete_remote_uninstalled_apps",
        "Edit_remote_backups",
        "Json_refresh_menu",
    ] {
        assert!(!short_action(a));
    }
    let t = ShortTool {
        action: "wifi".into(),
        data: Some(serde_json::json!({"networks":2})),
        code: Some(1),
    };
    assert!(t.snapshot(false)["data"].is_null());
    assert_eq!(t.snapshot(true)["data"]["networks"], 2);
}
fn control_request(
    c: &mut UnixStream,
    state: Arc<Shared>,
    icons: mpsc::SyncSender<(String, Vec<String>, mpsc::SyncSender<String>)>,
    peer: u32,
) {
    let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = c.set_write_timeout(Some(Duration::from_secs(2)));
    let mut bytes = Vec::new();
    if (&mut *c).take(32769).read_to_end(&mut bytes).is_err() {
        return;
    }
    if bytes.len() > 32768
        && (!bytes.starts_with(b"TOOL\t")
            || (&mut *c)
                .take(1024 * 1024 - 32768)
                .read_to_end(&mut bytes)
                .is_err()
            || bytes.len() > 1024 * 1024)
    {
        return;
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return;
    };
    let f: Vec<_> = text.trim_end_matches('\n').split('\t').collect();
    let mut answer = "OK".to_string();
    match f.as_slice() {
        ["TOOL", action, event] if short_action(action) => {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if *event == "begin" {
                // End the menu-to-tool handoff only once a native card is ready.
                let mut u = state
                    .ui
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                u.handoff = None;
                u.revision += 1;
                drop(u);
                o.tool = Some(ShortTool {
                    action: action.to_string(),
                    ..Default::default()
                });
                o.failure = None;
                o.operation_outcome.clear();
                o.result_notes.clear();
            } else if let Some(tool) = o
                .tool
                .as_mut()
                .filter(|t| t.action == *action && t.code.is_none())
            {
                if let Ok(code) = event.parse::<i32>() {
                    tool.code = Some(code);
                } else if let Ok(data @ serde_json::Value::Object(_)) = serde_json::from_str(event)
                {
                    tool.data = Some(data);
                } else {
                    answer = "ERROR command".into();
                }
            } else {
                answer = "ERROR inactive".into();
            }
            o.revision += 1;
            state.wake.notify_all();
        }
        ["RESULT", "begin", kind @ ..] if matches!(kind, [] | ["backup"] | ["restore"]) => {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            o.live.begin(kind.first());
            o.backup_restore_active = !kind.is_empty();
            o.operation_outcome.clear();
            o.failure = None;
            o.result_notes.clear();
            o.restore_receipt.clear();
            o.progress.clear();
            o.tracker.reset();
            o.revision += 1;
            state.wake.notify_all();
        }
        ["RESULT", "note", detail] if !detail.is_empty() && valid_failure_detail(detail) => {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if o.result_notes.len() < 8 && !o.result_notes.iter().any(|note| note == detail) {
                o.result_notes.push((*detail).to_owned());
                o.revision += 1;
                state.wake.notify_all();
            }
        }
        ["RESULT", outcome @ ("failed" | "partial" | "failure-exit"), rc, detail] => {
            if let Some(code) = rc
                .parse::<u8>()
                .ok()
                .filter(|_| valid_failure_detail(detail))
            {
                let mut o = state
                    .output
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                // The outer shell can report the exit after the inner job's directory has been cleaned.
                // Keep its earlier, more specific result through detach/reattach until the user leaves.
                if *outcome != "failure-exit" || o.operation_outcome != "partial" {
                    o.operation_outcome = if *outcome == "partial" {
                        "partial"
                    } else {
                        "failed"
                    }
                    .into();
                }
                let failure = o.failure.get_or_insert_with(|| (code, String::new()));
                if code != 0 {
                    failure.0 = code;
                }
                if failure.1.is_empty() {
                    failure.1 = (*detail).to_owned();
                }
                o.revision += 1;
                state.wake.notify_all();
            } else {
                answer = "ERROR result".into();
            }
        }
        ["RESULT", outcome @ ("success" | "partial" | "failed" | "cancelled" | "clean-exit")] => {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            o.operation_outcome = (*outcome).to_owned();
            if matches!(*outcome, "success" | "cancelled" | "clean-exit") {
                o.failure = None;
            }
            o.revision += 1;
            state.wake.notify_all();
        }
        ["RESULT", "ssaid-changed"] => {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !state.stopping.load(std::sync::atomic::Ordering::SeqCst) && o.stop_status.is_empty()
            {
                match random_hex() {
                    Ok(id) => {
                        o.restore_receipt = id;
                        o.revision += 1;
                        state.wake.notify_all();
                    }
                    Err(_) => answer = "ERROR receipt".into(),
                }
            } else {
                answer = "ERROR stopping".into();
            }
        }
        ["TERMINAL_HOST"] => {
            answer = u8::from(state.terminal_nonhost).to_string();
        }
        ["PAGE", id, url, policy]
            if matches!(*policy, "review" | "direct" | "modal")
                && id.len() == 64
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && url_valid(url) =>
        {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let end = o.end;
            let mut u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            u.held = *policy == "review"
                && (o.tool.as_ref().is_some_and(|t| t.code.is_some())
                    || o.failure.is_some()
                    || (!u.returning() && u.seen_page && end > u.last_output));
            u.modal = *policy == "modal";
            u.handoff = None;
            u.seen_page = true;
            u.page = Some((id.to_string(), url.to_string()));
            u.revision += 1;
            o.revision += 1;
            state.wake.notify_all();
        }
        ["DONE", id] | ["DONE", id, "return" | "selection-cancel" | "remote-manage-cancel"] => {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let is_current = u.page.as_ref().is_some_and(|p| p.0 == *id);
            let remote_cancel = f.get(2) == Some(&"remote-manage-cancel");
            if remote_cancel
                && (!is_current
                    || u.stop
                    || u.modal
                    || !u.attached
                    || o.rc.is_some()
                    || !o.stop_status.is_empty()
                    || o.failure.is_some()
                    || state.stopping.load(std::sync::atomic::Ordering::SeqCst))
            {
                answer = "ERROR inactive".into();
            } else if is_current {
                u.page = None;
                u.modal = false;
                u.handoff = f.get(2).map(|reason| {
                    Instant::now()
                        + Duration::from_secs(if *reason == "selection-cancel" || remote_cancel {
                            30
                        } else {
                            2
                        })
                });
                u.held = false;
                u.last_output = o.end;
                u.revision += 1;
                o.revision += 1;
                if remote_cancel {
                    answer = "CANCELLED".into();
                }
                state.wake.notify_all();
            }
        }
        ["OPEN", version] if *version == env!("CARGO_PKG_VERSION") => {
            let finished = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .rc
                .is_some();
            if !finished {
                // Peer PID comes from SO_PEERCRED, not RPC text. The caller
                // remains alive waiting for this synchronous reply.
                if let (Ok(exe), Ok(stat)) = (
                    std::env::current_exe(),
                    fs::read_to_string(format!("/proc/{peer}/stat")),
                ) {
                    if let Some(start) = speedbackup_native_rs::proc_stat::starttime(&stat) {
                        if let Some(reason) = rebind_origin(&exe, peer, start) {
                            let _ = c.write_all(reason.as_bytes());
                            return;
                        }
                    }
                }
            }
            let mut u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if finished {
                u.stop = true;
                answer = "FINISHED".into();
            } else {
                u.attached = true;
                u.ready_reopen = None;
                u.revision += 1;
                u.reopen += 1;
            }
        }
        ["VIEW_WAIT"] => {
            state.sync_guard();
            let view = state
                .view
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            answer = (*state
                .view_wake
                .wait_timeout_while(view, Duration::from_secs(5), |v| *v == "PENDING")
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0)
                .into();
        }
        ["VIEW_STATUS"] => {
            let finished = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .rc
                .is_some();
            let u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            answer = if finished {
                "FINISHED"
            } else if !u.attached {
                "FAILED"
            } else if u.ready_reopen == Some(u.reopen) {
                "READY"
            } else {
                "PENDING"
            }
            .into();
        }
        ["PING"] => {}
        ["OPEN", _] | ["OPEN"] => {
            answer = "VERSION_MISMATCH".into();
        }
        ["ICONS", user, pkgs @ ..]
            if !pkgs.is_empty()
                && pkgs.len() <= 100
                && user.len() <= 5
                && user.bytes().all(|b| b.is_ascii_digit()) =>
        {
            let (tx, rx) = mpsc::sync_channel(1);
            if icons
                .try_send((
                    user.to_string(),
                    pkgs.iter().map(|p| p.to_string()).collect(),
                    tx,
                ))
                .is_ok()
            {
                let _ = state.ui_signal.try_send(());
                let _ = state.server_signal.try_send(ServerEvent::Changed);
                answer = rx
                    .recv_timeout(Duration::from_secs(8))
                    .unwrap_or_else(|_| "ERROR icons timeout".into());
            } else {
                answer = "ERROR icons busy".into();
            }
        }
        _ => answer = "ERROR command".into(),
    }
    let _ = state.ui_signal.try_send(());
    let _ = state.server_signal.try_send(ServerEvent::Changed);
    state.sync_guard();
    let _ = c.write_all(answer.as_bytes());
}
// One controller and Binder session per visible work session, not per page.
fn ui_worker(
    state: Arc<Shared>,
    url: String,
    icons: mpsc::Receiver<(String, Vec<String>, mpsc::SyncSender<String>)>,
    events: mpsc::Receiver<()>,
    mut origin_prep: Option<std::thread::JoinHandle<bool>>,
    mut desktop: Option<ReturnTask>,
    mut standby: Option<ReturnTask>,
) {
    let started_at = Instant::now();
    let mut origin_ready = false;
    let mut task: Option<ReturnTask> = None;
    let mut seen = u64::MAX;
    let mut opened = u64::MAX;
    let mut displayed = String::new();
    let mut console_gap: Option<(u64, Instant)> = None;
    let mut pending: Option<(Instant, mpsc::SyncSender<String>)> = None;
    loop {
        let closed = task.as_mut().is_some_and(ReturnTask::externally_closed);
        if closed {
            console_diagnostic(format_args!(
                "CONSOLE_VIEW_DISCONNECTED reason=controller_closed"
            ));
            task = None;
            displayed.clear();
            let mut u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if u.reopen == opened {
                u.attached = false;
            }
            drop(u);
            let _ = state.server_signal.try_send(ServerEvent::Changed);
        }
        let (revision, reopen, wanted, attached, stop, returning, seen_page) = {
            let u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                u.revision,
                u.reopen,
                u.page
                    .as_ref()
                    .filter(|_| {
                        !u.modal
                            && !u.held
                            && !state.stopping.load(std::sync::atomic::Ordering::SeqCst)
                    })
                    .map(|p| p.1.clone())
                    .unwrap_or_else(|| url.clone()),
                u.attached,
                u.stop,
                u.returning(),
                u.seen_page,
            )
        };
        if stop {
            if let Some(t) = task.take() {
                let _ = t.finish(false, false);
            }
            break;
        }
        // DONE often immediately precedes PAGE. Avoid loading a disposable
        // console document during that tiny gap. Explicit editor returns keep
        // the old pixels until PAGE arrives, with a bounded failure fallback.
        // Actual work uses normal DONE and still appears after at most 30 ms.
        let gap = attached
            && revision != seen
            && wanted == url
            && displayed != url
            && task.is_some()
            && opened == reopen;
        let finishing = state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rc
            .is_some()
            || state.stopping.load(std::sync::atomic::Ordering::SeqCst);
        // Only legacy launches defer for PAGE. Desktop negotiates host access
        // immediately and takes the newest target after the access handshake.
        let startup_wait = desktop.is_none()
            && attached
            && task.is_none()
            && !seen_page
            && wanted == url
            && !finishing
            && started_at.elapsed() < Duration::from_millis(3000);
        let defer = startup_wait
            || if gap && !finishing {
                let entry = console_gap.get_or_insert((revision, Instant::now()));
                if entry.0 != revision {
                    *entry = (revision, Instant::now());
                }
                returning || entry.1.elapsed() < Duration::from_millis(30)
            } else {
                console_gap = None;
                false
            };
        if attached && revision != seen && !defer {
            seen = revision;
            if task.is_some() && wanted == displayed && opened == reopen {
                console_diagnostic(format_args!(
                    "CONSOLE_NAV reuse-same-page revision={revision}"
                ));
            } else {
                let start = Instant::now();
                let navigation = if opened == reopen {
                    task.as_mut()
                        .map(|t| t.navigate(&wanted))
                        .unwrap_or(Navigation::Retry)
                } else {
                    Navigation::Retry
                };
                if {
                    let u = state
                        .ui
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    u.revision != revision || u.reopen != reopen
                } {
                    console_diagnostic(format_args!("CONSOLE_NAV superseded revision={revision}"));
                    continue;
                }
                if navigation == Navigation::Closed {
                    console_diagnostic(format_args!(
                        "CONSOLE_VIEW_DISCONNECTED reason=navigation_closed revision={revision}"
                    ));
                    task = None;
                    displayed.clear();
                    let mut u = state
                        .ui
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if u.reopen == reopen {
                        u.attached = false;
                    }
                    drop(u);
                    state.sync_guard();
                    let _ = state.server_signal.try_send(ServerEvent::Changed);
                    if let Some((_, reply)) = pending.take() {
                        let _ = reply.try_send("ERROR view disconnected".into());
                    }
                    continue;
                }
                let fast = navigation == Navigation::Ready;
                if !fast {
                    if let Some((_, reply)) = pending.take() {
                        let _ = reply.try_send("ERROR icon session changed".into());
                    }
                    let notification = state
                        .ui
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .notification_reopen
                        .take()
                        .is_some_and(|(r, _)| r == reopen);
                    if notification && !notification_origin_gate().unwrap_or(false) {
                        let mut u = state
                            .ui
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if u.reopen == reopen {
                            u.attached = false;
                        }
                        drop(u);
                        state.sync_guard();
                        let _ = state.server_signal.try_send(ServerEvent::Changed);
                        continue;
                    }
                    let desktop_attempt = desktop.is_some();
                    if let Some(prepared) = desktop.as_mut().filter(|_| !origin_ready) {
                        let activated = standby
                            .take()
                            .is_none_or(|server| prepared.activate_origin(server).is_some());
                        origin_ready = activated
                            && prepared
                                .lines
                                .recv_timeout(Duration::from_secs(20))
                                .is_ok_and(|s| s == "ORIGIN_OK")
                            && prepared.view_access(true).as_deref() == Some("DESKTOP_TARGET");
                        if !origin_ready {
                            desktop.take();
                        }
                    }
                    if let Some(handle) = origin_prep.take() {
                        origin_ready = handle.join().unwrap_or(false);
                    }
                    if !origin_ready && !desktop_attempt {
                        origin_ready =
                            matches!(origin_request(OriginRequest::Probe),Ok(Some(s)) if s=="OK");
                    }
                    if {
                        let u = state
                            .ui
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        u.revision != revision || u.reopen != reopen
                    } {
                        continue;
                    }
                    if let Some(next) = if origin_ready {
                        if let Some(mut view) = desktop.take() {
                            view.child
                                .stdin
                                .as_mut()
                                .and_then(|input| writeln!(input, "{wanted}").ok())
                                .and_then(|_| view.await_view(true, false))
                        } else {
                            ReturnTask::capture_managed(&wanted, state.ui_signal.clone())
                        }
                    } else {
                        None
                    } {
                        task = Some(next);
                    } else {
                        super::super::crash_diagnostics::capture_console();
                        let mut u = state
                            .ui
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if u.reopen == reopen {
                            u.attached = false;
                        }
                        drop(u);
                        let _ = state.server_signal.try_send(ServerEvent::Changed);
                    }
                }
                {
                    let mut u = state
                        .ui
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if u.attached && u.reopen == reopen {
                        displayed = wanted;
                        opened = reopen;
                        u.ready_reopen = Some(reopen);
                    }
                }
                console_diagnostic(format_args!(
                    "CONSOLE_NAV mode={} elapsed_ms={} revision={revision} attached={}",
                    if fast { "binder" } else { "launch" },
                    start.elapsed().as_millis(),
                    state
                        .ui
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .attached
                ));
            }
        }
        // Icon work never blocks navigation. Keep one in-flight batch until its
        // response is drained, even across fast page changes; never misroute it.
        if let Some((start, _)) = pending.as_ref() {
            let result = task
                .as_mut()
                .ok_or_else(|| err("view disconnected"))
                .and_then(ReturnTask::poll_icons);
            let value = match result {
                Ok(Some(v)) => Some(v),
                Err(_) => Some("ERROR icons unavailable".into()),
                Ok(None) if start.elapsed() >= Duration::from_secs(8) => {
                    Some("ERROR icons timeout".into())
                }
                _ => None,
            };
            if let Some(value) = value {
                if let Some((_, reply)) = pending.take() {
                    let _ = reply.try_send(value);
                }
            }
        }
        while pending.is_none() {
            if let Ok((user, packages, reply)) = icons.try_recv() {
                let refs: Vec<_> = packages.iter().map(String::as_str).collect();
                if attached
                    && task
                        .as_mut()
                        .is_some_and(|t| t.begin_icons(&user, &refs).is_ok())
                {
                    pending = Some((Instant::now(), reply));
                } else {
                    let _ = reply.try_send("ERROR icons unavailable".into());
                }
            } else {
                break;
            }
        }
        state.sync_guard();
        // Coalesced notifications cover control, controller stdout/EOF and job exit.
        // Only handoff and icon deadlines use timed waits; idle UI never polls.
        let timeout = if defer {
            Some(if startup_wait {
                Duration::from_millis(3000).saturating_sub(started_at.elapsed())
            } else if returning {
                state
                    .ui
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .handoff
                    .map(|t| t.saturating_duration_since(Instant::now()))
                    .unwrap_or_default()
            } else {
                console_gap
                    .map(|(_, t)| Duration::from_millis(30).saturating_sub(t.elapsed()))
                    .unwrap_or_default()
            })
        } else {
            pending
                .as_ref()
                .map(|(start, _)| Duration::from_secs(8).saturating_sub(start.elapsed()))
        };
        if let Some(timeout) = timeout {
            let _ = events.recv_timeout(timeout);
        } else if events.recv().is_err() {
            break;
        }
    }
}
fn http(mut stream: UiStream, state: Arc<Shared>, host: String, token: String) {
    let Ok(req) = request(&mut stream) else {
        return;
    };
    let origin = format!("unix://{host}");
    if req.headers.get("host") != Some(&host)
        || req.headers.get("origin").is_some_and(|o| o != &origin)
        || req
            .headers
            .get("sec-fetch-site")
            .is_some_and(|s| !matches!(s.as_str(), "same-origin" | "none"))
    {
        let _ = respond(&mut stream, "403 Forbidden", "text/plain", "來源不符");
        return;
    }
    if req.headers.get("x-speedbackup-token") != Some(&token) {
        let _ = respond(&mut stream, "403 Forbidden", "text/plain", "憑證無效");
        return;
    }
    if req.method == "GET" && req.path == "/api/session" && req.body.is_empty() {
        let _ = respond(
            &mut stream,
            "200 OK",
            "application/json",
            r#"{"protocol":1,"kind":"console","native":true}"#,
        );
        return;
    }
    if (req.method == "GET" && req.path == "/api/guard")
        || (req.method == "POST"
            && req.path == "/api/guard-wait"
            && matches!(req.body.as_str(), "0" | "1"))
    {
        // The first authenticated guard request comes from the guardian after
        // its provider is registered. Publish the latest state even if stdout is quiet.
        {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !o.live.guardian_ready {
                o.live.guardian_ready = true;
                o.revision += 1;
                state.wake.notify_all();
            }
        }
        let mut guard = state
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if req.method == "POST" {
            guard = state
                .guard_wake
                .wait_timeout_while(guard, Duration::from_secs(12), |g| {
                    g.0 && g.1 == (req.body == "1")
                })
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        let (active, attached) = *guard;
        drop(guard);
        let language = web_language(None).unwrap_or_else(|_| "zh-Hant".into());
        let _=respond_output(&mut stream,&format!("{{\"active\":{active},\"attached\":{attached},\"eventDriven\":true,\"uiLanguage\":{}}}",json(&language)));
        return;
    }
    if req.method == "POST" && req.path == "/api/reopen" {
        // Only a deliberate notification tap can place our private ResumeActivity
        // in front. Retain original user/display and owner identity checks.
        let allowed = notification_origin_gate().unwrap_or(false);
        if !allowed {
            let _ = respond(&mut stream, "403 Forbidden", "text/plain", "請由通知接回");
            return;
        }
        let output = state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if output.rc.is_some() {
            let _ = respond(&mut stream, "409 Conflict", "text/plain", "工作已結束");
            return;
        }
        let mut ui = state
            .ui
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !ui
            .notification_reopen
            .is_some_and(|(_, t)| t.elapsed() < Duration::from_secs(1))
        {
            ui.attached = true;
            ui.ready_reopen = None;
            ui.revision += 1;
            ui.reopen += 1;
            ui.notification_reopen = Some((ui.reopen, Instant::now()));
        }
        drop(ui);
        drop(output);
        state.sync_guard();
        let _ = state.ui_signal.try_send(());
        let _ = state.server_signal.try_send(ServerEvent::Changed);
        let _ = respond(&mut stream, "200 OK", "text/plain", "OK");
        return;
    }
    if appearance_request(&mut stream, &req) {
        return;
    }
    if req.path == LANGUAGE_PATH {
        language_request(&mut stream, &req, None, Some(&state.dir));
        return;
    }
    if req.method == "GET" && req.path == "/api/theme" {
        let _ = respond(
            &mut stream,
            "200 OK",
            "application/json",
            &read_theme().unwrap_or_else(|_| "{}".into()),
        );
        return;
    }
    if req.method == "POST" && req.path == "/api/output" {
        let mut fields = req.body.split('\t');
        let Some(cursor) = fields.next().and_then(|s| s.parse::<u64>().ok()) else {
            return;
        };
        let revision = match fields.next() {
            None => None,
            Some(s) => match s.parse::<u64>() {
                Ok(v) => Some(v),
                Err(_) => return,
            },
        };
        let icon_revision = match fields.next() {
            None => None,
            Some(s) => match s.parse::<u64>() {
                Ok(v) => Some(v),
                Err(_) => return,
            },
        };
        if fields.next().is_some() {
            return;
        }
        let mut o = state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Both output and UI/progress state participate in the predicate.
        // Writers hold this same mutex while changing state, preventing a
        // PAGE notification just before wait from being lost for 12 seconds.
        o = state
            .wake
            .wait_timeout_while(o, Duration::from_secs(12), |o| {
                cursor == o.end && o.rc.is_none() && revision == Some(o.revision)
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .0;
        let start = o.end - o.bytes.len() as u64;
        let from = cursor.max(start).min(o.end);
        let bytes: Vec<_> = o
            .bytes
            .iter()
            .skip((from - start) as usize)
            .take(65536)
            .copied()
            .collect();
        let pending = {
            let u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if u.held && o.stop_status != "stopping" {
                u.page.as_ref().map(|p| p.0.clone()).unwrap_or_default()
            } else {
                String::new()
            }
        };
        let modal = {
            let u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if u.modal && o.rc.is_none() && o.stop_status != "stopping" {
                u.page.as_ref().map(|p| p.1.clone()).unwrap_or_default()
            } else {
                String::new()
            }
        };
        let receipt = {
            let u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            restore_reboot_receipt(
                &o,
                &u,
                state.stopping.load(std::sync::atomic::Ordering::SeqCst),
            )
            .to_string()
        };
        let include_icon = cursor == 0
            || revision.is_none()
            || icon_revision.is_some_and(|r| r != o.tracker.icon_revision);
        let telemetry = o
            .tracker
            .snapshot_json(console_progress::proc_uptime_secs(), include_icon);
        let (failure_rc, detail) = o
            .failure
            .as_ref()
            .map_or((0, ""), |(rc, text)| (*rc, text.as_str()));
        let icon_tail = from > cursor
            && state
                .history
                .as_ref()
                .and_then(|f| inside_overlay_icon(f, from).ok())
                .unwrap_or(true);
        let backup_restore_active = o.backup_restore_active
            && o.rc.is_none()
            && o.operation_outcome.is_empty()
            && pending.is_empty();
        let revision = o.revision;
        let tool = o
            .tool
            .as_ref()
            .map(|t| {
                t.snapshot(!pending.is_empty() || o.rc.is_some())
                    .to_string()
            })
            .unwrap_or_else(|| "null".into());
        let body=format!("{{\"tool\":{tool},\"backupRestoreActive\":{backup_restore_active},\"iconTail\":{icon_tail},\"failureCode\":{failure_rc},\"failureDetail\":{},\"resultNotes\":{},\"operationOutcome\":{},\"rebootReceipt\":{},\"modal\":{},\"stopStatus\":{},\"revision\":{revision},\"pending\":{},\"from\":{from},\"next\":{},\"data\":{},\"progress\":{},\"telemetry\":{telemetry},\"rc\":{}}}",json(detail),json(&o.result_notes.join("\n")),json(&o.operation_outcome),json(&receipt),json(&modal),json(&o.stop_status),json(&pending),from+bytes.len()as u64,json(&b64(&bytes)),json(&o.progress),o.rc.map(|r|r.to_string()).unwrap_or_else(||"null".into()));
        drop(o);
        let _ = respond_output(&mut stream, &body);
    } else if req.method == "POST" && req.path == "/api/reboot" {
        let mut o = state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let u = state
            .ui
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !take_restore_reboot(
            &mut o,
            &u,
            state.stopping.load(std::sync::atomic::Ordering::SeqCst),
            &req.body,
        ) {
            let _ = respond(
                &mut stream,
                "409 Conflict",
                "text/plain",
                "恢復結果已更新或尚未完成收尾，未重啟手機。",
            );
            return;
        }
        // Consume under the same locks as Continue; stale confirmations cannot reboot a new job.
        state.wake.notify_all();
        let result = reboot_device();
        drop(u);
        drop(o);
        match result {
            Ok(()) => {
                let _ = respond(
                    &mut stream,
                    "202 Accepted",
                    "text/plain",
                    "已送出手機重啟請求。",
                );
            }
            Err(_) => {
                let _ = respond(
                    &mut stream,
                    "500 Internal Server Error",
                    "text/plain",
                    "無法送出手機重啟請求。",
                );
            }
        }
    } else if req.method == "GET" && req.path == "/api/history-view" {
        let value = state
            .history_view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map(|v| v.to_string())
            .unwrap_or_else(|| "live".into());
        let _ = respond(&mut stream, "200 OK", "text/plain", &value);
    } else if req.method == "POST" && req.path == "/api/history-view" {
        let value = if req.body == "live" {
            Some(None)
        } else {
            req.body
                .parse::<u64>()
                .ok()
                .filter(|v| {
                    *v <= state
                        .output
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .end
                })
                .map(Some)
        };
        if let Some(value) = value {
            *state
                .history_view
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = value;
            let _ = respond(&mut stream, "200 OK", "text/plain", "OK");
        } else {
            let _ = respond(&mut stream, "400 Bad Request", "text/plain", "日誌位置無效");
        }
    } else if req.method == "POST" && req.path == "/api/history" {
        match history_page(&state, &req.body) {
            Ok(body) => {
                let _ = respond(&mut stream, "200 OK", "application/json", &body);
            }
            Err(e) => {
                let _ = respond(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    &format!("無法讀取較早日誌：{e}"),
                );
            }
        }
    } else if req.method == "POST" && req.path == "/api/continue" {
        let mut o = state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut u = state
            .ui
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state.stopping.load(std::sync::atomic::Ordering::SeqCst)
            && u.held
            && u.page.as_ref().is_some_and(|p| p.0 == req.body)
        {
            u.held = false;
            o.tool = None;
            o.backup_restore_active = false;
            o.operation_outcome.clear();
            o.failure = None;
            o.result_notes.clear();
            o.restore_receipt.clear();
            u.revision += 1;
            o.revision += 1;
            state.wake.notify_all();
            drop(u);
            drop(o);
            let _ = respond(&mut stream, "200 OK", "text/plain", "OK");
        } else {
            let _ = respond(
                &mut stream,
                "409 Conflict",
                "text/plain",
                "操作畫面已更新，請重試。",
            );
        }
    } else if req.method == "POST" && req.path == "/api/stop" && req.body == "stop-current-job" {
        if state.stopping.load(std::sync::atomic::Ordering::Acquire) {
            let _ = respond(&mut stream, "409 Conflict", "text/plain", "工作正在停止。");
            return;
        }
        let expected = state
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rc
            .is_some()
            || expected.is_none()
            || state
                .stopping
                .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let _ = respond(
                &mut stream,
                "409 Conflict",
                "text/plain",
                "工作已結束或正在停止。",
            );
            return;
        }
        let expected = match expected {
            Some(v) => v,
            None => return,
        };
        {
            let mut o = state
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            o.stop_status = "stopping".into();
            o.revision += 1;
            let mut u = state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            u.revision += 1;
            state.wake.notify_all();
        }
        let st = state.clone();
        std::thread::spawn(move || {
            append(
                &st,
                "正在停止目前工作，等待正常收尾；逾時才會強制終止。\n".as_bytes(),
            );
            let rc = super::super::restore_safety::cancel_owned(
                &[
                    speedbackup_native_rs::host_path!("/.backup_lock").into(),
                    expected.clone(),
                ],
                Duration::from_secs(20),
                |pid| {
                    let live = st
                        .worker
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if live.as_ref() != Some(&expected) {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    // waitid(WNOWAIT) cannot reap this group leader while live is held.
                    let result = super::super::restore_safety::cancel_unreaped_session(
                        pid,
                        &expected,
                        Duration::from_secs(20),
                    );
                    drop(live);
                    result
                },
            );
            ui_event("console-stop-result", &format!("rc={rc}"));
            let (status, message) = match rc {
                0 => ("graceful", "工作已正常中斷並退出；收尾結果請查看日誌。\n"),
                10 => (
                    "forced",
                    "正常停止逾時，已強制終止；下次啟動會進行中斷清理。\n",
                ),
                _ => (
                    "failed",
                    "停止未完成或無法核對工作身分，請查看日誌；可重試停止。\n",
                ),
            };
            append(&st, message.as_bytes());
            let mut o = st
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            o.stop_status = status.into();
            o.revision += 1;
            st.stopping
                .store(false, std::sync::atomic::Ordering::SeqCst);
            st.wake.notify_all();
            let _ = st.ui_signal.try_send(());
        });
        let _ = respond(
            &mut stream,
            "202 Accepted",
            "text/plain",
            "已要求停止，正在正常收尾；最長等待 20 秒後才強制終止。",
        );
    } else if req.method == "POST" && req.path == "/api/close" && req.body.is_empty() {
        if state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rc
            .is_none()
        {
            let _ = respond_inner(
                &mut stream,
                "409 Conflict",
                "text/plain",
                "工作仍在執行，關閉畫面不會中止作業。",
            );
        } else {
            let _ = respond(&mut stream, "200 OK", "text/plain", "已結束");
            state
                .ui
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .stop = true;
        }
    } else {
        let _ = respond(&mut stream, "400 Bad Request", "text/plain", "無效請求");
    }
    state.sync_guard();
    let _ = state.ui_signal.try_send(());
    let _ = state.server_signal.try_send(ServerEvent::Changed);
}
// Called only after the worker finished, while still holding the service flock.
// Keep the lock inode and diagnostic log; never recursively remove the session.
fn owns_session_files(dir: &Path, lock: &File) -> io::Result<bool> {
    let current = match fs::symlink_metadata(dir.join("lock")) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let held = lock.metadata()?;
    Ok(current.is_file() && current.dev() == held.dev() && current.ino() == held.ino())
}
fn cleanup_session_files(dir: &Path, lock: &File) -> io::Result<()> {
    private(dir)?;
    // The old flock can survive on an unlinked inode after directory recreation.
    // Never remove a newer supervisor's session files through the reused path.
    if !owns_session_files(dir, lock)? {
        return Ok(());
    }
    let mut failure = None;
    for name in [
        "ready",
        "control",
        "session",
        "page",
        "progress",
        "guard-active",
        "pending-language",
    ] {
        if let Err(e) = fs::remove_file(dir.join(name)) {
            if e.kind() != io::ErrorKind::NotFound {
                failure = Some(e);
            }
        }
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}
fn service(dir: &Path, entry: &Path, args: &[String]) -> io::Result<i32> {
    let clock = Instant::now();
    let direct = desktop_requested();
    std::env::remove_var("SPEEDBACKUP_DESKTOP_HANDOFF");
    let absolute_dir = dir.canonicalize()?;
    let absolute_entry = entry.canonicalize()?;
    if !args.is_empty() || absolute_entry != std::env::current_exe()? {
        return Err(err("invalid native entry"));
    }
    let dir = absolute_dir.as_path();
    let entry = absolute_entry.as_path();
    // CLI dispatch is still single-threaded here; all service threads start below.
    // The launcher directory may be replaced while this service stays alive.
    // ART initializes user.dir with getcwd; an unreachable cwd can crash before Java main.
    std::env::set_current_dir("/")?;
    super::super::restore_safety::app_data_namespace()?;
    // /data/misc is managed by Android. Keep one inode across all app users.
    let admission = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open("/data/misc/speedbackup-update.lock")?;
    let metadata = admission.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(err("invalid update lock"));
    }
    if unsafe { flock(admission.as_raw_fd(), 1 | 4) } != 0 {
        return Err(err("SpeedBackup 正在安裝更新"));
    }
    private(dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join("lock"))?;
    if unsafe { flock(lock.as_raw_fd(), 2 | 4) } != 0 {
        return Err(err("job already active"));
    }
    // The scheduled listener backs off on failure. Once this console owns
    // the exclusive lock, deployment cannot interrupt its handoff.
    if let Ok(id) = std::env::var("SPEEDBACKUP_SCHEDULE_ID") {
        let due = Path::new(speedbackup_native_rs::host_path!(
            "/.speedbackup/schedule-due"
        ));
        if fs::read_to_string(due).ok().as_deref() == Some(id.as_str()) {
            if let Ok(day) = std::env::var("SPEEDBACKUP_SCHEDULE_DAY") {
                if !crate::speedscan::schedule::admit_day(&id, &day)? {
                    // A different console already admitted this day. Acknowledge
                    // the duplicate without starting a worker or logging failure.
                    let _ = fs::remove_file(due);
                    return Ok(0);
                }
            }
            let _ = fs::remove_file(due);
        }
    }
    match fs::remove_file(dir.join("pending-language")) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let diagnostic = dir.join("webui-errors.log");
    match fs::remove_file(&diagnostic) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(&diagnostic)?;
    std::env::set_var("SPEEDBACKUP_UI_ERROR_LOG", &diagnostic);
    ui_event("console-service", "start");
    // start() is still waiting for ready: MT ancestry exists at this point.
    // Never accept an inherited environment flag or a previous session's proof.
    let terminal_nonhost = super::super::terminal_host::capture();
    console_diagnostic(format_args!(
        "CONSOLE_TERMINAL_HOST nonhost={}",
        u8::from(terminal_nonhost)
    ));
    let _ = fs::remove_file(dir.join("ready"));
    let _ = fs::remove_file(dir.join("control"));
    let listener = UnixListener::bind(dir.join("control"))?;
    let host = format!("sb-ui-{}", random_hex()?);
    let token = random_hex()?;
    let url = format!("unix://{host}/#{token}");
    let owner = std::process::id().to_string();
    std::env::set_var("SPEEDBACKUP_WEB_OWNER_PID", &owner);
    std::env::set_var(
        "SPEEDBACKUP_WEB_ORIGIN_SOCKET",
        format!("sb-web-origin-{owner}-1005-1"),
    );
    // Capture while the launching process is still waiting, preserving its ancestry.
    // A headless start may continue without a view; later OPEN requires a verified invoker.
    std::env::set_var("SPEEDBACKUP_CONSOLE_DIR", dir);
    std::env::set_var("SPEEDBACKUP_CONSOLE_URL", &url);
    std::env::set_var("SPEEDBACKUP_SHORTCUT_ENTRY", entry);
    std::env::set_var("SPEEDBACKUP_SHORTCUT_MODE", "0");
    std::env::set_var("SPEEDBACKUP_SHORTCUT_BACKEND", entry);
    // Resolve the UI socket label while Dex captures the original launcher.
    // Finish all environment setup first. Publish nothing until the bind succeeds.
    let scheduled = std::env::var_os("SPEEDBACKUP_SCHEDULE_ID").is_some();
    let (ui_signal, ui_events) = mpsc::sync_channel(1);
    // Capture foreground ancestry in parallel with the controller. Keep the
    // verified JVM for the first PAGE, never expose its Binder over stdout.
    // Pie spends much of a desktop launch loading two independent ART
    // instances. Only warm the origin process, never capture a second task.
    let standby =
        if direct && crate::speedscan::profile::device_property("ro.build.version.sdk") == "28" {
            ReturnTask::spawn_view("--origin-standby", None, false)
        } else {
            None
        };
    let desktop = if direct {
        let mode = if standby.is_some() {
            "--desktop-parallel"
        } else {
            "--desktop"
        };
        Some(
            ReturnTask::spawn_view(mode, Some(ui_signal.clone()), false)
                .ok_or_else(|| err("desktop session"))?,
        )
    } else {
        None
    };
    // Read only the signed host metadata frame. Do not wait for ART shutdown
    // or launch a second JVM between the metadata check and foreground checks.
    let verified = desktop
        .as_ref()
        .map(|view| {
            view.lines
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| err("desktop metadata timeout"))
        })
        .transpose()?;
    let metadata_ms = clock.elapsed().as_millis();
    let (port, host, _) = ui_bind_named(host, verified)?;
    let bind_ms = clock.elapsed().as_millis();
    let mut session = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join("session"))?;
    writeln!(session, "{url}")?;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join("guard-active"))?
        .write_all(b"active\n")?;
    let origin_prep = (!scheduled && !direct)
        .then(|| std::thread::spawn(|| super::prepare_origin(&["1".into()]) == 0));

    super::process_monitor::start_events();
    let crash_prep = std::thread::spawn(|| {
        super::super::crash_diagnostics::monitor()
            .map_err(|e| console_diagnostic(format_args!("CRASH_MONITOR unavailable: {e}")))
            .ok()
    });
    // Session-owned full output, separate from the bounded live RAM tail. Replace
    // only this private session's archive, never truncate an existing hardlink.
    let archive = dir.join("output.log");
    match fs::remove_file(&archive) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let history = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(archive)?;
    let (server_signal, server_events) = mpsc::sync_channel(16);
    let state = Arc::new(Shared {
        dir: dir.to_path_buf(),
        terminal_nonhost,
        guard: Mutex::new((true, true)),
        guard_wake: Condvar::new(),
        view: Mutex::new("PENDING"),
        view_wake: Condvar::new(),
        history_view: Mutex::new(None),
        history: Some(history),
        output: Mutex::new(Output {
            live: Default::default(),
            bytes: VecDeque::new(),
            end: 0,
            rc: None,
            progress: String::new(),
            revision: 0,
            stop_status: String::new(),
            history_failed: false,
            tool: None,
            operation_outcome: String::new(),
            backup_restore_active: false,
            failure: None,
            result_notes: Vec::new(),
            restore_receipt: String::new(),
            tracker: console_progress::ConsoleProgress::default(),
        }),
        wake: Condvar::new(),
        ui_signal,
        server_signal,
        ui: Mutex::new(Ui {
            page: None,
            modal: false,
            revision: 0,
            reopen: 0,
            attached: true,
            stop: false,
            held: false,
            seen_page: false,
            last_output: 0,
            handoff: None,
            notification_reopen: None,
            ready_reopen: None,
        }),
        worker: Mutex::new(None),
        stopping: std::sync::atomic::AtomicBool::new(false),
    });
    if scheduled {
        state
            .ui
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attached = false;
    }
    if !scheduled {
        let live = state.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("live-progress".into())
            .spawn(move || console_live::run(live))
        {
            console_diagnostic(format_args!("LIVE_UPDATE_THREAD {e}"));
        }
    }
    let (itx, irx) = mpsc::sync_channel(2);
    let st = state.clone();
    std::thread::spawn(move || control(listener, st, itx));
    let st = state.clone();
    let (ui_done_tx, ui_done) = mpsc::sync_channel(1);
    let ui_thread = std::thread::spawn(move || {
        ui_worker(st, url, irx, ui_events, origin_prep, desktop, standby);
        let _ = ui_done_tx.send(());
    });
    let progress = dir.join("progress");
    let _ = fs::remove_file(&progress);
    let path = std::ffi::CString::new(progress.as_os_str().as_encoded_bytes())
        .map_err(|_| err("fifo path"))?;
    if unsafe { mkfifo(path.as_ptr().cast(), 0o600) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let fifo = OpenOptions::new().read(true).write(true).open(&progress)?;
    let st = state.clone();
    std::thread::spawn(move || drain_progress(fifo, st));
    let (reader, writer) = UnixStream::pair()?;
    let out = unsafe { File::from_raw_fd(writer.into_raw_fd()) };
    let debug_session = random_hex()?[..32].to_owned();
    let update_receipt = dir.join("apk-update-finish");
    match fs::remove_file(&update_receipt) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut cmd = Command::new("/proc/self/exe");
    // Scope skip receipts to this worker even if a console directory is reused.
    let skip_receipt = scheduled.then(|| dir.join(format!("schedule-skip-{host}")));
    if let Some(path) = &skip_receipt {
        cmd.env("SPEEDBACKUP_SCHEDULE_RECEIPT", path);
    }
    cmd.arg0("speednative")
        .arg("--console-worker")
        .env("SPEEDBACKUP_NATIVE_EXE", std::env::current_exe()?)
        .env("SPEEDBACKUP_DEBUG_SESSION", &debug_session)
        .env("SPEEDBACKUP_CONSOLE_DIR", dir)
        .env("SPEEDBACKUP_WEB_PROGRESS_FIFO", &progress)
        .env("SPEEDBACKUP_CONSOLE_OWNER", &owner)
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out);
    // Isolate only the persistent cleanup helpers on kernels without pidfds.
    cmd.env_remove("SPEEDBACKUP_HELPER_SETSID");
    match speedbackup_native_rs::pidfd_open(std::process::id() as i32) {
        Ok(fd) => drop(unsafe { File::from_raw_fd(fd) }),
        Err(e) if e.raw_os_error() == Some(38) && Path::new("/system/bin/setsid").is_file() => {
            cmd.env("SPEEDBACKUP_HELPER_SETSID", "/system/bin/setsid");
        }
        _ => {}
    }
    unsafe {
        cmd.pre_exec(|| {
            unsafe extern "C" {
                fn signal(sig: i32, handler: usize) -> usize;
            }
            if signal(2, 0) == usize::MAX {
                return Err(io::Error::last_os_error());
            }
            if setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let cleanup_lock = lock.try_clone()?;
    let mut child = cmd.spawn()?;
    drop(cmd);
    let st = state.clone();
    let (read_done_tx, read_done) = mpsc::sync_channel(1);
    let read_thread = std::thread::spawn(move || {
        drain(reader, st);
        let _ = read_done_tx.send(());
    });
    if let (Ok(stat), Ok(boot)) = (
        fs::read_to_string(format!("/proc/{}/stat", child.id())),
        fs::read_to_string("/proc/sys/kernel/random/boot_id"),
    ) {
        if let Some(start) = speedbackup_native_rs::proc_stat::starttime(&stat) {
            *state
                .worker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some(format!("{}:{start}:{}", child.id(), boot.trim()));
        }
    }
    let guard_marker = dir.join("guard-active");
    let schedule_id = std::env::var("SPEEDBACKUP_SCHEDULE_ID").ok();
    let st = state.clone();
    std::thread::spawn(move || {
        // Keep this direct child unreaped until its identity has been revoked.
        // Even an exit concurrent with SIGINT cannot recycle the PID.
        loop {
            extern "C" {
                fn waitid(kind: i32, id: u32, info: *mut std::ffi::c_void, options: i32) -> i32;
            }
            const P_PID: i32 = 1;
            const WEXITED: i32 = 4;
            const WNOWAIT: i32 = 0x01000000;
            let mut info = std::mem::MaybeUninit::<[u64; 16]>::uninit();
            if unsafe {
                waitid(
                    P_PID,
                    child.id(),
                    info.as_mut_ptr().cast(),
                    WEXITED | WNOWAIT,
                )
            } == 0
                || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
            {
                break;
            }
        }
        *st.worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let rc = child
            .wait()
            .map(|s| s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(1)))
            .unwrap_or(1);
        if let Some(id) = schedule_id {
            super::super::schedule::finish(&id, rc, skip_receipt.as_deref());
        }
        if read_done.recv_timeout(Duration::from_secs(2)).is_ok() {
            let _ = read_thread.join();
        }
        if owns_session_files(&st.dir, &cleanup_lock).unwrap_or(false) {
            let _ = fs::remove_file(&guard_marker);
        }
        if rc != 0 {
            // Keep the real terminal result in the same archived log as stdout and stderr.
            append(
                &st,
                format!("\n\x1b[38;5;197m工作退出碼：{rc}\x1b[0m\n").as_bytes(),
            );
        }
        let clean_exit = {
            let mut o = st
                .output
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            o.rc = Some(rc);
            st.wake.notify_all();
            rc == 0 && o.operation_outcome == "clean-exit"
        };
        let mut u = st
            .ui
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        u.page = None;
        u.modal = false;
        if clean_exit {
            u.stop = true;
        }
        u.revision += 1;
        drop(u);
        st.sync_guard();
        let _ = st.ui_signal.try_send(());
        let _ = st.server_signal.try_send(ServerEvent::Changed);
    });
    if direct {
        console_diagnostic(format_args!(
            "DESKTOP_SERVICE metadata_ms={metadata_ms} bind_ms={bind_ms} ready_ms={}",
            clock.elapsed().as_millis()
        ));
    }
    if let Err(e) = fs::write(dir.join("ready"), format!("{}\n", std::process::id())) {
        console_diagnostic(format_args!(
            "CONSOLE_READY_WRITE {e}; worker remains active"
        ));
    }
    // Joining the crash monitor must not delay the UI accept loop.
    let accepts = state.server_signal.clone();
    std::thread::spawn(move || loop {
        match port.accept() {
            Ok((stream, _)) => {
                if accepts.send(ServerEvent::Connection(stream)).is_err() {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                console_diagnostic(format_args!(
                    "CONSOLE_ACCEPT {error}; worker remains active"
                ));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    });
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut finished = None;
    loop {
        let timeout = if let Some(rc) = state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rc
        {
            if fs::read_to_string(&update_receipt).is_ok_and(|v| {
                let receipt = v.trim();
                receipt == debug_session
                    || receipt.strip_prefix("failed:") == Some(debug_session.as_str())
            }) {
                break;
            }
            let start = finished.get_or_insert_with(Instant::now);
            let (attached, stop) = {
                let u = state
                    .ui
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                (u.attached, u.stop)
            };
            if stop {
                break;
            }
            let budget = if (scheduled || rc == 0) && !attached {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(1800)
            };
            let left = budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            Some(left)
        } else {
            None
        };
        let event = if let Some(timeout) = timeout {
            server_events.recv_timeout(timeout).ok()
        } else {
            server_events.recv().ok()
        };
        if let Some(ServerEvent::Connection(stream)) = event {
            use std::sync::atomic::Ordering;
            if active.load(Ordering::Relaxed) >= 8 {
                continue;
            }
            active.fetch_add(1, Ordering::Relaxed);
            let a = active.clone();
            let st = state.clone();
            let h = host.clone();
            let t = token.clone();
            std::thread::spawn(move || {
                http(stream, st, h, t);
                a.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }
    state
        .ui
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .stop = true;
    let _ = state.ui_signal.try_send(());
    if ui_done.recv_timeout(Duration::from_secs(2)).is_ok() {
        let _ = ui_thread.join();
    }
    let _crash_monitor = crash_prep.join().ok().flatten();
    cleanup_session_files(dir, &lock)?;
    // Release before File's CLOSE_WRITE notification wakes a new starter.
    if unsafe { flock(lock.as_raw_fd(), 8) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(0)
}
// This endpoint exists in legacy supervisors too. It only closes a FINISHED
// worker; a live worker returns 409 without any mutation. Never use /api/stop.
fn close_finished_at(dir: &Path) -> io::Result<bool> {
    private(dir)?;
    let mut url = String::new();
    open(&dir.join("session"))?
        .take(4097)
        .read_to_string(&mut url)?;
    let url = url.trim();
    if !url_valid(url) {
        return Err(err("console session URL"));
    }
    let (host, token) = url
        .strip_prefix("unix://")
        .and_then(|s| s.split_once("/#"))
        .ok_or(std::io::ErrorKind::InvalidData)?;
    let mut socket = ui_connect(host)?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    write!(socket,"POST /api/close HTTP/1.1\r\nHost: {host}\r\nX-SpeedBackup-Token: {token}\r\nContent-Length: 0\r\n\r\n")?;
    // Consume the bounded reply before closing: reading only the status line
    // can reset the connection while the supervisor is still writing its body.
    read_close_reply(&mut socket)
}
fn read_close_reply(reader: &mut impl Read) -> io::Result<bool> {
    close_reply(&read_session_reply(reader)?)
}
fn read_session_reply(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    bounded_session_reply(reader, 8192)
}
fn bounded_session_reply(reader: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut reply = Vec::new();
    while !reply.ends_with(b"\r\n\r\n") {
        if reply.len() >= 8192 {
            return Err(err("console reply too large"));
        }
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        reply.push(byte[0]);
    }
    let head = std::str::from_utf8(&reply).map_err(|_| err("console reply encoding"))?;
    let lengths: Vec<_> = head
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .collect();
    let size = if lengths.len() == 1 {
        lengths[0].1.trim().parse::<usize>().ok()
    } else {
        None
    }
    .ok_or_else(|| err("console reply length"))?;
    if size > limit.saturating_sub(reply.len()) {
        return Err(err("console reply too large"));
    }
    let start = reply.len();
    reply.resize(start + size, 0);
    reader.read_exact(&mut reply[start..])?;
    Ok(reply)
}
// Read-only long wait replies are abandoned when the native page closes.
// Keep the event, but never classify a mutating response this way.
fn respond_output(stream: &mut UiStream, body: &str) -> io::Result<()> {
    let result = respond_inner(stream, "200 OK", "application/json", body);
    if let Err(e) = &result {
        if matches!(
            e.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
        ) {
            ui_event(
                "output-peer-closed",
                &format!("kind={:?} errno={:?}", e.kind(), e.raw_os_error()),
            );
        } else {
            ui_transport_error(
                "output-write",
                &format!("kind={:?} errno={:?}", e.kind(), e.raw_os_error()),
            );
        }
    }
    result
}
fn close_reply(reply: &[u8]) -> io::Result<bool> {
    if reply.len() > 8192 {
        return Err(err("console reply too large"));
    }
    let text = std::str::from_utf8(reply).map_err(|_| err("console reply encoding"))?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| err("console reply incomplete"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    let lengths: Vec<_> = lines
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .collect();
    if lengths.len() != 1 || lengths[0].1.trim().parse::<usize>().ok() != Some(body.len()) {
        return Err(err("console reply length"));
    }
    match status {
        "HTTP/1.1 200 OK" => Ok(true),
        "HTTP/1.1 409 Conflict" => Ok(false),
        _ => Err(err("console state unavailable")),
    }
}
// Explicit launcher recovery only. The confirmation token pins one immutable
// session; never kill a PID or issue a stop to a replacement session.
fn recovery_session(dir: &Path) -> io::Result<String> {
    private(dir)?;
    let mut url = String::new();
    open(&dir.join("session"))?
        .take(4097)
        .read_to_string(&mut url)?;
    let url = url.trim();
    if !url_valid(url) {
        return Err(err("console session URL"));
    }
    Ok(url.into())
}
fn recovery_request(url: &str, stop: bool) -> io::Result<u16> {
    let (host, token) = url
        .strip_prefix("unix://")
        .and_then(|s| s.split_once("/#"))
        .filter(|_| url_valid(url))
        .ok_or_else(|| err("console session URL"))?;
    let mut socket = ui_connect(host)?;
    if root_peer(&socket).is_none() {
        return Err(err("console recovery peer"));
    }
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    let (path, body) = if stop {
        ("stop", "stop-current-job")
    } else {
        ("close", "")
    };
    write!(socket,"POST /api/{path} HTTP/1.1\r\nHost: {host}\r\nX-SpeedBackup-Token: {token}\r\nContent-Length: {}\r\n\r\n{body}",body.len())?;
    struct DeadlineReader<'a> {
        socket: &'a mut UnixStream,
        end: Instant,
    }
    impl Read for DeadlineReader<'_> {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            let left = self
                .end
                .checked_duration_since(Instant::now())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "console reply deadline"))?;
            self.socket
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            self.socket.read(b)
        }
    }
    let reply = read_session_reply(&mut DeadlineReader {
        socket: &mut socket,
        end: Instant::now() + Duration::from_secs(3),
    })?;
    let head = reply.split(|b| *b == b'\r').next().unwrap_or_default();
    match head {
        b"HTTP/1.1 200 OK" => Ok(200),
        b"HTTP/1.1 202 Accepted" => Ok(202),
        b"HTTP/1.1 409 Conflict" => Ok(409),
        _ => Err(err("console recovery rejected")),
    }
}
fn recovery_id(url: &str) -> &str {
    url.strip_prefix("unix://sb-ui-")
        .and_then(|s| s.split_once("/#"))
        .map(|v| v.0)
        .unwrap_or("")
}
fn recovery_retired(dir: &Path) -> io::Result<bool> {
    if dir.join("control").exists() {
        return Ok(false);
    }
    private(dir)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(dir.join("lock"))?;
    let m = lock.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o077 != 0 {
        return Err(err("console lock identity"));
    }
    if unsafe { flock(lock.as_raw_fd(), 2 | 4) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(e)
    }
}
// One console endpoint owns exactly one child for its entire lifetime.
// Authenticate the root peer before rechecking the lease, then pin that
// endpoint through the existing recovery flow. Never retry another session.
pub(crate) fn stop_supervised(verify: impl FnOnce(u32) -> io::Result<()>) -> io::Result<()> {
    let dir = Path::new(base_path()).join("active");
    let url = recovery_session(&dir)?;
    let id = recovery_id(&url);
    if id.len() != 64 {
        return Err(err("invalid recovery endpoint"));
    }
    let peer = ui_connect(&format!("sb-ui-{id}"))?;
    verify(root_peer(&peer).ok_or_else(|| err("console peer"))?)?;
    drop(peer);
    recovery_confirm(&dir, id)
}
fn recovery_confirm(dir: &Path, expected: &str) -> io::Result<()> {
    recovery_confirm_with_timeout(dir, expected, Duration::from_secs(35))
}
fn recovery_confirm_with_timeout(dir: &Path, expected: &str, timeout: Duration) -> io::Result<()> {
    let url = recovery_session(dir)?;
    // The random endpoint ID is public; never expose the bearer token to the launcher.
    if expected.len() != 64 || recovery_id(&url) != expected {
        return Err(err("舊工作已改變，請重新確認；未停止任何工作。"));
    }
    let mut wake = speedbackup_native_rs::event_condition::PathWake::new(&[
        &dir.join("control"),
        &dir.join("ready"),
        &dir.join("lock"),
    ]);
    let deadline = Instant::now() + timeout;
    let mut stop_sent = false;
    loop {
        if recovery_retired(dir)? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(err(
                "無法確認舊工作停止或清理完成；未啟動新版，請稍後重試。",
            ));
        }
        if dir.join("control").exists() {
            if recovery_session(dir)? != url {
                return Err(err("工作已切換，停止復原操作。"));
            }
            match recovery_request(&url, false) {
                Ok(409) if !stop_sent => {
                    // Exactly one stop request. An uncertain result is never replayed.
                    stop_sent = true;
                    match recovery_request(&url, true) {
                        Ok(202 | 409) => {}
                        Ok(_) => return Err(err("console stop rejected")),
                        Err(e) => {
                            if recovery_retired(dir)? {
                                return Ok(());
                            }
                            return Err(e);
                        }
                    }
                }
                Ok(200 | 409) => {}
                Ok(_) => return Err(err("console close rejected")),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::NotFound
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        // Close and retirement are separate events. Keep bounded retries for
        // lost replies and flock release (which has no inotify event).
        wake.wait(
            None,
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(100)),
            false,
        )?;
    }
}
fn recovery(args: &[String]) -> io::Result<i32> {
    super::super::restore_safety::app_data_namespace()?;
    if unsafe { getuid() } != 0 {
        return Err(err("root required"));
    }
    let dirs = [
        PathBuf::from(speedbackup_native_rs::host_path!(
            "/.speedbackup_console/active"
        )),
        Path::new(base_path()).join("active"),
    ];
    match args {
        [mode] if mode == "probe" => {
            let dir = dirs
                .iter()
                .find(|p| p.join("control").exists())
                .ok_or_else(|| err("沒有待復原的舊工作，請重試啟動。"))?;
            println!("{}", recovery_id(&recovery_session(dir)?));
        }
        [mode, id] if mode == "confirm" => {
            let dir = dirs
                .iter()
                .find(|p| recovery_session(p).is_ok_and(|url| recovery_id(&url) == id))
                .ok_or_else(|| err("舊工作已改變，請重試啟動。"))?;
            recovery_confirm(dir, id)?;
        }
        _ => return Err(err("console recovery arguments")),
    }
    Ok(0)
}
fn wait_closed(dir: &Path) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut wake = speedbackup_native_rs::event_condition::PathWake::new(&[&dir.join("control")]);
    while dir.join("control").exists() && Instant::now() < deadline {
        wake.wait(
            None,
            deadline.saturating_duration_since(Instant::now()),
            false,
        )?;
    }
    if dir.join("control").exists() {
        return Err(err("previous session is closing; retry shortly"));
    }
    Ok(())
}
fn idle_home(menu: &serde_json::Value) -> bool {
    menu["managed"] == true
        && menu["idleMain"] == true
        && menu["info"].as_array().is_some_and(|v| !v.is_empty())
        && [
            "preparing",
            "prompt",
            "input",
            "confirm",
            "multi",
            "powerCountdown",
        ]
        .iter()
        .all(|key| menu[*key] == false)
}

#[test]
fn upgrade_never_cancels_an_ambiguous_page() {
    let home = serde_json::json!({"managed":true,"idleMain":true,"info":["x"],
        "preparing":false,"prompt":false,"input":false,"confirm":false,"multi":false,"powerCountdown":false});
    assert!(idle_home(&home));
    for key in [
        "managed",
        "idleMain",
        "info",
        "preparing",
        "prompt",
        "input",
        "confirm",
        "multi",
        "powerCountdown",
    ] {
        let mut page = home.clone();
        page[key] = serde_json::Value::Null;
        assert!(!idle_home(&page));
        page[key] = serde_json::Value::Bool(!matches!(key, "managed" | "idleMain"));
        assert!(!idle_home(&page));
    }
}

// Every page has a unique abstract socket and token. Never redirect a request
// to a newly selected page, and never send a stop to the console worker.
pub(super) fn retire_idle(dir: &Path) -> io::Result<bool> {
    private(dir)?;
    if close_finished_at(dir)? {
        return Ok(true);
    }
    let mut page = String::new();
    open(&dir.join("page"))?
        .take(4097)
        .read_to_string(&mut page)?;
    let url = page
        .lines()
        .nth(1)
        .filter(|url| url_valid(url))
        .ok_or_else(|| err("upgrade page"))?;
    let (host, token) = url
        .strip_prefix("unix://")
        .and_then(|s| s.split_once("/#"))
        .ok_or_else(|| err("upgrade endpoint"))?;
    let request = |route: &str| -> io::Result<Vec<u8>> {
        let mut socket = ui_connect(host)?;
        root_peer(&socket).ok_or_else(|| err("upgrade peer"))?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        write!(socket,"{route} HTTP/1.1\r\nHost: {host}\r\nX-SpeedBackup-Token: {token}\r\nContent-Length: 0\r\n\r\n")?;
        let reply = bounded_session_reply(&mut socket, 1024 * 1024)?;
        if !reply.starts_with(b"HTTP/1.1 200 OK\r\n") {
            return Err(err("upgrade response"));
        }
        Ok(reply)
    };
    let reply = request("GET /api/menu")?;
    let start = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| err("upgrade header"))?
        + 4;
    if !idle_home(&serde_json::from_slice(&reply[start..])?) {
        return Ok(false);
    }
    request("POST /api/cancel")?;
    Ok(true)
}

// A replacement APK may arrive while the old root supervisor is still alive.
// Use the same versioned OPEN and VIEW_WAIT protocol as console-start.
pub(super) fn reconnect_for_deployment(dir: &Path) -> io::Result<bool> {
    super::super::restore_safety::app_data_namespace()?;
    private(dir.parent().ok_or_else(|| err("console parent"))?)?;
    private(dir)?;
    reconnect(dir)
}
fn reconnect(dir: &Path) -> io::Result<bool> {
    reconnect_deadline(dir, Duration::from_secs(140))
}
fn reconnect_deadline(dir: &Path, timeout: Duration) -> io::Result<bool> {
    let mut finished = if rpc_at(&dir, "PING", 64).is_ok() {
        match close_finished_at(dir) {
            Ok(value) => value,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionRefused
                ) =>
            {
                // User may close the finished page between PING and the close query.
                // Wait for shutdown; the flock below still forbids duplicate workers.
                true
            }
            Err(e) => return Err(e),
        }
    } else {
        false
    };
    if finished {
        wait_closed(&dir)?;
    }
    let reopen = if finished {
        None
    } else {
        match rpc_at(dir, concat!("OPEN\t", env!("CARGO_PKG_VERSION")), 64) {
            Ok(reply) => Some(reply),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                None
            }
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                return Err(err("目前工作使用其他後端版本，請等待工作結束後再啟動。"))
            }
            Err(e) => return Err(e),
        }
    };
    if let Some(answer) = reopen {
        if answer == "VERSION_MISMATCH" {
            return Err(err("目前工作使用其他後端版本，請等待工作結束後再啟動。"));
        }
        if answer == "OK" {
            let deadline = Instant::now() + timeout;
            let mut failures = 0;
            let mut legacy = false;
            loop {
                let result = rpc_at(&dir, if legacy { "VIEW_STATUS" } else { "VIEW_WAIT" }, 64);
                if !legacy
                    && result
                        .as_ref()
                        .is_err_and(|e| e.kind() == io::ErrorKind::Unsupported)
                {
                    legacy = true;
                    continue;
                }
                match result {
                Ok(status) if status=="READY"=>{super::terminal_notice("已接回現有工作；未重新執行工作。");return Ok(true);},
                Ok(status) if status=="FAILED"=>return Err(err(&format!("現有工作仍保留，但畫面未能開啟。\n服務日誌：{}\n崩潰日誌：{}（背景收集中；若無權限，原因記於 status.log）\n除錯包：{}/（備份引擎尚未啟動時可能未產生）\n請返回 SpeedBackup 按「重試啟動」。若仍無法顯示，請選「分享啟動診斷」。",dir.join("service.log").display(),dir.join("crashes").display(),speedbackup_native_rs::host_path!("/.speedbackup/debug")))),
                Ok(status) if status=="PENDING"=>{failures=0;},
                Ok(status) if status=="FINISHED"=>{super::terminal_notice("原工作已結束；未重新啟動工作。");return Ok(true);},
                // Old supervisors have no readiness acknowledgement. Never call
                // their early OPEN acknowledgement a successful attachment.
                Err(e) if e.kind()==io::ErrorKind::Unsupported=>{
                    return Err(err("舊版工作未提供畫面完成確認；原工作仍保留，未重新啟動。"));
                },
                _=>{failures+=1;if failures>=3||!dir.join("control").exists(){return Err(err(&format!("接回控制連線中斷，無法確認工作狀態；未重新啟動工作，請檢查 {}。",dir.join("service.log").display())));}},
            }
                if Instant::now() >= deadline {
                    return Err(err(&format!(
                        "接回畫面尚未完成確認，等待已逾時；未重新啟動工作，請檢查 {}。",
                        dir.join("service.log").display()
                    )));
                }
                if legacy || failures > 0 {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let rejection = match answer.as_str() {
            "ORIGIN_DENIED" => Some("原入口拒絕接回；請返回 SpeedBackup 重試。"),
            "ORIGIN_ERROR" => Some("原入口無法驗證接回要求；請返回 SpeedBackup 重試。"),
            "FOREGROUND_CHANGED" => Some("接回期間前景畫面已改變；請重新開啟 SpeedBackup。"),
            "FOREGROUND_ABSENT" => Some("目前沒有可驗證的前景畫面；請從 SpeedBackup 重試。"),
            "SCREEN_LOCKED" => Some("裝置仍鎖定；請解鎖後從 SpeedBackup 重試。"),
            "SCREEN_OFF" => Some("螢幕尚未喚醒；請亮屏解鎖後從 SpeedBackup 重試。"),
            "INVOKER_CHANGED" => Some("呼叫程序身分已變更；請重新開啟 SpeedBackup。"),
            "INVOKER_UNAVAILABLE" => Some("呼叫程序已結束或無法確認身分；請重新開啟 SpeedBackup。"),
            _ => None,
        };
        if let Some(reason) = rejection {
            return Err(err(&format!("接回遭拒，原工作仍保留。{reason}")));
        }
        if answer != "FINISHED" {
            return Err(err("unexpected console reopen response"));
        }
        finished = true;
        wait_closed(&dir)?;
    }
    // A reachable control socket is not the only evidence of a live worker:
    // never create a second namespace when its supervisor still owns the flock.
    let lock_path = dir.join("lock");
    let mut lock_wake = speedbackup_native_rs::event_condition::PathWake::new(&[&lock_path]);
    if lock_path.exists() {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(lock_path)?;
        let m = lock.metadata()?;
        if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o077 != 0 {
            return Err(err("console lock identity"));
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        while unsafe { flock(lock.as_raw_fd(), 2 | 4) } != 0 {
            if !finished || Instant::now() >= deadline {
                return Err(err(
                    "舊工作仍持有執行鎖，但接回控制連線失敗；工作已保留，未啟動第二份工作。",
                ));
            }
            lock_wake.wait(
                None,
                deadline.saturating_duration_since(Instant::now()),
                false,
            )?;
        }
    }
    Ok(false)
}
fn caller_diagnostics(dir: &Path) -> io::Result<()> {
    let path = dir.join("caller-errors.log");
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(&path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o077 != 0 {
        return Err(err("caller diagnostic identity"));
    }
    std::env::set_var("SPEEDBACKUP_UI_ERROR_LOG", path);
    Ok(())
}
// Only an explicit preflight miss (75) may enter cold deployment.
// Once a console has been contacted, never replay the launch.
pub fn launch_current(args: &[String]) -> i32 {
    let [release, imported, all] = args else {
        return 2;
    };
    let root = Path::new(speedbackup_native_rs::host_path!("/.speedbackup"));
    let prepare = || -> io::Result<File> {
        if unsafe { getuid() } != 0
            || !release
                .strip_prefix("release-")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        {
            return Err(err("launch identity"));
        }
        std::env::set_current_dir(root)?;
        let here = fs::metadata(".")?;
        speedbackup_native_rs::check_runtime_root(root, &here, true)?;
        let same = |a: &Metadata, b: &Metadata| a.dev() == b.dev() && a.ino() == b.ino();
        if !same(&here, &fs::symlink_metadata(root)?) {
            return Err(err("runtime changed"));
        }
        let lock = OpenOptions::new()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open("deploy.lock")?;
        let m = lock.metadata()?;
        if !m.is_file()
            || m.uid() != 0
            || m.nlink() != 1
            || m.mode() & 0o077 != 0
            || unsafe { flock(lock.as_raw_fd(), 6) } != 0
        {
            return Err(err("deployment busy"));
        }
        let trusted = |p: &str, dir: bool| -> io::Result<Metadata> {
            let m = fs::symlink_metadata(p)?;
            if m.uid() != 0
                || m.mode() & 0o022 != 0
                || !(if dir { m.is_dir() } else { m.is_file() })
            {
                return Err(err("deployment file"));
            }
            Ok(m)
        };
        trusted("tools", true)?;
        let exe = trusted("tools/speednative", false)?;
        let marker = trusted("tools/.deployed", false)?;
        if !same(&exe, &fs::metadata("/proc/self/exe")?)
            || marker.len() > 64
            || fs::read_to_string("tools/.deployed")?.trim_end() != release
            || !same(&m, &trusted("deploy.lock", false)?)
        {
            return Err(err("release changed"));
        }
        if !fs::symlink_metadata("../work")?.is_dir()
            || !fs::symlink_metadata("../backup_settings.json")?.is_file()
            || Path::new("../backend").try_exists()?
            || Path::new("schedule/upgrade.pending").try_exists()?
        {
            return Err(err("migration required"));
        }
        Ok(lock)
    };
    let preflight = Instant::now();
    let Ok(_lease) = prepare() else { return 75 };
    let lease_ms = preflight.elapsed().as_millis();
    let timer = Instant::now();
    if super::import_appearance(&[imported.clone(), all.clone()]) != 0 {
        return 1;
    }
    let import_ms = timer.elapsed().as_millis();
    let result = start(&root.join("tools/speednative"), &[]);
    eprintln!(
        "LAUNCH_CURRENT console_ms={} lease_ms={lease_ms} import_ms={import_ms}",
        timer.elapsed().as_millis()
    );
    match result {
        Ok(0) => 0,
        Ok(_) => 1,
        Err(e) => {
            eprintln!("console: {e}");
            1
        }
    }
}
fn migrate_work(files: &Path) -> io::Result<()> {
    struct Pinned(File);
    impl Pinned {
        fn open(path: &Path) -> io::Result<Self> {
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(
                    speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
                )
                .open(path)?;
            if !f.metadata()?.is_dir() {
                return Err(err("invalid work directory"));
            }
            Ok(Self(f))
        }
        fn path(&self) -> std::path::PathBuf {
            format!("/proc/self/fd/{}", self.0.as_raw_fd()).into()
        }
        fn directory(path: &Path) -> io::Result<Self> {
            match fs::create_dir(path) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e),
            }
            Self::open(path)
        }
    }
    fn absent(path: &Path) -> io::Result<bool> {
        match path.symlink_metadata() {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e),
        }
    }
    let parent = Pinned::open(files)?;
    let files = parent.path();
    let work = Pinned::directory(&files.join("work"))?;
    let legacy = files.join("backend");
    if absent(&legacy)? {
        return Ok(());
    }
    let old = Pinned::open(&legacy)?;
    let legacy = old.path();
    let mut leases = Vec::new();
    for path in [
        files.join(".speedbackup/console/active/lock"),
        legacy.join("deploy.lock"),
    ] {
        if absent(&path)? {
            continue;
        }
        let fd = OpenOptions::new()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(path)?;
        if !fd.metadata()?.is_file() {
            return Err(err("invalid migration lock"));
        }
        if unsafe { flock(fd.as_raw_fd(), 6) } != 0 {
            return Err(io::Error::last_os_error());
        }
        leases.push(fd);
    }
    let mut releases = Vec::new();
    for entry in fs::read_dir(&legacy)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(stamp) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix("release-"))
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        releases.push((stamp, entry.path()));
    }
    releases.sort_unstable_by(|a, b| b.cmp(a));
    for (_, release) in releases {
        let source = Pinned::open(&release)?;
        let recovered = Pinned::directory(&files.join("recovered"))?;
        let save = Pinned::directory(
            &recovered
                .path()
                .join(release.file_name().ok_or_else(|| err("missing release"))?),
        )?;
        for item in fs::read_dir(source.path())? {
            let item = item?;
            let name = item.file_name();
            let reserved = matches!(
                name.to_str(),
                Some("tools" | "start.sh" | "backup_settings.conf" | "backup_settings.json")
            );
            let mut dst = work.path().join(&name);
            if reserved || item.file_type()?.is_symlink() || !absent(&dst)? {
                dst = save.path().join(&name);
                for i in 1u64.. {
                    if absent(&dst)? {
                        break;
                    }
                    let mut unique = name.clone();
                    unique.push(format!(".{i}"));
                    dst = save.path().join(unique);
                }
            }
            crate::speedscan::renameat2_noreplace(&item.path(), &dst)?;
        }
        fs::remove_dir(release)?;
    }
    if !absent(&legacy.join("deploy.lock"))? {
        fs::remove_file(legacy.join("deploy.lock"))?
    }
    let _ = fs::remove_dir(files.join("backend"));
    Ok(())
}
pub(super) fn deployed(entry: &Path, imported: &str, legacy: &str) -> io::Result<i32> {
    let files = Path::new(speedbackup_native_rs::host_path!(""));
    let trusted = files.join(".speedbackup/tools/speednative");
    let resolved = entry.canonicalize()?;
    if unsafe { getuid() } != 0
        || !speedbackup_native_rs::host_resolved_matches(&trusted, entry)
        || !speedbackup_native_rs::host_resolved_matches(&trusted, &resolved)
        || resolved != std::env::current_exe()?
    {
        return Err(err("invalid deployment"));
    }
    migrate_work(files)?;
    if super::import_appearance(&[imported.into(), legacy.into()]) != 0 {
        return Err(err("appearance import"));
    }
    start(entry, &[])
}
#[test]
fn migration_preserves_newest_and_conflicts() -> io::Result<()> {
    let root =
        std::path::PathBuf::from(format!("/data/local/tmp/sb-migrate-{}", std::process::id()));
    fs::create_dir(&root)?;
    for n in [1, 2] {
        let path = root.join(format!("backend/release-{n}"));
        fs::create_dir_all(&path)?;
        fs::write(path.join("list"), n.to_string())?;
    }
    migrate_work(&root)?;
    assert_eq!(fs::read_to_string(root.join("work/list"))?, "2");
    assert_eq!(
        fs::read_to_string(root.join("recovered/release-1/list"))?,
        "1"
    );
    fs::remove_dir_all(root)
}
fn start(entry: &Path, args: &[String]) -> io::Result<i32> {
    diagnose_start_result(
        start_inner(entry, args),
        super::super::crash_diagnostics::capture_start_failure,
    )
}
fn diagnose_start_result<T>(result: io::Result<T>, capture: impl FnOnce(&str)) -> io::Result<T> {
    if let Err(e) = &result {
        capture(&e.to_string());
    }
    result
}
fn desktop_requested() -> bool {
    std::env::var("SPEEDBACKUP_DESKTOP_HANDOFF").as_deref() == Ok("1")
        && std::env::var_os("SPEEDBACKUP_SCHEDULE_ID").is_none()
}
fn desktop_endpoint(url: &str) -> io::Result<&str> {
    if !url_valid(url) || url.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(err("desktop endpoint"));
    }
    url.split_once("/#")
        .map(|(public, _)| public)
        .ok_or_else(|| err("desktop endpoint"))
}
#[test]
fn desktop_output_excludes_bearer_and_rejects_extra_fields() -> io::Result<()> {
    let host = format!("unix://sb-ui-{}", "a".repeat(64));
    let url = format!("{host}/#{}", "b".repeat(64));
    assert_eq!(desktop_endpoint(&url)?, host);
    for invalid in [
        &host,
        &format!("{url}\n"),
        &url.to_uppercase(),
        &url.replace("sb-ui-", "other-"),
    ] {
        assert!(desktop_endpoint(invalid).is_err());
    }
    Ok(())
}
fn start_inner(entry: &Path, args: &[String]) -> io::Result<i32> {
    let begin = Instant::now();
    // Report the real rejection to shortcut/terminal callers before detaching.
    // The service checks again in its own namespace before spawning the worker.
    super::super::restore_safety::app_data_namespace()?;
    if unsafe { getuid() } != 0 {
        return Err(err("root required"));
    }
    let entry = entry.canonicalize()?;
    // The warm launcher enters the system namespace after exec from an
    // app-held O_PATH descriptor. Require the same root-owned image there.
    use std::os::unix::fs::MetadataExt;
    let disk = entry.symlink_metadata()?;
    let running = fs::metadata("/proc/self/exe")?;
    if !disk.is_file()
        || disk.uid() != 0
        || disk.mode() & 0o022 != 0
        || disk.nlink() != 1
        || !args.is_empty()
        || disk.dev() != running.dev()
        || disk.ino() != running.ino()
    {
        return Err(err("entry file"));
    }
    crate::runtime_cache::on_start();
    // Old jobs own their original immutable binaries and paths. Never move them.
    let legacy = Path::new(speedbackup_native_rs::host_path!(
        "/.speedbackup_console/active"
    ));
    if legacy.exists() {
        private(legacy)?;
        caller_diagnostics(legacy)?;
        if reconnect(legacy)? {
            return Ok(0);
        }
    }
    let root = Path::new(speedbackup_native_rs::host_path!("/.speedbackup"));
    if !root.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o711).create(root)?;
    }
    let root_file = OpenOptions::new()
        .read(true)
        .custom_flags(
            speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_DIRECTORY_NATIVE,
        )
        .open(root)
        .map_err(|e| {
            speedbackup_native_rs::host_identity_error(
                root,
                None,
                &format!("runtime root open: {e}"),
            )
        })?;
    let m = root_file.metadata()?;
    speedbackup_native_rs::check_runtime_root(root, &m, false)?;
    if m.mode() & 0o777 != 0o711 {
        use std::os::unix::fs::PermissionsExt;
        root_file.set_permissions(fs::Permissions::from_mode(0o711))?;
    }
    let base = Path::new(base_path());
    if !base.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(base)?;
    }
    private(base)?;
    // One active job across entries, matching the existing global backup lock.
    let dir = base.join("active");
    if !dir.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
    }
    private(&dir)?;
    caller_diagnostics(&dir)?;
    if reconnect(&dir)? {
        return Ok(0);
    }
    // Never scan legacy storage while reattaching to a live job.
    crate::runtime_layout::on_start();
    let logfile = OpenOptions::new()
        .write(true)
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(dir.join("service.log"))?;
    let mut cmd = Command::new(&entry);
    cmd.current_dir("/")
        .env(
            "SPEEDBACKUP_SHARED_CONFIG",
            speedbackup_native_rs::host_path!("/backup_settings.json"),
        )
        .args(["speedscan", "console-service"])
        .arg(&dir)
        .arg(&entry)
        .args(args)
        .stdin(Stdio::null())
        .stdout(logfile.try_clone()?)
        .stderr(logfile);
    unsafe {
        cmd.pre_exec(|| {
            unsafe extern "C" {
                fn signal(sig: i32, handler: usize) -> usize;
            }
            if signal(2, 0) == usize::MAX {
                return Err(io::Error::last_os_error());
            }
            if setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut ready_wake =
        speedbackup_native_rs::event_condition::PathWake::new(&[&dir.join("ready")]);
    let spawn_at = Instant::now();
    let mut child = cmd.spawn()?;
    let child_exit = speedbackup_native_rs::event_condition::exit_fd(child.id() as i32);
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if dir.join("ready").exists() && rpc_at(&dir, "PING", 64).is_ok() {
            if desktop_requested() {
                if fs::read_to_string(dir.join("ready"))?.trim() != child.id().to_string() {
                    return Err(err("desktop owner changed"));
                }
                let session = fs::read_to_string(dir.join("session"))?;
                let endpoint = desktop_endpoint(session.trim_end_matches('\n'))?;
                writeln!(io::stdout().lock(), "DESKTOP_READY {endpoint}")?;
                eprintln!(
                    "LAUNCH_STAGES admission_ms={} socket_ms={}",
                    spawn_at.duration_since(begin).as_millis(),
                    spawn_at.elapsed().as_millis()
                );
                return Ok(0);
            }
            super::terminal_notice(
                "工作已由獨立服務啟動，可在原生 APK 查看；關閉 APK 不會中止工作。",
            );
            return Ok(0);
        }
        if let Some(rc) = child.try_wait()? {
            return Err(err(&format!("console startup failed: {rc}")));
        }
        ready_wake.wait(
            child_exit.as_ref().map(AsRawFd::as_raw_fd),
            deadline.saturating_duration_since(Instant::now()),
            child_exit.is_none(),
        )?;
    }
    Err(err("console start pending; do not start a second job"))
}
fn valid_failure_detail(detail: &str) -> bool {
    detail.len() <= 2048 && !detail.chars().any(char::is_control)
}
fn report_console_failure(outcome: &str, rc: &str, detail: &str) -> io::Result<i32> {
    if !managed() || rc.parse::<u8>().is_err() || !valid_failure_detail(detail) {
        return Err(err("console failure arguments"));
    }
    let dir = std::env::var("SPEEDBACKUP_CONSOLE_DIR").unwrap_or_default();
    rpc_at(
        Path::new(&dir),
        &format!("RESULT\t{outcome}\t{rc}\t{detail}"),
        128,
    )
    .map(|_| 0)
}
pub(crate) fn session_interactive() -> bool {
    let Ok(dir) = std::env::var("SPEEDBACKUP_CONSOLE_DIR") else {
        return false;
    };
    managed()
        && rpc_at(Path::new(&dir), "VIEW_STATUS", 64)
            .is_ok_and(|v| matches!(v.as_str(), "READY" | "PENDING"))
}
pub(crate) fn session_note(detail: &str) {
    if !valid_failure_detail(detail) || !managed() {
        return;
    }
    if let Ok(dir) = std::env::var("SPEEDBACKUP_CONSOLE_DIR") {
        let _ = rpc_at(Path::new(&dir), &format!("RESULT\tnote\t{detail}"), 128);
    }
}
pub(super) fn run(args: &[String]) -> i32 {
    let result = match args {
        [mode, tail @ ..] if mode == "recover" => recovery(tail),
        [mode] if mode == "view-status" => {
            if managed() {
                rpc_at(
                    Path::new(&std::env::var("SPEEDBACKUP_CONSOLE_DIR").unwrap_or_default()),
                    "VIEW_STATUS",
                    64,
                )
                .map(|status| {
                    println!("{status}");
                    0
                })
            } else {
                Err(err("console unavailable"))
            }
        }
        [mode, event, detail]
            if mode == "result" && event == "note" && valid_failure_detail(detail) =>
        {
            if managed() {
                rpc_at(
                    Path::new(&std::env::var("SPEEDBACKUP_CONSOLE_DIR").unwrap_or_default()),
                    &format!("RESULT\tnote\t{detail}"),
                    128,
                )
                .map(|_| 0)
            } else {
                Ok(0)
            }
        }
        [mode, event, rc, detail]
            if mode == "result"
                && matches!(event.as_str(), "failed" | "partial" | "failure-exit") =>
        {
            report_console_failure(event, rc, detail)
        }
        [mode, event, kind]
            if mode == "result"
                && event == "begin"
                && matches!(kind.as_str(), "backup" | "restore") =>
        {
            if managed() {
                rpc_at(
                    Path::new(&std::env::var("SPEEDBACKUP_CONSOLE_DIR").unwrap_or_default()),
                    &format!("RESULT\tbegin\t{kind}"),
                    128,
                )
                .map(|_| 0)
            } else {
                Ok(0)
            }
        }
        [mode, event]
            if mode == "result"
                && matches!(
                    event.as_str(),
                    "begin"
                        | "ssaid-changed"
                        | "success"
                        | "partial"
                        | "failed"
                        | "cancelled"
                        | "clean-exit"
                ) =>
        {
            if managed() {
                rpc_at(
                    Path::new(&std::env::var("SPEEDBACKUP_CONSOLE_DIR").unwrap_or_default()),
                    &format!("RESULT\t{event}"),
                    128,
                )
                .map(|_| 0)
            } else {
                Ok(0)
            }
        }
        [mode, entry, imported, legacy] if mode == "start" => {
            deployed(Path::new(entry), imported, legacy)
        }
        [mode, entry, tail @ ..] if mode == "start" => start(Path::new(entry), tail),
        [mode, dir, entry, tail @ ..] if mode == "service" => {
            service(Path::new(dir), Path::new(entry), tail)
        }
        _ => Err(err("console arguments")),
    };
    match result {
        Ok(rc) => rc,
        Err(e) => {
            ui_error("console", &e.to_string());
            65
        }
    }
}

#[cfg(test)]
mod notification_tests {
    use super::*;
    #[test]
    fn close_probe_requires_complete_bounded_response() {
        assert!(!close_reply(b"HTTP/1.1 409 Conflict\r\nContent-Length: 4\r\n\r\nlive").unwrap());
        assert!(close_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone").unwrap());
        assert!(close_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndo").is_err());
        assert!(close_reply(b"HTTP/1.1 200 OK\r\n").is_err());
    }
    #[test]
    fn close_probe_reads_framed_body_without_waiting_for_eof() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        writer
            .write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 4\r\n\r\nlive")
            .unwrap();
        assert!(!read_close_reply(&mut reader).unwrap()); // Writer deliberately remains open.
    }
    #[test]
    fn coalesced_controller_events_drain_all_queued_lines() {
        let (tx, rx) = mpsc::sync_channel(3);
        tx.send("NAV_OK old".into()).unwrap();
        tx.send("WINDOW_CLOSED".into()).unwrap();
        assert!(controller_closed(&rx));
        assert!(!controller_closed(&rx));
        drop(tx);
        assert!(controller_closed(&rx));
    }
    #[test]
    fn restore_reboot_is_result_only_and_one_shot() {
        let s = state();
        assert!(post(&s, "reboot", "").contains("409 Conflict"));
        assert_eq!(rpc(&s, "RESULT\tbegin"), "OK");
        assert_eq!(rpc(&s, "RESULT\tssaid-changed"), "OK");
        let id = s.output.lock().unwrap().restore_receipt.clone();
        assert_eq!(id.len(), 64);
        assert!(post(&s, "reboot", &id).contains("409 Conflict")); // Still running.
        s.ui.lock().unwrap().held = true;
        assert!(post(&s, "reboot", "stale").contains("409 Conflict"));
        s.ui.lock().unwrap().modal = true;
        assert!(post(&s, "reboot", &id).contains("409 Conflict"));
        s.ui.lock().unwrap().modal = false;
        s.stopping.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(post(&s, "reboot", &id).contains("409 Conflict"));
        s.stopping.store(false, std::sync::atomic::Ordering::SeqCst);
        s.ui.lock().unwrap().stop = true;
        assert!(post(&s, "reboot", &id).contains("409 Conflict"));
        s.ui.lock().unwrap().stop = false;
        s.output.lock().unwrap().rc = Some(1);
        assert!(post(&s, "reboot", &id).contains("202 Accepted"));
        assert!(post(&s, "reboot", &id).contains("409 Conflict"));
    }
    #[test]
    fn restore_reboot_invalidates_on_continue_or_next_operation() {
        let s = state();
        rpc(&s, "RESULT\tssaid-changed");
        let id = s.output.lock().unwrap().restore_receipt.clone();
        {
            let mut u = s.ui.lock().unwrap();
            u.held = true;
            u.page = Some(("page".into(), "url".into()));
        }
        assert!(post(&s, "continue", "page").contains("200 OK"));
        assert!(post(&s, "reboot", &id).contains("409 Conflict"));
        rpc(&s, "RESULT\tssaid-changed");
        s.output.lock().unwrap().progress = "previous operation".into();
        assert_eq!(rpc(&s, "RESULT\tbegin"), "OK");
        {
            let mut output = s.output.lock().unwrap();
            output.rc = Some(0);
            assert!(output.restore_receipt.is_empty());
            assert!(output.progress.is_empty());
        }
        assert!(post(&s, "reboot", &id).contains("409 Conflict"));
        rpc(&s, "RESULT\tssaid-changed");
        let id = s.output.lock().unwrap().restore_receipt.clone();
        s.output.lock().unwrap().rc = Some(1);
        assert!(post(&s, "reboot", &id).contains("202 Accepted"));
    }
    #[test]
    fn other_backend_version_cannot_reopen_the_session() {
        let state = state();
        let generation = state.ui.lock().unwrap().reopen;
        for request in ["OPEN", "OPEN\told-version"] {
            assert_eq!(rpc(&state, request), "VERSION_MISMATCH");
            assert_eq!(state.ui.lock().unwrap().reopen, generation);
        }
    }
    #[test]
    fn upgrade_waits_for_busy_session_without_stop_or_cancel() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let dir = PathBuf::from(format!(
            "/data/local/tmp/sb-upgrade-{}",
            random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let (listener, host) = ui_bind().unwrap();
        let url = format!("unix://{host}/#{}", "b".repeat(64));
        for (name, value) in [("session", url.clone()), ("page", format!("1\n{url}\n"))] {
            fs::write(dir.join(name), value).unwrap();
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let server = std::thread::spawn(move || {
            for (route, status, body) in [
                ("POST /api/close ", "409 Conflict", ""),
                (
                    "GET /api/menu ",
                    "200 OK",
                    r#"{"idleMain":false,"busy":true}"#,
                ),
                ("POST /api/close ", "200 OK", ""),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    socket.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                assert!(request.starts_with(route.as_bytes()));
                write!(
                    socket,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        assert!(!retire_idle(&dir).unwrap());
        assert!(retire_idle(&dir).unwrap());
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn recovery_pins_session_and_sends_stop_only_once() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let dir = PathBuf::from(format!(
            "/data/local/tmp/sb-recovery-{}",
            random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let (listener, host) = ui_bind().unwrap();
        let token = "a".repeat(64);
        fs::write(dir.join("session"), format!("unix://{host}/#{token}")).unwrap();
        fs::set_permissions(dir.join("session"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(dir.join("control"), "").unwrap();
        let lock = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join("lock"))
            .unwrap();
        unsafe { flock(lock.as_raw_fd(), 2) };
        assert!(recovery_confirm(&dir, &"b".repeat(64)).is_err());
        let d = dir.clone();
        let server = std::thread::spawn(move || {
            for (path, status) in [
                ("close", "409 Conflict"),
                ("stop", "202 Accepted"),
                ("close", "409 Conflict"),
                ("close", "200 OK"),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    socket.read_exact(&mut b).unwrap();
                    request.push(b[0]);
                }
                let text = String::from_utf8(request).unwrap();
                assert!(text.starts_with(&format!("POST /api/{path} ")));
                if path == "stop" {
                    let mut body = [0; 16];
                    socket.read_exact(&mut body).unwrap();
                    assert_eq!(&body, b"stop-current-job");
                }
                if status == "200 OK" {
                    fs::remove_file(d.join("control")).unwrap();
                }
                write!(socket, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").unwrap();
                if status == "200 OK" {
                    std::thread::sleep(Duration::from_millis(250));
                    unsafe { flock(lock.as_raw_fd(), 8) };
                }
            }
        });
        let began = Instant::now();
        recovery_confirm(&dir, host.strip_prefix("sb-ui-").unwrap()).unwrap();
        assert!(began.elapsed() >= Duration::from_millis(250));
        server.join().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn recovery_finished_disconnect_and_unknown_stop() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        for mode in [
            "finished",
            "disconnect",
            "unknown-stop",
            "changed",
            "timeout",
        ] {
            let dir = PathBuf::from(format!(
                "/data/local/tmp/sb-recovery-extra-{}",
                random_hex().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let (listener, host) = ui_bind().unwrap();
            let token = "a".repeat(64);
            fs::write(dir.join("session"), format!("unix://{host}/#{token}")).unwrap();
            fs::set_permissions(dir.join("session"), fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(dir.join("control"), "").unwrap();
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(dir.join("lock"))
                .unwrap();
            let d = dir.clone();
            let server = std::thread::spawn(move || {
                let mut count = 0;
                let total = if matches!(mode, "finished" | "disconnect") {
                    1
                } else {
                    2
                };
                for index in 0..total {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        let mut b = [0];
                        socket.read_exact(&mut b).unwrap();
                        request.push(b[0]);
                    }
                    let text = String::from_utf8(request).unwrap();
                    if index == 1 {
                        assert!(text.starts_with("POST /api/stop "));
                        let mut body = [0; 16];
                        socket.read_exact(&mut body).unwrap();
                        count += 1;
                    } else {
                        assert!(text.starts_with("POST /api/close "));
                    }
                    if mode == "disconnect" {
                        fs::remove_file(d.join("control")).unwrap();
                        break;
                    }
                    if mode == "unknown-stop" && index == 1 {
                        break;
                    }
                    if mode == "finished" {
                        fs::remove_file(d.join("control")).unwrap();
                    }
                    if mode == "changed" && index == 1 {
                        fs::write(
                            d.join("session"),
                            format!("unix://sb-ui-{}/#{}", "b".repeat(64), "c".repeat(64)),
                        )
                        .unwrap();
                    }
                    let status = if mode == "finished" {
                        "200 OK"
                    } else if index == 0 {
                        "409 Conflict"
                    } else {
                        "202 Accepted"
                    };
                    write!(socket, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").unwrap();
                }
                count
            });
            let result = recovery_confirm_with_timeout(
                &dir,
                host.strip_prefix("sb-ui-").unwrap(),
                Duration::from_millis(300),
            );
            assert_eq!(
                result.is_ok(),
                matches!(mode, "finished" | "disconnect"),
                "{mode}: {result:?}"
            );
            assert_eq!(
                server.join().unwrap(),
                if matches!(mode, "finished" | "disconnect") {
                    0
                } else {
                    1
                }
            );
            fs::remove_dir_all(dir).unwrap();
        }
    }
    #[test]
    fn recovery_trickled_reply_has_absolute_deadline() {
        let (listener, host) = ui_bind().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                socket.read_exact(&mut b).unwrap();
                request.push(b[0]);
            }
            for b in b"HTTP/1.1 200 OK\r\n" {
                if socket.write_all(&[*b]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        let start = Instant::now();
        assert!(recovery_request(&format!("unix://{host}/#{}", "a".repeat(64)), false).is_err());
        assert!(start.elapsed() < Duration::from_millis(3700));
        server.join().unwrap();
    }
    #[test]
    fn recovery_reply_rejects_truncation_and_oversized_body() {
        for bytes in [
            b"HTTP/1.1 202 Accepted\r\nContent-Length: 4\r\n\r\nx".as_slice(),
            b"HTTP/1.1 202 Accepted\r\nContent-Length: 999999\r\n\r\n".as_slice(),
        ] {
            assert!(read_session_reply(&mut std::io::Cursor::new(bytes)).is_err());
        }
    }
    #[test]
    fn guard_wait_wakes_on_detach_and_completion() {
        let s = state();
        let (tx, rx) = mpsc::sync_channel(1);
        let st = s.clone();
        let worker = std::thread::spawn(move || {
            tx.send(post(&st, "guard-wait", "1")).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        s.ui.lock().unwrap().attached = false;
        s.sync_guard();
        assert!(rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .contains("\"attached\":false"));
        worker.join().unwrap();
        s.output.lock().unwrap().rc = Some(0);
        s.sync_guard();
        assert!(post(&s, "guard-wait", "0").contains("\"active\":false"));
    }
    #[test]
    fn live_updates_track_operation_and_guard_independently_of_ui() {
        let s = state();
        s.ui.lock().unwrap().attached = false;
        s.sync_guard();
        assert_eq!(rpc(&s, "RESULT\tbegin\tbackup"), "OK");
        append(&s, "完成 42%\n".as_bytes());
        {
            let o = s.output.lock().unwrap();
            assert_eq!(o.live.mode, "backup");
            assert!(!o.live.guardian_ready);
            assert_eq!(o.tracker.fallback_overall, Some(42));
        }
        assert!(post(&s, "guard-wait", "1").contains("\"active\":true"));
        assert!(s.output.lock().unwrap().live.guardian_ready);
        assert_eq!(rpc(&s, "RESULT\tsuccess"), "OK");
        assert_eq!(rpc(&s, "RESULT\tbegin\trestore"), "OK");
        {
            let o = s.output.lock().unwrap();
            assert_eq!(o.live.mode, "restore");
            assert_eq!(o.live.generation, 2);
            assert!(o.live.guardian_ready && o.operation_outcome.is_empty());
        }
        assert_eq!(rpc(&s, "RESULT\tbegin"), "OK");
        assert!(s.output.lock().unwrap().live.mode.is_empty());
    }
    fn state() -> Arc<Shared> {
        let (ui_signal, _) = mpsc::sync_channel(1);
        let (server_signal, _) = mpsc::sync_channel(16);
        Arc::new(Shared {
            dir: PathBuf::new(),
            terminal_nonhost: false,
            guard: Mutex::new((true, true)),
            guard_wake: Condvar::new(),
            view: Mutex::new("PENDING"),
            view_wake: Condvar::new(),
            history_view: Mutex::new(None),
            history: None,
            output: Mutex::new(Output {
                live: Default::default(),
                bytes: VecDeque::new(),
                end: 0,
                rc: None,
                progress: String::new(),
                revision: 0,
                stop_status: String::new(),
                history_failed: false,
                tool: None,
                operation_outcome: String::new(),
                backup_restore_active: false,
                failure: None,
                result_notes: Vec::new(),
                restore_receipt: String::new(),
                tracker: console_progress::ConsoleProgress::default(),
            }),
            wake: Condvar::new(),
            ui_signal,
            server_signal,
            ui: Mutex::new(Ui {
                page: None,
                modal: false,
                revision: 0,
                reopen: 0,
                attached: true,
                stop: false,
                held: false,
                seen_page: true,
                last_output: 0,
                handoff: None,
                notification_reopen: None,
                ready_reopen: None,
            }),
            worker: Mutex::new(None),
            stopping: std::sync::atomic::AtomicBool::new(false),
        })
    }
    fn rpc(s: &Arc<Shared>, line: &str) -> String {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.write_all(format!("{line}\n").as_bytes()).unwrap();
        a.shutdown(std::net::Shutdown::Write).unwrap();
        let (tx, _rx) = mpsc::sync_channel(2);
        control_request(&mut b, s.clone(), tx, 0);
        drop(b);
        let mut result = String::new();
        a.read_to_string(&mut result).unwrap();
        result
    }
    #[test]
    fn timeline_notes_survive_outcome_and_reset_between_jobs() {
        let s = state();
        for outcome in ["success", "failed"] {
            rpc(&s, "RESULT\tbegin");
            assert!(s.output.lock().unwrap().result_notes.is_empty());
            rpc(&s, "RESULT\tnote\tunmatched source");
            rpc(&s, "RESULT\tnote\tunmatched source");
            rpc(&s, &format!("RESULT\t{outcome}"));
            let output = s.output.lock().unwrap();
            assert_eq!(output.result_notes, ["unmatched source"]);
            assert_eq!(output.operation_outcome, outcome);
        }
    }

    #[test]
    fn view_wait_wakes_for_ready_failure_and_finish() {
        for expected in ["READY", "FAILED", "FINISHED"] {
            let s = state();
            let st = s.clone();
            let (tx, rx) = mpsc::sync_channel(1);
            let worker = std::thread::spawn(move || {
                tx.send(rpc(&st, "VIEW_WAIT")).unwrap();
            });
            assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
            match expected {
                "READY" => {
                    let mut u = s.ui.lock().unwrap();
                    u.ready_reopen = Some(u.reopen);
                }
                "FAILED" => s.ui.lock().unwrap().attached = false,
                _ => s.output.lock().unwrap().rc = Some(0),
            }
            s.sync_guard();
            assert_eq!(
                rx.recv_timeout(Duration::from_millis(500)).unwrap(),
                expected
            );
            worker.join().unwrap();
            assert_eq!(rpc(&s, "VIEW_WAIT"), expected); // notification before subscription
        }
    }
    fn post(s: &Arc<Shared>, path: &str, body: &str) -> String {
        let (l, host) = ui_bind().unwrap();
        let st = s.clone();
        let h = host.clone();
        let t = std::thread::spawn(move || {
            http(l.accept().unwrap().0, st, h, "test-token".into());
        });
        let mut c = ui_connect(&host).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        write!(c,"POST /api/{path} HTTP/1.1\r\nHost: {host}\r\nX-SpeedBackup-Token: test-token\r\nContent-Length: {}\r\n\r\n{body}",body.len()).unwrap();
        let mut reply = String::new();
        c.read_to_string(&mut reply).unwrap();
        t.join().unwrap();
        reply
    }
    #[test]
    fn history_invalid_utf8_and_incomplete_tail_always_advance() {
        let path = PathBuf::from(format!(
            "/data/local/tmp/sb-history-{}",
            random_hex().unwrap()
        ));
        let mut s = state();
        Arc::get_mut(&mut s).unwrap().history = Some(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap(),
        );
        append(&s, b"a\xffb\n");
        let first = history_page(&s, "head").unwrap();
        assert!(first.contains("\"next\":4"));
        assert!(first.contains(&b64(b"a\xffb\n")));
        append(&s, &[0xe4, 0xb8]);
        let tail = history_page(&s, "after\t4").unwrap();
        assert!(tail.contains("\"next\":6"));
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn readiness_is_distinct_from_request_and_completion() {
        let s = state();
        assert_eq!(rpc(&s, "VIEW_STATUS"), "PENDING");
        {
            let mut u = s.ui.lock().unwrap();
            u.ready_reopen = Some(u.reopen);
        }
        assert_eq!(rpc(&s, "VIEW_STATUS"), "READY");
        rpc(&s, concat!("OPEN\t", env!("CARGO_PKG_VERSION")));
        assert_eq!(rpc(&s, "VIEW_STATUS"), "PENDING");
        {
            let mut u = s.ui.lock().unwrap();
            u.attached = false;
        }
        assert_eq!(rpc(&s, "VIEW_STATUS"), "FAILED");
        s.output.lock().unwrap().rc = Some(0);
        assert_eq!(rpc(&s, "VIEW_STATUS"), "FINISHED");
        assert_eq!(rpc(&s, "unknown"), "ERROR command");
    }
    #[test]
    fn short_card_lifetime_and_failure() {
        for action in [
            "Stats_Dispatch",
            "wifi",
            "recover_wifi",
            "Check_json",
            "convert",
            "remote_network_diagnostics",
        ] {
            let s = state();
            let id = "a".repeat(64);
            let rpc_tool = |v: &str| rpc(&s, &format!("TOOL\t{action}\t{v}"));
            assert_eq!(rpc_tool("begin"), "OK");
            if action == "wifi" {
                assert_eq!(rpc(&s, "RESULT\tbegin\tbackup"), "OK");
            }
            let data = serde_json::json!({"items":["a".repeat(40000)],"total":2}).to_string();
            assert_eq!(rpc_tool(&data), "OK");
            assert_eq!(rpc_tool("1"), "OK");
            assert_eq!(rpc_tool("0"), "ERROR inactive");
            assert_eq!(
                rpc(&s, &format!("PAGE\t{id}\tunix://sb-ui-{id}/#{id}\treview")),
                "OK"
            );
            let response = post(&s, "output", "0");
            assert!(
                response.contains(action)
                    && response.contains("\"code\":1")
                    && response.contains("\"total\":2")
            );
            assert!(post(&s, "continue", &id).contains("200 OK"));
            assert!(s.output.lock().unwrap().tool.is_none());
        }
    }
    #[test]
    fn failure_review_survives_cleanup_until_user_continues() {
        let s = state();
        let id = "a".repeat(64);
        let page = format!("PAGE\t{id}\tunix://sb-ui-{id}/#{id}\treview");
        s.ui.lock().unwrap().handoff = Some(Instant::now() + Duration::from_secs(30));
        assert_eq!(
            rpc(&s, "RESULT\tpartial\t74\tQQ/user.tar.zst 未通過凍結檢查"),
            "OK"
        );
        assert_eq!(rpc(&s, "RESULT\tfailure-exit\t74\t"), "OK");
        assert_eq!(rpc(&s, &page), "OK");
        let detail = post(&s, "output", "0");
        assert!(detail.contains("QQ/user.tar.zst 未通過凍結檢查"));
        assert!(detail.contains("\"failureCode\":74"));
        assert!(detail.contains("\"operationOutcome\":\"partial\""));
        assert!(detail.contains(&format!("\"pending\":\"{id}\"")));
        post(&s, "continue", "wrong-receipt");
        assert!(s.ui.lock().unwrap().held);
        post(&s, "continue", &id);
        assert!(!s.ui.lock().unwrap().held);
        assert!(s.output.lock().unwrap().failure.is_none());
        assert_eq!(rpc(&s, "RESULT\tfailed\tinvalid\treason"), "ERROR result");
    }
    #[test]
    fn remote_cancel_receipt_requires_one_current_active_editor() {
        let id = "a".repeat(64);
        let other = "b".repeat(64);
        let page = format!("PAGE\t{id}\tunix://sb-ui-{id}/#{id}\tdirect");
        let done = format!("DONE\t{id}\tremote-manage-cancel");
        for mode in [
            "normal", "stale", "stop", "detached", "failure", "finished", "modal", "stopping",
        ] {
            let s = state();
            assert_eq!(rpc(&s, &page), "OK");
            match mode {
                "stale" => assert_eq!(
                    rpc(&s, &format!("DONE\t{other}\tremote-manage-cancel")),
                    "ERROR inactive"
                ),
                "stop" => s.ui.lock().unwrap().stop = true,
                "detached" => s.ui.lock().unwrap().attached = false,
                "failure" => s.output.lock().unwrap().failure = Some((1, String::new())),
                "finished" => s.output.lock().unwrap().rc = Some(0),
                "modal" => s.ui.lock().unwrap().modal = true,
                "stopping" => s.stopping.store(true, std::sync::atomic::Ordering::SeqCst),
                _ => {}
            }
            if matches!(mode, "normal" | "stale") {
                assert_eq!(rpc(&s, &done), "CANCELLED");
                assert_eq!(rpc(&s, &done), "ERROR inactive");
                assert!(s.ui.lock().unwrap().returning());
            } else {
                assert_eq!(rpc(&s, &done), "ERROR inactive");
                assert!(s.ui.lock().unwrap().page.is_some());
            }
        }
    }
    #[test]
    fn editor_return_handoff_is_scoped_and_bounded() {
        let s = state();
        let id = "a".repeat(64);
        let next = "b".repeat(64);
        let page = |id: &str| {
            format!("PAGE\t{id}\tunix://sb-ui-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/#{}\treview","c".repeat(64))
        };
        rpc(&s, &page(&id));
        rpc(&s, &format!("DONE\t{next}\treturn"));
        assert!(s.ui.lock().unwrap().handoff.is_none());
        rpc(&s, &format!("DONE\t{id}\treturn"));
        {
            let u = s.ui.lock().unwrap();
            assert!(u.returning());
            assert!(u.page.is_none());
        }
        append(&s, b"editor saved\n");
        rpc(&s, &page(&next));
        {
            let u = s.ui.lock().unwrap();
            assert!(!u.held);
            assert!(u.handoff.is_none());
        }
        // Normal work is never treated as a return: retain its output review.
        rpc(&s, &format!("DONE\t{next}"));
        append(&s, b"actual work\n");
        rpc(&s, &page(&id));
        assert!(s.ui.lock().unwrap().held);
        rpc(&s, &format!("DONE\t{id}\treturn"));
        s.ui.lock().unwrap().handoff = Some(Instant::now() - Duration::from_secs(3));
        assert!(!s.ui.lock().unwrap().returning());
        append(&s, b"fallback diagnostic\n");
        rpc(&s, &page(&next));
        assert!(s.ui.lock().unwrap().held);
    }
    #[test]
    fn explicit_progress_erase_clears_snapshot() {
        let s = state();
        progress_snapshot(&s, "解包約 20.0% 已處理約 20 MB 2 MB/s");
        assert_eq!(s.output.lock().unwrap().tracker.speed, "2 MB/s");
        let revision = s.output.lock().unwrap().revision;
        progress_snapshot(&s, "");
        assert_eq!(s.output.lock().unwrap().revision, revision);
        progress_snapshot(&s, "\x1b[2");
        assert_eq!(s.output.lock().unwrap().revision, revision);
        progress_snapshot(&s, "\x1b[2K");
        assert!(s.output.lock().unwrap().progress.is_empty());
        assert!(s.output.lock().unwrap().tracker.speed.is_empty());
        assert!(s.output.lock().unwrap().tracker.size.is_empty());
        assert_eq!(s.output.lock().unwrap().revision, revision + 1);
        progress_snapshot(&s, "封裝約1.0% 10 MB/s\x1b[K");
        assert_eq!(s.output.lock().unwrap().progress, "封裝約1.0% 10 MB/s");
        progress_snapshot(&s, "\x1b[K");
        assert!(s.output.lock().unwrap().progress.is_empty());
    }
    #[test]
    fn page_before_poll_and_progress_are_not_lost() {
        let s = state();
        append(&s, b"x");
        let id = "a".repeat(64);
        rpc(&s,&format!("PAGE\t{id}\tunix://sb-ui-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/#{}\treview","b".repeat(64)));
        let start = Instant::now();
        let r = post(&s, "output", "1\t0");
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(r.contains(&format!("\"pending\":\"{id}\"")));
        assert!(r.contains("\"revision\":1"));
        // Old callers without a state cursor must get an immediate snapshot too.
        assert!(post(&s, "output", "1").contains(&id));
        assert!(post(&s, "continue", &id).contains("200 OK"));
        assert!(post(&s, "output", "1\t1").contains("\"pending\":\"\""));
        rpc(&s, &format!("DONE\t{id}"));
        assert!(post(&s, "output", "1\t2").contains("\"revision\":3"));
        progress_snapshot(&s, "120 MB/s");
        let r = post(&s, "output", "1\t3");
        assert!(r.contains("120 MB/s"));
        assert!(r.contains("\"revision\":4"));
    }
    #[test]
    fn idle_poll_blocks_then_page_wakes_without_new_log() {
        let s = state();
        append(&s, b"x");
        let st = s.clone();
        let (tx, rx) = mpsc::channel();
        let t = std::thread::spawn(move || {
            tx.send(post(&st, "output", "1\t0")).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        let id = "a".repeat(64);
        rpc(&s,&format!("PAGE\t{id}\tunix://sb-ui-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/#{}\treview","b".repeat(64)));
        assert!(rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .contains(&id));
        t.join().unwrap();
    }
}

#[cfg(test)]
mod session_cleanup_tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt};
    #[test]
    fn superseded_lock_cannot_remove_new_session() {
        let base = PathBuf::from(format!(
            "/data/local/tmp/sb-console-cleanup-{}",
            random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        fs::write(base.join("lock"), b"old").unwrap();
        let old = File::open(base.join("lock")).unwrap();
        fs::remove_file(base.join("lock")).unwrap();
        for n in [
            "lock",
            "ready",
            "control",
            "session",
            "page",
            "progress",
            "guard-active",
            "pending-language",
        ] {
            fs::write(base.join(n), b"new").unwrap();
        }
        assert!(!owns_session_files(&base, &old).unwrap());
        cleanup_session_files(&base, &old).unwrap();
        for n in [
            "lock",
            "ready",
            "control",
            "session",
            "page",
            "progress",
            "guard-active",
            "pending-language",
        ] {
            assert_eq!(fs::read(base.join(n)).unwrap(), b"new");
        }
        let current = File::open(base.join("lock")).unwrap();
        assert!(owns_session_files(&base, &current).unwrap());
        cleanup_session_files(&base, &current).unwrap();
        assert!(!base.join("guard-active").exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn removes_session_artifacts_preserves_lock_and_unrelated_files() {
        let base = PathBuf::from(format!(
            "/data/local/tmp/sb-console-cleanup-{}",
            random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        for n in [
            "lock",
            "service.log",
            "ready",
            "control",
            "session",
            "page",
            "progress",
            "pending-language",
            "unrelated",
        ] {
            fs::write(base.join(n), b"keep").unwrap();
        }
        let lock = File::open(base.join("lock")).unwrap();
        let before = lock.metadata().unwrap().ino();
        cleanup_session_files(&base, &lock).unwrap();
        for n in [
            "ready",
            "control",
            "session",
            "page",
            "progress",
            "guard-active",
        ] {
            assert!(!base.join(n).exists());
        }
        assert_eq!(fs::metadata(base.join("lock")).unwrap().ino(), before);
        for n in ["lock", "service.log", "unrelated"] {
            assert_eq!(fs::read(base.join(n)).unwrap(), b"keep");
        }
        symlink(base.join("unrelated"), base.join("session")).unwrap();
        cleanup_session_files(&base, &lock).unwrap();
        assert_eq!(fs::read(base.join("unrelated")).unwrap(), b"keep");
        fs::create_dir(base.join("page")).unwrap();
        assert!(cleanup_session_files(&base, &lock).is_err());
        assert!(base.join("page").is_dir());
        fs::remove_dir_all(base).unwrap();
    }
}

#[cfg(test)]
mod reconnect_lock_tests {
    use super::*;
    #[test]
    fn failed_start_collects_once_and_preserves_error() {
        let mut reason = String::new();
        let result: io::Result<i32> = diagnose_start_result(
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "spawn denied",
            )),
            |s| reason = s.into(),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(reason, "spawn denied");
        assert_eq!(
            diagnose_start_result(Ok(0), |_| panic!("success must not collect")).unwrap(),
            0
        );
    }
    #[test]
    fn reconnect_timeout_preserves_live_lock_and_reports_diagnostic() {
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = PathBuf::from(format!(
            "/data/local/tmp/sb-timeout-{}",
            random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("lock"))
            .unwrap();
        assert_eq!(unsafe { flock(lock.as_raw_fd(), 2 | 4) }, 0);
        let inode = lock.metadata().unwrap().ino();
        fs::write(dir.join("worker"), "original-worker").unwrap();
        let listener = UnixListener::bind(dir.join("control")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let worker = std::thread::spawn(move || {
            let mut pings = 0;
            while !flag.load(Ordering::Relaxed) {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut request = String::new();
                    stream.read_to_string(&mut request).unwrap();
                    let answer = match request.trim() {
                        "PING" => {
                            pings += 1;
                            if pings == 1 {
                                "ERROR fixture initial probe"
                            } else {
                                "OK"
                            }
                        }
                        concat!("OPEN\t", env!("CARGO_PKG_VERSION")) => "OK",
                        "VIEW_WAIT" => "PENDING",
                        _ => panic!("unexpected mutation {request}"),
                    };
                    stream.write_all(answer.as_bytes()).unwrap();
                } else {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        });
        let mut reason = String::new();
        let result =
            diagnose_start_result(reconnect_deadline(&dir, Duration::from_millis(30)), |s| {
                reason = s.into()
            });
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap();
        assert!(result.is_err());
        assert!(reason.contains("逾時"));
        assert_eq!(
            fs::read_to_string(dir.join("worker")).unwrap(),
            "original-worker"
        );
        assert_eq!(fs::metadata(dir.join("lock")).unwrap().ino(), inode);
        let other = File::open(dir.join("lock")).unwrap();
        assert_ne!(unsafe { flock(other.as_raw_fd(), 2 | 4) }, 0);
        drop(other);
        drop(lock);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn busy_reset_retries_only_explicit_rejection() -> io::Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!("sb-busy-{}", &random_hex()?[..16]));
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let listener = UnixListener::bind(dir.join("control"))?;
        let server = std::thread::spawn(move || -> io::Result<()> {
            let (mut socket, _) = listener.accept()?;
            let mut first = [0; 1];
            socket.read_exact(&mut first)?;
            socket.write_all(b"ERROR busy")?;
            drop(socket); // unread request tail can cause ECONNRESET
            let (mut socket, _) = listener.accept()?;
            let mut line = String::new();
            socket.read_to_string(&mut line)?;
            assert_eq!(line, "DONE 0\n");
            socket.write_all(b"OK")
        });
        assert_eq!(rpc_at(&dir, "DONE 0", 64)?, "OK");
        server.join().map_err(|_| err("server failed"))??;
        fs::remove_file(dir.join("control"))?;
        fs::remove_dir(dir)
    }
    #[test]
    fn foreground_rejection_then_ready_preserves_original_worker() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = PathBuf::from(format!(
            "/data/local/tmp/sb-retry-{}",
            random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("lock"))
            .unwrap();
        assert_eq!(unsafe { flock(lock.as_raw_fd(), 2 | 4) }, 0);
        let inode = lock.metadata().unwrap().ino();
        fs::write(dir.join("worker"), "original-worker").unwrap();
        let listener = UnixListener::bind(dir.join("control")).unwrap();
        let server = std::thread::spawn(move || {
            for (request, reply) in [
                ("PING", "ERROR fixture no close probe"),
                (
                    concat!("OPEN\t", env!("CARGO_PKG_VERSION")),
                    "FOREGROUND_CHANGED",
                ),
                ("PING", "ERROR fixture no close probe"),
                (concat!("OPEN\t", env!("CARGO_PKG_VERSION")), "OK"),
                ("VIEW_WAIT", "READY"),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut received = String::new();
                stream.read_to_string(&mut received).unwrap();
                assert_eq!(received.trim(), request);
                stream.write_all(reply.as_bytes()).unwrap();
            }
        });
        let err = reconnect_deadline(&dir, Duration::from_secs(2)).unwrap_err();
        assert!(err.to_string().contains("原工作仍保留"));
        assert!(reconnect_deadline(&dir, Duration::from_secs(2)).unwrap());
        server.join().unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("worker")).unwrap(),
            "original-worker"
        );
        assert_eq!(fs::metadata(dir.join("lock")).unwrap().ino(), inode);
        let observer = File::open(dir.join("lock")).unwrap();
        assert_ne!(unsafe { flock(observer.as_raw_fd(), 2 | 4) }, 0);
        drop(lock);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_socket_does_not_hide_live_supervisor_lock() {
        use std::os::unix::fs::DirBuilderExt;
        let dir = PathBuf::from(format!(
            "/data/local/tmp/sb-reconnect-{}",
            random_hex().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("lock"))
            .unwrap();
        assert_eq!(unsafe { flock(file.as_raw_fd(), 2 | 4) }, 0);
        assert!(reconnect(&dir).is_err());
        drop(file);
        assert!(!reconnect(&dir).unwrap());
        fs::remove_file(dir.join("lock")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}

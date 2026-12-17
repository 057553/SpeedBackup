//! One controller per foreground operation. Only fixed UI and transport events
//! cross the pipe. Arguments are data, never executable command lines.
use super::super::{orphan_metadata_package, orphan_plan, remote_helpers, remote_maps};
use super::*;
use std::os::unix::fs::OpenOptionsExt;
use std::{io::BufRead, os::unix::fs::DirBuilderExt, path::PathBuf};

#[path = "../android/appstate_run.rs"]
mod appstate_run;
#[path = "../guard/guard_orchestrator.rs"]
mod guard;
#[path = "../ui/list_session.rs"]
mod list_session;
#[path = "../storage/metadata_index.rs"]
mod metadata_index;
#[path = "../storage/restore_selection.rs"]
mod restore_selection;
#[path = "../android/system_session.rs"]
pub(crate) mod system_session;
#[path = "../storage/timeline_session.rs"]
mod timeline_session;
pub(crate) use guard::quiesce;
pub(crate) use guard::read_result;
#[path = "../tasks/admission.rs"]
mod admission;
#[path = "../tasks/backup.rs"]
mod backup;
#[path = "../tasks/backup_metadata.rs"]
mod backup_metadata;
#[path = "../storage/local_session.rs"]
mod local_session;
#[path = "../storage/payload_report.rs"]
mod payload_report;
#[path = "../storage/prescan_ops.rs"]
mod prescan;
#[path = "../tasks/restore.rs"]
mod restore;
#[path = "../tasks/restore_metadata.rs"]
mod restore_metadata;
#[path = "remote_transfer.rs"]
mod transfer;

const CANON: &str = "app_details_bundle.tar.zst";
const LEGACY: &str = "app_details_bundle.tar";
type Result<T = ()> = io::Result<T>;
fn error(msg: &str) -> io::Error {
    io::Error::other(msg.to_owned())
}
fn text(p: &Path) -> Result<&str> {
    p.to_str().ok_or_else(invalid)
}
fn present(p: &Path) -> bool {
    p.symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() > 0)
}
fn read(p: &Path) -> Result<String> {
    if !p.symlink_metadata()?.is_file() {
        return Err(invalid());
    }
    fs::read_to_string(p)
}
#[path = "transfer_context.rs"]
mod connection;
use connection::{backup_directory, base_url, Endpoint};
fn clean(s: &str) -> bool {
    !s.contains(['\n', '\r', '\0', '\x1c'])
}
fn reply(line: &str) -> Result<(u8, String)> {
    let (rc, data) = line
        .strip_suffix('\n')
        .and_then(|s| s.split_once(':'))
        .ok_or_else(invalid)?;
    if rc.is_empty() || !rc.bytes().all(|b| b.is_ascii_digit()) || !clean(data) {
        return Err(invalid());
    }
    Ok((rc.parse().map_err(io::Error::other)?, data.into()))
}
fn event_field<'a>(
    op: &str,
    index: usize,
    value: &'a str,
    translate: impl FnOnce(&str) -> String,
) -> std::borrow::Cow<'a, str> {
    match (op, index) {
        ("ui" | "r-space-abort", 1) => std::borrow::Cow::Owned(translate(value)),
        _ => std::borrow::Cow::Borrowed(value),
    }
}

#[test]
fn display_fields_only() {
    let path = "測試資料夾/備份.tar.zst";
    for (event, field) in [("ui", 1), ("r-space-abort", 1)] {
        assert_eq!(
            event_field(event, field, "資料夾", super::super::opencc::t2s),
            "文件夹"
        );
        assert_eq!(
            event_field(event, field + 1, path, super::super::opencc::t2s),
            path
        );
    }
    for event in ["log", "rp-probe", "tx-source", "list", "must"] {
        assert_eq!(event_field(event, 0, path, super::super::opencc::t2s), path);
    }
}

fn call(op: &str, args: &[&str]) -> Result<(u8, String)> {
    let fields: Vec<_> = args
        .iter()
        .enumerate()
        .map(|(index, value)| event_field(op, index, value, tr))
        .collect();
    send_frame(op, &fields)
}

fn send_frame(op: &str, args: &[std::borrow::Cow<'_, str>]) -> Result<(u8, String)> {
    if startup::direct() {
        return Err(error(
            "unexpected launcher request from standalone controller",
        ));
    }
    crate::native_ui::clear();
    // A download receipt may coincide with the header guard. Keep each
    // request and its reply inseparable even when the validator runs ahead.
    static TRANSACTION: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _frame = TRANSACTION.lock().map_err(|_| invalid())?;
    if args.len() > 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "session frame exceeds five fields",
        ));
    }
    if !clean(op) || args.iter().any(|a| !clean(a)) {
        return Err(invalid());
    }
    let mut out = io::stdout().lock();
    write!(out, "{op}")?;
    for a in args {
        write!(out, "\x1c{a}")?;
    }
    writeln!(out)?;
    out.flush()?;
    drop(out);
    let mut line = String::new();
    io::stdin().lock().take(1024 * 1024).read_line(&mut line)?;
    reply(&line)
}
// The launcher supplies one here-string per input. Read a duplicate once,
// leaving ownership of the inherited descriptors with the launcher.
enum SessionInput {
    Selection = 4,
    Media = 7,
    Extra = 8,
}
fn descriptor_lines(input: SessionInput) -> Result<String> {
    use std::os::fd::FromRawFd;
    let source = input as i32;
    extern "C" {
        fn dup(fd: i32) -> i32;
    }
    let fd = unsafe { dup(source) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut content = String::new();
    io::Read::read_to_string(&mut unsafe { fs::File::from_raw_fd(fd) }, &mut content)?;
    Ok(content)
}
fn session_rows(input: SessionInput) -> Result<Vec<String>> {
    Ok(descriptor_lines(input)?
        .split_terminator('\n')
        .map(str::to_owned)
        .collect())
}
// A negative receipt is different from a disconnected menu. Only an
// explicit "no" may navigate back to the same management selection.
fn prompt_receipt(code: i32) -> Result<bool> {
    match code {
        0 => Ok(true),
        64 => Ok(false),
        _ => {
            session_code(&u8::try_from(code).unwrap_or(65).to_string())?;
            Err(error("confirmation menu unavailable"))
        }
    }
}
fn confirm(title: &str, yes: &str, no: &str) -> Result<bool> {
    use crate::native_ui::{binary_choice, env};
    if !env("SPEEDBACKUP_SCHEDULE_ID").is_empty() {
        ui("0", &format!("排程遇到需要使用者確認的步驟：{title}"))?;
        return prompt_receipt(65);
    }
    if env("_SPEEDBACKUP_WEBMENU_ENABLED") != "1" {
        crate::native_ui::required(&tr(&format!("{title}\n 可選擇「{yes}」或「{no}」。")))?;
    }
    let mode = env("_menu_mode");
    let root = env("SPEEDBACKUP_RUN_TMPDIR");
    if !Path::new(&root).is_absolute() || !Path::new(&root).is_dir() {
        ui("0", "無法開啟確認選單，工作暫存目錄無效")?;
        return prompt_receipt(65);
    }
    prompt_receipt(binary_choice(
        &[
            root,
            tr(title),
            tr(yes),
            tr(no),
            if mode.is_empty() {
                "backup".into()
            } else {
                mode
            },
            env("conf_path"),
            env("_SPEEDBACKUP_WEB_DESCRIPTION"),
        ],
        false,
    ))
}
#[test]
fn explicit_negative_only() -> Result {
    assert!(prompt_receipt(0)?);
    assert!(!prompt_receipt(64)?);
    for code in [65, 130] {
        assert!(prompt_receipt(code).is_err());
        assert_eq!(take_code(true), code as u8);
    }
    Ok(())
}
fn need(op: &str, args: &[&str]) -> Result<String> {
    match call(op, args)? {
        (0, v) => Ok(v),
        (rc, _) => Err(error(&format!("remote action {op} rc={rc}"))),
    }
}
// Translate only UI text. Protocol fields, diagnostics and interpolated
// identifiers must reach their consumers byte-for-byte.
fn tr(message: &str) -> String {
    super::super::applist_web::session_text(message)
}
fn ui_raw(level: &str, message: &str) -> Result {
    emit_display(level, message, false)
}
fn emit_display(level: &str, message: &str, template: bool) -> Result {
    if !clean(message) {
        return Err(invalid());
    }
    if crate::native_ui::console_line(template, level, message, log)? {
        return Ok(());
    }
    match send_frame("ui", &[level.into(), message.into()])? {
        (0, _) => Ok(()),
        (rc, _) => Err(error(&format!("remote action ui rc={rc}"))),
    }
}
fn ui(level: &str, message: &str) -> Result {
    emit_display(level, &tr(message), true)
}
fn fail_raw(message: &str) -> Result {
    ui_raw("0", message)?;
    Err(error(message))
}
fn log(s: &str) -> Result {
    let _ = crate::speedscan::debug_archive::session_log(s);
    Ok(())
}
fn read_tool(mut cmd: std::process::Command, mut consume: impl FnMut(&[u8]) -> Result) -> Result {
    use crate::speedscan::command_lifecycle::{parent_guard, OwnedChild};
    use speedbackup_native_rs::{poll, PollFd, POLLIN};
    use std::os::fd::AsRawFd;
    use std::{
        io::Read,
        os::fd::OwnedFd,
        os::unix::net::UnixStream,
        process::Stdio,
        time::{Duration, Instant},
    };
    let (mut reader, writer) = UnixStream::pair()?;
    let timeout = Duration::from_secs(10);
    reader.set_nonblocking(true)?;
    let (launcher, mut cancel) = startup::cancel_events()?;
    cmd.stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::from(OwnedFd::from(writer)));
    parent_guard(&mut cmd);
    let start = Instant::now();
    let mut child = OwnedChild::spawn(&mut cmd)?;
    drop(cmd);
    let mut buf = [0u8; 4096];
    let mut eof = false;
    let status = loop {
        cancel.drain();
        if start.elapsed() >= timeout || !startup::running()? {
            return Err(error("tool interrupted"));
        }
        // Drain stdout before waiting for exit. After EOF, still watch for
        // launcher hangup and cancellation without consuming protocol bytes.
        let event = if eof {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            child.exit_event().fd()
        } else {
            match reader.read(&mut buf) {
                Ok(0) => {
                    eof = true;
                    continue;
                }
                Ok(n) => {
                    consume(&buf[..n])?;
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Some(reader.as_raw_fd()),
                Err(e) => return Err(e),
            }
        };
        let mut fds = [
            PollFd {
                fd: launcher,
                events: 0,
                revents: 0,
            },
            PollFd {
                fd: cancel.fd().unwrap_or(-1),
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: event.unwrap_or(-1),
                events: POLLIN,
                revents: 0,
            },
        ];
        let mut left = timeout.saturating_sub(start.elapsed());
        if !cancel.armed() || event.is_none() {
            left = left.min(Duration::from_millis(100));
        }
        let ms = left.as_nanos().div_ceil(1_000_000) as i32;
        if unsafe { poll(fds.as_mut_ptr(), fds.len() as _, ms) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        if fds.iter().any(|p| p.revents & 0x20 != 0) {
            return Err(invalid());
        }
    };
    if !status.success() {
        return Err(error("tool failed"));
    }
    Ok(())
}
fn operation_problem(reason: &str) -> Result {
    let env = crate::native_ui::env;
    let job = env("_POWER_JOB");
    if job.is_empty() && env("_SPEEDBACKUP_OPERATION_KIND").is_empty() {
        return Ok(());
    }
    let dir = if job.is_empty() {
        env("SPEED_DEBUG_RUN_DIR")
    } else {
        format!("/data/adb/speedbackup-power/{job}")
    };
    if crate::speedscan::operation_result::execute(&["report".into(), dir.clone(), reason.into()])
        .is_err()
    {
        // A missing partial-result marker must never leave power actions eligible.
        let _ = log(&format!("OPERATION_RESULT_UNAVAILABLE reason={reason}"));
        crate::speedscan::operation_result::mark_unavailable(Path::new(&dir))?;
    }
    Ok(())
}
// Only terminal ownership stays with the launcher. Counters, translations,
// throttling and notification delivery share one path in all controllers.
fn progress_step(notify: bool, [current, total, msg, tag]: [&str; 4]) -> Result {
    use crate::native_ui::{env, session_notify};
    let mode = if env("SPEEDBACKUP_CONSOLE_DIR").is_empty() {
        "full"
    } else {
        "compact"
    };
    let settings = format!(
        "{mode}:{}:{}:{}",
        env("SPEEDBACKUP_PROGRESS_NOTIFY_SMALL_TOTAL"),
        env("SPEEDBACKUP_PROGRESS_NOTIFY_MIN_PCT"),
        u8::from(notify)
    );
    let Some(row) = super::super::progress_steps::fields(
        Path::new(&env("TMPDIR")),
        current,
        total,
        tag,
        &settings,
    ) else {
        return Ok(());
    };
    let fields: Vec<_> = row.splitn(6, '|').collect();
    let [cur, total, pct, bar, send, label] = fields.as_slice() else {
        return Err(invalid());
    };
    if *total == "0" {
        if !msg.is_empty() {
            ui("3", msg)?;
            log(&format!("PROGRESS_HINT tag={tag} msg={}", tr(msg)))?;
        }
        return Ok(());
    }
    let msg = tr(msg);
    let label = if label.is_empty() {
        if msg.is_empty() {
            tr("進度")
        } else {
            msg.clone()
        }
    } else {
        label.to_string()
    };
    let line = format!(" {label} {cur}/{total} {bar}");
    crate::native_ui::redraw(&line, cur != total);
    log(&format!("PROGRESS_STEP tag={tag} current={cur} total={total} pct={pct} msg={msg} label={label} mode=singleline-clear notify=throttle"))?;
    if notify {
        let (event, suffix) = if *send == "1" {
            session_notify(
                "progress",
                total,
                cur,
                &format!("{label} {cur}/{total} {pct}%"),
            );
            ("SENT", "")
        } else {
            ("SKIP", " reason=small-or-pct-throttle")
        };
        log(&format!("PROGRESS_NOTIFY_{event} tag={tag} current={cur} total={total} pct={pct} notify=107 mode=throttle{suffix}"))?;
    }
    Ok(())
}
fn fail(s: &str) -> Result {
    ui("0", s)?;
    Err(error(&tr(s)))
}
fn show_elapsed(title: &str, start: std::time::Instant) -> Result {
    ui_raw(
        "",
        &backup::display::elapsed(&tr(title), start.elapsed().as_secs()),
    )
}
fn endpoint_lines(protocol: &str, url: &str, keep: &str) -> [String; 4] {
    let unset = tr("未設定");
    [
        tr("設定詳細:"),
        format!(
            " {}{}",
            tr("遠端類型:"),
            if protocol.is_empty() {
                &unset
            } else {
                protocol
            }
        ),
        format!(
            " {}{}",
            tr("遠端位址:"),
            if url.is_empty() { &unset } else { url }
        ),
        format!(" {}{}", tr("保留本地檔:"), keep),
    ]
}
fn show_endpoint() -> Result {
    let link = Endpoint::current()?;
    for line in endpoint_lines(
        &link.protocol,
        &link.raw,
        &crate::native_ui::env("remote_keep_local"),
    ) {
        ui_raw("", &line)?;
    }
    Ok(())
}
#[test]
fn endpoint_frames_preserve_path_and_reject_injected_lines() {
    let url = "https://example.test/備份/壓縮";
    let lines = endpoint_lines("webdav", url, "1");
    assert!(lines.iter().all(|s| clean(s)));
    assert!(lines[2].ends_with(url));
    assert!(!clean(&endpoint_lines("webdav", "a\nfinish", "1")[2]));
}
#[derive(Default)]
struct ReportRows(Vec<(&'static str, String)>);
impl ReportSink for ReportRows {
    fn row(&mut self, tag: &'static str, message: std::fmt::Arguments<'_>) -> io::Result<()> {
        let text = message.to_string();
        if !clean(&text) {
            return Err(invalid());
        }
        self.0.push((tag, text));
        Ok(())
    }
}
fn show(data: ReportRows) -> Result {
    for (tag, message) in data.0 {
        show_row(tag, &message)?;
    }
    Ok(())
}
fn show_row(tag: &str, msg: &str) -> Result {
    match tag {
        "log" => log(msg),
        "0" | "1" | "2" | "3" => ui(tag, msg),
        _ => Err(invalid()),
    }
}
#[test]
fn typed_rows_preserve_fields_and_cli() {
    let mut rows = ReportRows::default();
    let mut cli = Vec::new();
    for tag in ["1", "2", "3", "0", "log"] {
        rows.row(tag, format_args!("檔案大小未改變")).unwrap();
        cli.row(tag, format_args!("檔案大小未改變")).unwrap();
    }
    assert_eq!(
        rows.0
            .iter()
            .map(|(tag, text)| format!("{tag}\t{text}\n"))
            .collect::<String>()
            .as_bytes(),
        cli
    );
    assert!(rows.row("1", format_args!("bad\n0\tinjected")).is_err());
}
// Only extracted metadata moves here. Validate the entire set and stage the
// rename operations before requesting the first remote deletion.
#[derive(Default)]
struct Prune {
    pending: std::collections::BTreeMap<String, (PathBuf, PathBuf)>,
}
impl Prune {
    fn prepare<'a>(
        stage: &Path,
        scratch: &Path,
        items: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self> {
        let mut plan = Self::default();
        let mut candidates = Vec::new();
        for (name, id) in items {
            if !orphan_plan::app(name) || !stage.symlink_metadata()?.is_dir() {
                return Err(invalid());
            }
            let path = stage.join(name);
            if !path.symlink_metadata()?.is_dir()
                || orphan_metadata_package(&read(&path.join("app_details.json"))?).as_deref()
                    != Some(id)
            {
                return Err(invalid());
            }
            candidates.push((name, path));
        }
        for (index, (name, path)) in candidates.into_iter().enumerate() {
            let saved = scratch.join(format!("prune-{index}"));
            if saved.try_exists()? || plan.pending.contains_key(name) {
                return Err(invalid());
            }
            fs::rename(&path, &saved)?;
            plan.pending.insert(name.to_owned(), (saved, path));
        }
        Ok(plan)
    }
    fn accept(&mut self, name: &str) -> Result {
        self.pending.remove(name).map(drop).ok_or_else(invalid)
    }
    fn restore_pending(&mut self) -> Result {
        self.pending.retain(|_, (saved, path)| {
            if !matches!(path.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound) {
                return true;
            }
            fs::rename(saved, path).is_err()
        });
        if self.pending.is_empty() {
            Ok(())
        } else {
            Err(error("failed to restore retained metadata"))
        }
    }
}
#[test]
fn pending_conflict_blocks_prune_and_allows_retry() -> Result {
    let scope = Scope::child(&std::env::temp_dir(), "pending-conflict")?;
    let saved = scope.0.join("saved");
    let present = scope.0.join("present");
    fs::create_dir(&saved)?;
    fs::write(&present, "keep")?;
    let mut prune = Prune::default();
    prune
        .pending
        .insert("App".into(), (saved.clone(), present.clone()));
    assert!(prune.restore_pending().is_err());
    assert!(saved.is_dir());
    assert_eq!(fs::read(&present)?, b"keep");
    fs::remove_file(&present)?;
    prune.restore_pending()?;
    assert!(present.is_dir());
    Ok(())
}
impl Drop for Prune {
    fn drop(&mut self) {
        let _ = self.restore_pending();
    }
}

pub(crate) struct Scope(pub(crate) PathBuf);
impl Scope {
    fn new(tmp: &Path) -> Result<Self> {
        Self::child(tmp, "remote-operation")
    }
    pub(crate) fn child(tmp: &Path, kind: &str) -> Result<Self> {
        if !tmp.is_absolute() || !tmp.symlink_metadata()?.is_dir() {
            return Err(invalid());
        }
        let path = tmp.join(format!(".{kind}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
// Root settings are immutable for one session. Workers import their own environment.
struct DataRoots {
    external: String,
    ce: String,
    de: String,
}
impl Session<'_> {
    fn data_roots(&self) -> &DataRoots {
        self.roots.get_or_init(|| {
            let env = crate::native_ui::env;
            DataRoots {
                external: env("path"),
                ce: env("path2"),
                de: env("path3"),
            }
        })
    }
}
struct Session<'a> {
    roots: std::cell::OnceCell<DataRoots>,
    tmp: &'a Path,
    work: &'a Path,
    debug: &'a Path,
    root: &'a Path,
    protocol: String,
    accounting: backup::Accounting,
    sizes: std::cell::OnceCell<backup::Sizes>,
    restore_docs: restore::Run,
    resume: std::cell::OnceCell<String>,
    dav_delete: std::cell::OnceCell<Option<transfer::DavDeletePermit>>,
    dir: String,
}
// Losing the launcher must not leave a controller holding its operation lock.
fn health_details_path(dir: &str, key: &str) -> String {
    format!("{dir}/{key}/app_details.json")
}

#[test]
fn health_uses_backup_directory() {
    assert_eq!(
        health_details_path("backup", "App"),
        "backup/App/app_details.json"
    );
}

impl Session<'_> {
    fn isolated<T>(&self, kind: &str, run: impl FnOnce(&Session) -> Result<T>) -> Result<T> {
        let scope = Scope::child(self.root, kind)?;
        run(&Session {
            tmp: self.tmp,
            work: self.work,
            debug: self.debug,
            root: &scope.0,
            protocol: self.protocol.clone(),
            dir: self.dir.clone(),
            resume: Default::default(),
            roots: Default::default(),
            restore_docs: Default::default(),
            dav_delete: Default::default(),
            accounting: Default::default(),
            sizes: Default::default(),
        })
    }
    fn resume_dir(&self) -> String {
        self.resume
            .get()
            .cloned()
            .unwrap_or_else(|| crate::native_ui::env("_OP_RESUME_DIR"))
    }
    fn begin_resume(&self, kind: &str, source: &str, selection: &str) -> Result<String> {
        self.open_resume(kind, source, selection, false)
    }
    fn open_resume(
        &self,
        kind: &str,
        source: &str,
        selection: &str,
        download: bool,
    ) -> Result<String> {
        use crate::native_ui::env;
        let endpoint = Endpoint::current()?;
        let url = &endpoint.raw;
        let root = Path::new(&env("SPEEDBACKUP_FILES")).join(".speedbackup/resume");
        let args = [
            startup::user()?,
            self.protocol.clone(),
            env("SPEEDBACKUP_SCHEDULE_ID"),
            env("_PICKER_CONFIRMED_EXTRAS"),
            env("ssaid_mode"),
        ];
        let dir = match crate::speedscan::workflow::open_selection(
            &root,
            Path::new(&env("conf_path")),
            kind,
            source,
            if download { "file" } else { "text" },
            selection.as_bytes(),
            url,
            &args,
        ) {
            Ok(path) => text(&path)?.to_owned(),
            Err(_) => {
                log(&format!(
                    "OPERATION_RESUME_DISABLED kind={kind} reason=state-unavailable"
                ))?;
                String::new()
            }
        };
        if !download {
            self.resume.set(dir.clone()).map_err(|_| invalid())?;
        }
        if !dir.is_empty() {
            if !matches!(kind, "backup" | "restore")
                || !clean(&dir)
                || dir.contains('\x1c')
                || !Path::new(&dir).starts_with(&root)
            {
                return Err(invalid());
            }
            writeln!(
                io::stdout().lock(),
                "{}\x1c{dir}",
                if download { "download" } else { "resume" }
            )?;
        }
        Ok(dir)
    }
    fn failed_transfer(&self) -> Result<bool> {
        match self.tmp.join(".remote_stream_fatal").symlink_metadata() {
            Ok(m) if m.is_file() => Ok(m.len() > 0),
            Ok(_) => Err(invalid()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn transfer_reason(&self) -> String {
        crate::eventwait::stream_state::reason(&self.tmp.join(".remote_stream_fatal"))
            .unwrap_or_default()
    }
    fn stop_transfer(&self, rel: &str, status: u8, reason: &str) -> Result {
        Self::stop_at(self.tmp, rel, status, reason)
    }
    fn stop_at(root: &Path, rel: &str, status: u8, reason: &str) -> Result {
        let mark = crate::eventwait::stream_state::mark(
            &root.join(".remote_stream_fatal"),
            rel,
            &status.to_string(),
            "0",
            reason,
            &crate::speedscan::debug_archive::local_stamp().unwrap_or_default(),
        );
        if !matches!(mark, Ok(false)) {
            let _ = log(&format!(
                "REMOTE_STREAM_FATAL rel={rel} rc={status} http=0 reason={reason}"
            ));
            connection::shutdown(root)?;
        }
        mark.map(drop)
    }
}
#[path = "remote_navigation.rs"]
mod navigation;
#[path = "../runtime/session_startup.rs"]
mod startup;
// Only in the controller's dedicated workflow process. Keep fd 3 for UI.
fn isolate_job_reply() -> Result<fs::File> {
    use std::os::fd::{AsFd, AsRawFd};
    extern "C" {
        fn dup2(a: i32, b: i32) -> i32;
    }
    let stdout = io::stdout();
    let reply = stdout.as_fd().try_clone_to_owned()?;
    let sink = fs::OpenOptions::new().write(true).open("/dev/null")?;
    // SAFETY: sink is live and the worker has not started any tasks yet.
    if unsafe { dup2(sink.as_raw_fd(), stdout.as_raw_fd()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fs::File::from(reply))
}

fn bind_launcher() -> Result {
    unsafe extern "C" {
        fn getppid() -> i32;
        fn prctl(
            op: i32,
            a: std::os::raw::c_ulong,
            b: std::os::raw::c_ulong,
            c: std::os::raw::c_ulong,
            d: std::os::raw::c_ulong,
        ) -> i32;
    }
    // SAFETY: PR_SET_PDEATHSIG takes one integer signal, no pointers.
    let owner = unsafe { getppid() };
    if owner <= 1 || unsafe { prctl(1, 9, 0, 0, 0) } != 0 || unsafe { getppid() } != owner {
        return Err(error("remote controller owner unavailable"));
    }
    Ok(())
}

fn verify_picks(displayed: &str, picked: &str) -> Result {
    let allowed: BTreeSet<_> = displayed.lines().collect();
    if !picked.lines().all(|row| allowed.contains(row)) {
        return Err(invalid());
    }
    Ok(())
}

// The controller runs exactly one foreground job. Worker threads cannot
// overwrite its exit status. Entry-local errors are consumed at b-close.
thread_local! {
    static EXIT_CODE: std::cell::Cell<Option<u8>> = const { std::cell::Cell::new(None) };
}
fn session_code(code: &str) -> Result {
    let value = code.parse::<u8>().map_err(|_| invalid())?;
    EXIT_CODE.set(Some(value));
    Ok(())
}
fn take_code(failed: bool) -> u8 {
    match EXIT_CODE.take() {
        Some(n) if n != 0 => n,
        _ => u8::from(failed),
    }
}
#[test]
fn controller_reports_specific_errors_once() -> Result {
    session_code("130")?;
    assert_eq!(take_code(false), 130);
    assert_eq!(take_code(false), 0);
    session_code("0")?;
    assert_eq!(take_code(true), 1);
    assert!(session_code("256").is_err());
    session_code("74")?;
    assert_eq!(take_code(true), 74);
    Ok(())
}

pub(super) fn run(args: &[String]) -> i32 {
    let standalone = args
        .first()
        .is_some_and(|mode| startup::standalone(mode, args.get(5..).unwrap_or_default()));
    let started = std::time::Instant::now();
    let mut armed = None;
    EXIT_CODE.set(None);
    let result = (|| -> Result {
        let [mode, tmp, work, debug, protocol, rest @ ..] = args else {
            return Err(invalid());
        };
        crate::native_ui::bind_console()?;
        bind_launcher()?;
        let restore_reply = crate::native_ui::env("SB_RESTORE_REPLY_V1") == "1"
            && ((mode == "metadata-index" && rest.len() == 7 && rest[1] == "stream-stage")
                || (mode == "restore-task" && rest.first().is_some_and(|s| s == "workflow")));
        let reply = (restore_reply
            || mode == "backup-task"
                && rest.first().is_some_and(|s| s == "workflow")
                && crate::native_ui::env("SB_BACKUP_REPLY_V1") == "1")
            .then(isolate_job_reply)
            .transpose()?;
        let restoring = mode == "restore-task" && rest.first().is_some_and(|s| s == "local-worker");
        if restoring && std::env::var_os("SB_POOL_PARENT").is_none() {
            return Err(invalid());
        }
        if (restoring || mode == "backup-task" && rest.first().is_some_and(|s| s == "apps"))
            && std::env::var_os("SB_POOL_PARENT").is_some()
        {
            let env = crate::native_ui::env;
            let job = Path::new(tmp);
            if tmp != work
                || tmp != &env("LOCAL_POOL_JOB_DIR")
                || !protocol.is_empty()
                || job.file_name().and_then(|v| v.to_str()) != rest.get(1).map(String::as_str)
            {
                return Err(invalid());
            }
            crate::eventwait::local_worker::arm_backup(
                job,
                env("SB_POOL_PARENT").parse().map_err(io::Error::other)?,
                &env("SB_POOL_BIRTH"),
            )?;
            armed = Some(job);
            if job.file_name().is_some_and(|v| v == "0") {
                return Ok(());
            }
            let pool = job.parent().ok_or_else(invalid)?;
            if restoring {
                if pool.file_name().is_none_or(|v| v != "local-restore")
                    || pool.parent() != Some(Path::new(&env("SPEEDBACKUP_RUN_TMPDIR")))
                {
                    return Err(invalid());
                }
            } else {
                super::super::backup_pool::prepare(
                    pool.parent().ok_or_else(invalid)?,
                    job,
                    &env("SB_WORKER_PARTS"),
                    &env("LOCAL_WORKER_PKG"),
                )?;
            }
        }
        let _binding = connection::bind(protocol, armed.is_some())?;
        startup::prepare(mode, rest, Path::new(tmp))?;
        if armed.is_none()
            && matches!(
                mode.as_str(),
                "backup-task" | "restore-task" | "catalog" | "cleanup" | "manual" | "selected"
            )
        {
            transfer::prune_stages(Path::new(tmp), true);
        }
        let scope = Scope::new(Path::new(tmp))?;
        let mut job = Session {
            tmp: Path::new(tmp),
            work: Path::new(work),
            debug: Path::new(debug),
            root: &scope.0,
            protocol: protocol.clone(),
            accounting: Default::default(),
            sizes: Default::default(),
            resume: Default::default(),
            roots: Default::default(),
            restore_docs: Default::default(),
            dav_delete: std::cell::OnceCell::new(),
            dir: String::new(),
        };
        let result = (|| match mode.as_str() {
            "system" => system_session::run(&mut job, rest),
            "timeline" => timeline_session::run(&mut job, rest),
            "list" => list_session::run(&job, rest),
            "appstate-run" => appstate_run::run(&job, rest),
            "metadata-index" => metadata_index::run(&job, rest),
            "guard" => guard::run(&job, rest),
            "backup-task" => backup::run(&mut job, rest),
            "restore-task" => restore::run(&job, rest),
            "payload-report" => payload_report::run(&job, rest),
            "prescan" => prescan::run(&mut job, rest),
            "transfer" => transfer::run(&job, rest),
            "local-delete" => local_session::run(&job, rest),
            "local" => job.local(rest, started),
            "stats" | "catalog" => {
                job.open_catalog(mode)?;
                if mode == "stats" {
                    job.stats(started)
                } else {
                    job.catalog(rest, None)
                }
            }
            "cleanup" => job.cleanup(rest),
            "selected" | "manual" => job.manage_session(mode == "selected", rest),
            _ => Err(invalid()),
        })();
        let cleanup = transfer::finish_watch(&job);
        if let Some(mut output) = reply {
            if result.is_ok() && cleanup.is_ok() {
                if let Err(error) = writeln!(
                    output,
                    "{}\x1c{}",
                    if restore_reply {
                        "SB_RESTORE_V1"
                    } else {
                        "SB_BACKUP_V1"
                    },
                    job.resume.get().map(String::as_str).unwrap_or_default()
                ) {
                    if restore_reply {
                        let _ = log(&format!(
                            "RESTORE_REPLY_FAILED stage=write kind={:?} errno={:?}",
                            error.kind(),
                            error.raw_os_error()
                        ));
                        return Err(error);
                    }
                    let _ = log(&format!("BACKUP_REPLY_FAILED error={error}"));
                }
            }
        }
        match (result, cleanup) {
            (Err(primary), Err(cleanup)) => {
                let _ = log(&format!(
                    "REMOTE_WATCH_CLEANUP_FAILED kind={:?}",
                    cleanup.kind()
                ));
                Err(primary)
            }
            (main, cleanup) => main.and(cleanup),
        }
    })();
    crate::native_ui::clear();
    let rc = i32::from(take_code(result.is_err()));
    if let Err(e) = result {
        let _ = writeln!(io::stderr().lock(), "remote session: {e}");
    }
    if let Some(job) = armed {
        use std::os::unix::fs::OpenOptionsExt;
        let receipt = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(job.join("returned"))
            .and_then(|mut file| writeln!(file, "{rc}"));
        if receipt.is_err() {
            return 125;
        }
    }
    if standalone {
        return rc;
    }
    let mut out = io::stdout().lock();
    if writeln!(out, "finish\x1c{rc}")
        .and_then(|_| out.flush())
        .is_err()
    {
        return 1;
    }
    rc
}

// Only the owner of the live health generation is allowed to probe.
fn connection_ready(
    dir: &str,
    cached: impl FnOnce() -> bool,
    probe: impl FnOnce() -> std::result::Result<(), String>,
) -> std::result::Result<bool, String> {
    if dir.is_empty() {
        probe().map(|()| true)
    } else {
        Ok(cached())
    }
}
#[test]
fn connection_generation_owns_probes() {
    for ready in [false, true] {
        assert_eq!(
            connection_ready("/live", || ready, || Err("unexpected".into())),
            Ok(ready)
        );
    }
    assert_eq!(connection_ready("", || false, || Ok(())), Ok(true));
    assert_eq!(
        connection_ready("", || true, || Err("auth_failed".into())),
        Err("auth_failed".into())
    );
    let (_, msg, hint) = crate::speedscan::remote_control::smb_reason_class("auth_failed");
    assert!(!msg.is_empty() && !hint.is_empty());
}

impl Session<'_> {
    fn local(&self, params: &[String], started: std::time::Instant) -> Result {
        ui("3", "—————— 目前備份統計 ——————")?;
        let mut lines = ReportRows::default();
        if stats_rows("local", params, 0, &mut lines).is_err() {
            log("APPDETAILS_SCAN_ABORT reason=incomplete_index")?;
            return fail("備份索引掃描失敗，已停止本次操作；請查看除錯日誌");
        }
        let empty = lines.0.first().is_some_and(|row| row.0 == "0");
        show(lines)?;
        if !empty {
            show_elapsed("統計用時", started)?;
        }
        Ok(())
    }
    fn stats(&self, started: std::time::Instant) -> Result {
        ui("3", "—————— 遠端備份統計 ——————")?;
        ui("3", "正在掃描遠端檔案列表 (單次連線)...")?;
        let files = self.root.join("files");
        if self.list(&self.dir, &files).is_err() || !present(&files) {
            return fail_raw(&format!(
                "{text0}{}",
                self.dir,
                text0 = tr("遠端目錄不存在或無檔案: ")
            ));
        }
        let (count, bundle, custom) = stats_list(&files, CANON, LEGACY)?;
        ui("3", "正在計算遠端總大小...")?;
        let total = self.size(&self.dir, false, false).unwrap_or_default();
        let total = if total.is_empty() { "0" } else { &total };
        let mut lines = ReportRows::default();
        if !bundle.is_empty() {
            ui("3", "正在解析遠端 應用備份索引...")?;
            let dest = self.root.join("bundle");
            log(&format!(
                "REMOTE_STATS_BUNDLE_FIRST_BEGIN subdir={} rel={}/{bundle} canonical={CANON}",
                self.dir, self.dir
            ))?;
            if metadata_index::stats_bundle(self, &dest).is_ok() {
                if stats_rows(
                    "report",
                    &[
                        text(&dest)?.into(),
                        count.to_string(),
                        total.into(),
                        text(self.debug)?.into(),
                    ],
                    custom,
                    &mut lines,
                )
                .is_err()
                {
                    return fail("備份索引掃描失敗，已停止本次操作；請查看除錯日誌");
                }
            } else {
                log("REMOTE_STATS_BUNDLE_FAIL action=no_per_app_fallback")?;
            }
        } else {
            log("REMOTE_STATS_BUNDLE_ABSENT")?;
        }
        if lines.0.is_empty() {
            ui("0","遠端缺少或無法解析 app_details_bundle.tar.zst；此版本不再逐檔下載 app_details.json 統計")?;
            ui("2", &format!("檔案總數: {count} 個"))?;
            ui(
                "2",
                &format!(
                    "備份總大小: {}",
                    super::super::shell_helpers::format_human_bytes(
                        total.parse().map_err(io::Error::other)?
                    )
                ),
            )?;
            show_elapsed("統計用時", started)?;
            return Err(invalid());
        }
        show(lines)?;
        show_elapsed("統計用時", started)?;
        Ok(())
    }
    fn top(&self, rel: &str, path: &Path) -> Result<bool> {
        let (rc, http) = if self.protocol == "webdav" {
            transfer::dav(
                self,
                &["directchildrenrel", rel],
                None,
                Some(path),
                Some(&path.with_added_extension("err")),
            )?
        } else {
            let (success, raw) =
                transfer::smb_request(self, rel, super::super::smb_runtime::SmbAction::Children)?;
            fs::write(path, raw)?;
            (u8::from(!success), String::new())
        };
        if self.protocol == "smb" {
            let raw = read(path)?;
            if rc != 0 {
                if raw.contains("NT_STATUS_OBJECT_PATH_NOT_FOUND")
                    || raw.contains("NT_STATUS_OBJECT_NAME_NOT_FOUND")
                {
                    return Ok(false);
                }
                ui(
                    "0",
                    &format!("讀取遠端目錄失敗（rc={rc}），完整回覆已寫入 remote_smb_list_raw.log"),
                )?;
                return Err(invalid());
            }
            let entries = remote_maps::entries(&raw, "")?;
            let mut listing = String::new();
            for (attr, _, name) in entries {
                if !name.contains('/') {
                    listing.push_str(if attr.contains('D') { "D " } else { "N " });
                    listing.push_str(&name);
                    listing.push('\n')
                }
            }
            fs::write(path, listing)?;
        } else {
            if http == "404" {
                return Ok(false);
            }
            if rc != 0 || !http.starts_with('2') {
                ui("0", &format!("讀取遠端失敗 (HTTP {http})"))?;
                return Err(invalid());
            }
        }
        Ok(true)
    }
    fn reachable(&self) -> Result<bool> {
        use crate::speedscan::{remote_control, remote_health, remote_probe};
        let conf = crate::native_ui::env("conf_path");
        if conf.is_empty() {
            return Err(invalid());
        }
        let dir = crate::native_ui::env("SPEEDBACKUP_REMOTE_HEALTH_DIR");
        match connection_ready(
            &dir,
            || remote_health::ready(Path::new(&conf), Path::new(&dir)),
            || remote_probe::probe(Path::new(&conf), None),
        ) {
            Ok(ready) => Ok(ready),
            Err(reason) => {
                if self.protocol == "smb" {
                    let (_, problem, hint) = remote_control::smb_reason_class(&reason);
                    if !problem.is_empty() {
                        ui("0", &format!("SMB 預檢問題：{problem}"))?;
                    }
                    if !hint.is_empty() {
                        ui("3", &format!("連線提示：{hint}"))?;
                    }
                }
                Ok(false)
            }
        }
    }
    fn endpoint(&self, resolve: bool) -> Result<(String, String, u16)> {
        if resolve {
            self.resolve_endpoint()?;
        }
        let link = Endpoint::current()?;
        let url = link.url.clone();
        let (host, port) = crate::speedscan::remote_control::endpoint(&self.protocol, &url)?;
        if self.protocol == "smb" {
            crate::speedscan::smb_runtime::remote_path(&url)?;
        }
        link.resolved_address(&self.protocol, &url, &host, port)?;
        Ok((url, host, port))
    }
    fn connect(&self, resolve: bool) -> Result<(String, u16)> {
        let (_, host, port) = self.endpoint(resolve)?;
        if !self.reachable()? {
            ui_raw("0", &format!("{}{host}:{port}", tr("遠端連線失敗: ")))?;
            return Err(invalid());
        }
        Ok((host, port))
    }
    fn open_catalog(&mut self, mode: &str) -> Result {
        if self.protocol.is_empty() {
            return fail("remote_type 未設定");
        }
        if !matches!(self.protocol.as_str(), "smb" | "webdav") {
            return fail("僅支援 smb / webdav");
        }
        self.resolve_endpoint()?;
        show_endpoint()?;
        self.dir = connection::leaf(false)?;
        ui_raw(
            "3",
            &format!("{text0}{}", self.dir, text0 = tr("目標遠端目錄: ")),
        )?;
        let (host, port) = self.connect(false)?;
        if mode == "stats" {
            transfer::watch(self, "stats", &host)?;
            if transfer::interrupted(self.tmp, "remote_stats_after_precheck", &self.dir, false)? {
                return fail("遠端統計已因遠端連線逾時中止");
            }
        }
        ui_raw(
            "1",
            &format!("{}{}://{host}:{port}", tr("連線到 "), self.protocol),
        )?;
        Ok(())
    }
    fn catalog(&self, params: &[String], report: Option<&Path>) -> Result {
        let [base, suffix, dest] = params else {
            return Err(invalid());
        };
        let dir = &self.dir;
        let listing = self.root.join("children");
        if !self.top(dir, &listing)? {
            ui_raw(
                "0",
                &format!("{text0}{dir}", text0 = tr("遠端目錄不存在: ")),
            )?;
            if self.protocol == "smb" {
                ui_raw(
                    "3",
                    &format!("{}{}", tr("目前 SMB 基底: "), Endpoint::current()?.raw),
                )?;
            } else {
                ui("3", "請確認遠端有此備份,或備份過至少一次")?;
            }
            let mut detected = false;
            if self.top(".", &listing).unwrap_or(false) {
                let raw = read(&listing)?;
                let names = raw
                    .lines()
                    .filter_map(|r| r.strip_prefix("D "))
                    .collect::<Vec<_>>()
                    .join("\n");
                let mut lines = ReportRows::default();
                if hint(dir, base, suffix, &names, &mut lines).is_ok() {
                    show(lines)?;
                    detected = true
                }
                ui("3", "遠端根目錄實際有以下項目（最多 20 筆）:")?;
                for name in (if self.protocol == "smb" { &names } else { &raw })
                    .lines()
                    .take(20)
                {
                    ui_raw("3", name)?
                }
            }
            if self.protocol == "smb" && !detected {
                ui_raw(
                    "3",
                    &format!(
                        "{text0}{dir}{text1}",
                        text0 = tr("請在設定頁將 SMB 地址指向 "),
                        text1 = tr(" 的上層資料夾；共享名稱不等於備份資料夾")
                    ),
                )?;
            }
            return Err(invalid());
        }
        if !present(&listing) {
            return fail("遠端目錄為空或讀取失敗");
        }
        let bundle = remote_helpers::remote_list_bundle_pick(&listing, CANON, LEGACY)?;
        let fallback = self.root.join("fallback");
        let loose = if bundle.is_none() {
            ui(
                "0",
                "遠端缺少 應用備份索引；將改用 payload 深度掃描產生清單（可能是不完整備份）",
            )?;
            log("APPDETAILS_BUNDLE_REQUIRED_MISSING stage=remote_list_backups action=payload-fallback")?;
            self.list(dir, &fallback)?;
            text(&fallback)?
        } else {
            ui("1", "遠端根目錄檢查通過 (備份索引 可用；使用本機配置)")?;
            "-"
        };
        let media = self.root.join("media");
        let json = self.root.join("media.json");
        let mut names = String::new();
        let source = if read(&listing)?.lines().any(|l| l == "D Media") {
            self.list(&format!("{dir}/Media"), &media)?;
            if transfer::single(self, &format!("{dir}/Media/app_details.json"), &json).is_ok() {
                names = super::super::profile::media_keys(&read(&json)?).unwrap_or_default();
            }
            text(&media)?
        } else {
            "-"
        };
        let catalog = self.root.join("catalog");
        applist_web::selection_plan::build_remote_catalog(
            text(&listing)?,
            loose,
            source,
            &names,
            text(&catalog)?,
        )?;
        applist_web::sync_selection(&[
            "--sync".into(),
            dest.clone(),
            text(&catalog)?.into(),
            "remote".into(),
        ])?;
        let _ = applist_web::clear_icon_map(Path::new(dest));
        if let Some(name) = bundle {
            let extracted = self.root.join("extracted");
            metadata_index::catalog_index(self, dir, &name, &extracted)?;
            applist_web::build_icon_map(&[
                "--icon-map".into(),
                dest.clone(),
                text(&extracted)?.into(),
            ])?;
            if let Some(dir) = report {
                if timeline_session::picker(self, "remote", dest, dir, text(&extracted)?).is_err() {
                    log("TIMELINE_SELECTION_METADATA_CACHE_FAILED mode=remote")?;
                }
            }
        } else {
            applist_web::index_loose_restore_metadata(Path::new(dest), Path::new(loose))?;
        }
        Ok(())
    }

    fn uploaded(&self, dir: &str) -> Result<remote_maps::Uploaded> {
        let map = remote_maps::uploaded_with_commits(
            text(&self.debug.join("webdav_daemon_info.log"))?,
            text(&self.debug.join("stream_upload_detail.log"))?,
            dir,
            text(&self.tmp.join(".remote_size_map_before"))?,
            text(&self.tmp.join(".webdav_committed.tsv"))?,
        )?;
        log(&format!(
            "REMOTE_TOTAL_FASTMAP_UPLOAD_MAP_READY rows={}",
            map.count
        ))?;
        Ok(map)
    }

    fn cleanup(&mut self, params: &[String]) -> Result {
        if !self.protocol.is_empty() && params.first().is_some_and(|s| s != "1") {
            self.resolve_endpoint()?;
            if base_url()?.is_empty() {
                return Err(invalid());
            }
        }
        self.finish_backup(params, None)
    }
    fn finish_backup(
        &mut self,
        params: &[String],
        publication: Option<transfer::Publication<'_>>,
    ) -> Result {
        let [stream, wifi, per_app, changes, deep, before, remote, trusted, verify] = params else {
            return Err(invalid());
        };
        if self.protocol.is_empty() {
            return Ok(());
        }
        if !matches!(self.protocol.as_str(), "smb" | "webdav") {
            return Err(invalid());
        }
        if stream != "1" {
            let changed = self.tmp.join(".changed_apps");
            let standalone = publication
                .as_ref()
                .is_some_and(|scope| scope.apps.is_none());
            let skip = standalone || per_app == "1" || changes == "0";
            let mut apps = match &publication {
                Some(scope) => scope.apps.unwrap_or_default().to_owned(),
                None => descriptor_lines(SessionInput::Selection)?,
            };
            if skip {
                apps.clear();
            }
            if !standalone && changes == "0" && per_app != "1" {
                ui("2", "無備份變更，只上傳依賴文件")?;
            }
            if !skip && per_app == "0" && present(&changed) {
                let home = appstate_run::upload_home(self);
                let plan = remote_maps::changed_apps(text(&changed)?, &home)?;
                ui_raw(
                    "2",
                    &format!(
                        "{text0}{}{text1}{}",
                        plan.count,
                        plan.display.replace(['\r', '\n'], " "),
                        text0 = tr("僅上傳變更的應用 (共 "),
                        text1 = tr(" 個): ")
                    ),
                )?;
                apps = plan.sorted;
            }
            let backup = match &publication {
                Some(scope) => scope.root.to_path_buf(),
                None => PathBuf::from(std::env::var_os("Backup").ok_or_else(invalid)?),
            };
            let base = backup_directory()?;
            let result = transfer::finish_upload(self, &backup, &base, apps, publication);
            if let Err(e) = &result {
                let _ = log(&format!("NONSTREAM_UPLOAD_FAILED error={e}"));
            }
            if self.failed_transfer()?
                || transfer::interrupted(
                    self.tmp,
                    "remote_cleanup_after_upload",
                    "post_upload",
                    false,
                )?
            {
                log("NONSTREAM_INDEX_SKIPPED reason=remote_abort")?;
                return fail("遠端操作已中斷，已停止發布備份索引");
            }
            let keep = result?;
            if let Err(e) = metadata_index::publish_nonstream(self, &base, &backup, keep) {
                log(&format!("NONSTREAM_INDEX_FAILED error={e}"))?;
                return fail("非串流 備份索引 發布失敗，遠端備份尚未完成；請保留本地備份並重試");
            }
            return Ok(());
        }
        if self.failed_transfer()? {
            return ui(
                "0",
                "本輪遠端串流已失敗，略過 wifi/tools/遠端統計收尾，避免網路中斷後卡住",
            );
        }
        if wifi == "1" {
            let path = self.tmp.join(".stream_stage/wifi");
            if !present(&path.join("wifi.json")) {
                return fail("WiFi 備份檔不存在或為空，本輪未完成");
            }
            let mut success = true;
            if self.protocol == "webdav" {
                success = transfer::wifi(self, &path)?
            } else {
                for entry in fs::read_dir(&path)? {
                    let entry = entry?;
                    if !entry.file_type()?.is_file() {
                        continue;
                    }
                    let p = entry.path();
                    let name = entry.file_name();
                    let leaf = name.to_str().ok_or_else(invalid)?;
                    if leaf.starts_with('.') {
                        continue;
                    }
                    success &=
                        transfer::staged(self, &backup_directory()?, &format!("wifi/{leaf}"), &p)?;
                }
            }
            if !success {
                return fail("wifi 設定上傳失敗/逾時，本輪未完成，請重新執行備份");
            }
            ui("1", "wifi 設定已上傳遠端")?;
        }
        if self.failed_transfer()? {
            return ui("0", "收尾上傳中斷，略過 tools/ 與遠端統計，避免卡住");
        }
        ui("1", "串流上傳完成 (數據未佔用本機空間)")?;
        for (operation, reason) in [
            (
                "STREAM_RESTORE_CONF_UPLOAD_OMIT",
                "local-generate-on-download",
            ),
            ("STREAM_INFRA_TOOLS_OMIT", "local-tools-on-download"),
            ("STREAM_INFRA_MT_APK_OMIT", "not-required-local-manager"),
            ("STREAM_INFRA_REMOTE_FILES_SKIP", "no-remote-infra-files"),
        ] {
            log(&format!(
                "{operation} protocol={} reason={reason}",
                self.protocol
            ))?;
        }
        if self.failed_transfer()? {
            return ui("0", "上傳中斷，略過遠端統計");
        }
        self.dir = connection::leaf(false)?;
        let fast = self.protocol != "smb" && !enabled(deep);
        let (mode, total, sent, rows) = if fast {
            match self.uploaded(&self.dir) {
                Ok(map) => ("fast", map.total, map.sent, map.count.to_string()),
                Err(_) => ("fast", "0".into(), "0".into(), "0".into()),
            }
        } else {
            let total = self.size(&self.dir, true, false).unwrap_or_default();
            (
                "deep",
                if total.is_empty() { "0".into() } else { total },
                "0".into(),
                "0".into(),
            )
        };
        let mut data = ReportRows::default();
        let params = [
            text(self.tmp)?.into(),
            text(self.work)?.into(),
            mode.into(),
            before.clone(),
            total,
            sent,
            rows,
            text(&self.tmp.join(".remote_size_map_before"))?.into(),
            remote.clone(),
            trusted.clone(),
            verify.clone(),
        ];
        let result = cleanup_summary(&params, &mut data)
            .and_then(|_| self.health(&data, remote, trusted, verify));
        for leaf in [
            ".stream_stage",
            ".stream_appdetails_bundle",
            ".appdetails_bundle_extract_remote_json",
        ] {
            let _ = fs::remove_dir_all(self.tmp.join(leaf));
        }
        if result.is_err() {
            return fail("遠端統計與 JSON 健全度檢查失敗");
        }
        Ok(())
    }

    fn health(&self, summary: &ReportRows, remote: &str, trusted: &str, deep: &str) -> Result {
        let mut health = metadata_index::Health::default();
        let strict = matches!(
            trusted,
            "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
        );
        let mut total = None;
        let (mut checked, mut bad, mut missing) = (0usize, 0usize, 0usize);
        let mut unchecked = 0usize;
        for &(tag, ref line) in &summary.0 {
            let value = line.as_str();
            match tag {
                "0" | "1" | "2" | "3" => ui(tag, value)?,
                "log" => log(value)?,
                "folder" => {
                    ui("2", "遠端備份資料夾↓↓↓")?;
                    ui_raw("2", &format!(" {} ({})", base_url()?, self.dir))?;
                }
                "fast" | "deep" | "unavailable" => {
                    let suffix = match tag {
                        "fast" => "_FASTMAP",
                        "unavailable" => "_FASTMAP_UNAVAILABLE",
                        _ => "",
                    };
                    log(&format!(
                        "REMOTE_TOTAL_AFTER{suffix} subdir={} {value}",
                        self.dir
                    ))?;
                }
                "trusted" | "verify" => {
                    let n: usize = value.parse().map_err(io::Error::other)?;
                    total = Some(n);
                    if tag == "trusted" {
                        checked = n;
                    }
                }
                "app" => {
                    if transfer::interrupted(self.tmp, "remote_health_stream_enter", value, false)?
                    {
                        break;
                    }
                    let key = value.split_once(' ').map_or(value, |p| p.0);
                    checked += 1;
                    if matches!(key, "" | "." | "..")
                        || key.contains(['/', '\\'])
                        || key.chars().any(char::is_control)
                    {
                        unchecked += 1;
                        log(&format!(
                            "REMOTE_HEALTH_UNCHECKABLE reason=invalid_component row={checked}"
                        ))?;
                        continue;
                    }
                    progress_step(
                        false,
                        [
                            &checked.to_string(),
                            &total.ok_or_else(invalid)?.to_string(),
                            &format!("檢查本輪 JSON {value}"),
                            "stream_json_health_verify",
                        ],
                    )?;
                    let local = self
                        .tmp
                        .join(".stream_stage")
                        .join(key)
                        .join("app_details.json");
                    let downloaded = self.root.join(format!("health-{checked}.json"));
                    let staged = remote != "1" && present(&local);
                    let p = if staged { &local } else { &downloaded };
                    if !staged
                        && !transfer::metadata_dir(&self.protocol, &format!("{}/{key}", self.dir))
                    {
                        unchecked += 1;
                        log(&format!(
                            "REMOTE_HEALTH_UNCHECKABLE protocol={} row={checked}",
                            self.protocol
                        ))?;
                        continue;
                    }
                    if !staged
                        && (transfer::single(self, &health_details_path(&self.dir, key), p)
                            .is_err()
                            || !present(p))
                    {
                        missing += 1;
                        health.dropped(value, key, true);
                        continue;
                    }
                    if staged && !strict && !enabled(deep) {
                        continue;
                    }
                    let body = read(p).unwrap_or_default();
                    if super::super::appdetails_required_meta_ok(&body) {
                        if !staged || enabled(deep) {
                            health.inspect(
                                &format!("{value} ({})", if staged { "本輪生成" } else { "遠端" }),
                                &body,
                            );
                        }
                    } else if !staged || strict {
                        bad += 1;
                        health.dropped(value, key, false);
                    } else {
                        log(&format!(
                            "STREAM_JSON_HEALTH_DEEP_VERIFY_INVALID app={value} key={key}"
                        ))?;
                    }
                }
                _ => return Err(invalid()),
            }
        }
        if let Some(total) = total {
            let inspected = checked - unchecked;
            if unchecked != 0 {
                ui(
                    "2",
                    &format!("有 {unchecked} 個遠端應用目錄名稱不受支援，無法檢查，未列為遺失"),
                )?;
            }
            ui("1", &format!("檢查完成 {inspected}/{total}"))?;
            health.report(self, Some((inspected, total, bad + missing)))?;
        }
        Ok(())
    }

    fn diagnostic(&self, src: &Path, name: &str) {
        if self.debug.is_dir() && src.symlink_metadata().is_ok_and(|m| m.is_file()) {
            let _ = publish_file::publish(src, &self.debug.join(name), Some(0o600), false, None);
        }
    }
    fn connection_matches(
        raw: &str,
        protocol: &str,
        connection: &connection::Identity,
        key: &str,
    ) -> Result<bool> {
        use crate::speedscan::{remote_health, web_settings};
        let fields = web_settings::parse_runtime(raw)?;
        let value = |name: &str| {
            fields
                .iter()
                .rev()
                .find(|f| f.key == name)
                .map(|f| f.value.as_str())
                .unwrap_or("")
        };
        if value("backup_location") == "local"
            || value("remote_type") != protocol
            || !matches!(protocol, "smb" | "webdav")
            || (!key.is_empty() && remote_health::target_key_from_text(raw) != key)
        {
            return Ok(false);
        }
        let connection::Identity(url, user, pass) = connection;
        Ok([("url", url), ("remote_user", user), ("remote_pass", pass)]
            .into_iter()
            .all(|(field, current)| current == value(&format!("{protocol}_{field}"))))
    }
    fn current_source(&self, selected: bool) -> Result<bool> {
        let env = crate::native_ui::env;
        let key = env("_main_manage_key");
        if selected
            && (key.len() != 64
                || self.dir != env("_main_manage_leaf")
                || self.dir != backup_directory()?)
        {
            return Ok(false);
        }
        let connection = Endpoint::snapshot()?;
        let raw = crate::speedscan::runtime_conf::read(Path::new(&env("conf_path")))?;
        Self::connection_matches(
            &raw,
            &self.protocol,
            &connection,
            if selected { &key } else { "" },
        )
    }

    fn manage_session(&mut self, selected: bool, args: &[String]) -> Result {
        let [local] = args else { return Err(invalid()) };
        if selected {
            ui("3", "正在讀取遠端備份清單")?;
        } else {
            ui("3", "刪除遠端已卸載應用")?;
            log(&format!(
                "REMOTE_UNINSTALLED_APPS_DELETE_MENU_START remote_type={}",
                self.protocol
            ))?;
            if self.protocol.is_empty() {
                return ui("0", "remote_type 未設定，請先配置 WebDAV/SMB 遠端後再執行");
            }
        }
        if !matches!(self.protocol.as_str(), "smb" | "webdav") {
            return fail("未設定支援的遠端類型，無法刪除遠端備份");
        }
        if !crate::speedscan::applist_web::session_interactive() {
            return ui("3", "App 介面未連線，已略過遠端備份刪除");
        }
        if self.failed_transfer()? {
            return Ok(());
        }
        self.endpoint(true)?;
        self.dir = backup_directory()?;
        if !self.current_source(selected)? {
            return fail("備份來源已變更，請重新選擇");
        }
        if self.protocol == "webdav" && !self.dav_delete_allowed()? {
            return Ok(());
        }
        if !self.reachable()? {
            return Err(invalid());
        }
        if !selected {
            crate::speedscan::restore_package_maps::inventory::refresh_map(self.tmp, "installed")?;
        }
        let navigation = crate::native_ui::env("SPEEDBACKUP_REMOTE_MANAGE_CANCEL_ACK") == "1";
        let cache = if selected && navigation {
            text(&self.tmp.join(".remote-manage-view"))?.into()
        } else {
            String::new()
        };
        let scratch = Scope::child(self.root, "manage")?;
        let task = Session {
            work: &scratch.0,
            tmp: self.tmp,
            debug: self.debug,
            root: self.root,
            protocol: self.protocol.clone(),
            dir: self.dir.clone(),
            resume: Default::default(),
            roots: Default::default(),
            restore_docs: Default::default(),
            dav_delete: Default::default(),
            accounting: Default::default(),
            sizes: Default::default(),
        };
        if let Some(permit) = self.dav_delete.take() {
            task.dav_delete.set(permit).map_err(|_| invalid())?;
        }
        navigation::begin();
        let result = task.manage(selected, &[cache, local.clone()]);
        drop(task);
        fs::remove_dir_all(&scratch.0)?;
        if selected {
            if let Err(e) = fs::remove_file(self.tmp.join(".apps_sorted_keep")) {
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
        } else {
            log(&format!(
                "REMOTE_UNINSTALLED_APPS_DELETE_MENU_DONE rc={}",
                u8::from(result.is_err())
            ))?;
        }
        result?;
        if let Err(e) = navigation::finish(self) {
            log(&format!("REMOTE_NAV_RECEIPT_FAILED error={e}"))?;
        }
        Ok(())
    }

    fn manage(&self, selected: bool, params: &[String]) -> Result {
        let [cache, local_list] = params else {
            return Err(invalid());
        };
        let dir = &self.dir;
        let proto = &self.protocol;
        if transfer::interrupted(self.tmp, "remote_orphan_before_scan", dir, false)? {
            return Ok(());
        }
        let roots = self.root.join("plan.roots.tsv");
        if proto == "webdav" {
            if transfer::dav(
                self,
                &["orphanrootsrel", dir],
                None,
                Some(&roots),
                Some(&roots.with_added_extension("err")),
            )?
            .0 != 0
            {
                let _ =
                    transfer::interrupted(self.tmp, "remote_orphan_webdav_roots_fail", dir, false);
                return Err(invalid());
            }
        } else {
            self.list(dir, &roots)?;
        }
        let raw = read(&roots)?;
        if raw.is_empty() {
            return ui(
                "0",
                "遠端備份清單為空或未取得任何項目，沒有可刪除的已卸載 App",
            );
        }
        let mut snapshot_data = Vec::new();
        snapshot(&raw, proto, dir, &mut snapshot_data)?;
        let parts = std::str::from_utf8(&snapshot_data)
            .map_err(io::Error::other)?
            .trim_end()
            .split_once(':')
            .ok_or_else(invalid)?;
        let (bundle, groups) = parts;
        let stage = self.work.join(".stream_appdetails_bundle");
        let list = self.root.join("plan.rows");
        let archive = self.root.join("snapshot");
        let mut fingerprint = None;
        let mut warm = None;
        let mut key = String::new();
        if !bundle.is_empty() {
            if self
                .download_file(&format!("{dir}/{bundle}"), &archive)
                .is_err()
                || !present(&archive)
            {
                return fail("無法讀取遠端備份索引，請確認連線後重新開啟管理");
            }
            fingerprint = Some(sha256_file_hex(&archive)?);
            if selected && !cache.is_empty() && groups.is_empty() {
                let connection::Identity(url, user, pass) = Endpoint::snapshot()?;
                let mut bytes = Vec::new();
                for item in [
                    crate::native_ui::env("_main_manage_key").as_str(),
                    proto.as_str(),
                    &url,
                    &user,
                    &pass,
                    dir,
                    bundle,
                    &crate::native_ui::env("SB_ROOT_USER"),
                ] {
                    bytes.extend_from_slice(item.as_bytes());
                    bytes.push(0);
                }
                if let Ok(value) = view_key(&roots, &archive, bytes) {
                    key = value;
                    if let Ok(icons) = view_load(Path::new(cache), &key, &list) {
                        let displayed = read(&list)?;
                        match self.choose(&list, "", cache, &icons, cache, "")? {
                            0 => {
                                let picked = read(&list)?;
                                if picked.is_empty() {
                                    return ui("3", "未選擇項目，未刪除任何備份");
                                }
                                warm = Some((displayed, picked));
                            }
                            5 => {
                                log("REMOTE_MANAGE_VIEW_REBUILD reason=display-cache-unavailable")?
                            }
                            _ => return Err(invalid()),
                        }
                    }
                }
            }
        }
        let ready = !bundle.is_empty()
            && metadata_index::manage_seed(self, &stage, bundle, selected).is_ok();
        let mut rows = String::new();
        let mut unknown = 0usize;
        if ready {
            let taint = stage.join(".speedbackup_appdetails_bundle_seedless_taint");
            if taint.try_exists()? && taint.symlink_metadata()?.len() > 0 {
                self.diagnostic(&taint, "appdetails_bundle_seedless_taint.flag");
                self.diagnostic(
                    &stage.join(".speedbackup_appdetails_bundle_ignored_remote_payload_apps.lst"),
                    "appdetails_ignored_remote_payload_apps.lst",
                );
                ui(
                    "0",
                    "遠端仍有舊版無效中繼資料或未納入索引的檔案，已保留資料並取消孤兒清理",
                )?;
                return ui("2","請查看 appdetails_bundle_seedless_taint.flag 與 appdetails_ignored_remote_payload_apps.lst，修復對應索引後再清理");
            }
            let summary = orphan_plan::run_with_scope(
                &roots,
                proto,
                dir,
                &stage,
                &self.tmp.join(".installed_pkgs"),
                text(&self.root.join("plan"))?,
                orphan_metadata_package,
                selected,
            )?;
            log(&format!("REMOTE_ORPHAN_PLAN_RESULT rc=0 {summary}"))?;
            for tag in ["roots.tsv", "candidates.tsv", "decisions.tsv", "stats"] {
                let file = self.root.join(format!("plan.{tag}"));
                if !present(&file) {
                    return Err(invalid());
                }
                self.diagnostic(&file, &format!("remote_orphan_plan.{tag}"));
            }
            unknown = summary
                .split('\t')
                .find_map(|s| s.strip_prefix("unknown="))
                .ok_or_else(invalid)?
                .parse()
                .map_err(io::Error::other)?;
            if unknown > 0 {
                ui(
                    "2",
                    &format!("{unknown} 個遠端 App 的 metadata 缺失或無效，這些項目保留不刪除"),
                )?
            }
            rows = read(&list)?;
        } else if !selected {
            return ui(
                "0",
                "遠端缺少 app_details_bundle.tar.zst，無法可靠判斷已卸載 App，已取消掃描",
            );
        }
        if selected && !groups.is_empty() {
            let mut extra = Extras::default();
            if proto == "smb" {
                for row in raw.lines() {
                    if let Some((group, child)) = row.split_once('/') {
                        extra.add(group, child)
                    }
                }
            } else {
                for group in groups.split_whitespace() {
                    if !GROUPS.contains(&group) {
                        return Err(invalid());
                    }
                    let path = self.root.join(group);
                    self.list(&format!("{dir}/{group}"), &path)?;
                    for item in read(&path)?.lines() {
                        extra.add(group, item)
                    }
                }
            }
            let mut bytes = Vec::new();
            extra.emit(&mut bytes)?;
            rows.push_str(std::str::from_utf8(&bytes).map_err(io::Error::other)?);
        }
        if let Some((displayed, picked)) = warm {
            if displayed != rows {
                return fail("遠端備份清單已變更，請重新選擇");
            }
            verify_picks(&rows, &picked)?;
            rows = picked;
        } else if selected && !rows.is_empty() {
            fs::write(&list, &rows)?;
            if self.choose(
                &list,
                text(&stage)?,
                "",
                "",
                cache,
                if unknown == 0 { &key } else { "" },
            )? != 0
            {
                return Err(invalid());
            }
            let picked = read(&list)?;
            if picked.is_empty() {
                return ui("3", "未選擇項目，未刪除任何備份");
            }
            verify_picks(&rows, &picked)?;
            rows = picked;
        }
        if rows.is_empty() {
            return ui("1", "遠端 App 掃描完成：沒有符合本次條件的可刪除項目");
        }
        let mut preview_data = Vec::new();
        preview(&rows, selected, &mut preview_data)?;
        let rendered = std::str::from_utf8(&preview_data).map_err(io::Error::other)?;
        let mut lines = rendered.lines();
        let count = lines.next().ok_or_else(invalid)?;
        let mut items = Vec::new();
        for line in lines {
            let mut cols = line.splitn(3, '\t');
            items.push((
                cols.next().ok_or_else(invalid)?,
                cols.next().ok_or_else(invalid)?,
                cols.next().ok_or_else(invalid)?,
            ));
        }
        if items.is_empty() {
            return Err(invalid());
        }
        let mut report = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(self.debug.join("remote_orphan_cleanup.log"))
            .ok();
        if let Some(out) = &mut report {
            let _ = writeln!(
                out,
                "===== REMOTE_ORPHAN_SCAN =====\ntype={proto}\nsubdir={dir}\ncount={count}"
            );
        }
        crate::native_ui::required(&tr(&format!("遠端待刪除項目（{count} 項）:")))?;
        for (label, id, display) in &items {
            if let Some(out) = &mut report {
                let _ = writeln!(out, "orphan app={label} package={id}");
            }
            crate::native_ui::required(display)?;
        }
        for (question, yes, no) in [
            (
                "是否刪除上列 App 的遠端備份？（本機 App 不受影響）",
                "清理",
                "保留",
            ),
            (
                "二次確認：將刪除上述遠端備份資料夾並更新遠端 metadata bundle",
                "確認刪除",
                "取消",
            ),
        ] {
            if !confirm(question, yes, no)? {
                if crate::native_ui::env("SPEEDBACKUP_REMOTE_MANAGE_CANCEL_ACK") == "1"
                    && self.current_source(selected)?
                {
                    navigation::answer(21);
                }
                return Ok(());
            }
        }
        let unchanged = || -> Result<bool> {
            if !self.current_source(selected)? {
                return Ok(false);
            }
            if bundle.is_empty() {
                return Ok(true);
            }
            let check = self.root.join("check");
            Ok(self
                .download_file(&format!("{dir}/{bundle}"), &check)
                .is_ok()
                && present(&check)
                && Some(sha256_file_hex(&check)?) == fingerprint
                && Some(sha256_file_hex(&archive)?) == fingerprint)
        };
        if !unchanged()? {
            return fail("遠端 metadata 已變更或無法重新確認，已取消刪除，請重新開啟備份管理");
        }
        if transfer::interrupted(self.tmp, "remote_orphan_before_delete_loop", dir, false)? {
            return Ok(());
        }
        let mut prune = match Prune::prepare(
            &stage,
            self.root,
            items
                .iter()
                .filter(|(_, id, _)| !id.starts_with("@manage:"))
                .map(|(name, id, _)| (*name, *id)),
        ) {
            Ok(plan) => plan,
            Err(_) => return fail("備份索引預檢失敗，已取消遠端刪除"),
        };
        let (mut removed, mut failed) = (0usize, 0usize);
        let mut apps = Vec::new();
        let mut packages = String::new();
        for (name, id, display) in items {
            if transfer::interrupted(self.tmp, "remote_orphan_delete_app", name, false)? {
                failed += 1;
                break;
            }
            let extra = id.starts_with("@manage:");
            let result = if extra {
                self.delete_extra(id)
            } else {
                self.delete(name, true)
            };
            if let Err(e) = &result {
                let _ = log(&format!("REMOTE_DELETE_FAILED error={e}"));
                failed += 1;
                break;
            }
            if result? {
                if !extra {
                    if let Err(error) = prune.accept(name) {
                        let _ = log(&format!("PRUNE_ACCEPT_FAILED error={error}"));
                        failed += 1;
                        break;
                    }
                    removed += 1;
                    apps.push(name);
                    packages.push_str(id);
                    packages.push('\n');
                }
                let _ = ui_raw(
                    "1",
                    &format!("{text0}{display}", text0 = tr("已刪除遠端備份: ")),
                );
            } else {
                failed += 1;
                let _ = ui_raw(
                    "0",
                    &format!("{text0}{display}", text0 = tr("刪除遠端備份失敗: ")),
                );
            }
        }
        if let Err(error) = prune.restore_pending() {
            let _ = log(&format!("PRUNE_RESTORE_FAILED error={error}"));
            return fail(
                "部分遠端資料未刪除，保留的 metadata 無法還原，已停止覆寫索引，請查看日誌",
            );
        }
        if !apps.is_empty() {
            if !ready || !unchanged()? {
                return fail(
                    "部分資料夾已刪除，但遠端 metadata 已變更或無法確認；已停止覆寫，請查看日誌",
                );
            }
            if metadata_index::publish_pruned(self, removed as u64, selected).is_err() {
                failed += 1;
                ui(
                    "0",
                    "遠端 應用備份索引 更新失敗；資料夾已刪除但索引可能保留舊紀錄",
                )?;
            }
            let removed_list = self.root.join("removed");
            if selected {
                if self.refresh_network(&apps.join("\n")).is_err() {
                    failed += 1;
                    ui(
                        "0",
                        "遠端已處理，但本機遠端清單更新失敗；請重新開啟備份管理",
                    )?;
                }
            } else if !local_list.is_empty() && Path::new(local_list).is_file() {
                fs::write(&removed_list, packages)?;
                let out = self.root.join("pruned");
                let target = Path::new(local_list);
                if super::super::shell_helpers::filter_applist_drop(&removed_list, target, &out)
                    .and_then(|_| {
                        publish_file::publish(
                            &out,
                            target,
                            None,
                            publish_file::auto_preserve(target)?,
                            None,
                        )
                    })
                    .is_err()
                {
                    failed += 1
                }
            }
        }
        if removed > 0 {
            fs::write(
                self.tmp.join(".remote_orphan_cleanup_removed"),
                format!("{removed}\n"),
            )?;
        }
        if let Some(out) = &mut report {
            let _ = writeln!(
                out,
                "delete_removed={removed}\ndelete_failed={failed}\nappList={local_list}"
            );
        }
        log(&format!("REMOTE_ORPHAN_CLEANUP_DONE type={proto} removed={removed} failed={failed} appList={local_list}"))?;
        ui(
            "1",
            &format!("遠端備份清理完成: 已刪除 {removed} 個，失敗 {failed} 個"),
        )?;
        if failed == 0 {
            Ok(())
        } else {
            Err(invalid())
        }
    }
    fn refresh_network(&self, removed: &str) -> Result {
        let keys = removed
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let root = PathBuf::from(crate::native_ui::env("MODDIR"));
        if !root.is_absolute() {
            return Err(invalid());
        }
        let list = root.join("appList_network.json");
        let list = if list.is_file() {
            list
        } else {
            root.join("appList_network.txt")
        };
        for path in [list, self.tmp.join(".speedbackup_last_appList_network")] {
            if path.is_file() {
                applist_web::prune_keys(&path, "remote", &keys)?;
            }
        }
        for name in [".remote_files", ".remote_filelist_ok"] {
            if let Err(e) = fs::remove_file(self.tmp.join(name)) {
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
        }
        ui("1", "已更新遠端備份清單")
    }
    fn choose(
        &self,
        list: &Path,
        source: &str,
        cache: &str,
        icons: &str,
        view: &str,
        key: &str,
    ) -> Result<u8> {
        self.pick_backups(list, source, cache, icons, view, key, false)
    }
    fn edit_restore_list(&self, list: &Path, kind: &str) -> Result<u8> {
        use super::super::command_lifecycle::{parent_guard, OwnedChild};
        use std::{
            os::unix::process::CommandExt,
            process::{Command, Stdio},
        };
        if crate::native_ui::env("_SELECTION_CONFIRMED") == "1" {
            return Ok(0);
        }
        if !matches!(kind, "remote" | "media")
            || !list.is_absolute()
            || !list.symlink_metadata()?.is_file()
        {
            return Err(invalid());
        }
        // The interactive editor owns its HTTP server and terminal output. Never
        // expose the launcher's bidirectional pipe to its stdin or stdout.
        let mut cmd = Command::new("/proc/self/exe");
        cmd.arg0("speedscan")
            .args([
                "selection-web",
                text(list)?,
                "--open",
                &startup::user()?,
                kind,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        parent_guard(&mut cmd);
        let rc = OwnedChild::spawn(&mut cmd)?
            .wait()?
            .code()
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(1);
        if !matches!(rc, 0 | 130) {
            ui("0", "清單未儲存，已停止；請確認原檔或重新開啟。")?
        }
        Ok(rc)
    }
    fn pick_backups(
        &self,
        list: &Path,
        source: &str,
        cache: &str,
        icons: &str,
        view: &str,
        key: &str,
        local: bool,
    ) -> Result<u8> {
        use super::super::command_lifecycle::{parent_guard, OwnedChild};
        use std::{
            os::unix::process::CommandExt,
            process::{Command, Stdio},
        };
        // The picker writes terminal notices to stdout. Keep them off the controller pipe.
        let mut cmd = Command::new("/proc/self/exe");
        cmd.arg0("speedscan")
            .args([
                "selection-web",
                "--choose-backups",
                text(list)?,
                source,
                cache,
                icons,
                view,
                key,
                &crate::native_ui::env("SB_ROOT_USER"),
            ])
            .env(
                "SPEEDBACKUP_LOCAL_MANAGE_CANCEL_ACK",
                if local && navigation::local_enabled() {
                    "1"
                } else {
                    "0"
                },
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        parent_guard(&mut cmd);
        match OwnedChild::spawn(&mut cmd)?.wait()?.code() {
            Some(0) => Ok(0),
            Some(5) => Ok(5),
            Some(rc @ (21 | 130)) if read(list)?.is_empty() => {
                navigation::answer(rc);
                Ok(0)
            }
            _ => {
                ui("3", "備份選擇已取消或失敗，未刪除任何備份")?;
                Err(invalid())
            }
        }
    }
    fn delete_extra(&self, id: &str) -> Result<bool> {
        let mut listing = String::new();
        if matches!(id, "@manage:calls" | "@manage:messages") {
            let path = self.root.join("comm");
            let dir = format!("{}/communications", self.dir);
            if self.list(&dir, &path).is_err() {
                return Ok(false);
            }
            listing = read(&path)?;
        }
        let mut batch = Vec::new();
        delete_plan(id, &listing, &mut batch)?;
        if batch.is_empty() {
            return Ok(false);
        }
        let mut success = true;
        for line in std::str::from_utf8(&batch)
            .map_err(io::Error::other)?
            .lines()
        {
            let (kind, path) = line.split_once('\t').ok_or_else(invalid)?;
            success &= self.delete(path, kind == "dir")?;
        }
        Ok(success)
    }
    // Manual selection, retired timeline archives and old telephony
    // generations all pass through this gate before their first DELETE.
    fn dav_delete_allowed(&self) -> Result<bool> {
        if self.dav_delete.get().is_none() {
            let decision = transfer::DavDeletePermit::admit(self)?;
            self.dav_delete.set(decision).map_err(|_| invalid())?;
        }
        match self.dav_delete.get() {
            Some(Some(permit)) => permit.current(),
            _ => Ok(false),
        }
    }
    fn delete(&self, rel: &str, directory: bool) -> Result<bool> {
        if !safe_relative(rel) || directory && rel.contains('/') {
            return Ok(false);
        }
        let path = format!("{}/{rel}", self.dir);
        if self.protocol == "webdav" {
            if !self.dav_delete_allowed()? {
                return Ok(false);
            }
            if transfer::interrupted(self.tmp, "remote_orphan_webdav_delete_enter", &path, false)? {
                return Ok(false);
            }
            let (rc, http) = transfer::dav(
                self,
                &["deleterel", &path],
                None,
                None,
                Some(&self.root.join("delete.err")),
            )?;
            if rc != 0
                && transfer::interrupted(
                    self.tmp,
                    "remote_orphan_webdav_delete_fail",
                    &path,
                    false,
                )?
            {
                return Ok(false);
            }
            return confirm_dav_delete(rc, &http, &path, |args| {
                transfer::dav(
                    self,
                    args,
                    None,
                    None,
                    Some(&self.root.join("delete-check.err")),
                )
            });
        }
        use super::super::smb_runtime::{destination, SmbAction};
        let url = base_url()?;
        let suffix = backup_directory()?;
        if self.protocol != "smb" || suffix != self.dir {
            return Ok(false);
        }
        let (_, base) = destination(&url, &suffix)?;
        let mut listing = String::new();
        if directory {
            let file = self.root.join("smb-files");
            if self.list_kind(&path, &file, "delete-list").is_err() {
                return Ok(false);
            }
            listing = read(&file)?;
        }
        let Ok(batch) = smb_delete(&base, rel, directory, &listing) else {
            return Ok(false);
        };
        let command = self.root.join("smb-input");
        fs::write(&command, batch)?;
        if base_url()? != url
            || backup_directory()? != suffix
            || transfer::interrupted(self.tmp, "remote_orphan_smb_before_delete", rel, false)?
        {
            return Ok(false);
        }
        let removed = transfer::smb_request(self, &suffix, SmbAction::Remove(&command, &url))?.0;
        if !removed {
            let _ = transfer::interrupted(self.tmp, "remote_orphan_smb_delete_fail", rel, false);
        }
        Ok(removed)
    }
}
fn safe_relative(path: &str) -> bool {
    path.split('/').all(|s| {
        !matches!(s, "" | "." | "..")
            && !s
                .chars()
                .any(|c| c.is_control() || "\\*?[]\";!|\x60<>".contains(c))
    })
}
// Both the runtime and dav_job::receipt encode a completed non-2xx response as rc=1.
// Never infer absence from a transport failure, a parent listing or a cached stat.
fn confirm_dav_delete(
    rc: u8,
    http: &str,
    path: &str,
    probe: impl FnOnce(&[&str]) -> Result<(u8, String)>,
) -> Result<bool> {
    if rc == 1 && http == "404" {
        let (check, status) = probe(&["propfindrel", path, "0"])?;
        return Ok(check == 1 && status == "404");
    }
    Ok(rc == 0
        && http
            .parse::<u16>()
            .is_ok_and(|status| (200..300).contains(&status)))
}
#[test]
fn dav_delete_needs_exact_absence_confirmation() -> Result {
    for (code, status, ok) in [
        (1, "404", true),
        (0, "207", false),
        (1, "401", false),
        (1, "0", false),
        (126, "404", false),
    ] {
        assert_eq!(
            confirm_dav_delete(1, "404", "B/App A", |args| {
                assert_eq!(args, ["propfindrel", "B/App A", "0"]);
                Ok((code, status.into()))
            })?,
            ok
        );
    }
    for (code, status, ok) in [
        (0, "204", true),
        (1, "204", false),
        (1, "403", false),
        (75, "404", false),
    ] {
        assert_eq!(
            confirm_dav_delete(code, status, "B/App A", |_| unreachable!())?,
            ok
        );
    }
    Ok(())
}
fn smb_delete(base: &str, rel: &str, directory: bool, listing: &str) -> Result<String> {
    if !safe_relative(base) || !safe_relative(rel) || directory && rel.contains('/') {
        return Err(invalid());
    }
    let root = format!("{base}/{rel}").replace('/', "\\");
    let mut script = String::new();
    if directory {
        let mut dirs = BTreeSet::new();
        for row in listing.split_terminator('\n').filter(|s| !s.is_empty()) {
            let name = row.strip_suffix('/').unwrap_or(row);
            if !safe_relative(name) {
                return Err(invalid());
            }
            if row.ends_with('/') {
                dirs.insert((name.matches('/').count(), name));
            } else {
                let path = row.replace('/', "\\");
                script.push_str(&format!("del \"{root}\\{path}\"\n"));
            }
            let mut part = name;
            while let Some((parent, _)) = part.rsplit_once('/') {
                dirs.insert((parent.matches('/').count(), parent));
                part = parent;
            }
        }
        for (_, dir) in dirs.iter().rev() {
            script.push_str(&format!("rmdir \"{root}\\{}\"\n", dir.replace('/', "\\")));
        }
        script.push_str(&format!("rmdir \"{root}\"\n"));
    } else {
        script.push_str(&format!("del \"{root}\"\n"))
    }
    script.push_str("exit\n");
    Ok(script)
}

fn smb_missing(raw: &str, size: bool) -> bool {
    raw.lines().any(|row| {
        let line = row.trim_start().to_ascii_lowercase();
        let missing = line.contains("nt_status_object_name_not_found")
            || line.contains("nt_status_object_path_not_found")
            || line.contains("errbadpath");
        (line.starts_with("cd ")
            || (size
                && matches!(
                    line.trim(),
                    "nt_status_object_name_not_found"
                        | "nt_status_object_path_not_found"
                        | "errbadpath"
                )))
            && missing
            || size && line.starts_with("cd ") && line.contains("does not exist")
    })
}
fn smb_failed(raw: &str) -> bool {
    raw.lines().any(|row| {
        let l = row.to_ascii_lowercase();
        l.contains("nt_status_")
            || l.contains("errbadpath")
            || l.contains("listing ") && l.contains("failed")
    })
}
pub(super) fn scan(args: &[String], out: &mut dyn Write) -> Result {
    let [protocol, mode, code, http, data, err, prefix, tmp, before, after, capture] = args else {
        return Err(invalid());
    };
    let input = read(Path::new(data))?;
    let stderr = if protocol == "smb" {
        String::from_utf8_lossy(&fs::read(err)?).into_owned()
    } else {
        String::new()
    };
    InventoryScan {
        protocol,
        mode,
        success: code == "0",
        http,
        prefix,
        base: Path::new(tmp),
        before,
        after,
        capture: capture == "1",
    }
    .write(&input, &stderr, out)
}

pub(crate) struct InventoryScan<'a> {
    pub protocol: &'a str,
    pub mode: &'a str,
    pub success: bool,
    pub http: &'a str,
    pub prefix: &'a str,
    pub base: &'a Path,
    pub before: &'a str,
    pub after: &'a str,
    pub capture: bool,
}
impl InventoryScan<'_> {
    pub(crate) fn write(self, input: &str, stderr: &str, out: &mut dyn Write) -> io::Result<()> {
        self.write_guarded(input, stderr, out, &mut || Ok(()))
    }

    pub(crate) fn write_guarded(
        self,
        input: &str,
        stderr: &str,
        out: &mut dyn Write,
        guard: &mut dyn FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        self.write_bound(input, stderr, out, guard, None)
    }
    pub(crate) fn write_bound(
        self,
        input: &str,
        stderr: &str,
        out: &mut dyn Write,
        guard: &mut dyn FnMut() -> io::Result<()>,
        key: Option<&[u8]>,
    ) -> io::Result<()> {
        guard()?;
        let Self {
            protocol,
            mode,
            success,
            http,
            prefix,
            base,
            before,
            after,
            capture,
        } = self;
        let size = mode == "size";
        let mut files = Vec::new();
        match protocol {
            "smb" => {
                if smb_missing(input, size) || smb_missing(stderr, size) {
                    if size && input.lines().any(|line| line.contains('|')) {
                        return Err(invalid());
                    }
                    if input
                        .lines()
                        .chain(stderr.lines())
                        .any(|line| smb_failed(line) && !smb_missing(line, size))
                    {
                        return Err(invalid());
                    }
                    guard()?;
                    if size {
                        return writeln!(out, "0");
                    }
                    return fs::write(base.join(".remote_smb_last_list_ok"), []);
                }
                if !success || smb_failed(input) || smb_failed(stderr) {
                    return Err(invalid());
                }
                for (attr, bytes, name) in remote_maps::entries(input, prefix)? {
                    if attr.contains('D') && mode == "delete-list" {
                        files.push((format!("{name}/"), bytes))
                    } else if !attr.contains('D') {
                        files.push((name, bytes))
                    }
                }
            }
            "webdav" => {
                if !success {
                    if size {
                        return writeln!(out, "0");
                    }
                    return if matches!(http, "404" | "410") {
                        Ok(())
                    } else {
                        Err(invalid())
                    };
                }
                for row in input.lines().filter(|s| !s.is_empty()) {
                    let mut cols = row.split('\t');
                    if cols.next() == Some("DIR") {
                        continue;
                    }
                    let name = cols.next().filter(|s| !s.is_empty()).ok_or_else(invalid)?;
                    let bytes = cols.next().unwrap_or_default();
                    if !size || !bytes.is_empty() && bytes.bytes().all(|b| b.is_ascii_digit()) {
                        files.push((name.to_owned(), bytes.to_owned()));
                    }
                }
            }
            _ => return Err(invalid()),
        }
        if !size {
            for (name, _) in files {
                writeln!(out, "{name}")?
            }
            out.flush()?;
            guard()?;
            return fs::write(base.join(format!(".remote_{protocol}_last_list_ok")), []);
        }
        let total = remote_maps::sum(files.iter().map(|p| p.1.as_str()))?;
        if capture || !before.is_empty() || !after.is_empty() {
            let mut table = String::new();
            for (name, bytes) in &files {
                table.push_str(name);
                table.push('\t');
                table.push_str(bytes);
                table.push('\n');
            }
            if capture && protocol == "smb" {
                guard()?;
                if let Err(error) = remote_maps::store_bound_snapshot(
                    text(&base.join(".remote_smb_prescan"))?,
                    &table,
                    key,
                ) {
                    let _ = log(&format!("PRESCAN_CACHE_WRITE_FAILED error={error}"));
                }
            }
            for path in [before, after].into_iter().filter(|p| !p.is_empty()) {
                publish_file::publish_bytes_guarded(
                    table.as_bytes(),
                    Path::new(path),
                    Some(0o600),
                    false,
                    guard,
                )?;
            }
        }
        writeln!(out, "{total}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn smb_inventory_distinguishes_missing_denied_and_nested_files() -> Result {
        let scan = |success| InventoryScan {
            protocol: "smb",
            mode: "size",
            success,
            http: "0",
            prefix: "backup/app dir",
            base: Path::new("."),
            before: "",
            after: "",
            capture: false,
        };
        let mut out = Vec::new();
        let input =
            "\\backup\\app dir\nphoto.jpg|A|50\nfolder|D|0\n\\backup\\app dir\\folder\nindex|A|29";
        scan(true).write(input, "", &mut out)?;
        assert_eq!(out, b"79\n");
        out.clear();
        assert!(scan(true)
            .write(input, "NT_STATUS_ACCESS_DENIED", &mut out)
            .is_err());
        assert!(scan(false).write(input, "", &mut out).is_err());
        assert!(scan(false)
            .write("", "cd x: NT_STATUS_ACCESS_DENIED", &mut out)
            .is_err());
        assert!(scan(false)
            .write(
                "cd x: NT_STATUS_OBJECT_NAME_NOT_FOUND",
                "NT_STATUS_ACCESS_DENIED",
                &mut out
            )
            .is_err());
        assert!(scan(true)
            .write_guarded(input, "", &mut out, &mut || Err(invalid()))
            .is_err());
        assert!(out.is_empty());
        assert!(scan(false)
            .write(input, "NT_STATUS_OBJECT_PATH_NOT_FOUND", &mut out)
            .is_err());
        scan(false).write("", "NT_STATUS_OBJECT_PATH_NOT_FOUND", &mut out)?;
        assert_eq!(out, b"0\n");
        Ok(())
    }

    #[test]
    fn failed_communications_listing_cannot_produce_delete_input() {
        let mut listing = Vec::new();
        let scan = InventoryScan {
            protocol: "smb",
            mode: "list",
            success: false,
            http: "0",
            prefix: "B/communications",
            base: Path::new("."),
            before: "",
            after: "",
            capture: false,
        };
        assert!(scan
            .write(
                "calls.current|A|44\n",
                "NT_STATUS_ACCESS_DENIED",
                &mut listing
            )
            .is_err());
        assert!(listing.is_empty());
    }
    #[test]
    fn complete_plan_before_smb_delete() -> Result {
        let empty = smb_delete("share/B", "App", true, "a/b/\na/\n")?;
        assert_eq!(empty, "rmdir \"share\\B\\App\\a\\b\"\nrmdir \"share\\B\\App\\a\"\nrmdir \"share\\B\\App\"\nexit\n");
        assert!(smb_delete("share/B", "App", true, "../\n").is_err());
        let plan = smb_delete("share/B", "App A", true, "sub/dir/user.tar\nsub/a\n")?;
        assert_eq!(plan,"del \"share\\B\\App A\\sub\\dir\\user.tar\"\ndel \"share\\B\\App A\\sub\\a\"\nrmdir \"share\\B\\App A\\sub\\dir\"\nrmdir \"share\\B\\App A\\sub\"\nrmdir \"share\\B\\App A\"\nexit\n");
        for invalid in [
            "../a", "*.txt", "a;b", "../", "a\\b", "a//b", "x\"", "x!", "/etc", "x\x60", "a\rb",
        ] {
            assert!(smb_delete("B", "app", true, &format!("ok\n{invalid}\n")).is_err());
        }
        Ok(())
    }
    #[test]
    fn interrupted_transport_never_yields_rows() -> Result {
        let scope = Scope::child(&std::env::temp_dir(), "test-interrupted")?;
        let root = &scope.0;
        fs::write(
            root.join("data"),
            "FILE\tA/one\t99999999999999999999999999\nFILE\tB/two\t1\n",
        )?;
        fs::write(root.join("err"), "")?;
        let mut args: Vec<String> = [
            "webdav",
            "size",
            "0",
            "207",
            text(&root.join("data"))?,
            text(&root.join("err"))?,
            "",
            text(root)?,
            "",
            "",
            "0",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let mut out = Vec::new();
        scan(&args, &mut out)?;
        assert_eq!(out, b"100000000000000000000000000\n");
        out.clear();
        args[1] = "list".into();
        args[2] = "1".into();
        assert!(scan(&args, &mut out).is_err());
        assert!(out.is_empty() && !root.join(".remote_webdav_last_list_ok").exists());
        args[3] = "404".into();
        scan(&args, &mut out)?;
        assert!(out.is_empty());
        args[0] = "smb".into();
        args[2] = "0".into();
        fs::write(root.join("err"), "NT_STATUS_ACCESS_DENIED")?;
        assert!(scan(&args, &mut out).is_err());
        assert!(!root.join(".remote_smb_last_list_ok").exists());
        Ok(())
    }
    #[test]
    fn staging_preflight_and_partial_success() -> Result {
        // Unit tests share one PID. Give this fixture a separate namespace.
        let scope = Scope::child(&std::env::temp_dir(), "staging-preflight-test")?;
        let stage = scope.0.join("bundle");
        for name in ["A", "B"] {
            fs::create_dir_all(stage.join(name))?;
            fs::write(
                stage.join(name).join("app_details.json"),
                format!("{{\"{name}\":{{\"PackageName\":\"org.{name}\",\"apk_version\":\"1\"}}}}"),
            )?;
        }
        assert!(Prune::prepare(
            &stage,
            &scope.0,
            [("A", "org.A"), ("B", "org.changed")].into_iter()
        )
        .is_err());
        assert!(stage.join("A").is_dir());
        {
            let mut plan = Prune::prepare(
                &stage,
                &scope.0,
                [("A", "org.A"), ("B", "org.B")].into_iter(),
            )?;
            plan.accept("A")?;
        }
        assert!(!stage.join("A").exists());
        assert!(stage.join("B/app_details.json").is_file());
        Ok(())
    }
    #[test]
    fn management_checks_credentials_separately_from_menu_identity() -> Result {
        let conf="backup_location=remote\nremote_type=webdav\nwebdav_url=https://example.test/dav\nwebdav_remote_user=user\nwebdav_remote_pass=pw\n";
        let row = &connection::Identity(
            "https://example.test/dav".into(),
            "user".into(),
            "pw".into(),
        );
        let key = crate::speedscan::remote_health::target_key_from_text(conf);
        assert_eq!(key.len(), 64);
        assert!(Session::connection_matches(conf, "webdav", row, &key)?);
        assert!(!Session::connection_matches(
            &conf.replace("pw", "other"),
            "webdav",
            row,
            &key
        )?);
        assert!(!Session::connection_matches(conf, "smb", row, "")?);
        assert!(!Session::connection_matches(conf, "webdav", row, "stale")?);
        Ok(())
    }
    #[test]
    fn bounded_control_frames() {
        assert!(verify_picks("a\torg.a\nb\torg.b\n", "b\torg.b\n").is_ok());
        assert!(verify_picks("a\torg.a\n", "a\torg.b\n").is_err());
        assert_eq!(reply("0:ok:200\n").ok(), Some((0, "ok:200".to_owned())));
        for s in ["", "0:bad", "0:a\nb\n", "x:data\n", "0:bad\x1cdata\n"] {
            assert!(reply(s).is_err())
        }
        assert!(smb_missing(
            "cd \\backup: NT_STATUS_OBJECT_NAME_NOT_FOUND",
            false
        ));
        assert!(!smb_missing("listing failed", false));
        assert!(!smb_missing(
            "nested file: NT_STATUS_OBJECT_NAME_NOT_FOUND",
            true
        ));
        assert!(smb_failed("listing \\share failed"));
    }
}

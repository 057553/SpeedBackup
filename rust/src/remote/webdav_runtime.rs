//! Serialize daemon changes, but never hold the startup lock during a transfer.
#[path = "webdav_payload.rs"]
mod payload;
#[path = "webdav_publish.rs"]
mod publish;
use super::super::webdav_request::{control, Request};
use super::dex_supervisor::{self as process, env, Watch};
use super::{birth, line, probe, write_record, Endpoint};
use std::{
    ffi::OsString,
    io::{self, Write},
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

fn failure(text: &str) -> io::Error {
    io::Error::other(text.to_owned())
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_millis() as u64)
        .unwrap_or(0)
}

struct Runtime<'a> {
    ep: Endpoint<'a>,
    dir: &'a Path,
    pid_file: &'a str,
    watch: PathBuf,
    lock: PathBuf,
}
#[derive(Default)]
struct Started {
    pid: u32,
    watch: u32,
}

#[test]
fn active_streams_block_exclusive_recycle() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("dav-lock-{}-{}", std::process::id(), now()));
    std::fs::create_dir(&dir)?;
    let runtime = Runtime::new(
        dir.to_str().ok_or_else(|| failure("tmp"))?,
        "/sock",
        "2",
        "/pid",
    )?;
    let first = runtime.transfer_lease()?;
    let second = runtime.transfer_lease()?;
    let path = dir.join(".webdav_transfer.lock");
    let writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)?;
    drop(first);
    assert!(matches!(
        writer.try_lock(),
        Err(std::fs::TryLockError::WouldBlock)
    ));
    drop(second);
    assert!(writer.try_lock().is_ok());
    drop(writer);
    std::fs::remove_file(path)?;
    std::fs::remove_dir(dir)
}

impl<'a> Runtime<'a> {
    fn new(dir: &'a str, socket: &'a str, owner: &'a str, pid_file: &'a str) -> io::Result<Self> {
        let dir = Path::new(dir);
        if !dir.is_absolute()
            || !dir.symlink_metadata()?.is_dir()
            || socket.contains(['|', '\r', '\n'])
            || !Path::new(socket).is_absolute()
            || !Path::new(pid_file).is_absolute()
            || !owner.parse::<u32>().is_ok_and(|n| n > 1)
        {
            return Err(failure("invalid WebDAV run scope"));
        }
        let ep = Endpoint {
            socket,
            owner,
            pid_file: Path::new(pid_file),
            state: dir.join(".webdav_daemon.state"),
            cache: dir.join(".webdav_daemon.ready_fast"),
            out: dir.join(".webdav_daemon_out"),
        };
        let watch = std::env::var_os("_DEX_WATCHDOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.join(".speedbackup_dex_watchdog"));
        let lock = dir.join(".webdav_daemon.lock");
        Ok(Self {
            ep,
            dir,
            pid_file,
            watch,
            lock,
        })
    }
    fn configure(&self, c: &mut Command) {
        let files = PathBuf::from(env("SPEEDBACKUP_FILES", ""));
        c.env("SB_UPLOAD_CLEANUP_JOB", self.dir)
            .env(
                "SB_DAV_CLEANUP_DIR",
                files.join(".speedbackup/upload-cleanup/dav"),
            )
            .env("WEBDAV_TCP_ID", env("_SB_DAV_TRACE_ID", ""))
            .env(
                "WEBDAV_DAEMON_INFO_LOG",
                env("SB_DAV_INFO_LOG", "/dev/null"),
            );
        for (suffix, default) in [
            ("HEARTBEAT_SEC", "30"),
            ("PROGRESS_STEP_MB", "256"),
            ("IDLE_WARN_SEC", "60"),
            ("STALL_ABORT_SEC", "180"),
            ("FINALIZE_TIMEOUT_SEC", ""),
            ("VERBOSE", "0"),
        ] {
            let name = format!("WEBDAV_STREAM_{suffix}");
            c.env(&name, env(&name.to_ascii_lowercase(), default));
        }
        c.env(
            "WEBDAV_STREAM_POST_BODY_TIMEOUT_SEC",
            env(
                "webdav_stream_post_body_timeout_sec",
                &env("webdav_stream_finalize_timeout_sec", ""),
            ),
        );
    }
    fn supervisor(&self, start: bool) -> io::Result<Option<u32>> {
        Watch {
            dir: &self.watch,
            tag: "webdav",
            pid_file: self.pid_file,
            socket: self.ep.socket,
            owner: self.ep.owner,
        }
        .update(start, |cmd| self.configure(cmd))
    }
    fn blocked(&self) -> bool {
        env("remote_type", "") == "webdav"
            && [
                self.dir.join(".remote_stream_fatal"),
                PathBuf::from(env("REMOTE_NETWATCH_FLAG", "")),
            ]
            .iter()
            .any(|p| p.metadata().is_ok_and(|m| m.len() > 0))
    }
    fn current(&self) -> Option<(u32, u64)> {
        let pid = line(self.ep.pid_file)?.parse().ok()?;
        let tick = birth(pid)?;
        self.ep.valid(pid, tick).then_some((pid, tick))
    }
    fn hot(&self) -> bool {
        if env("SPEEDBACKUP_WEBDAV_DAEMON_READY_FAST_CACHE", "1") != "1" || !self.ep.socket_ready()
        {
            return false;
        }
        let ttl = env("SPEEDBACKUP_WEBDAV_DAEMON_READY_FAST_TTL_MS", "")
            .parse()
            .ok()
            .filter(|n| *n > 0)
            .unwrap_or(10000);
        self.current()
            .is_some_and(|(pid, tick)| self.ep.fresh(pid, tick, now(), ttl))
    }
    fn mark(&self) {
        if let Some((pid, tick)) = self.current() {
            let _ = write_record(
                &self.ep.cache,
                &format!("{}|{}", now(), self.ep.cache_line(pid, tick)),
            );
        }
    }
    // Protect active requests (including publish RPCs) from a different request's
    // forced recycle. This shared lease does not serialize concurrent streams.
    fn transfer_lease(&self) -> io::Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(self.dir.join(".webdav_transfer.lock"))?;
        if !file.metadata()?.is_file() {
            return Err(failure("invalid transfer lease"));
        }
        file.lock_shared()?;
        Ok(file)
    }
    fn recycle_failed(&self, worker: (u32, u64)) -> io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let _startup = process::lock(&self.lock)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(self.dir.join(".webdav_transfer.lock"))?;
        match file.try_lock() {
            Ok(()) => (),
            Err(std::fs::TryLockError::WouldBlock) => return Ok(()),
            Err(std::fs::TryLockError::Error(e)) => return Err(e),
        }
        if self.current() == Some(worker) && !self.blocked() {
            self.retire()?;
        }
        Ok(())
    }
    fn retire(&self) -> io::Result<()> {
        self.supervisor(false)?;
        let socket = Path::new(self.ep.socket);
        let identity = || match socket.symlink_metadata() {
            Ok(m) if m.file_type().is_socket() => Ok(Some((m.dev(), m.ino()))),
            Ok(_) => Err(failure("not a daemon socket")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        };
        let before = identity();
        let worker = self.current();
        if let Some((pid, tick)) = worker {
            process::terminate(pid, tick)?;
        }
        let before = before?;
        // An exiting process may still have a listening socket. Only wait for
        // the original inode after stopping a verified worker, never a replacement.
        let started = Instant::now();
        let mut attempts = 0;
        while let Some(current) = identity()? {
            if Some(current) != before {
                return Err(failure("daemon socket changed"));
            }
            match super::super::connect_unix_socket_timeout(
                self.ep.socket,
                Some(Duration::from_millis(100)),
            ) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) => {}
                Err(e) => return Err(e),
                Ok(stream) => {
                    drop(stream);
                    if worker.is_none()
                        || attempts >= 6
                        || started.elapsed() >= Duration::from_millis(450)
                    {
                        return Err(failure("socket is still owned"));
                    }
                    std::thread::sleep(Duration::from_millis(5 << attempts));
                    attempts += 1;
                    continue;
                }
            }
            if let Some(last) = identity()? {
                if last != current {
                    return Err(failure("daemon socket changed"));
                }
                process::remove(socket)?;
            }
            break;
        }
        if attempts > 0 {
            eprintln!(
                "WEBDAV_RETIRE_WAIT attempts={attempts} elapsedMs={}",
                started.elapsed().as_millis()
            );
        }
        for file in [
            self.ep.pid_file,
            Path::new(&format!("{}.identity", self.pid_file)),
            &self.ep.state,
            &self.ep.cache,
            &self.ep.out,
        ] {
            process::remove(file)?;
        }
        Ok(())
    }
    fn ensure(&self, recycle: Option<(u32, u64)>) -> io::Result<Started> {
        if self.blocked() {
            return Err(failure("remote session aborted"));
        }
        if recycle.is_none() && self.hot() {
            return Ok(Started::default());
        }
        let _guard = process::lock(&self.lock)?;
        if self.blocked() {
            return Err(failure("remote session aborted"));
        }
        let current = self.current();
        if current.is_some() && self.ep.socket_ready() && probe(self.ep.socket).unwrap_or(false) {
            self.mark();
            return Ok(Started::default());
        }
        self.retire()?;
        let mut cmd = Command::new(env("DEX_APP_PROCESS_BIN", "/system/bin/app_process"));
        cmd.arg(env("DEX_APP_PROCESS_BASE", "/system/bin")).args([
            "com.xayah.dex.WebDavUtil",
            "daemonunix",
            self.ep.socket,
            "1800",
            self.ep.owner,
        ]);
        self.configure(&mut cmd);
        let mut child = process::spawn(
            cmd,
            process::output(&self.ep.out, false)?,
            process::output(Path::new(&env("SB_DAV_ERR_LOG", "/dev/null")), true)?,
        )?;
        let pid = child.id();
        if self.ep.register(pid).is_none() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = self.retire();
            return Err(failure("daemon registration failed"));
        }
        self.mark();
        let watch = match self.supervisor(true) {
            Ok(p) => p.unwrap_or(0),
            Err(e) => {
                eprintln!("WebDAV supervisor unavailable: {e}");
                0
            }
        };
        Ok(Started { pid, watch })
    }
}

use std::time::Duration;
pub(crate) fn reason(http: &str) -> String {
    match http {
        "0" | "000" => {
            "未收到 HTTP 回應：可能是 DNS/路由/防火牆、TLS 握手失敗、daemon 無回應或連線被中斷"
                .into()
        }
        "200" | "201" | "204" | "207" => "請求成功".into(),
        "301" | "302" | "303" | "307" | "308" => {
            "伺服器要求重定向：remote_url 可能不是 WebDAV 真實端點".into()
        }
        "400" => "請求格式錯誤：URL 或 WebDAV path 可能含不合法字元".into(),
        "401" => "認證失敗：帳號或密碼錯誤".into(),
        "403" => "權限不足：帳號可登入但沒有此路徑讀寫權限".into(),
        "404" => "路徑不存在：remote_url/base path 或備份目錄不存在".into(),
        "405" => "方法不允許：此 URL 可能不是 WebDAV 端點，或伺服器不允許 PROPFIND/PUT".into(),
        "408" => "請求逾時：伺服器忙碌或網路延遲過高".into(),
        "409" => "父目錄不存在：需要先建立上層 WebDAV 目錄".into(),
        "412" => "暫存檔已變更，已停止發布".into(),
        "424" => "無法在限制內驗證遠端檔案，未確認發布".into(),
        "413" => "檔案過大：伺服器限制單檔大小或反向代理限制 body size".into(),
        "415" => "伺服器不接受目前上傳格式".into(),
        "423" => "資源被鎖定：可能有其他客戶端正在寫入".into(),
        "429" => "請求過於頻繁：觸發伺服器限流".into(),
        "500" => "伺服器內部錯誤".into(),
        "501" => "伺服器不支援此 WebDAV 方法".into(),
        "502" => "閘道錯誤：反向代理或上游服務異常".into(),
        "503" => "服務不可用：伺服器維護、過載或 WebDAV 服務未啟動".into(),
        "504" => "閘道逾時：反向代理等待上游逾時".into(),
        "507" => "遠端空間不足或配額已滿".into(),
        _ => format!("WebDAV/HTTP 異常：HTTP {http}"),
    }
}
#[test]
fn receipt_text_is_single_field() {
    for code in 0..=599 {
        let text = reason(&code.to_string());
        assert!(!text.is_empty() && !text.contains(['|', '\n', '\r']));
    }
}
pub(super) fn run(args: &[OsString]) -> i32 {
    if let [op, code] = args {
        if op == "reason" {
            println!("{}", reason(&code.to_string_lossy()));
            return 0;
        }
    }

    let [action, dir, socket, owner, pid_file, params @ ..] = args else {
        return 125;
    };
    let (Some(action), Some(dir), Some(socket), Some(owner), Some(pid_file)) = (
        action.to_str(),
        dir.to_str(),
        socket.to_str(),
        owner.to_str(),
        pid_file.to_str(),
    ) else {
        return 125;
    };
    let Ok(runtime) = Runtime::new(dir, socket, owner, pid_file) else {
        return 125;
    };
    if action == "publish" {
        return publish::run(&runtime, params).unwrap_or_else(|e| {
            eprintln!("WebDAV publication: {e}");
            1
        });
    }
    if action == "stop" {
        return match process::lock(&runtime.lock).and_then(|_lock| runtime.retire()) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("WebDAV stop failed: {e}");
                1
            }
        };
    }
    let mut transfer = if matches!(action, "upload" | "download") {
        match payload::Payload::plan(&runtime, action, params) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("WebDAV payload: {e}");
                return 125;
            }
        }
    } else {
        None
    };
    let params = transfer.as_ref().map_or(params, |p| p.params.as_slice());
    let request = match action {
        "ensure" => None,
        "request" | "upload" | "download" => match Request::prepare(params) {
            Some(req) => Some(req),
            None => return 125,
        },
        _ => return 125,
    };
    let Some(mut control) = control() else {
        return 125;
    };
    let start = Instant::now();
    let (mut started, mut rc) = if runtime.blocked() {
        (Started::default(), 126)
    } else {
        match runtime.ensure(None) {
            Ok(v) => (v, 0),
            Err(e) => {
                eprintln!("WebDAV ensure failed: {e}");
                (Started::default(), 1)
            }
        }
    };
    let ready = start.elapsed().as_millis();
    let mut status = String::from(if rc == 0 && request.is_none() {
        "200"
    } else {
        "0"
    });
    let mut len = String::from("0");
    if let Some(request) = request.filter(|_| rc == 0) {
        let mut failed_worker = None;
        for attempt in 0..2 {
            if runtime.blocked() {
                rc = 126;
                break;
            }
            let lease = match runtime.transfer_lease() {
                Ok(lease) => lease,
                Err(error) => {
                    eprintln!("WebDAV transfer lease: {error}");
                    rc = 1;
                    break;
                }
            };
            let before = runtime.current();
            let sink = transfer
                .as_mut()
                .and_then(|v| v.receipt.as_mut())
                .map(|v| v as &mut dyn Write);
            match request.exchange(socket, sink) {
                Ok((code, size)) => {
                    status = code;
                    len = size;
                    rc = i32::from(!status.parse::<u16>().is_ok_and(|n| (200..300).contains(&n)));
                    break;
                }
                Err(failed) => {
                    rc = 1;
                    status = "0".into();
                    let _ = process::remove(&runtime.ep.cache);
                    drop(lease);
                    if failed != 69 {
                        break;
                    }
                    let Some(worker) = before else {
                        break;
                    };
                    if attempt != 0 {
                        // No third replay. Retire only the exact generation which failed twice.
                        if failed_worker == Some(worker) {
                            if let Err(e) = runtime.recycle_failed(worker) {
                                eprintln!("WebDAV recycle deferred: {e}");
                            }
                        }
                        break;
                    }
                    failed_worker = Some(worker);
                    match runtime.ensure(before) {
                        Ok(s) => started = s,
                        Err(_) => break,
                    }
                }
            }
        }
    }
    if let Some(payload) = transfer {
        rc = payload
            .finish(&runtime, &status, &len, rc)
            .unwrap_or_else(|e| {
                eprintln!("WebDAV receipt: {e}");
                1
            });
    }
    let elapsed = start.elapsed().as_millis().saturating_sub(ready);
    if writeln!(
        control,
        "{status}|{len}|{ready}|{elapsed}|{}|{}|{}",
        started.pid,
        started.watch,
        reason(&status)
    )
    .is_err()
    {
        return 75;
    }
    rc
}

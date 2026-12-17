//! Managed DAV calls share the daemon, never the session's stdin/stdout.
//! FD 4 belongs to each worker. Credentials stay off argv and diagnostics.
use super::super::super::super::command_lifecycle::{parent_guard, wait_checked, OwnedChild};
use super::*;
use std::{
    fs::File,
    os::{
        fd::AsRawFd,
        unix::{net::UnixStream, process::CommandExt},
    },
    process::{Command, Stdio},
};

pub(super) struct Job {
    worker: OwnedChild,
    tmp: PathBuf,
    flag: PathBuf,
    health: PathBuf,
    receipt: UnixStream,
    started: Instant,
    action: String,
    login: (bool, bool),
}
fn health_failure(
    action: &str,
    rc: u8,
    http: &str,
    (user, pass): (bool, bool),
) -> Option<&'static str> {
    // Capability probing may deliberately exercise unsupported operations.
    if rc == 0 || action == "compatProbeRel" {
        return None;
    }
    let code = http.parse::<i64>().ok()?;
    matches!(code, 0 | 401 | 403 | 500..=599).then(|| {
        crate::speedscan::remote_probe::webdav_reason(
            code,
            if user { "set" } else { "" },
            if pass { "set" } else { "" },
        )
    })
}
#[test]
fn health_ignores_expected_path_failures() {
    let classify = |http| health_failure("statrel", 1, http, (true, true));
    for http in ["404", "409", "207"] {
        assert_eq!(classify(http), None);
    }
    assert_eq!(classify("401"), Some("auth_failed"));
    assert_eq!(classify("503"), Some("server_error"));
    assert_eq!(
        health_failure("compatProbeRel", 1, "501", (true, true)),
        None
    );
    assert_eq!(
        health_failure("statrel", 1, "401", (true, false)),
        Some("password_missing")
    );
}
fn receipt(raw: &str, exit: u8) -> (u8, &str, &str) {
    let Some(line) = raw.strip_suffix('\n').filter(|s| clean(s)) else {
        return (exit.max(1), "0", "0|0|0|0|0|0|");
    };
    let fields: Vec<_> = line.split('|').collect();
    if fields.len() != 7 || fields[..6].iter().any(|s| s.parse::<u64>().is_err()) {
        return (exit.max(1), "0", "0|0|0|0|0|0|");
    }
    (
        if http_ok(fields[0]) {
            exit
        } else {
            exit.max(1)
        },
        fields[0],
        line,
    )
}
pub(super) fn stream(path: &Path) -> Result<Stdio> {
    Ok(fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)?
        .into())
}
impl Job {
    fn spawn(j: &Session, args: &[&str], input: Stdio, out: Stdio, err: Stdio) -> Result<Self> {
        Self::managed(j, "request", args, input, out, err)
    }
    pub(super) fn managed(
        j: &Session,
        operation: &str,
        args: &[&str],
        input: Stdio,
        out: Stdio,
        err: Stdio,
    ) -> Result<Self> {
        ensure(j.protocol == "webdav")?;
        let action = if operation == "request" {
            *args.first().ok_or_else(invalid)?
        } else {
            operation
        };
        let link = Link::authenticated(&j.protocol)?;
        let dav = connection::Dav::load(j.tmp)?;
        let (socket, owner, pid_file, classpath) =
            (&dav.socket, &dav.owner, &dav.pid_file, &dav.classpath);
        let (flag, url, user, password) =
            (text(&link.flag)?, &link.url, &link.user, &link.password);
        let (binding, iface, peer) = (&link.pin, &link.iface, &link.peer);
        if action != "publish" && (present(Path::new(flag)) || j.failed_transfer()?) {
            let _ = interrupted(j.tmp, "webdav_dex_enter", action, false);
            return Err(invalid());
        }
        ensure(!url.is_empty() && !socket.is_empty() && (binding.is_empty() || digest(binding)))?;
        if action == "deleterel" {
            ensure(
                j.dav_delete
                    .get()
                    .and_then(Option::as_ref)
                    .is_some_and(|permit| permit.matches(url)),
            )?;
        }
        let (receipt, control) = UnixStream::pair()?;
        receipt.set_read_timeout(Some(Duration::from_secs(2)))?;
        let (host, port) = crate::speedscan::remote_control::endpoint("webdav", url)?;
        let mut cmd = Command::new("/proc/self/exe");
        cmd.arg0("unixsock")
            .args([
                "webdav-managed",
                operation,
                text(j.tmp)?,
                socket,
                owner,
                pid_file,
            ])
            .args(args)
            .env("REMOTE_HOST", host)
            .env("REMOTE_PORT", port.to_string())
            .env("SPEEDBACKUP_REMOTE_HEALTH_DIR", &link.health)
            .env("SB_DAV_USER", user)
            .env("SB_DAV_PASSWORD", password)
            .env("_TRANSFER_BINDING", binding)
            .env("_TRANSFER_INITIAL_IFACE", iface)
            .env("_TRANSFER_INITIAL_PEER", peer)
            .env("remote_type", "webdav")
            .env("CLASSPATH", classpath)
            .env("SB_DAV_BASE", url)
            .env("REMOTE_NETWATCH_FLAG", flag)
            .stdin(input)
            .stdout(out)
            .stderr(err);
        let active = crate::native_ui::env("SPEED_DEBUG_ENABLE") == "1"
            && crate::native_ui::env("SPEED_DEBUG_PACKED") != "1"
            && crate::native_ui::env("SPEED_DEBUG_RUN_DIR_REMOVED") != "1"
            && j.debug.is_absolute()
            && j.debug == Path::new(&crate::native_ui::env("SPEED_DEBUG_RUN_DIR"))
            && j.debug.symlink_metadata().is_ok_and(|m| m.is_dir());
        for (field, name) in [
            ("SB_DAV_INFO_LOG", "webdav_daemon_info.log"),
            ("SB_DAV_ERR_LOG", "webdav_daemon_stderr.log"),
        ] {
            cmd.env(
                field,
                if active {
                    j.debug.join(name)
                } else {
                    PathBuf::from("/dev/null")
                },
            );
        }
        cmd.env_remove("SB_DAV_TCP_LOG");
        if active && matches!(operation, "upload" | "download") {
            cmd.env("SB_DAV_TCP_LOG", j.debug.join("tcp_transport.log"));
        }
        parent_guard(&mut cmd);
        let fd = control.as_raw_fd();
        // SAFETY: the socket lives through spawn. Only async-signal-safe fd
        // operations run in the child, including the already-FD-4 case.
        unsafe {
            cmd.pre_exec(move || {
                unsafe extern "C" {
                    fn dup2(a: i32, b: i32) -> i32;
                    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
                }
                const F_SETFD: i32 = 2;
                if dup2(fd, 4) < 0 || fcntl(4, F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(Self {
            tmp: j.tmp.to_owned(),
            health: link.health,
            flag: PathBuf::from(flag),
            worker: OwnedChild::spawn(&mut cmd)?,
            receipt,
            started: Instant::now(),
            action: action.into(),
            login: (!user.is_empty(), !password.is_empty()),
        })
    }
    pub(super) fn manifest(
        j: &Session,
        item: &str,
        base: &str,
        dest: &Path,
        out: &Path,
    ) -> Result<Self> {
        ensure(clean(item) && item.len() < 4096)?;
        let mut job = Self::spawn(
            j,
            &["downloadmanifestrel", base, text(dest)?],
            Stdio::piped(),
            stream(out)?,
            Stdio::inherit(),
        )?;
        writeln!(job.worker.stdin.take().ok_or_else(invalid)?, "{item}")?;
        Ok(job)
    }
    pub(super) fn dirs(j: &Session, base: &str, progress: &Path) -> Result<Self> {
        Self::spawn(
            j,
            &["preparedirsplanrel", base, "create", text(progress)?],
            File::open(j.root.join("manifest"))?.into(),
            stream(&j.root.join("out"))?,
            Stdio::inherit(),
        )
    }
    pub(super) fn ready(&mut self) -> Result<bool> {
        Ok(self.worker.try_wait()?.is_some())
    }
    pub(super) fn finish(self) -> Result<(u8, String)> {
        self.finish_by(Duration::from_secs(86400))
    }
    fn finish_by(mut self, limit: Duration) -> Result<(u8, String)> {
        let remaining = limit.saturating_sub(self.started.elapsed());
        let status = wait_checked(&mut self.worker, remaining, || Ok(()))?;
        let exit = status
            .code()
            .and_then(|n| u8::try_from(n).ok())
            .unwrap_or(1);
        let mut line = String::new();
        if io::BufReader::new(self.receipt.take(8192))
            .read_line(&mut line)
            .is_err()
        {
            line.clear()
        }
        let (rc, http, raw) = receipt(&line, exit);
        let mut fields = raw.split('|').skip(4);
        let pid = fields.next().ok_or_else(invalid)?;
        let watch = fields.next().ok_or_else(invalid)?;
        if let Some(reason) = health_failure(&self.action, rc, http, self.login) {
            connection::health_failure(&self.health, reason);
        }
        for (id, tag) in [(pid, "webdav_daemon"), (watch, "webdav_watchdog")] {
            if let Ok(value @ 2..=2147483647) = id.parse::<u32>() {
                crate::speedscan::process_helpers::protect_worker(value, tag);
            }
        }
        if rc != 0 && present(&self.flag) {
            let _ = interrupted(
                &self.tmp,
                "webdav_daemon_call_relay_fail",
                &self.action,
                false,
            );
        }
        Ok((rc, http.to_owned()))
    }
}
pub(in super::super) fn request(
    j: &Session,
    args: &[&str],
    input: Option<&Path>,
    out: Option<&Path>,
    err: Option<&Path>,
) -> Result<(u8, String)> {
    let stdin = match input {
        Some(path) => File::open(path)?.into(),
        None => Stdio::null(),
    };
    Job::spawn(
        j,
        args,
        stdin,
        out.map(stream).transpose()?.unwrap_or_else(Stdio::null),
        err.map(stream).transpose()?.unwrap_or_else(Stdio::inherit),
    )?
    .finish()
}

pub(in super::super) fn wifi(j: &Session, stage: &Path) -> Result<bool> {
    let base = backup_directory()?;
    let (manifest, files) = webdav_plan::wifi_plan(stage)?;
    ensure(!files.is_empty())?;
    let plan = j.root.join("wifi-plan");
    fs::write(&plan, &manifest)?;
    let reply = j.root.join("wifi-result");
    let job = Job::spawn(
        j,
        &["putbatchrel", &base],
        File::open(&plan)?.into(),
        stream(&reply)?,
        Stdio::inherit(),
    )?;
    let result = job.finish_by(Duration::from_secs(20));
    if result
        .as_ref()
        .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut)
    {
        j.stop_transfer("local_batch/wifi", 124, "WebDAV local batch timeout 20s")?;
        return Ok(false);
    }
    let (rc, _) = result?;
    let body = read(&reply)?;
    let count = if rc == 0 {
        webdav_plan::wifi_confirm(stage, &manifest, &body, &j.tmp.join(".remote_files"))
            .unwrap_or(0)
    } else {
        0
    };
    let _ = debug_archive::remote_log(j.debug, "stream_upload_detail.log", &body);
    log(&format!(
        "WEBDAV_LOCAL_BATCH_SUMMARY label=wifi rc={rc} confirmed={count} subdir={base}"
    ))?;
    Ok(rc == 0 && count == files.len())
}
fn prepublish(exit: u8, output: &[u8]) -> bool {
    !matches!(exit, 0 | 74 | 126 | 130 | 137 | 143)
        && output
            .split(|b| *b == b'\n')
            .any(|row| row == b"SBRETRY_PREPUBLISH")
}
pub(super) fn put(
    j: &Session,
    rel: &str,
    file: &str,
    batch_already_attempted: bool,
) -> Result<(u8, String)> {
    ensure(Path::new(file).symlink_metadata()?.is_file())?;
    let diag = j.root.join("put-managed");
    let mut result = (1, "0".to_owned());
    for index in 0..5 {
        if index != 0 {
            if !staged_upload::wait_retry(j, rel, index - 1)? {
                return Ok(result);
            }
        } else if batch_already_attempted {
            continue;
        }
        let stdout = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .create(true)
            .mode(0o600)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(&diag)?;
        let stderr = stdout.try_clone()?;
        result = Job::spawn(
            j,
            &["putmanagedrel", rel, file, "auto"],
            Stdio::null(),
            stdout.into(),
            stderr.into(),
        )?
        .finish()?;
        let output = fs::read(&diag)?;
        let _ = debug_archive::remote_log(
            j.debug,
            "remote_webdav_upload_raw.log",
            &format!(
                "PUT_MANAGED rel={rel} rc={} http={}\n{}",
                result.0,
                result.1,
                String::from_utf8_lossy(&output)
            ),
        );
        if !prepublish(result.0, &output) {
            return Ok(result);
        }
    }
    j.stop_transfer(rel, 1, "upload retries exhausted")?;
    Ok(result)
}
#[test]
fn only_prepublication_failure_is_replayable() {
    assert!(prepublish(1, b"detail\nSBRETRY_PREPUBLISH\n"));
    for code in [0, 74, 126, 130, 137, 143] {
        assert!(!prepublish(code, b"SBRETRY_PREPUBLISH\n"));
    }
    assert!(!prepublish(1, b"other SBRETRY_PREPUBLISH\n"));
}

#[test]
fn managed_status_requires_process_and_http_success() {
    for (line, exit, expected) in [
        ("204|0|2|8|99|3|\n", 0, 0),
        ("200|9|2|8|99|3|\n", 75, 75),
        ("401|0|0|1|5|6|reason\n", 0, 1),
        ("", 126, 126),
        ("200|0|0|1|5|6|", 0, 1),
        ("200|0|0|1|bad|6|\n", 0, 1),
        ("200|0|0|1|5|6|x|y\n", 0, 1),
    ] {
        assert_eq!(receipt(line, exit).0, expected);
    }
}

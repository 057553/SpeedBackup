//! The controller owns both the producer and the publication decision.
//! A prepared upload is never a successful receipt until commit returns.
use super::*;
use std::process::Stdio;

fn smb_args(j: &Session, op: &str) -> Result<(Vec<String>, String)> {
    let smb_runtime::SmbContext {
        bin,
        auth,
        conf,
        pids,
        watch,
        files,
        owner,
        url,
        user,
        binding,
    } = smb_context(j)?;
    Ok((
        vec![
            op.into(),
            text(j.tmp)?.into(),
            files,
            bin,
            url,
            user,
            auth,
            conf,
            owner,
            watch,
            binding,
        ],
        pids,
    ))
}

pub(super) fn precheck(j: &Session, write: Option<&str>) -> Result {
    let (op, suffix, name) = match write {
        Some(base) => {
            ensure(relative(base))?;
            ("write-check", base, "remote_smb_write_precheck.log")
        }
        None => ("target-check", "", "remote_precheck.log"),
    };
    let (mut args, pids) = smb_args(j, op)?;
    args.extend([suffix.into(), pids, text(&j.debug.join(name))?.into()]);
    let mut report = Vec::new();
    if smb_runtime::preflight_into(&args, &mut report)? != 0 {
        let output = String::from_utf8(report).map_err(io::Error::other)?;
        for msg in output.lines().skip(1).take(2).filter(|s| !s.is_empty()) {
            ui("0", msg)?;
        }
        return Err(invalid());
    }
    if write.is_some() {
        log(&format!("SMB_WRITE_PREFLIGHT_OK base={suffix}"))?;
    }
    Ok(())
}

pub(super) fn reconcile(j: &Session, files: &Path, share: bool) -> Result {
    ensure(files.is_absolute())?;
    let dir = files.join(".speedbackup/upload-cleanup");
    match j.protocol.as_str() {
        "webdav" if dir.join("dav").is_dir() => {
            ensure(dav_job::request(j, &["retryownedpartsrel"], None, None, None)?.0 == 0)
        }
        "smb" if share && dir.join("smb").is_dir() => {
            ensure(smb_runtime::finish_into(&smb_args(j, "retry")?.0, &mut io::sink(), None)? == 0)
        }
        _ => Ok(()),
    }
}

fn transfer_id() -> String {
    if crate::native_ui::env("SPEED_DEBUG_ENABLE") == "0" {
        return String::new();
    }
    fs::read_to_string("/proc/sys/kernel/random/uuid")
        .unwrap_or_default()
        .trim()
        .into()
}
fn smb_status(raw: &[u8]) -> Result<(&str, bool)> {
    let line = std::str::from_utf8(raw)
        .map_err(io::Error::other)?
        .trim_end();
    let fields: Vec<_> = line.split('|').collect();
    match fields.as_slice() {
        [stage, _, retry, _, ..] if matches!(*stage, "upload" | "mkdir" | "download") => {
            Ok((*stage, *retry == "1"))
        }
        _ => Err(invalid()),
    }
}
fn validate_commit(
    protocol: &str,
    raw: &str,
    rel: &str,
    full: &str,
    size: u64,
) -> Result<Option<String>> {
    let line = raw
        .strip_suffix('\n')
        .filter(|v| clean(v))
        .ok_or_else(invalid)?;
    if protocol == "smb" {
        let (bytes, name) = line.split_once('|').ok_or_else(invalid)?;
        ensure(name == rel && number(bytes)? == size)?;
        return Ok(None);
    }
    let fields: Vec<_> = line.split('\t').collect();
    let [bytes, name, url] = fields.as_slice() else {
        return Err(invalid());
    };
    ensure(protocol == "webdav" && *name == full && number(bytes)? == size && !url.is_empty())?;
    crate::speedscan::remote_control::endpoint("webdav", url)?;
    Ok(Some(url.to_string()))
}
pub(super) fn wait_retry(j: &Session, rel: &str, index: usize) -> Result<bool> {
    if j.failed_transfer()? {
        return Ok(false);
    }
    let Some(&delay) = [1, 3, 8, 15].get(index) else {
        j.stop_transfer(rel, 1, "upload retries exhausted")?;
        return Ok(false);
    };
    ui_raw("3", &format!("{}{rel}", tr("上傳中斷，等待重試：")))?;
    let link = Link::current()?;
    if link.pin.is_empty() {
        // An unbound upload may retry the same destination after backoff.
        // It cannot claim a verified reconnect or follow a changed endpoint.
        let before = Endpoint::snapshot()?;
        std::thread::sleep(Duration::from_secs(delay));
        if !startup::running()?
            || j.failed_transfer()?
            || before != Endpoint::snapshot()?
            || transfer::interrupted(j.tmp, "upload_retry", rel, false)?
        {
            return Ok(false);
        }
    } else if !reconnect(j, &link)? {
        return Ok(false);
    }
    ui_raw(
        "3",
        &format!(
            "{} {rel}{} {} {}",
            tr("從頭重傳"),
            tr("（第"),
            index + 2,
            tr("次）")
        ),
    )?;
    Ok(!j.failed_transfer()?)
}

struct Upload<'a> {
    j: &'a Session<'a>,
    base: &'a str,
    rel: &'a str,
    full: String,
    ticket: PathBuf,
    retry: PathBuf,
    result: PathBuf,
}
impl Upload<'_> {
    fn diagnose(&self, id: &str, start: u64, pid: Option<&str>) -> Result {
        use crate::{
            native_ui::env,
            speedscan::{remote_link, shell_helpers},
        };
        if env("SPEED_DEBUG_ENABLE") == "0" {
            return Ok(());
        }
        let (dir, link_host, iface, peer, flag) = route_watch::diagnostics();
        let fact = if let Some(pid) = pid {
            if dir.is_empty() {
                None
            } else {
                shell_helpers::smb_tcp_trace(&Path::new(&dir).join("trace"), pid)
                    .ok()
                    .flatten()
            }
        } else {
            shell_helpers::webdav_last_fail_summary(
                &self.j.debug.join("webdav_daemon_info.log"),
                &self.full,
            )
            .ok()
            .flatten()
        }
        .unwrap_or_default();
        let first = fact
            .split_whitespace()
            .find_map(|x| {
                x.strip_prefix("tcpFirst=")
                    .or_else(|| x.strip_prefix("first="))
            })
            .unwrap_or("unknown");
        let changed = present(&flag);
        let mut summary = Vec::new();
        remote_link::diagnose(
            &[
                self.j.protocol.clone(),
                id.into(),
                first.into(),
                u8::from(changed).to_string(),
                if link_host.is_empty() {
                    crate::speedscan::remote_control::endpoint(&self.j.protocol, &base_url()?)?.0
                } else {
                    link_host.clone()
                },
                link_host,
                iface,
                peer,
                start.to_string(),
            ],
            &mut summary,
        )?;
        log(&format!(
            "STREAM_UPLOAD_FAIL rel={} {fact} {}",
            self.full,
            String::from_utf8_lossy(&summary).trim_end()
        ))
    }
    fn send(&self, file: fs::File) -> Result<(u8, bool)> {
        let j = self.j;
        let id = transfer_id();
        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if j.protocol == "webdav" {
            let job = DavJob::managed(
                j,
                "upload",
                &[
                    &self.full,
                    &id,
                    self.base,
                    text(&self.ticket)?,
                    text(&self.retry)?,
                    text(&j.tmp.join(".webdav_mkcol_cache"))?,
                    "",
                ],
                file.into(),
                Stdio::null(),
                Stdio::inherit(),
            )?;
            let (rc, http) = job.finish()?;
            let retry = self.retry.is_file();
            if rc != 0 {
                if matches!(http.as_str(), "0" | "000") {
                    let _ = self.diagnose(&id, start, None);
                }
                if !retry && !metadata(self.rel) {
                    self.j.stop_transfer(
                        &self.full,
                        1,
                        &format!("WebDAV managed upload rc={rc} http={http}"),
                    )?;
                }
                if !retry {
                    ui_raw(
                        "0",
                        &format!(
                            "{} rc={rc} http={http} {}",
                            tr("WebDAV 串流失敗"),
                            self.full
                        ),
                    )?;
                }
            }
            return Ok((rc, retry));
        }
        let (mut args, pids) = smb_args(j, "upload")?;
        args.extend([
            self.full.clone(),
            text(&self.ticket)?.into(),
            self.rel.into(),
            text(&j.tmp.join(".smb_mkdir_cache"))?.into(),
            pids,
            id.clone(),
            text(&j.debug.join("tcp_transport.log"))?.into(),
            text(&j.debug.join("stream_upload_detail.log"))?.into(),
            id.clone(),
        ]);
        let mut control = Vec::new();
        let exit = smb_runtime::transfer(&args, &mut control, Some(file))?;
        let (stage, retry) = smb_status(&control)?;
        let rc = u8::try_from(exit).unwrap_or(1);
        if rc != 0 {
            if stage == "upload" {
                if let Some(pid) = std::str::from_utf8(&control)
                    .ok()
                    .and_then(|v| v.split('|').nth(1))
                    .filter(|v| *v != "0")
                {
                    let _ = self.diagnose(&id, start, Some(pid));
                }
            }
            log(&format!(
                "SMB_STREAM_UPLOAD_FAILED stage={stage} rc={rc} rel={}",
                self.rel
            ))?;
            ui_raw("0", &format!("{} {}", tr("[SMB串流失敗]"), self.full))?;
            if !retry && (stage == "mkdir" || !metadata(self.rel)) {
                self.j
                    .stop_transfer(&self.full, 1, "SMB stream upload failed")?;
            }
        }
        Ok((rc, retry))
    }
    fn publish(&self, rc: u8, size: u64) -> Result<bool> {
        let j = self.j;
        if !present(&self.ticket) {
            return Ok(false);
        }
        let rc = if rc == 0
            && j.protocol == "webdav"
            && !matches_ticket(&read(&self.ticket)?, &self.full, size)
        {
            1
        } else {
            rc
        };
        let code = rc.to_string();
        let reply = if j.protocol == "smb" {
            let (mut args, _) = smb_args(j, "publish")?;
            args.extend([text(&self.ticket)?.into(), code, self.base.into()]);
            let mut buf = Vec::new();
            if smb_runtime::finish_into(&args, &mut buf, Some(size))? != 0 || rc != 0 {
                return Ok(false);
            }
            String::from_utf8(buf).map_err(io::Error::other)?
        } else {
            let job = DavJob::managed(
                j,
                "publish",
                &[text(&self.ticket)?, &code],
                Stdio::null(),
                dav_job::stream(&self.result)?,
                Stdio::inherit(),
            )?;
            let (exit, http) = job.finish()?;
            if exit != 0 && rc == 0 {
                let _ = log(&format!(
                    "WEBDAV_PUBLISH_FAILED bytes={size} http={http} rc={exit}"
                ));
                let message = if http == "604" {
                    "WebDAV 正式檔已存在，內容尚未驗證，未列入成功清單".to_string()
                } else if http == "207" {
                    "WebDAV MOVE 回傳多項狀態，發布未確認".to_string()
                } else if http == "202" {
                    "WebDAV 伺服器已接受 MOVE，發布尚未確認".to_string()
                } else {
                    let reason = crate::unixsock::dav_error(&http);
                    format!("WebDAV 發布未確認 HTTP {http} {reason}")
                };
                let _ = ui("0", &message);
            }
            if exit != 0 || rc != 0 {
                return Ok(false);
            }
            read(&self.result)?
        };
        if let Some(url) = validate_commit(&j.protocol, &reply, self.rel, &self.full, size)? {
            if url != base_url()? {
                // The managed publisher emits its local authenticated base. A
                // host change is valid only after identity-pinned rediscovery.
                let link = Link::current()?;
                let conf = crate::native_ui::env("conf_path");
                ensure(!link.pin.is_empty() && link.automatic)?;
                let (expected, resolved) =
                    crate::speedscan::remote_health::transfer_target(Path::new(&conf))?;
                ensure(
                    expected == link.pin
                        && resolved.trim_end_matches('/') == url.trim_end_matches('/'),
                )?;
                link.resolved(&j.protocol, &url)?;
            }
        }
        if j.protocol == "webdav" {
            // The daemon's STREAM_DONE covers PUT to .part, not publication.
            // Record the final name only after validating the MOVE receipt.
            use std::io::Write;
            ensure(!self.full.chars().any(char::is_control))?;
            let mut commits = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
                .open(j.tmp.join(".webdav_committed.tsv"))?;
            commits.write_all(format!("{}\t{size}\n", self.full).as_bytes())?;
        }
        let cache = j.tmp.join(".remote_files");
        if cache.is_file() && !remote_helpers::remote_entry(&cache, self.rel, true)? {
            log(&format!("REMOTE_FILELIST_NOTE_FAILED rel={}", self.rel))?;
        }
        Ok(true)
    }
}
fn matches_ticket(data: &str, rel: &str, size: u64) -> bool {
    let mut rows = data.lines().filter(|v| v.starts_with("SBSTAGED\t"));
    let Some(row) = rows.next() else { return false };
    let fields: Vec<_> = row.split('\t').collect();
    rows.next().is_none()
        && matches!(fields.as_slice(),["SBSTAGED","2",_,name,bytes,_] if *name==rel && bytes.parse::<u64>()==Ok(size))
}
fn metadata(rel: &str) -> bool {
    rel.starts_with("wifi/")
        || matches!(
            rel,
            "app_details_bundle.tar"
                | "app_details_bundle.tar.zst"
                | "start.sh"
                | "appList.txt"
                | "appList.json"
                | "mediaList.txt"
                | "mediaList.json"
        )
        || rel.rsplit_once('/').is_some_and(|(_, v)| {
            matches!(
                v,
                "app_details.json" | "recover.sh" | "backup.sh" | "upload.sh"
            )
        })
}

pub(in super::super) fn staged(j: &Session, base: &str, rel: &str, file: &Path) -> Result<bool> {
    run(j, base, rel, |upload| {
        let input = fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(file)?;
        let meta = input.metadata()?;
        ensure(meta.is_file())?;
        let (rc, retry) = upload.send(input)?;
        Ok((rc, retry, meta.len()))
    })
}

// The external producer owns its own pipe. The counter must also finish before
// commit, so an early transport exit cannot silently truncate a generation.
pub(in super::super) fn generated(
    j: &Session,
    base: &str,
    rel: &str,
    producer: impl Fn(io::PipeWriter) -> Result + Sync,
) -> Result<bool> {
    run(j, base, rel, |upload| {
        let (producer_rc, rc, retry, size) = upload.pipe(|sink| producer(sink).map(|_| 0))?;
        if rc != 0 {
            return Ok((rc, retry, 0));
        }
        ensure(producer_rc == 0 && size > 0)?;
        Ok((0, false, size))
    })
}

impl Upload<'_> {
    fn pipe(
        &self,
        producer: impl FnOnce(io::PipeWriter) -> Result<i32> + Send,
    ) -> Result<(i32, u8, bool, u64)> {
        use std::os::fd::OwnedFd;
        std::thread::scope(|scope| {
            let (mut raw, sink) = io::pipe()?;
            let (source, mut counted) = io::pipe()?;
            let child = std::thread::Builder::new().spawn_scoped(scope, move || producer(sink))?;
            let pump = std::thread::Builder::new()
                .spawn_scoped(scope, move || io::copy(&mut raw, &mut counted))?;
            let sent = self.send(fs::File::from(OwnedFd::from(source)));
            let bytes = pump.join().map_err(|_| invalid())?;
            let complete = child.join().map_err(|_| invalid())?;
            let (rc, retry) = sent?;
            if rc != 0 {
                return Ok((complete.unwrap_or(125), rc, retry, 0));
            }
            Ok((complete?, 0, false, bytes?))
        })
    }
}

// The parent still owns the freeze lease. Pass it a staged ticket only after
// joining both producers and the counted transport. Only the parent may
// commit after the guard decision (including changed-as-read retry).
pub(super) fn archive(j: &Session, args: &[String]) -> Result {
    let rc = archive_rc(j, args, None)?;
    if rc != 0 {
        session_code(&rc.to_string())?;
    }
    Ok(())
}
pub(super) fn archive_rc(
    j: &Session,
    args: &[String],
    progress: Option<crate::speedscan::archive_pipeline::Progress<'_>>,
) -> Result<u8> {
    use crate::speedscan::archive_pipeline;
    use std::ffi::OsString;
    let [rel, raw, settings @ ..] = args else {
        return Err(invalid());
    };
    ensure(
        settings.len() >= 14
            && media(rel)
            && clean(rel)
            && !rel.split('/').any(|v| matches!(v, "" | "." | "..")),
    )?;
    let perf = Path::new(&settings[7]);
    ensure(
        perf.parent() == Some(j.tmp)
            && perf
                .file_name()
                .is_some_and(|p| p.as_encoded_bytes().starts_with(b".stream_entry_perf_")),
    )?;
    let base = backup_directory()?;
    ensure(relative(&base) && matches!(j.protocol.as_str(), "smb" | "webdav"))?;
    let mut ticket = perf.as_os_str().to_owned();
    ticket.push(".smb");
    let upload = Upload {
        j,
        base: &base,
        rel,
        full: format!("{base}/{rel}"),
        ticket: ticket.into(),
        retry: j.root.join("stage.retry"),
        result: j.root.join("stage.result"),
    };
    let options: Vec<OsString> = settings.iter().map(OsString::from).collect();
    let log = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(raw)?;
    for index in 0..5 {
        guard(j, "stream_upload_enter", rel)?;
        ensure(!j.failed_transfer()? && startup::running()?)?;
        for file in [&upload.ticket, &upload.retry] {
            match fs::remove_file(file) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => (),
            }
        }
        let mut report = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
            .open(perf)?;
        let origin = scope_key(
            &receipt_key(j.tmp, true)?,
            text(j.tmp)?,
            &j.protocol,
            &upload.full,
            &Endpoint::snapshot()?,
        )?;
        let (producer, transport, retry, size) = upload.pipe(|sink| {
            archive_pipeline::produce_bound(
                &options,
                rel.ends_with(".zst"),
                &log,
                sink.into(),
                progress,
            )
        })?;
        use std::io::Seek;
        report.seek(std::io::SeekFrom::End(0))?;
        writeln!(report, "child\tupload\tupload\t0\t0\t0\t{transport}")?;
        if transport != 0
            && retry
            && !matches!(transport, 74 | 126 | 130 | 137 | 143)
            && wait_retry(j, rel, index)?
        {
            if present(&upload.ticket) {
                let _ = upload.publish(transport, 0);
            }
            continue;
        }
        let rc = if transport != 0 {
            i32::from(transport)
        } else {
            producer
        };
        if transport == 0 {
            ensure(size > 0 && present(&upload.ticket))?;
            if j.protocol == "webdav" {
                ensure(matches_ticket(&read(&upload.ticket)?, &upload.full, size))?;
            }
        }
        if transport == 0 && matches!(producer, 0 | 1) {
            writeln!(
                report,
                "prepared\t{origin}\t{}\t{size}\t{producer}",
                sha256_file_hex(&upload.ticket)?
            )?;
            report.sync_data()?;
        }
        return u8::try_from(rc).map_err(io::Error::other);
    }
    Err(invalid())
}

fn schedule(j: &Session) {
    if let Ok(tmp) = text(j.tmp) {
        let _ = smb_runtime::run(&[
            "schedule".into(),
            tmp.into(),
            if j.protocol == "smb" { "smb" } else { "dav" }.into(),
        ]);
    }
}
// Shared only by the producer and finalizer in one private run scope.
fn receipt_key(tmp: &Path, create: bool) -> Result<[u8; 32]> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let dir = tmp.symlink_metadata()?;
    ensure(dir.is_dir() && dir.uid() == 0 && dir.mode() & 0o022 == 0)?;
    // Preserve the existing per-run key path for private roots and live upgrades.
    let private = tmp.join(".upload_private");
    let tmp = if dir.mode() & 0o077 == 0 {
        tmp
    } else {
        use std::os::unix::fs::DirBuilderExt;
        if create {
            match fs::DirBuilder::new().mode(0o700).create(&private) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e),
            }
        }
        let m = private.symlink_metadata()?;
        ensure(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700)?;
        private.as_path()
    };
    let mut file = fs::OpenOptions::new()
        .create(create)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(tmp.join(".upload_mac_key"))?;
    let m = file.metadata()?;
    ensure(m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.mode() & 0o7777 == 0o600)?;
    file.lock()?;
    let mut key = [0; 32];
    match file.metadata()?.len() {
        0 if create => {
            fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
            file.write_all(&key)?;
        }
        32 => file.read_exact(&mut key)?,
        _ => return Err(invalid()),
    }
    Ok(key)
}

fn receipt_mac(key: &[u8; 32], message: &[u8]) -> Result<String> {
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (i, b) in key.iter().enumerate() {
        inner[i] ^= b;
        outer[i] ^= b;
    }
    let digest = sha256_reader_hex(inner.as_slice().chain(message))?;
    let mut raw = [0; 32];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
    }
    sha256_reader_hex(outer.as_slice().chain(raw.as_slice()))
}

fn scope_key(
    key: &[u8; 32],
    run: &str,
    protocol: &str,
    full: &str,
    credentials: &connection::Identity,
) -> Result<String> {
    let connection::Identity(url, user, pass) = credentials;
    let mut message = Vec::new();
    for field in [run, protocol, full, url, user, pass] {
        message.extend_from_slice(&(field.len() as u64).to_be_bytes());
        message.extend_from_slice(field.as_bytes());
    }
    receipt_mac(key, &message)
}
fn prepared(raw: &str, origin: &str, ticket: &str) -> Result<(u64, u8)> {
    let mut rows = raw.lines().filter_map(|l| l.strip_prefix("prepared\t"));
    let row = rows.next().ok_or_else(invalid)?;
    let fields = row.split('\t').collect::<Vec<_>>();
    let [source, hash, bytes, rc] = fields.as_slice() else {
        return Err(invalid());
    };
    let size = number(bytes)?;
    ensure(
        rows.next().is_none()
            && *source == origin
            && *hash == ticket
            && size > 0
            && matches!(*rc, "0" | "1"),
    )?;
    Ok((size, u8::from(*rc == "1")))
}
pub(super) fn finalize(j: &Session, args: &[String]) -> Result {
    let mut receipt = None;
    let rc = finalize_rc(j, args, &mut receipt)?;
    if rc != 0 {
        session_code(&rc.to_string())?;
    }
    Ok(())
}
pub(super) fn finalize_rc(
    j: &Session,
    args: &[String],
    receipt: &mut Option<pack::Metrics>,
) -> Result<u8> {
    use crate::speedscan::{archive_receipts, stream_finish_into};
    let [mode, rb, comp, raw, start, status, perf, origin, path, pkg, label, entry, guard, enabled] =
        args
    else {
        return Err(invalid());
    };
    let mut rc = status.parse::<u8>().map_err(|_| invalid())?;
    let rel = if comp.eq_ignore_ascii_case("tar") {
        format!("{rb}.tar")
    } else {
        format!("{rb}.tar.zst")
    };
    let base = backup_directory()?;
    let ticket = PathBuf::from(format!("{perf}.smb"));
    ensure(
        ticket.parent() == Some(j.tmp)
            && ticket
                .file_name()
                .is_some_and(|s| s.as_encoded_bytes().starts_with(b".stream_entry_perf_")),
    )?;
    let upload = Upload {
        j,
        base: &base,
        rel: &rel,
        full: format!("{base}/{rel}"),
        ticket,
        retry: j.root.join("retry"),
        result: j.root.join("reply"),
    };
    let mut size = 0;
    let identity = scope_key(
        &receipt_key(j.tmp, false)?,
        text(j.tmp)?,
        &j.protocol,
        &upload.full,
        &Endpoint::snapshot()?,
    )?;
    let body = read(Path::new(perf))?;
    if body.lines().any(|row| {
        row.starts_with("prepared\t") && row.split('\t').nth(1) != Some(identity.as_str())
    }) {
        schedule(j);
        return Err(invalid());
    }
    if mode == "discard" {
        rc = 1
    } else if !startup::running()? || j.failed_transfer()? {
        rc = 130
    } else if matches!(rc, 0 | 1) {
        let fact =
            sha256_file_hex(&upload.ticket).and_then(|hash| prepared(&body, &identity, &hash));
        match fact {
            Ok((n, code)) if code == rc => {
                size = n;
                if rc == 1
                    && archive_receipts::decision(&[
                        perf.clone(),
                        comp.clone(),
                        "1".into(),
                        raw.clone(),
                        pkg.clone(),
                        entry.clone(),
                        enabled.clone(),
                        "0".into(),
                        "0".into(),
                        guard.clone(),
                        "1".into(),
                    ])
                    .is_ok_and(|status| status == 0)
                {
                    rc = 0;
                    log(&format!("TAR_CHANGED_XLOG_SOFT_OK mode={mode}-stream rb={rb} comp={comp} pkg={pkg} entry={entry} original_rc=1 action=accept_archive"))?;
                }
            }
            _ => rc = 65,
        }
    }
    let committed = upload.publish(rc, size);
    if !matches!(committed, Ok(true)) {
        schedule(j);
        if rc == 0 {
            rc = 1
        }
    }
    if mode == "discard" {
        return Ok(0);
    }
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .saturating_sub(start.parse().unwrap_or(0));
    let mut report = Vec::new();
    let status = stream_finish_into(
        &[
            String::new(),
            String::new(),
            perf.clone(),
            text(&j.debug.join("stream_entry_perf_pending.tsv"))?.into(),
            j.protocol.clone(),
            rb.clone(),
            comp.clone(),
            rc.to_string(),
            origin.clone(),
            path.clone(),
            pkg.clone(),
            label.clone(),
            entry.clone(),
            raw.clone(),
            if rc == 0 {
                size.to_string()
            } else {
                "-".into()
            },
            if j.protocol == "smb" {
                rel.clone()
            } else {
                upload.full.clone()
            },
            text(&j.tmp.join(".backup_manifest"))?.into(),
            base,
            elapsed.to_string(),
        ],
        true,
        &mut report,
    );
    let _ = fs::remove_file(perf);
    let mut result = false;
    for line in String::from_utf8_lossy(&report).lines() {
        if let Some(row) = line.strip_prefix("STREAM_FINISH_RESULT\t") {
            let mut fields = row.split('\t');
            let input = fields.next().ok_or_else(invalid)?;
            let stored = fields.next().ok_or_else(invalid)?;
            if status == 0 && rc == 0 && number(stored)? == size {
                *receipt = Some(pack::Metrics {
                    key: rb.clone(),
                    stored: stored.into(),
                    input: input.into(),
                    stream: true,
                });
                result = true;
            }
        } else {
            let _ = log(line);
        }
    }
    Ok(if result {
        0
    } else if rc == 0 {
        65
    } else {
        rc
    })
}
#[test]
fn receipt_key_is_private_and_shared_only_within_one_run() -> Result {
    use std::os::unix::fs::{symlink, DirBuilderExt};
    let dir = std::env::temp_dir().join(format!("sb-mac-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let key_path = dir.join(".upload_mac_key");
    assert!(receipt_key(&dir, false).is_err());
    let first = std::thread::scope(|scope| -> Result<[u8; 32]> {
        let other = scope.spawn(|| receipt_key(&dir, true));
        let key = receipt_key(&dir, true)?;
        assert_eq!(key, other.join().map_err(|_| invalid())??);
        Ok(key)
    })?;
    assert_eq!(first, receipt_key(&dir, false)?);
    fs::write(&key_path, b"short")?;
    assert!(receipt_key(&dir, true).is_err());
    fs::remove_file(&key_path)?;
    symlink("/dev/null", &key_path)?;
    assert!(receipt_key(&dir, true).is_err());
    fs::remove_file(&key_path)?;
    assert_ne!(first, receipt_key(&dir, true)?);
    fs::remove_file(&key_path)?;
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o711))?;
    let key = receipt_key(&dir, true)?;
    assert_eq!(key, receipt_key(&dir, false)?);
    assert!(!key_path.exists());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o770))?;
    assert!(receipt_key(&dir, true).is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn archive_receipt_cannot_authorize_other_sources() -> Result {
    let mut vector = [0; 32];
    vector[..20].fill(0x0b);
    assert_eq!(
        receipt_mac(&vector, b"Hi There")?,
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    let credentials = connection::Identity("url".into(), "user".into(), "pass".into());
    let scope = |k| scope_key(&k, "run1", "smb", "base/App/user.tar", &credentials);
    let key = scope([1; 32])?;
    assert_ne!(key, scope([2; 32])?);
    let raw = format!("child\ttar\tfoo\nprepared\t{key}\tfingerprint\t81\t1\n");
    assert_eq!(prepared(&raw, &key, "fingerprint")?, (81, 1));
    assert!(prepared(&raw, &key, "different").is_err());
    assert!(prepared(&raw, "other", "fingerprint").is_err());
    assert!(prepared(&raw.repeat(2), &key, "fingerprint").is_err());
    assert!(prepared(&raw.replace("81\t1", "81\t2"), &key, "fingerprint").is_err());
    Ok(())
}
fn run(
    j: &Session,
    base: &str,
    rel: &str,
    mut produce: impl FnMut(&Upload) -> Result<(u8, bool, u64)>,
) -> Result<bool> {
    ensure(matches!(j.protocol.as_str(), "smb" | "webdav") && relative(base) && relative(rel))?;
    let upload = Upload {
        j,
        base,
        rel,
        full: format!("{base}/{rel}"),
        ticket: j.root.join("stage.receipt"),
        retry: j.root.join("stage.retry"),
        result: j.root.join("stage.result"),
    };
    for index in 0..5 {
        guard(j, "stream_upload_enter", rel)?;
        if j.failed_transfer()? || !startup::running()? {
            return Ok(false);
        }
        for path in [&upload.ticket, &upload.retry] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => (),
            }
        }
        let initial = Endpoint::snapshot()?;
        let attempt = produce(&upload);
        let (mut rc, retry, size) = attempt.as_ref().copied().unwrap_or((1, false, 0));
        if rc == 0 && (!startup::running()? || j.failed_transfer()?) {
            rc = 130
        }
        // Never redirect a cleanup or a commit to a replacement endpoint.
        if !Endpoint::snapshot().is_ok_and(|now| now == initial) {
            schedule(j);
            return Ok(false);
        }
        let published = upload.publish(rc, size);
        if matches!(published, Ok(true)) {
            return Ok(true);
        }
        schedule(j);
        attempt?;
        if rc == 0
            || matches!(rc, 74 | 126 | 130 | 137 | 143)
            || !retry
            || !wait_retry(j, rel, index)?
        {
            return published;
        }
    }
    Ok(false)
}
#[test]
fn publication_is_bound_to_name_and_length() -> Result {
    let verify = |proto, body| validate_commit(proto, body, "Media/f", "base/Media/f", 42);
    assert_eq!(verify("smb", "42|Media/f\n")?, None);
    assert!(verify("smb", "4|Media/f\n").is_err());
    assert!(verify("smb", "42|Other/f\n").is_err());
    assert_eq!(
        verify("webdav", "42\tbase/Media/f\thttps://host\n")?.as_deref(),
        Some("https://host")
    );
    assert!(verify("webdav", "42\tbase/Media/f\tfile:///tmp\n").is_err());
    assert!(verify("webdav", "42\tbase/Media/f\thttps://host\nsecond\n").is_err());
    let ticket = "SBSTAGED\t2\tbase/Media/f.part.id\tbase/Media/f\t42\tdigest\n";
    assert!(matches_ticket(ticket, "base/Media/f", 42));
    assert!(!matches_ticket(ticket, "base/Media/f", 41));
    assert!(!matches_ticket(&ticket.repeat(2), "base/Media/f", 42));
    assert!(metadata("App/app_details.json") && !metadata("App/user.tar.zst"));
    assert_eq!(smb_status(b"mkdir|123|1|3\n")?, ("mkdir", true));
    Ok(())
}

// Write each attempt privately. A failed read, short body or cancelled retry
// cannot expose a prefix as valid metadata or overwrite an earlier file.
fn live_payload(body: &str) -> bool {
    let row = body.trim_end_matches('\n');
    if !clean(row) {
        return false;
    }
    let mut fields = row.split('\t');
    fields.next().is_some_and(|href| !href.is_empty())
        && fields
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .is_some_and(|n| n > 0)
        && fields.next() == Some("F")
}
#[test]
fn live_payload_rejects_partial_or_ambiguous_stat() {
    assert!(live_payload("/A%20B/user.tar\t100\tF\tdetail\n"));
    for bad in [
        "/x\t0\tF",
        "/x\t1\tD",
        "/x\t-1\tF",
        "/x\t1\tF\n/y\t2\tF",
        "\t2\tF",
    ] {
        assert!(!live_payload(bad));
    }
}
impl Session<'_> {
    /// Always probe the live final object, never a cached listing or staged name.
    pub(in super::super) fn live_file(&self, rel: &str, expected: Option<&str>) -> Result<bool> {
        ensure(
            clean(rel)
                && !rel.contains('\t')
                && !rel.split('/').any(|s| matches!(s, "" | "." | "..")),
        )?;
        if self.failed_transfer()?
            || transfer::interrupted(self.tmp, "restore_source_precheck", rel, false)?
        {
            return Ok(false);
        }
        if self.protocol == "smb" {
            let (mut args, _) = smb_args(self, "ls")?;
            args.extend([
                rel.into(),
                expected.unwrap_or("").into(),
                if expected.is_some() {
                    "bundle"
                } else {
                    "restore"
                }
                .into(),
            ]);
            return Ok(smb_runtime::finish_into(&args, &mut io::sink(), None)? == 0);
        }
        let out = self.root.join("statrel");
        let start = Instant::now();
        let (rc, http) = dav(self, &["statrel", rel], None, Some(&out), None)?;
        log(&format!(
            "SOURCE_PRECHECK_TIMING totalMs={} rc={rc} http={http}",
            start.elapsed().as_millis()
        ))?;
        if rc != 0 || !http_ok(&http) {
            return Ok(false);
        }
        let body = read(&out)?;
        Ok(match expected {
            Some(n) => upload_ledger::remote_bundle_stat("webdav", rel, n, &body),
            None => live_payload(&body),
        })
    }
    pub(in super::super) fn read_remote(
        &self,
        rel: &str,
        file: fs::File,
    ) -> Result<(u8, String, bool)> {
        let id = transfer_id();
        if self.protocol == "webdav" {
            let selection = if crate::native_ui::env("SPEEDBACKUP_ICON_READ_TIMEOUT") == "1"
                && crate::native_ui::env("SPEEDBACKUP_SELECTION_FLOW") == "remote"
            {
                crate::native_ui::env("SPEEDBACKUP_SELECTION_REPORT")
            } else {
                String::new()
            };
            let (rc, http) = DavJob::managed(
                self,
                "download",
                &[
                    rel,
                    &id,
                    "",
                    "",
                    "",
                    text(&self.tmp.join(".webdav_mkcol_cache"))?,
                    &selection,
                ],
                Stdio::null(),
                file.into(),
                Stdio::inherit(),
            )?
            .finish()?;
            let retry = rc != 0
                && (matches!(http.as_str(), "0" | "408" | "502" | "503" | "504") || http_ok(&http));
            return Ok((rc, http, retry));
        }
        ensure(self.protocol == "smb")?;
        let (mut args, pids) = smb_args(self, "download")?;
        args.extend([
            rel.into(),
            String::new(),
            String::new(),
            text(&self.tmp.join(".smb_mkdir_cache"))?.into(),
            pids,
            id.clone(),
            text(&self.debug.join("tcp_transport.log"))?.into(),
            text(&self.debug.join("stream_download_detail.log"))?.into(),
            id,
        ]);
        let mut ctrl = Vec::new();
        let exit = smb_runtime::transfer(&args, &mut ctrl, Some(file))?;
        let (stage, retry) = smb_status(&ctrl)?;
        ensure(stage == "download")?;
        Ok((u8::try_from(exit).unwrap_or(1), "0".into(), retry))
    }
    pub(in super::super) fn download_status(&self, rel: &str, dest: &Path) -> Result<(u8, String)> {
        ensure(
            clean(rel)
                && !rel.starts_with('/')
                && !rel.split('/').any(|p| matches!(p, "" | "." | "..")),
        )?;
        let scope = Scope::child(dest.parent().ok_or_else(invalid)?, "download-item")?;
        let part = scope.0.join("part");
        let link = Link::current()?;
        let raw = &link.media_index;
        let expected = if link.bound_download() && !raw.is_empty() {
            super::super::super::super::shell_helpers::restore_raw_payload_size(
                Path::new(&raw),
                rel,
            )
            .ok()
            .flatten()
            .and_then(|s| s.parse::<u64>().ok())
        } else {
            None
        };
        for attempt in 1..=5 {
            if self.failed_transfer()?
                || transfer::interrupted(self.tmp, "stream_download_enter", rel, false)?
            {
                return Ok((126, "0".into()));
            }
            let file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
                .open(&part)?;
            let (mut rc, http, mut retry) = self.read_remote(rel, file)?;
            if rc == 0
                && expected.is_some_and(|n| fs::metadata(&part).map_or(true, |m| m.len() != n))
            {
                rc = 75;
                retry = true;
            }
            if rc == 0 {
                ensure(!self.failed_transfer()?)?;
                fs::rename(&part, dest)?;
                return Ok((0, http));
            }
            if !link.bound_download()
                || !retry
                || attempt == 5
                || matches!(rc, 126 | 130 | 137 | 143)
            {
                if http != "404" {
                    let _ = transfer::interrupted(self.tmp, "stream_download_fail", rel, false);
                }
                return Ok((rc, http));
            }
            if !download_retry(self, rel)? {
                return Ok((rc, http));
            }
        }
        Err(invalid())
    }
    pub(in super::super) fn download_file(&self, rel: &str, dest: &Path) -> Result {
        ensure(self.download_status(rel, dest)?.0 == 0)
    }
}

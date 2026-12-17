//! A restore attempt owns the transport, decoder, scoped validator and writer.
//! The launcher still holds Android leases. Never hand it the archive stream.
use super::*;
use crate::io_trace::IoTrace;
use crate::speedscan::{
    archive_pipeline,
    command_lifecycle::{parent_guard, wait_checked, OwnedChild},
    restore_helpers::{self, Extract},
    tar_source, workflow,
};
use std::{
    fs::File,
    io::Read,
    os::fd::OwnedFd,
    process::{Command, Stdio},
};

use crate::native_ui::env;
use crate::unixsock::root_daemon_client as root;

#[derive(Clone, Copy, Debug, PartialEq)]
enum ClearStep {
    Probe,
    Stop,
    Block,
    Quiet,
    Frozen,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Receipt {
    Complete,
    Live,
    Blocked,
    Recheck,
}

fn probe_receipt(body: &[u8]) -> Result<Receipt> {
    match body {
        b"INTERNAL_CLEAR_COMPLETE\n" => Ok(Receipt::Complete),
        b"INTERNAL_CLEAR_GUARD_REQUIRED\n" => Ok(Receipt::Live),
        _ => Err(invalid()),
    }
}

// A failed or malformed response might follow a mutation. Only a positive
// live-before-mutation receipt authorizes escalation and another clear.
fn clear_sequence(
    frozen: bool,
    fast: bool,
    mut perform: impl FnMut(ClearStep) -> Result<Receipt>,
) -> Result {
    use ClearStep::*;
    use Receipt::*;
    let done = |result| {
        if result == Complete {
            Ok(())
        } else {
            Err(invalid())
        }
    };
    if frozen {
        return done(perform(Frozen)?);
    }
    if fast {
        match perform(Probe)? {
            Complete => return Ok(()),
            Live => (),
            _ => return Err(invalid()),
        }
    }
    match perform(Stop)? {
        Blocked => (),
        Recheck if fast => match perform(Probe)? {
            Complete => return Ok(()),
            Live if perform(Block)? == Blocked => (),
            _ => return Err(invalid()),
        },
        // Stop succeeded without a persistent block. Quiet still requires
        // native stable-gone admission before mutation and again afterwards.
        Recheck => (),
        _ => return Err(invalid()),
    }
    done(perform(Quiet)?)
}

fn verify_external(
    mode: &str,
    mut probe: impl FnMut(bool) -> Result<Vec<u8>>,
    guard: impl FnOnce() -> Result,
) -> Result {
    match mode {
        "critical" | "frozen" => return Ok(()),
        "probe" => match probe(true)?.as_slice() {
            b"PKG_GONE_COMPLETE\n" => return Ok(()),
            b"PKG_GONE_GUARD_REQUIRED\n" => (),
            _ => return Err(invalid()),
        },
        "quiet" => (),
        _ => return Err(invalid()),
    }
    guard()?;
    probe(false).map(drop)
}

fn media_leaf(user: &str, pkg: &str, dest: &str) -> Result<PathBuf> {
    if user.parse::<u32>().is_err()
        || pkg.starts_with('.')
        || pkg.ends_with('.')
        || !pkg.contains('.')
        || pkg.contains("..")
        || !pkg.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        || !crate::speedscan::process_helpers::is_valid_android_pkg(pkg)
        || dest != format!("/data/media/{user}/Android/media")
    {
        return Err(invalid());
    }
    Ok(Path::new(dest).join(pkg))
}

fn clear_media(user: &str, pkg: &str, dest: &str) -> Result {
    let target = media_leaf(user, pkg, dest)?;
    if fs::canonicalize(dest).at("extract.resolve", Path::new(dest))? != Path::new(dest)
        || cancelled()
    {
        return Err(invalid());
    }
    match fs::symlink_metadata(&target).optional_at("extract.stat", &target) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(m) if m.is_dir() => {
            fs::remove_dir_all(target).trace("extract.clear", "payload-directory")
        }
        Ok(_) => fs::remove_file(target).trace("extract.unlink", "payload-file"),
    }
}

#[test]
fn external_receipts_and_media_scope() -> Result {
    let mut guarded = 0;
    let mut gate = || {
        guarded += 1;
        Ok(())
    };
    for mode in ["critical", "frozen"] {
        verify_external(mode, |_| Err(invalid()), &mut gate)?;
    }
    verify_external("probe", |_| Ok(b"PKG_GONE_COMPLETE\n".to_vec()), &mut gate)?;
    assert!(verify_external("probe", |_| Ok(b"unknown".to_vec()), &mut gate).is_err());
    verify_external(
        "probe",
        |probe| {
            Ok(if probe {
                b"PKG_GONE_GUARD_REQUIRED\n".to_vec()
            } else {
                vec![]
            })
        },
        &mut gate,
    )?;
    assert_eq!(guarded, 1);
    assert!(verify_external("quiet", |_| Ok(vec![]), || Err(invalid())).is_err());
    let base = "/data/media/10/Android/media";
    assert!(media_leaf("10", "com.test", base).is_ok());
    assert!(media_leaf("0", "com.test", base).is_err());
    for bad in [
        "../com.test",
        "foo",
        "com../test",
        "com.test/",
        "com..test",
        "com.test.",
    ] {
        assert!(media_leaf("10", bad, base).is_err());
    }
    Ok(())
}

fn clear_target(
    payload: &Payload,
    policy: &str,
    pkg: &str,
    dest: &str,
    frozen: bool,
    map: Option<&external::Mapping>,
) -> Result<u8> {
    let mut fields = policy.split('\x1d');
    let (Some(kind), Some(user), Some(mode), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(invalid());
    };
    if !matches!(kind, "user" | "user_de" | "data" | "media" | "obb")
        || !matches!(mode, "quiet" | "probe" | "frozen" | "critical")
        || frozen != (mode == "frozen")
        || user.parse::<u32>().is_err()
        || user != startup::user()?
        || !crate::speedscan::process_helpers::is_valid_android_pkg(pkg)
        || !Path::new(dest).is_absolute()
    {
        return Err(invalid());
    }
    if matches!(kind, "data" | "obb") != map.is_some() {
        return Err(invalid());
    }
    let recheck = |action| guard::before_clear(payload.tmp, payload.debug, pkg, user, action);
    let path = Path::new(dest).join(pkg);
    let socket = env("SB_ROOT_SOCKET");
    let client = root::Client { socket: &socket };
    if matches!(kind, "data" | "media" | "obb") {
        verify_external(
            mode,
            |probe| {
                if cancelled() {
                    return Err(invalid());
                }
                let mut args = vec![user.to_owned(), pkg.to_owned()];
                if probe {
                    args.push("if-gone".into());
                }
                // This query is read-only. No clear or repair request may be
                // replayed on an ambiguous transport result.
                let query = || client.args("hiddenapi", "verifyPkgGone", &args);
                let reply = match query() {
                    Err(125) => {
                        crate::speedscan::daemon_health::TaskFence::check(
                            None,
                            frozen,
                            true,
                            "restore_verify",
                            || !cancelled(),
                        )?;
                        query()
                    }
                    result => result,
                }
                .map_err(|_| invalid())?;
                if reply.code != 0 {
                    return Err(invalid());
                }
                Ok(reply.body)
            },
            || recheck("external").map(drop),
        )?;
        if cancelled() {
            return Ok(130);
        }
        let prepared = if kind == "media" {
            clear_media(user, pkg, dest)
        } else {
            map.ok_or_else(invalid)?.prepare(user, pkg, kind, dest)
        };
        return Ok(match prepared {
            Ok(()) => 0,
            Err(e) => {
                let _ = external::failure(&e);
                73
            }
        });
    }
    clear_sequence(frozen, mode == "probe", |step| {
        use ClearStep::*;
        if cancelled() {
            return Err(error("restore cancelled before clear"));
        }
        if matches!(step, Stop | Block) {
            let action = if step == Stop { "stop" } else { "block" };
            return Ok(if recheck(action)? {
                Receipt::Blocked
            } else {
                Receipt::Recheck
            });
        }
        let mut args = vec![user.into(), pkg.into(), kind.into(), text(&path)?.into()];
        if step == Probe {
            args.push("if-gone".into());
        }
        let command = if step == Frozen {
            "restoreInternalClearFrozen"
        } else {
            "restoreInternalClearQuiet"
        };
        let reply = client
            .args("hiddenapi", command, &args)
            .map_err(|_| error("internal clear transport failed"))?;
        if reply.code != 0 {
            let _ = log(&format!("RESTORE_CLEAR_REJECTED pkg={pkg} user={user} payload={kind} step={step:?} rc={} retry=false",reply.code));
            return Err(error("internal clear rejected"));
        }
        if step == Probe {
            probe_receipt(&reply.body)
        } else {
            Ok(Receipt::Complete)
        }
    })?;
    Ok(0)
}

#[test]
fn clear_admission_is_not_replayed() -> Result {
    use ClearStep::*;
    use Receipt::*;
    assert_eq!(probe_receipt(b"INTERNAL_CLEAR_COMPLETE\n")?, Complete);
    assert_eq!(probe_receipt(b"INTERNAL_CLEAR_GUARD_REQUIRED\n")?, Live);
    assert!(probe_receipt(b"INTERNAL_CLEAR_COMPLETE\nextra").is_err());
    for (frozen, fast, steps) in [
        (true, true, vec![(Frozen, Complete)]),
        (false, true, vec![(Probe, Complete)]),
        (false, false, vec![(Stop, Recheck), (Quiet, Complete)]),
        (
            false,
            true,
            vec![(Probe, Live), (Stop, Blocked), (Quiet, Complete)],
        ),
        (
            false,
            true,
            vec![(Probe, Live), (Stop, Recheck), (Probe, Complete)],
        ),
        (
            false,
            true,
            vec![
                (Probe, Live),
                (Stop, Recheck),
                (Probe, Live),
                (Block, Blocked),
                (Quiet, Complete),
            ],
        ),
    ] {
        for fail in 0..=steps.len() {
            let mut count = 0;
            let result = clear_sequence(frozen, fast, |action| {
                let (expected, receipt) = steps[count];
                assert_eq!(action, expected);
                count += 1;
                if count == fail + 1 {
                    Err(invalid())
                } else {
                    Ok(receipt)
                }
            });
            assert_eq!(count, (fail + 1).min(steps.len()));
            assert_eq!(result.is_ok(), fail == steps.len());
        }
    }
    Ok(())
}

struct QuietIme<'a> {
    socket: String,
    token: String,
    user: String,
    pkg: &'a str,
    nonce: String,
}
impl Drop for QuietIme<'_> {
    fn drop(&mut self) {
        if !self.nonce.is_empty() {
            let _ = self.verify("end");
        }
    }
}
impl QuietIme<'_> {
    fn verify(&self, phase: &str) -> Result {
        let command = format!(
            "ATTEMPT_STATUS {} {} {} quiet-{phase} {}",
            self.user, self.pkg, self.nonce, self.token
        );
        let mut reply = Vec::new();
        let rc = root::control_into(&self.socket, &command, &mut reply);
        let ok = rc == 0 && reply == b"CGFREEZER_ATTEMPT result=QUIET\n";
        let _ = log(&format!(
            "RESTORE_IME_QUIET pkg={} phase={phase} rc={rc} ok={ok} result={}",
            self.pkg,
            String::from_utf8_lossy(&reply)
                .trim()
                .strip_prefix("CGFREEZER_ATTEMPT result=")
                .filter(|v| v.len() <= 16 && v.bytes().all(|b| b.is_ascii_uppercase()))
                .unwrap_or("INVALID")
        ));
        if !ok {
            return Err(invalid());
        }
        Ok(())
    }
}
struct FrozenWrite<'a> {
    socket: String,
    user: String,
    pkg: &'a str,
    nonce: String,
    snapshot: String,
    armed: bool,
}
impl<'a> FrozenWrite<'a> {
    fn begin(
        socket: String,
        pkg: &'a str,
        prefix: &str,
        user: String,
        label: String,
    ) -> Result<Self> {
        use std::os::fd::FromRawFd;
        if !crate::speedscan::process_helpers::is_valid_android_pkg(pkg)
            || user.parse::<u32>().is_err()
        {
            return Err(invalid());
        }
        let owner = env("SPEEDBACKUP_MAIN_PID")
            .parse::<i32>()
            .map_err(|_| invalid())?;
        if owner <= 1 {
            return Err(invalid());
        }
        let fd = speedbackup_native_rs::pidfd_open(owner)?;
        // SAFETY: the fresh pidfd is owned only by this probe.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        let nonce = fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .trim()
            .to_owned();
        let mut lease = Self {
            socket,
            user,
            pkg,
            nonce,
            snapshot: format!("{prefix}.frozen-snap"),
            armed: false,
        };
        // A lost BEGIN reply can still leave a registered attempt. ABORT
        // only affects this nonce, even when BEGIN was never received.
        lease.armed = true;
        lease.signal("BEGIN", " write", "ARMED")?;
        lease.verify("snapshotUidFrozen")?;
        let dir = env("SPEEDBACKUP_RUN_TMPDIR");
        if crate::speedscan::process_helpers::frozen(&[
            dir,
            lease.user.clone(),
            pkg.into(),
            label,
            lease.snapshot.clone(),
        ]) != 0
        {
            return Err(invalid());
        }
        Ok(lease)
    }
    fn signal(&self, op: &str, extra: &str, want: &str) -> Result {
        let command = format!(
            "ATTEMPT_{op} {} {} {}{extra}",
            self.user, self.pkg, self.nonce
        );
        let mut reply = Vec::new();
        let rc = root::control_into(&self.socket, &command, &mut reply);
        if rc != 0 || reply != format!("CGFREEZER_ATTEMPT result={want}\n").as_bytes() {
            eprintln!(
                "RESTORE_FROZEN_WRITE pkg={} phase={op} rc={rc} expected={want}",
                self.pkg
            );
            return Err(invalid());
        }
        Ok(())
    }
    fn verify(&self, command: &str) -> Result {
        let socket = env("SB_ROOT_SOCKET");
        let client = root::Client { socket: &socket };
        let result = client
            .args(
                "hiddenapi",
                command,
                &[self.user.clone(), self.pkg.into(), self.snapshot.clone()],
            )
            .map_err(|_| invalid())?;
        if result.code != 0 {
            return Err(invalid());
        }
        Ok(())
    }
    fn finish(mut self) -> Result {
        self.verify("verifyUidFrozenContinuity")?;
        self.signal("FINISH", "", "CLEAN")?;
        self.armed = false;
        Ok(())
    }
}
impl Drop for FrozenWrite<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.signal("ABORT", "", "CLEAN");
        }
        let _ = fs::remove_file(&self.snapshot)
            .optional_at("extract.cleanup", Path::new(&self.snapshot));
    }
}
// A local extraction shares the active task and its UID lease. Per-item
// progress and diagnostics are installed on children only.
struct Local<'a> {
    user: &'a str,
    label: &'a str,
    total: &'a str,
    raw: Option<File>,
}
impl Local<'_> {
    fn redirect(&self, cmd: &mut Command) -> Result {
        if let Some(file) = &self.raw {
            cmd.stderr(file.try_clone()?);
        }
        Ok(())
    }
}
struct Payload<'a> {
    entry: &'a str,
    tmp: &'a Path,
    debug: &'a Path,
    external: Option<&'a external::Mapping>,
    tail: &'a str,
    local: Option<Local<'a>>,
    src: &'a str,
    dest: &'a str,
    prefix: &'a str,
    scope: &'a str,
    flags: &'a str,
    remote: bool,
    gated: bool,
    compressed: bool,
    progress: bool,
    staged: bool,
    expected: Option<u64>,
}
fn result(validator: i32, writer: u8, gated: bool) -> u8 {
    if matches!(writer, 74 | 130) {
        return writer;
    }
    match validator {
        65 | 66 | 73 | 124 => validator as u8,
        67 if writer == 0 || gated && writer == 66 => 66,
        _ if writer != 0 => writer,
        0 => 0,
        _ => 1,
    }
}
fn header(input: &mut impl Read) -> bool {
    const MARK: &[u8] = b"SB-PACKAGE-OK\n";
    let mut buf = [0u8; MARK.len()];
    input.read_exact(&mut buf).is_ok() && buf == MARK
}
pub(super) fn cancelled() -> bool {
    let run = crate::native_ui::env("SPEEDBACKUP_RUN_TMPDIR");
    !run.is_empty()
        && (!Path::new(&run).is_dir() || marked(&Path::new(&run).join(".restore-stream-cancel")))
}
fn limit(mut source: File, mut sink: io::PipeWriter, size: u64) -> u8 {
    let sent = io::copy(&mut Read::by_ref(&mut source).take(size), &mut sink)
        .trace("extract.copy", "tar-pipe");
    drop(sink);
    let extra = io::copy(&mut source, &mut io::sink());
    match (sent, extra) {
        (Ok(n), Ok(0)) if n == size => 0,
        (Ok(_), Ok(_)) => 75,
        _ => 1,
    }
}
impl Payload<'_> {
    fn validate(&self, src: File, output: File) -> i32 {
        let capture = |input| {
            tar_source::capture_into(input, self.prefix, self.scope, self.gated, Some(output))
        };
        if !self.compressed {
            return capture(src);
        }
        let Ok(mut decoder) = speedbackup_native_rs::archive_command("zstd") else {
            return 73;
        };
        decoder.arg("-d").stdin(src);
        if self
            .local
            .as_ref()
            .is_some_and(|l| l.redirect(&mut decoder).is_err())
        {
            return 73;
        }
        archive_pipeline::decode(decoder, capture, archive_pipeline::timeout())
            .trace("extract.decode", "zstd")
            .unwrap_or(67)
    }
    fn write(&self, mut stream: File, lease: Option<&FrozenWrite>) -> Result {
        let mut writer = if self.progress && lease.is_none() {
            let mut cmd = Command::new(std::env::current_exe()?);
            cmd.args(["eventwait", "tar-progress"]);
            cmd
        } else {
            speedbackup_native_rs::archive_command("tar")?
        };
        if let Some(local) = &self.local {
            writer.env("SPEEDBACKUP_TAR_PROGRESS_EXTRACT_TOTAL", local.total);
            local.redirect(&mut writer)?;
        }
        writer.args([self.flags, "-"]);
        if self.gated {
            writer.args(["-b", "128"]);
        }
        writer.args(["-C", self.dest]).stdout(Stdio::null());
        parent_guard(&mut writer);
        let limit = archive_pipeline::timeout();
        let status = if let Some(lease) = lease {
            // The writer has no archive bytes until its exact PID and birth
            // have been accepted by the UID lease holder.
            // The validator emits exactly two zero records and checks padding
            // itself. Keep tar reading until EOF so a split final write cannot
            // race a successful early exit. Never suppress relay I/O failures.
            writer.arg("--ignore-zeros").stdin(Stdio::piped());
            let mut child = OwnedChild::spawn(&mut writer)?;
            drop(writer);
            let pid = child.id().to_string();
            let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
            let birth = speedbackup_native_rs::proc_stat::starttime(&stat).ok_or_else(invalid)?;
            lease.signal("WRITER", &format!(" {pid} {birth}"), "REGISTERED")?;
            if cancelled() {
                return Err(invalid());
            }
            let mut input = child.stdin.take().ok_or_else(invalid)?;
            std::thread::scope(|threads| -> Result<_> {
                let relay = std::thread::Builder::new().spawn_scoped(threads, move || {
                    io::copy(&mut stream, &mut input).trace("extract.copy", "decoder-pipe")
                })?;
                let status = wait_checked(&mut child, limit, || Ok(()));
                drop(child);
                relay.join().map_err(|_| invalid())??;
                status
            })?
        } else {
            writer.stdin(stream);
            let mut child = OwnedChild::spawn(&mut writer)?;
            drop(writer);
            wait_checked(&mut child, limit, || Ok(()))?
        };
        if !status.success() {
            return Err(invalid());
        }
        Ok(())
    }
    fn sink(&self, mut stream: File, original: &mut Option<(File, u32, u32)>) -> Result<u8> {
        let mut lease = None;
        let mut quiet: Option<QuietIme> = None;
        let mut checkpoint = None;
        let verify = |old, frozen, phase| {
            crate::speedscan::daemon_health::TaskFence::check(old, frozen, false, phase, || {
                !cancelled()
            })
        };
        if self.gated {
            if !header(&mut stream) {
                return Ok(66);
            }
            if cancelled() {
                return Ok(130);
            }
            let (user, label) = match &self.local {
                Some(local) => (local.user.to_owned(), local.label.to_owned()),
                None => (env("SB_EXTRACT_USER"), env("SB_EXTRACT_LABEL")),
            };
            let initial = match verify(None, false, "restore_admission") {
                Ok(v) => v,
                Err(_) => return Ok(74),
            };
            let socket = match guard::writer_policy(
                self.tmp, self.debug, &user, self.scope, &label, self.entry,
            ) {
                Ok(value) => value,
                Err(e) => {
                    eprintln!("restore admission: {e}");
                    return Ok(74);
                }
            };
            match socket {
                guard::WriterPolicy::Normal => (),
                guard::WriterPolicy::QuietIme(socket, token) => {
                    let q = QuietIme {
                        socket,
                        token,
                        user: user.clone(),
                        pkg: self.scope,
                        nonce: fs::read_to_string("/proc/sys/kernel/random/uuid")?
                            .trim()
                            .to_owned(),
                    };
                    if q.verify("start").is_err() {
                        return Ok(74);
                    }
                    quiet = Some(q);
                }
                guard::WriterPolicy::Frozen(mode) => {
                    lease = match FrozenWrite::begin(
                        mode,
                        self.scope,
                        self.prefix,
                        user.clone(),
                        label,
                    ) {
                        Ok(v) => Some(v),
                        Err(e) => {
                            eprintln!("frozen writer admission: {e}");
                            return Ok(74);
                        }
                    };
                }
            }
            if cancelled() {
                return Ok(130);
            }
            let policy = format!(
                "{}\x1d{}\x1d{}",
                self.entry,
                user,
                if quiet.is_some() {
                    "quiet"
                } else {
                    guard::clear_policy(self.scope, lease.is_some())
                }
            );
            let held = lease.is_some()
                || match guard::has_restore_token(self.scope) {
                    Ok(v) => v,
                    Err(_) => return Ok(74),
                };
            let before_clear = match verify(None, held, "restore_before_clear") {
                Ok(v) if v.admits_clear(initial, held) => v,
                _ => return Ok(74),
            };
            checkpoint = Some((before_clear, held));
            match clear_target(
                self,
                &policy,
                self.scope,
                self.dest,
                lease.is_some(),
                self.external,
            ) {
                Ok(0) => (),
                Ok(code) => return Ok(code),
                Err(e) => {
                    eprintln!("restore admission: {e}");
                    return Ok(74);
                }
            }
        }
        // A confirmed clear is the last replay boundary. Never resubmit it.
        if let Some((old, held)) = checkpoint {
            if !verify(Some(old), held, "restore_after_clear")
                .is_ok_and(|new| new.accepts_after_write(old, held))
            {
                return Ok(74);
            }
        }
        if self.gated && matches!(self.entry, "user" | "user_de") {
            // tar can apply the source UID even when validation later fails.
            // Pin only the admitted directory, never reopen a path for rollback.
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            match fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    speedbackup_native_rs::O_NOFOLLOW_NATIVE
                        | speedbackup_native_rs::O_DIRECTORY_NATIVE,
                )
                .open(Path::new(self.dest).join(self.scope))
            {
                Ok(fd) => {
                    let meta = fd.metadata()?;
                    *original = Some((fd, meta.uid(), meta.gid()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        if quiet.as_ref().is_some_and(|q| q.verify("check").is_err()) {
            return Ok(74);
        }
        let mut code = match self.write(stream, lease.as_ref()) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("restore writer: {e}");
                if lease.is_some() {
                    74
                } else {
                    73
                }
            }
        };
        if let Some(map) = self.external {
            let deferred = code == 0
                && lease.is_none()
                && self.remote
                && self.tail == format!("{}.external-finish", self.prefix)
                && fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(self.tail)
                    .is_ok();
            if !deferred {
                let start = std::time::Instant::now();
                let result = map.repair();
                let _=log(&format!("RESTORE_EXTERNAL_FINISH_TIMING package={} repairAndSelinuxMs={} command=dex-rust-unix rc={}",self.scope,start.elapsed().as_millis(),u8::from(result.is_err())));
                if let Err(e) = result {
                    let _ = external::failure(&e);
                    if code == 0 {
                        code = 73
                    }
                }
            }
        }
        if let Some((old, held)) = checkpoint {
            if code == 0
                && !verify(Some(old), held, "restore_after_write")
                    .is_ok_and(|new| new.accepts_after_write(old, held))
            {
                code = 74
            }
        }
        if let Some(mut q) = quiet {
            let ended = q.verify("end");
            q.nonce.clear();
            if ended.is_err() {
                return Ok(74);
            }
        }
        if let Some(lease) = lease {
            if code == 0 && lease.finish().is_err() {
                return Ok(74);
            }
        }
        Ok(code)
    }
    fn extract(&self, src: File) -> Result<u8> {
        let (input, output) = io::pipe()?;
        std::thread::scope(|threads| {
            let validator = std::thread::Builder::new().spawn_scoped(threads, move || {
                self.validate(src, File::from(OwnedFd::from(output)))
            })?;
            let mut original = None;
            let writer = self.sink(File::from(OwnedFd::from(input)), &mut original);
            let outcome = validator
                .join()
                .map_err(|_| invalid())
                .and_then(|check| writer.map(|rc| result(check, rc, self.gated)));
            if !matches!(outcome, Ok(0)) {
                if let Some((fd, uid, gid)) = original {
                    use std::os::unix::fs::{fchown, MetadataExt};
                    // Never replace the primary validation / cancellation result
                    // with a secondary metadata or chown error.
                    let repair = fd.metadata().and_then(|m| {
                        if m.nlink() > 0 && (m.uid(), m.gid()) != (uid, gid) {
                            fchown(&fd, Some(uid), Some(gid))?;
                            return Ok(true);
                        }
                        Ok(false)
                    });
                    eprintln!("RESTORE_ROOT_OWNER_ROLLBACK pkg={} uid={uid} gid={gid} original={outcome:?} repaired={repair:?}",self.scope);
                }
            }
            outcome
        })
    }
    fn consume(&self, mut source: File) -> Result<(u8, u8)> {
        if let Some(n) = self.expected {
            let (input, output) = io::pipe()?;
            return std::thread::scope(|threads| {
                let counter = std::thread::Builder::new()
                    .spawn_scoped(threads, move || limit(source, output, n))?;
                let sink = self.extract(File::from(OwnedFd::from(input)))?;
                Ok((counter.join().map_err(|_| invalid())?, sink))
            });
        }
        // A decoder failure may close its input first. Drain the GET before
        // deciding whether the failure was a transport interruption.
        let sink = self.extract(source.try_clone()?)?;
        if sink == 66 {
            let _ = io::copy(&mut source, &mut io::sink());
        }
        Ok((0, sink))
    }
    fn attempt(&self, j: &Session) -> Result<(u8, u8, u8)> {
        if !self.remote {
            let source = workflow::read_regular(Path::new(self.src))?;
            return Ok((0, 0, self.extract(source)?));
        }
        if j.failed_transfer()?
            || transfer::interrupted(j.tmp, "stream_download_enter", self.src, false)?
        {
            return Ok((1, 0, 126));
        }
        if self.staged {
            let part = j.root.join("complete");
            let (rc, _) = j.download_status(self.src, &part)?;
            if rc != 0 {
                return Ok((1, 0, rc));
            }
            let input = workflow::read_regular(&part)?;
            fs::remove_file(part).trace("extract.unlink", "partial")?;
            if self
                .expected
                .is_some_and(|n| input.metadata().map_or(true, |m| m.len() != n))
            {
                return Ok((0, 75, 0));
            }
            return Ok((0, 0, self.extract(input)?));
        }
        let (raw, sender) = io::pipe()?;
        std::thread::scope(|threads| {
            let consumer = std::thread::Builder::new().spawn_scoped(threads, move || {
                self.consume(File::from(OwnedFd::from(raw)))
            })?;
            let outcome = j
                .read_remote(self.src, File::from(OwnedFd::from(sender)))
                .trace("extract.read", "remote-stream");
            let (size, sink) = consumer.join().map_err(|_| invalid())??;
            let source = match outcome {
                Ok((0, _, _)) => 0,
                Ok((_, _, true)) => 75,
                _ => 1,
            };
            Ok((source, size, sink))
        })
    }
    fn execute(&self, j: &Session, apk_root: &str, tail: &str) -> Result<u8> {
        let bound = self.remote && !crate::native_ui::env("_TRANSFER_BINDING").is_empty();
        for attempt in 1..=5 {
            let (source, size, sink) = self.attempt(j)?;
            if source == 0 && size == 0 && sink == 0 {
                return Ok(0);
            }
            if !self.remote || sink == 126 {
                return Ok(sink);
            }
            if self.staged {
                if size == 75 {
                    return Ok(76);
                }
                if source != 0 {
                    return Ok(if matches!(sink, 75 | 76 | 126) {
                        sink
                    } else {
                        69
                    });
                }
                return Ok(sink);
            }
            if self.external.is_some()
                && tail == format!("{}.external-finish", self.prefix)
                && Path::new(tail).is_file()
            {
                fs::remove_file(tail).trace("extract.unlink", "tail")?;
                if self.external.ok_or_else(invalid)?.repair().is_err() {
                    return Ok(if matches!(sink, 65 | 74 | 130) {
                        sink
                    } else {
                        73
                    });
                }
            }
            let apk = self.scope == "@apk";
            match restore_helpers::extract_policy(
                source, size, sink, bound, self.gated, apk, attempt,
            ) {
                Extract::Finish(code) => return Ok(code),
                Extract::Retry(reason) => {
                    if apk {
                        restore_helpers::clear_apk(Path::new(apk_root), Path::new(self.dest))?;
                    }
                    if j.failed_transfer()? {
                        return Ok(reason);
                    }
                    if !transfer::download_retry(j, self.src)? {
                        return Ok(reason);
                    }
                }
            }
        }
        Err(invalid())
    }
}
fn debug_file(name: &str) -> Option<File> {
    let debug = env("SPEED_DEBUG_RUN_DIR");
    let dir = Path::new(&debug);
    if !dir.is_absolute() || !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    let file = opts
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(dir.join(name))
        .ok()?;
    file.metadata().is_ok_and(|m| m.is_file()).then_some(file)
}
fn progress_bytes<'a>(compressed: bool, stored: &'a str, planned: &'a str) -> &'a str {
    if compressed {
        planned
    } else {
        stored
    }
}
#[test]
fn plain_tar_uses_its_own_length() {
    assert_eq!(progress_bytes(false, "512", "8192"), "512");
    assert_eq!(progress_bytes(true, "512", "8192"), "8192");
    assert_eq!(progress_bytes(true, "512", ""), "");
}
pub(super) struct Item<'a> {
    pub external: Option<&'a external::Mapping>,
    pub src: &'a str,
    pub dest: &'a str,
    pub scope: &'a str,
    pub flags: &'a str,
    pub gated: bool,
    pub user: &'a str,
    pub pkg: &'a str,
    pub label: &'a str,
    pub entry: &'a str,
    pub display: &'a str,
    pub actual: &'a str,
}
impl Item<'_> {
    pub(super) fn local(&self, job: &Session, receipt: &str) -> Result<u8> {
        let fields: Vec<_> = receipt.split('\x1d').collect();
        let [prefix, enabled, planned, _, _] = fields.as_slice() else {
            return Err(invalid());
        };
        let src = self.src;
        let dest = self.dest;
        let apk = self.scope == "@apk";
        let compressed = src.ends_with(".zst");
        if !(compressed || src.ends_with(".tar"))
            || !Path::new(dest).is_absolute()
            || !Path::new(prefix).is_absolute()
            || !matches!(*enabled, "0" | "1")
            || self.gated && (apk || self.pkg.is_empty() || self.pkg != self.scope)
            || !matches!(self.flags, "-amxf" | "-axf" | "-xmpf")
        {
            return Err(invalid());
        }
        let file = workflow::read_regular(Path::new(src))?;
        let size = file.metadata()?.len().to_string();
        let total = progress_bytes(compressed, &size, planned);
        let tag = if apk { "apk" } else { "data" };
        let worker = env("LOCAL_POOL_JOB_DIR");
        let name = match Path::new(&worker).file_name().and_then(|n| n.to_str()) {
            Some(v) => format!("extract_worker_{v}.log"),
            None => "extract.log".to_owned(),
        };
        let raw = debug_file(&name);
        let summary = debug_file("extract_raw.log");
        let line = |mut f: Option<&File>, message: &str| {
            if let Some(f) = f.as_mut() {
                let _ = writeln!(f, "{message}");
            }
        };
        let info = format!(
            "kind={tag} file={src} dest={dest} ext={} size={size}",
            if compressed { "zst" } else { "tar" }
        );
        let stamp = || crate::speedscan::debug_archive::local_stamp().unwrap_or_default();
        line(
            raw.as_ref(),
            &format!("BEGIN kind=extract time={}\n{info}", stamp()),
        );
        line(summary.as_ref(), &format!("BEGIN log={name} {info}"));
        let start = Instant::now();
        let started = wall_ms();
        let local = Local {
            user: self.user,
            label: self.label,
            total,
            raw,
        };
        let payload = Payload {
            entry: self.entry,
            tmp: job.tmp,
            debug: job.debug,
            external: self.external,
            tail: "",
            src,
            dest,
            prefix,
            scope: self.scope,
            flags: self.flags,
            remote: false,
            compressed,
            gated: self.gated,
            progress: *enabled == "1",
            staged: false,
            expected: None,
            local: Some(local),
        };
        let rc = match payload.extract(file) {
            Ok(value) => value,
            Err(e) => {
                eprintln!("local extraction: {e}");
                if self.gated {
                    74
                } else {
                    1
                }
            }
        };
        let ms = start.elapsed().as_millis();
        let tail = format!("kind={tag} dest={dest}");
        line(
            payload.local.as_ref().and_then(|l| l.raw.as_ref()),
            &format!(
                "{tail}\nEND kind=extract rc={rc} elapsedMs={ms} time={}",
                stamp()
            ),
        );
        line(
            summary.as_ref(),
            &format!("END log={name} rc={rc} elapsedMs={ms} {tail}"),
        );
        let stage = if apk {
            "apk_extract"
        } else {
            "payload_extract"
        };
        let _=log(&format!("RESTORE_PERF_TIMING tag={stage} elapsedMs={ms} app={} package={} payload={} stream=0 file={src} size={size} rc={rc} dest={dest}",self.label,self.pkg,self.entry));
        if !self.display.is_empty() {
            let mode = if self.display == self.actual {
                "original"
            } else {
                "data-media-lower"
            };
            let transport = if job.protocol.is_empty() {
                "local"
            } else {
                &job.protocol
            };
            let _ = log(&crate::speedscan::restore_report::report(
                job.debug,
                &[
                    "restore",
                    &(started + ms).to_string(),
                    transport,
                    "0",
                    &started.to_string(),
                    &size,
                    &rc.to_string(),
                    self.entry,
                    src,
                    dest,
                    self.display,
                    self.actual,
                    mode,
                ],
            ));
        }
        Ok(rc)
    }
}

fn wall_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

// Only this controller owns the launcher pipe. The isolated streaming writer
// cannot complete the outer session or bypass its wait/exit-status check.
fn writer_channel(input: impl Read, mut output: impl Write) -> Result<u8> {
    let mut reader = io::BufReader::new(input);
    loop {
        let mut line = String::new();
        Read::by_ref(&mut reader)
            .take(1024 * 1024)
            .read_line(&mut line)?;
        let row = line.strip_suffix('\n').ok_or_else(invalid)?;
        let mut fields = row.split('\x1c');
        let op = fields.next().ok_or_else(invalid)?;
        if op == "finish" {
            let rc = fields
                .next()
                .ok_or_else(invalid)?
                .parse()
                .map_err(io::Error::other)?;
            if fields.next().is_some() {
                return Err(invalid());
            }
            return Ok(rc);
        }
        if !matches!(op, "ui" | "tx-resolved") {
            return Err(error("unexpected extraction worker message"));
        }
        let args = fields.map(std::borrow::Cow::Borrowed).collect::<Vec<_>>();
        let (code, answer) = if op == "ui" {
            let [level, msg] = args.as_slice() else {
                return Err(invalid());
            };
            emit_display(level, msg, false)?;
            (0, String::new())
        } else {
            let [url, _, _, share] = args.as_slice() else {
                return Err(invalid());
            };
            let reply = if startup::direct() {
                (0, String::new())
            } else {
                send_frame(op, &args)?
            };
            if reply.0 == 0 {
                connection::update(|link| {
                    link.address(url);
                    link.share = share.to_string();
                })?;
            }
            reply
        };
        writeln!(output, "{code}:{answer}")?;
        output.flush()?;
    }
}
fn writer_status(watch: i32, exit: Option<i32>, receipt: Option<u8>) -> u8 {
    if matches!(watch, 124..=126) {
        return 126;
    }
    if watch != 0 {
        return 125;
    }
    match receipt {
        Some(code) if exit == Some(i32::from(code)) => code,
        _ => 1,
    }
}
#[test]
fn writer_needs_clean_exit_and_matching_receipt() -> Result {
    let read = |row: &[u8]| writer_channel(row, io::sink());
    assert_eq!(read(b"finish\x1c74\n")?, 74);
    for row in [
        b"finish\x1c0".as_slice(),
        b"finish\x1c0\x1c1\n",
        b"r-installer\n",
        b"finish\x1c256\n",
        b"",
    ] {
        assert!(read(row).is_err());
    }
    assert_eq!(writer_status(0, Some(74), Some(74)), 74);
    assert_eq!(writer_status(0, Some(0), None), 1);
    assert_eq!(writer_status(0, None, Some(0)), 1);
    assert_eq!(writer_status(0, Some(1), Some(0)), 1);
    assert_eq!(writer_status(124, Some(0), Some(0)), 126);
    Ok(())
}
impl Item<'_> {
    pub(super) fn stream(&self, job: &Session, receipt: &str, bytes: &str) -> Result<u8> {
        use crate::speedscan::restore_report::report;
        let fields = receipt.split('\x1d').collect::<Vec<_>>();
        let [prefix, enabled, total, root, tail] = fields.as_slice() else {
            return Err(invalid());
        };
        let apk = self.scope == "@apk";
        let media = !self.display.is_empty();
        let (src, dest, entry, label, pkg) =
            (self.src, self.dest, self.entry, self.label, self.pkg);
        let link = Endpoint::current()?;
        let staged = !apk && (media || matches!(entry, "hma" | "thanox")) && !link.pin.is_empty();
        let tag = format!("stream_extract_{entry}");
        let ext = src.rsplit('.').next().unwrap_or("");
        let mode = if self.display == self.actual {
            "original"
        } else {
            "data-media-lower"
        };
        let bytes = if bytes.parse::<u64>().is_ok() {
            bytes
        } else {
            "0"
        };
        let start = wall_ms();
        let t0 = start.to_string();
        if !apk {
            log(&report(
                job.debug,
                &["begin", label, pkg, entry, src, bytes, dest, ext, mode],
            ))?;
        }
        let mut raw = debug_file("extract.log");
        let mut summary = debug_file("extract_raw.log");
        let kind = if apk { "apk-stream" } else { "data-stream" };
        let info = format!("kind={kind} src={src} dest={dest} ext={ext}");
        if let Some(file) = raw.as_mut() {
            let _ = writeln!(
                file,
                "BEGIN kind=extract time={}\n{info}",
                crate::speedscan::debug_archive::local_stamp().unwrap_or_default()
            );
        }
        if let Some(file) = summary.as_mut() {
            let _ = writeln!(file, "BEGIN log=extract.log {info}");
        }
        let fatal = job.tmp.join(".remote_stream_fatal");
        let fatal = text(&fatal)?;
        let mut cmd = Command::new("/proc/self/exe");
        std::os::unix::process::CommandExt::arg0(&mut cmd, "speedscan");
        cmd.args([
            "remote-ops",
            "session",
            "restore-task",
            text(job.tmp)?,
            text(job.work)?,
            text(job.debug)?,
            &job.protocol,
            "extract",
            if staged { "staged" } else { "stream" },
            src,
            dest,
            prefix,
            self.scope,
            self.flags,
            if self.gated { "1" } else { "0" },
            pkg,
            "",
            root,
            tail,
            enabled,
        ])
        .env_remove("SPEEDBACKUP_SESSION_OUTPUT")
        .env(
            "SB_EXTRACT_EXTERNAL",
            self.external
                .map(external::Mapping::wire)
                .unwrap_or_default(),
        )
        .env("SB_EXTRACT_ENTRY", entry)
        .env("SB_EXTRACT_USER", self.user)
        .env("SB_EXTRACT_LABEL", label)
        .env("_TRANSFER_BINDING", link.pin)
        .env("SPEEDBACKUP_TAR_PROGRESS_EXTRACT_TOTAL", total)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
        if let Some(file) = &raw {
            cmd.stderr(file.try_clone()?);
        }
        parent_guard(&mut cmd);
        let mut child = OwnedChild::spawn(&mut cmd)?;
        drop(cmd);
        let pid = child.id();
        let t1 = wall_ms().to_string();
        let worker_out = child.stdout.take().ok_or_else(invalid)?;
        let mut worker_in = child.stdin.take().ok_or_else(invalid)?;
        connection::writer_start(&mut worker_in)?;
        let (watch, exit, answer, t2) = std::thread::scope(|threads| -> Result<_> {
            let relay = std::thread::Builder::new()
                .spawn_scoped(threads, move || writer_channel(worker_out, worker_in))?;
            let watch = crate::eventwait::stream_wait::watch_extract(pid, fatal, &tag);
            let t2 = wall_ms().to_string();
            if watch != 0 {
                let _ = child.kill();
            }
            let status = child.wait()?;
            let answer = relay.join().map_err(|_| invalid())?;
            Ok((watch, status.code(), answer, t2))
        })?;
        let mut rc = writer_status(watch, exit, answer.ok());
        if matches!(watch, 124 | 125) {
            job.stop_transfer(&tag, watch as u8, "stream pipeline timeout or stalled")?;
        }
        if job.failed_transfer()? {
            rc = 126
        }
        let elapsed = wall_ms().saturating_sub(start);
        let t3 = wall_ms().to_string();
        let code = rc.to_string();
        log(&format!(
            "REMOTE_STREAM_WAIT tag={tag} pid={pid} watcherRc={watch}"
        ))?;
        if let Some(file) = raw.as_mut() {
            let _ = writeln!(
                file,
                "kind={kind} dest={dest}\nEND kind=extract rc={rc} elapsedMs={elapsed} time={}",
                crate::speedscan::debug_archive::local_stamp().unwrap_or_default()
            );
        }
        if let Some(file) = summary.as_mut() {
            let _ = writeln!(
                file,
                "END log=extract.log rc={rc} elapsedMs={elapsed} kind={kind} dest={dest}"
            );
        }
        if !apk {
            log(&report(
                job.debug,
                &[
                    "RESTORE_STREAM_PERF_STAGES",
                    &tag,
                    label,
                    pkg,
                    entry,
                    src,
                    bytes,
                    &t0,
                    &t1,
                    &t2,
                    &t3,
                ],
            ))?;
            log(&report(
                job.debug,
                &[
                    "end", &t3, &t0, &code, label, pkg, entry, src, bytes, dest, ext, mode,
                ],
            ))?;
        }
        if media {
            log(&report(
                job.debug,
                &[
                    "restore",
                    &t3,
                    &job.protocol,
                    "1",
                    &t0,
                    bytes,
                    &code,
                    entry,
                    src,
                    dest,
                    self.display,
                    self.actual,
                    mode,
                ],
            ))?;
        }
        let stage = if apk {
            "apk_extract"
        } else {
            "payload_extract"
        };
        log(&format!("RESTORE_PERF_TIMING tag={stage} elapsedMs={elapsed} app={label} package={pkg} payload={entry} stream=1 src={src} size={bytes} rc={rc} dest={dest} trueStream={} staged={}",u8::from(!staged),u8::from(staged)))?;
        Ok(rc)
    }
}

pub(super) fn prepare(
    j: &Session,
    src: &str,
    dest: &str,
    prefix: &str,
    stamp: Option<&str>,
    progress: bool,
) -> Result {
    let remote = stamp.is_none();
    let size = if remote {
        super::listed_size(src)?
    } else {
        String::new()
    };
    let p = Payload {
        entry: "apk",
        tmp: j.tmp,
        debug: j.debug,
        external: None,
        tail: "",
        local: None,
        src,
        dest,
        prefix,
        scope: "@apk",
        flags: "-xmpf",
        remote,
        gated: false,
        compressed: src.ends_with(".zst"),
        progress,
        staged: false,
        expected: if size.is_empty() {
            None
        } else {
            Some(size.parse().map_err(io::Error::other)?)
        },
    };
    if let Some(expected) = stamp {
        let file = workflow::read_regular(Path::new(src))?;
        let same = || -> Result<bool> {
            Ok(crate::speedscan::upload_ledger::stamp(&file.metadata()?) == expected)
        };
        if !same()? || p.extract(file.try_clone()?)? != 0 || !same()? {
            return Err(invalid());
        }
    } else {
        let root = Path::new(dest)
            .parent()
            .and_then(Path::parent)
            .ok_or_else(invalid)?;
        if p.execute(j, text(root)?, "")? != 0 {
            return Err(invalid());
        }
    }
    Ok(())
}
pub(super) fn run(j: &Session, args: &[String]) -> Result {
    let [mode, src, dest, prefix, top, flags, gate, pkg, expected, root, tail, progress] = args
    else {
        return Err(invalid());
    };
    let gated = gate == "1" && top != "@apk";
    if !matches!(mode.as_str(), "local" | "stream" | "staged")
        || !matches!(flags.as_str(), "-amxf" | "-axf" | "-xmpf")
        || !Path::new(dest).is_absolute()
        || !Path::new(prefix).is_absolute()
        || (gated && pkg.is_empty())
    {
        return Err(invalid());
    }
    let compressed = src.ends_with(".zst");
    if !compressed && !src.ends_with(".tar") {
        return Err(invalid());
    }
    let listed;
    let expected = if matches!(mode.as_str(), "stream" | "staged") && expected.is_empty() {
        listed = super::listed_size(src)?;
        &listed
    } else {
        expected
    };
    let wire = env("SB_EXTRACT_EXTERNAL");
    let mapping = if gated && !wire.is_empty() {
        Some(external::Mapping::decode(&wire)?)
    } else {
        None
    };
    let entry = env("SB_EXTRACT_ENTRY");
    let payload = Payload {
        entry: &entry,
        tmp: j.tmp,
        debug: j.debug,
        external: mapping.as_ref(),
        tail,
        local: None,
        src,
        dest,
        prefix,
        scope: if gated { pkg } else { top },
        flags,
        remote: matches!(mode.as_str(), "stream" | "staged"),
        gated,
        compressed,
        progress: progress == "1",
        staged: mode == "staged",
        expected: if expected.is_empty() {
            None
        } else {
            Some(expected.parse().map_err(io::Error::other)?)
        },
    };
    let rc = payload.execute(j, root, tail)?;
    if rc != 0 {
        status(rc)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_marker_is_exact_and_does_not_consume_tar() {
        let mut valid = b"SB-PACKAGE-OK\narchive".as_slice();
        assert!(header(&mut valid));
        assert_eq!(valid, b"archive");
        assert!(!header(&mut b"SB-PACKAGE-OK".as_slice()));
        assert!(!header(&mut b"SB-PACKAGE-XX\n".as_slice()));
    }
    #[test]
    fn lease_and_member_failures_take_priority() {
        assert_eq!(result(65, 74, true), 74);
        assert_eq!(result(66, 130, true), 130);
        assert_eq!(result(65, 73, false), 65);
        assert_eq!(result(67, 0, true), 66);
        assert_eq!(result(67, 66, true), 66);
        assert_eq!(result(124, 66, true), 124);
        assert_eq!(result(73, 66, true), 73);
        assert_eq!(result(141, 73, false), 73);
        assert_eq!(result(124, 0, true), 124);
        assert_eq!(result(0, 0, false), 0);
    }
}

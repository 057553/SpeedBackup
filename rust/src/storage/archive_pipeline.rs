//! Stream tar into zstd. The caller owns destination commit and transfer receipts.
use super::command_lifecycle::{wait_activity, ExitWait};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

extern "C" {
    fn prctl(
        option: i32,
        arg2: std::os::raw::c_ulong,
        arg3: std::os::raw::c_ulong,
        arg4: std::os::raw::c_ulong,
        arg5: std::os::raw::c_ulong,
    ) -> i32;
    fn getppid() -> i32;
}
fn number(s: &str, digits: usize, max: u64, default: u64) -> u64 {
    if s.len() > digits || !s.bytes().all(|b| b.is_ascii_digit()) {
        return default;
    }
    s.parse::<u64>()
        .ok()
        .filter(|&n| n <= max)
        .unwrap_or(default)
}
#[derive(Debug, PartialEq)]
struct Options {
    level: u64,
    threads: u64,
    hint: Option<u64>,
}
impl Options {
    fn parse([level, threads, small, limit, planned, enabled]: [&str; 6]) -> Self {
        let level = if level.starts_with('0') {
            6
        } else {
            number(level, 2, 22, 6)
        };
        let limit = number(limit, 15, u64::MAX, 1048576);
        let planned = number(planned, 20, u64::MAX, 0);
        let threads = if planned != 0 && planned <= limit {
            number(small, 3, 256, 1)
        } else {
            number(threads, 3, 256, 4)
        };
        Self {
            level,
            threads,
            hint: (enabled == "1" && planned > 0).then_some(planned),
        }
    }
    fn args(&self) -> Vec<String> {
        let mut v = vec![
            format!("-{}", self.level),
            format!("-T{}", self.threads),
            "-q".into(),
            "-vvv".into(),
            "--priority=rt".into(),
        ];
        if self.level >= 20 {
            v.push("--ultra".into());
        }
        if let Some(n) = self.hint {
            v.push(format!("--size-hint={n}"));
        }
        v
    }
}
fn ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
fn rc(s: ExitStatus) -> i32 {
    s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(1))
}
fn append(path: &OsString, line: String) -> io::Result<()> {
    if path.is_empty() {
        return Ok(());
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}

// No extra pipe writer may remain in the parent. A failed spawn or wait
// must reap both children even if the caller subsequently retries.
struct Stage {
    exit: ExitWait,
    child: Child,
    start: u128,
}
impl Stage {
    fn spawn(mut cmd: Command) -> io::Result<Self> {
        let parent = std::process::id();
        unsafe {
            cmd.pre_exec(move || {
                if prctl(1, 9, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if getppid() as u32 != parent {
                    return Err(io::Error::from_raw_os_error(3));
                }
                Ok(())
            });
        }
        let start = ms();
        speedbackup_native_rs::check_deployed_tool(std::path::Path::new(cmd.get_program()))?;
        let child = cmd.spawn()?;
        Ok(Self {
            exit: ExitWait::new(child.id()),
            child,
            start,
        })
    }
    fn wait_pair(left: Option<&Self>, right: Option<&Self>, left_time: Duration) -> io::Result<()> {
        match (left, right) {
            (Some(a), Some(b)) => wait_activity(&[&a.exit, &b.exit], &[], left_time, 5),
            (Some(a), None) | (None, Some(a)) => wait_activity(&[&a.exit], &[], left_time, 5),
            _ => Ok(()),
        }
    }
    fn status(&mut self) -> io::Result<Option<i32>> {
        self.child.try_wait().map(|s| s.map(rc))
    }
    fn stop(&mut self) -> io::Result<i32> {
        if let Some(code) = self.status()? {
            return Ok(code);
        }
        let _ = self.child.kill();
        self.child.wait().map(rc)
    }
    fn receipt(
        &self,
        name: &str,
        tag: &OsString,
        perf: &OsString,
        code: i32,
        end: u128,
    ) -> io::Result<()> {
        append(
            perf,
            format!(
                "child\t{name}\t{}\t{}\t{end}\t{}\t{code}\n",
                tag.to_string_lossy(),
                self.start,
                end.saturating_sub(self.start)
            ),
        )
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
pub(super) fn timeout() -> Duration {
    // An absolute ceiling, not an inactivity timer: a slow remote sink may apply backpressure.
    let seconds = std::env::var("SPEEDBACKUP_ARCHIVE_TIMEOUT_SEC")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| (1..=604800).contains(s))
        .unwrap_or(86400);
    Duration::from_secs(seconds)
}

pub(super) fn index_stream(
    root: &std::path::Path,
    list: &std::path::Path,
    sink: Stdio,
) -> io::Result<()> {
    let mut tar = speedbackup_native_rs::archive_command("tar")?;
    tar.args(["--null", "--warning=no-file-ignored", "-cf", "-", "-C"])
        .arg(root)
        .arg("-T")
        .arg(list)
        .stdin(Stdio::null());
    let mut zstd = speedbackup_native_rs::archive_command("zstd")?;
    zstd.args(["-3", "-q"]).stdout(sink);
    let empty = OsString::new();
    let rc = pair(tar, zstd, &empty, &empty, &empty, Duration::from_secs(3600))?;
    if rc != 0 {
        return Err(io::Error::other(format!("index compressor rc={rc}")));
    }
    Ok(())
}
fn pair(
    mut tar: Command,
    mut zstd: Command,
    perf: &OsString,
    tt: &OsString,
    zt: &OsString,
    limit: Duration,
) -> io::Result<i32> {
    let start = Instant::now();
    tar.stdout(Stdio::piped());
    let mut producer = Stage::spawn(tar)?;
    zstd.stdin(
        producer
            .child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing tar pipe"))?,
    );
    let mut compressor = Stage::spawn(zstd)?;
    let mut first = None;
    let mut second = None;
    let result = loop {
        if first.is_none() {
            first = producer.status()?.map(|code| (code, ms()));
        }
        if second.is_none() {
            second = compressor.status()?.map(|code| (code, ms()));
        }
        if let Some((code, _)) = second.filter(|(code, _)| *code != 0) {
            break code;
        }
        // tar 1 still needs a complete zstd frame. The receipt classifier decides later.
        if let Some((code, _)) = first.filter(|(code, _)| *code > 1) {
            break code;
        }
        if let (Some((code, _)), Some(_)) = (first, second) {
            break code;
        }
        if start.elapsed() >= limit {
            break 124;
        }
        Stage::wait_pair(
            first.is_none().then_some(&producer),
            second.is_none().then_some(&compressor),
            limit.saturating_sub(start.elapsed()),
        )?;
    };
    // Reap both sides before writing diagnostics, even if the receipt volume is full.
    let (tar_rc, tar_end) = match first {
        Some(done) => done,
        None => (producer.stop()?, ms()),
    };
    let (zstd_rc, zstd_end) = match second {
        Some(done) => done,
        None => (compressor.stop()?, ms()),
    };
    for result in [
        producer.receipt("tar", tt, perf, tar_rc, tar_end),
        compressor.receipt("zstd", zt, perf, zstd_rc, zstd_end),
    ] {
        if let Err(e) = result {
            crate::io_trace::report("archive.performance", "receipt", &e);
        }
    }
    Ok(result)
}

// Decoder and validator share one process boundary with the existing header gate.
// The monitor can kill a stalled decoder even while capture_from is blocked reading.
pub(super) fn decode(
    mut cmd: Command,
    capture: impl FnOnce(std::fs::File) -> i32,
    limit: Duration,
) -> io::Result<i32> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::fd::OwnedFd;
    cmd.stdout(Stdio::piped());
    let mut decoder = Stage::spawn(cmd)?;
    let output = decoder
        .child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing decoder pipe"))?;
    let (mut finish, mut receive) = std::os::unix::net::UnixStream::pair()?;
    receive.set_nonblocking(true)?;
    let monitor = std::thread::Builder::new()
        .name("restore-zstd".into())
        .spawn(move || {
            let start = Instant::now();
            let mut complete = false;
            loop {
                if let Some(code) = decoder.status()? {
                    return Ok::<_, io::Error>(code);
                }
                if start.elapsed() >= limit {
                    decoder.stop()?;
                    return Ok(124);
                }
                if !complete {
                    let mut byte = [0];
                    match receive.read(&mut byte) {
                        Ok(1) if byte[0] == 1 => complete = true,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        _ => return decoder.stop(),
                    }
                }
                let fds = [receive.as_raw_fd()];
                wait_activity(
                    &[&decoder.exit],
                    if complete { &[] } else { &fds },
                    limit.saturating_sub(start.elapsed()),
                    10,
                )?;
            }
        })?;
    let validator = capture(std::fs::File::from(OwnedFd::from(output)));
    let _ = finish.write_all(&[u8::from(validator == 0)]);
    drop(finish);
    let code = monitor
        .join()
        .map_err(|_| io::Error::other("decoder monitor failed"))??;
    Ok(match validator {
        65 => 65,
        _ if code == 124 => 124,
        0 if code != 0 => 67,
        other => other,
    })
}

pub(super) fn decode_stream(decoder: &str, capture: impl FnOnce(std::fs::File) -> i32) -> i32 {
    let Ok(mut command) = speedbackup_native_rs::archive_path_command(decoder) else {
        return 67;
    };
    command.arg("-d");
    decode(command, capture, timeout()).unwrap_or_else(|err| {
        let _ = writeln!(io::stderr().lock(), "restore decoder: {err}");
        67
    })
}

pub fn parameters(args: &[String]) -> i32 {
    let [level, threads, small, limit, planned, enabled] = args else {
        return 2;
    };
    let policy =
        Options::parse([level, threads, small, limit, planned, enabled].map(String::as_str));
    let mut out = io::BufWriter::new(io::stdout().lock());
    i32::from(
        writeln!(out, "{}", policy.args().join(" "))
            .and_then(|_| out.flush())
            .is_err(),
    )
}
/// A single producer for raw and compressed streaming archives. The caller
/// decides whether a completed tar=1 may be accepted after checking the guard.
#[derive(Clone, Copy)]
pub(super) struct Progress<'a> {
    pub key: &'a str,
    pub origin: &'a str,
    pub worker: Option<&'a str>,
}
pub(super) fn produce(
    args: &[OsString],
    compressed: bool,
    log: &std::fs::File,
    out: Stdio,
) -> io::Result<i32> {
    produce_bound(args, compressed, log, out, None)
}
pub(super) fn produce_bound(
    args: &[OsString],
    compressed: bool,
    log: &std::fs::File,
    out: Stdio,
    binding: Option<Progress<'_>>,
) -> io::Result<i32> {
    let [progress, level, threads, small, limit, planned, enabled, perf, tt, zt, debug, key, hms, rest @ ..] =
        args
    else {
        return Err(io::Error::other("archive arguments"));
    };
    if rest.is_empty() || !(progress == "1" || progress == "0") {
        return Err(io::Error::other("archive mode"));
    }
    let mut tar = if progress == "1" {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.args(["eventwait", "tar-progress"]);
        if let Some(binding) = binding {
            if let Some(key) = binding.worker {
                cmd.env("SPEEDBACKUP_TAR_WORKER", key);
            }
            let worker = binding.worker.is_some()
                || std::env::var_os("SPEEDBACKUP_TAR_WORKER").is_some_and(|s| !s.is_empty());
            cmd.env("SPEEDBACKUP_TAR_PROGRESS_KEY", binding.key).env(
                "SPEEDBACKUP_TAR_PROGRESS_ORIGIN",
                if worker { "" } else { binding.origin },
            );
        }
        cmd
    } else {
        speedbackup_native_rs::archive_command("tar")?
    };
    tar.args(rest).stdin(Stdio::null()).stderr(log.try_clone()?);
    if !compressed {
        tar.stdout(out);
        let mut producer = Stage::spawn(tar)?;
        let start = Instant::now();
        let limit = timeout();
        let code = loop {
            if let Some(rc) = producer.status()? {
                break rc;
            }
            if start.elapsed() >= limit {
                producer.stop()?;
                break 124;
            }
            Stage::wait_pair(Some(&producer), None, limit.saturating_sub(start.elapsed()))?;
        };
        producer.receipt("tar", tt, perf, code, ms())?;
        return Ok(code);
    }
    let params = Options::parse(
        [level, threads, small, limit, planned, enabled].map(|s| s.to_str().unwrap_or("")),
    );
    let mut zstd = speedbackup_native_rs::archive_command("zstd")?;
    zstd.args(params.args())
        .stdout(out)
        .stderr(log.try_clone()?);
    if !debug.is_empty() {
        let _=append(debug,format!("[{}] ZSTD_EFFECTIVE_PARAMS key={} level={} threads={} plannedBytes={} sizeHint={} source=existing-batch-plan\n",hms.to_string_lossy(),key.to_string_lossy(),params.level,params.threads,if planned.is_empty(){"unknown".into()}else{planned.to_string_lossy()},params.hint.map(|n|n.to_string()).unwrap_or_else(||"none".into())));
    }
    pair(tar, zstd, perf, tt, zt, timeout())
}
pub fn run(args: &[OsString]) -> i32 {
    if args.len() < 14 || !(args[0] == "0" || args[0] == "1") {
        return 2;
    }
    use std::os::fd::AsFd;
    let execute = || {
        let log = std::fs::File::from(io::stderr().as_fd().try_clone_to_owned()?);
        produce(args, true, &log, Stdio::inherit())
    };
    execute().unwrap_or_else(|e| {
        let _ = writeln!(io::stderr().lock(), "archive-zstd: {e}");
        125
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn settings() {
        assert_eq!(
            Options::parse(["01", "257", "2", "0", "1", "0"]),
            Options {
                level: 6,
                threads: 4,
                hint: None
            }
        );
        assert_eq!(
            Options::parse(["22", "000", "007", "0000123", "123", "1"]).args(),
            [
                "-22",
                "-T7",
                "-q",
                "-vvv",
                "--priority=rt",
                "--ultra",
                "--size-hint=123"
            ]
        );
        assert_eq!(
            Options::parse(["19", "256", "3", "10000000000", "10000000001", "1"]).threads,
            256
        );
        assert_eq!(Options::parse(["1", "0", "3", "100", "0", "1"]).hint, None);
        assert_eq!(
            Options::parse(["1", "4", "1", "100", "99", "0"]),
            Options {
                level: 1,
                threads: 1,
                hint: None
            }
        );
    }
    #[test]
    fn deadlines_and_peer_failure() -> io::Result<()> {
        let sleep = || {
            let mut cmd = Command::new("sleep");
            cmd.arg("10");
            cmd
        };
        let nil = OsString::new();
        let start = Instant::now();
        let limit = Duration::from_millis(80);
        let perf = std::env::temp_dir()
            .join(format!("sb-pair-{}", std::process::id()))
            .into_os_string();
        assert_eq!(pair(sleep(), sleep(), &perf, &nil, &nil, limit)?, 124);
        let receipts = std::fs::read_to_string(&perf)?;
        std::fs::remove_file(perf)?;
        assert_eq!(receipts.lines().count(), 2);
        assert!(receipts.lines().all(|s| s.ends_with("\t137")));
        assert_eq!(
            pair(sleep(), Command::new("false"), &nil, &nil, &nil, timeout())?,
            1
        );
        assert_eq!(
            pair(Command::new("false"), sleep(), &nil, &nil, &nil, limit)?,
            124
        );
        assert_eq!(decode(sleep(), |_| 65, timeout())?, 65);
        assert_eq!(decode(Command::new("false"), |_| 0, timeout())?, 67);
        assert_eq!(
            decode(
                sleep(),
                |mut f| {
                    let _ = io::copy(&mut f, &mut io::sink());
                    66
                },
                limit
            )?,
            124
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        Ok(())
    }
    #[test]
    fn failures() {
        let nil = OsString::new();
        for (a, b, expected) in [
            ("true", "false", 1),
            ("false", "true", 1),
            ("true", "true", 0),
        ] {
            assert_eq!(
                pair(
                    Command::new(a),
                    Command::new(b),
                    &nil,
                    &nil,
                    &nil,
                    timeout()
                )
                .unwrap(),
                expected
            );
        }
        assert!(pair(
            Command::new("true"),
            Command::new("/no-such-speedbackup-binary"),
            &nil,
            &nil,
            &nil,
            timeout()
        )
        .is_err());
    }
}

/// Probe only base.apk. No archive paths are materialized on the filesystem.
/// A partial decompression or tar warning is never usable for package identity.
pub(super) fn probe_base_apk(source: &std::path::Path, output: &std::path::Path) -> io::Result<()> {
    let input = std::fs::File::open(source)?;
    let mut tar = speedbackup_native_rs::archive_command("tar")?;
    tar.args(["-xOf", "-", "--wildcards", "--no-anchored", "base.apk"])
        .stdout(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(output)?,
        );
    let mut decoder = match source.extension().and_then(|e| e.to_str()) {
        Some("zst") => {
            let mut cmd = speedbackup_native_rs::archive_command("zstd")?;
            cmd.arg("-d").stdin(input).stdout(Stdio::piped());
            let mut stage = Stage::spawn(cmd)?;
            tar.stdin(
                stage
                    .child
                    .stdout
                    .take()
                    .ok_or_else(|| io::Error::other("missing decoder pipe"))?,
            );
            Some(stage)
        }
        Some("tar") => {
            tar.stdin(input);
            None
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let mut extract = Stage::spawn(tar)?;
    let start = Instant::now();
    let limit = timeout();
    loop {
        let decoded = match &mut decoder {
            Some(d) => d.status()?,
            None => Some(0),
        };
        let unpacked = extract.status()?;
        if decoded.is_some_and(|rc| rc != 0) || unpacked.is_some_and(|rc| rc != 0) {
            return Err(io::Error::other("APK probe failed"));
        }
        if decoded == Some(0) && unpacked == Some(0) {
            return Ok(());
        }
        if start.elapsed() >= limit {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Stage::wait_pair(
            decoder.as_ref().filter(|_| decoded.is_none()),
            unpacked.is_none().then_some(&extract),
            limit.saturating_sub(start.elapsed()),
        )?;
    }
}

// A metadata index contains only directories and regular files. Inspect the
// same open archive twice to reject device nodes and links before extraction.
pub(super) fn extract_index(
    bin: &std::path::Path,
    archive: &std::path::Path,
    dest: &std::path::Path,
    listing: &std::path::Path,
) -> io::Result<()> {
    use std::io::{Read, Seek};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(archive)?;
    let original = file.metadata()?;
    let stamp = |m: &std::fs::Metadata| (m.len(), m.ctime(), m.ctime_nsec());
    if !original.is_file() || !bin.is_absolute() {
        return Err(io::Error::other("invalid index source"));
    }
    let mut magic = [0; 4];
    file.read_exact(&mut magic)?;
    let compressed = magic == [0x28, 0xb5, 0x2f, 0xfd];
    let start = Instant::now();
    let limit = timeout().min(Duration::from_secs(300));
    for inspect in [true, false] {
        file.rewind()?;
        let mut reader = if compressed {
            let mut zstd = speedbackup_native_rs::archive_path_command(bin.join("zstd"))?;
            zstd.args(["-dcq"])
                .stdin(file.try_clone()?)
                .stdout(Stdio::piped());
            Some(Stage::spawn(zstd)?)
        } else {
            None
        };
        let mut tar = speedbackup_native_rs::archive_path_command(bin.join("tar"))?;
        tar.env_remove("TAR_OPTIONS").env("LC_ALL", "C");
        if let Some(ref mut child) = reader {
            tar.stdin(
                child
                    .child
                    .stdout
                    .take()
                    .ok_or_else(|| io::Error::other("index pipe"))?,
            );
        } else {
            tar.stdin(file.try_clone()?);
        }
        if inspect {
            let out = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(listing)?;
            tar.args([
                "--numeric-owner",
                "--absolute-names",
                "--quoting-style=escape",
                "-tvf",
                "-",
            ])
            .stdout(out);
        } else {
            tar.args(["--no-same-owner", "--no-same-permissions", "-xf", "-", "-C"])
                .arg(dest)
                .stdout(Stdio::null());
        }
        let mut sink = Stage::spawn(tar)?;
        wait_listing(&mut reader, &mut sink, start, limit)?;
        if stamp(&file.metadata()?) != stamp(&original) {
            return Err(io::Error::other("index changed"));
        }
        if inspect {
            super::local_bundle::validate_listing(listing)?;
        }
    }
    Ok(())
}

fn wait_listing(
    reader: &mut Option<Stage>,
    sink: &mut Stage,
    start: Instant,
    limit: Duration,
) -> io::Result<()> {
    loop {
        let producer = match reader.as_mut() {
            Some(s) => s.status()?,
            None => Some(0),
        };
        let consumer = sink.status()?;
        if producer.is_some_and(|c| c != 0) || consumer.is_some_and(|c| c != 0) {
            return Err(io::Error::other("archive verification process failed"));
        }
        if producer == Some(0) && consumer == Some(0) {
            break;
        }
        if start.elapsed() >= limit {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Stage::wait_pair(
            reader.as_ref().filter(|_| producer.is_none()),
            consumer.is_none().then_some(sink),
            limit.saturating_sub(start.elapsed()),
        )?;
    }
    Ok(())
}
pub(super) fn verify_listing(
    path: &std::path::Path,
    zstd: &str,
    tar: &str,
    compressed: bool,
) -> io::Result<()> {
    check_listing(path, zstd, tar, compressed, false)
}
pub(super) fn check_listing(
    path: &std::path::Path,
    zstd: &str,
    tar: &str,
    compressed: bool,
    raw: bool,
) -> io::Result<()> {
    let errors = || if raw { Stdio::inherit() } else { Stdio::null() };
    use std::io::{Read, Seek};
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not an archive"));
    }
    let mut consumer = speedbackup_native_rs::archive_path_command(tar)?;
    consumer
        .env_remove("TAR_OPTIONS")
        .args(["-tf", "-"])
        .stdout(Stdio::null())
        .stderr(errors());
    let mut reader = None;
    if compressed {
        let mut magic = [0; 4];
        file.read_exact(&mut magic)?;
        if magic != [0x28, 0xb5, 0x2f, 0xfd] {
            return Err(io::Error::other("invalid zstd header"));
        }
        file.rewind()?;
        let mut producer = speedbackup_native_rs::archive_path_command(zstd)?;
        producer
            .arg("-dc")
            .stdin(file)
            .stdout(Stdio::piped())
            .stderr(errors());
        let mut stage = Stage::spawn(producer)?;
        consumer.stdin(
            stage
                .child
                .stdout
                .take()
                .ok_or_else(|| io::Error::other("missing verification pipe"))?,
        );
        reader = Some(stage);
    } else {
        consumer.stdin(file);
    }
    let mut sink = Stage::spawn(consumer)?;
    wait_listing(&mut reader, &mut sink, Instant::now(), timeout())
}

//! Explicit operation facts; logs are evidence, never an input to classification.
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::{Duration, Instant},
};
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}
#[derive(Default)]
struct State {
    reasons: Vec<String>,
    reports: u64,
    exit: Option<i32>,
}
impl State {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let v: Value = serde_json::from_slice(bytes)?;
        let invalid = || io::Error::other("invalid result record");
        if v["schema"] != 1 {
            return Err(invalid());
        }
        let reasons = v["reasons"]
            .as_array()
            .ok_or_else(invalid)?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or_else(invalid))
            .collect::<io::Result<Vec<_>>>()?;
        if reasons.len() > 64 {
            return Err(invalid());
        }
        let exit = if v["exit"].is_null() {
            None
        } else {
            Some(
                v["exit"]
                    .as_i64()
                    .filter(|n| (0..=255).contains(n))
                    .ok_or_else(invalid)? as i32,
            )
        };
        Ok(Self {
            reasons,
            exit,
            reports: v["reports"].as_u64().ok_or_else(invalid)?,
        })
    }
    fn outcome(&self) -> &'static str {
        match self.exit {
            Some(130 | 137 | 143) => "cancelled",
            Some(n) if n != 0 => "failed",
            Some(0) if self.reports == 0 => "success",
            Some(0) => "partial",
            _ => "pending",
        }
    }
    fn finish(&mut self, rc: i32) {
        if self.exit.is_none_or(|old| old == 0) {
            self.exit = Some(rc);
        }
    }
    fn report(&mut self, reason: &str) {
        self.reports = self.reports.saturating_add(1);
        if self.reasons.len() < 64 && !self.reasons.iter().any(|v| v == reason) {
            self.reasons.push(reason.into());
        } else if self.reasons.len() == 64 && !self.reasons.iter().any(|v| v == reason) {
            if reason == "report_channel_unavailable" {
                self.reasons[62] = reason.into();
            } else if self.reasons[63] == "report_channel_unavailable" {
                self.reasons[62] = self.reasons[63].clone();
            }
            self.reasons[63] = "additional_reasons_omitted".into();
        }
    }
}
// Read only an already published result on the failure path. Never infer success from log text.
pub(super) fn finished_reasons(dir: &Path) -> io::Result<Vec<String>> {
    result_directory(dir)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(dir.join("operation-result.json"))?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.len() > 32768 {
        return Err(io::Error::other("result file identity"));
    }
    let mut bytes = Vec::new();
    f.take(32769).read_to_end(&mut bytes)?;
    Ok(State::parse(&bytes)?.reasons)
}
fn secure(path: &Path) -> io::Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir()
        || m.uid() != 0
        || m.mode() & 0o7022 != 0
        || !speedbackup_native_rs::host_identity(&path)?
    {
        return Err(io::Error::other("result directory identity"));
    }
    Ok(m)
}
fn power_dir(path: &Path) -> bool {
    path.parent() == Some(Path::new("/data/adb/speedbackup-power"))
        && path.file_name().and_then(|v| v.to_str()).is_some_and(|v| {
            v.len() == 36
                && v.bytes().enumerate().all(|(i, c)| {
                    if [8, 13, 18, 23].contains(&i) {
                        c == b'-'
                    } else {
                        c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
                    }
                })
        })
}
fn result_directory(dir: &Path) -> io::Result<fs::Metadata> {
    if power_dir(dir) {
        secure(
            dir.parent()
                .ok_or_else(|| io::Error::other("power parent"))?,
        )?;
    } else if !super::diagnostic_session::valid_debug_path(dir)
        || !dir
            .file_name()
            .is_some_and(|v| v.to_string_lossy().starts_with("run_"))
    {
        return Err(io::Error::other("result scope"));
    }
    secure(dir)
}

// Even a broken result record must veto automatic power actions. Keep the
// marker independent of the result lock so cleanup can still run on timeout.
pub(super) fn mark_unavailable(dir: &Path) -> io::Result<()> {
    let before = result_directory(dir)?;
    let parent = fs::File::open(dir)?;
    let meta = parent.metadata()?;
    let same = |m: &fs::Metadata| m.dev() == before.dev() && m.ino() == before.ino();
    if !same(&meta) {
        return Err(io::Error::other("result directory replaced"));
    }
    let path = format!(
        "/proc/self/fd/{}/operation-report-error",
        parent.as_raw_fd()
    );
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(file) => file.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            fs::symlink_metadata(&path)?;
        }
        Err(e) => return Err(e),
    }
    parent.sync_all()?;
    if !same(&result_directory(dir)?) {
        return Err(io::Error::other("result directory replaced"));
    }
    Ok(())
}
pub(super) fn execute(args: &[String]) -> io::Result<String> {
    if args.len() != 3 || !matches!(args[0].as_str(), "report" | "finish" | "publish") {
        return Err(io::Error::other("result arguments"));
    }
    let dir = Path::new(&args[1]);
    let power = power_dir(dir);
    let before = result_directory(dir)?;
    let mut guard = || {
        let now = secure(dir)?;
        if now.dev() != before.dev() || now.ino() != before.ino() {
            return Err(io::Error::other("result directory replaced"));
        }
        Ok(())
    };
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(dir.join("operation-result.lock"))?;
    let m = lock.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o077 != 0 {
        return Err(io::Error::other("result lock identity"));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while unsafe { flock(lock.as_raw_fd(), 2 | 4) } != 0 {
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "result lock"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    guard()?;
    let path = dir.join("operation-result.json");
    let mut state = match OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => {
            let m = f.metadata()?;
            if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.len() > 32768 {
                return Err(io::Error::other("result file identity"));
            }
            let mut bytes = Vec::new();
            f.take(32769).read_to_end(&mut bytes)?;
            State::parse(&bytes)?
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
        Err(e) => return Err(e),
    };
    if args[0] == "report" {
        let reason = &args[2];
        if reason.is_empty()
            || reason.len() > 160
            || !reason
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        {
            return Err(io::Error::other("invalid result reason"));
        }
        state.report(reason);
    } else {
        let rc = args[2]
            .parse::<i32>()
            .map_err(|_| io::Error::other("invalid exit result"))?;
        if !(0..=255).contains(&rc) {
            return Err(io::Error::other("invalid exit result"));
        }
        state.finish(rc);
    }
    match fs::symlink_metadata(dir.join("operation-report-error")) {
        Ok(_)
            if !state
                .reasons
                .iter()
                .any(|r| r == "report_channel_unavailable") =>
        {
            state.report("report_channel_unavailable")
        }
        Ok(_) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let outcome = state.outcome();
    let value = json!({"schema":1,"outcome":outcome,"reasons":state.reasons,"reports":state.reports,"exit":state.exit});
    let bytes = serde_json::to_vec_pretty(&value)?;
    // Java owns worker/origin validation. Only refresh an already prepared ready record.
    if args[0] == "publish" {
        let workers = fs::symlink_metadata(dir.join("workers"))?;
        if !power || !workers.is_file() || workers.uid() != 0 || workers.mode() & 0o022 != 0 {
            return Err(io::Error::other("workers not prepared"));
        }
    }
    super::publish_file::publish_bytes_guarded(&bytes, &path, Some(0o600), false, &mut guard)?;
    if power && (args[0] == "publish" || dir.join("ready").exists()) && outcome != "pending" {
        super::publish_file::publish_bytes_guarded(
            format!("{outcome}\n").as_bytes(),
            &dir.join("ready"),
            Some(0o600),
            false,
            &mut guard,
        )?;
    }
    if power {
        if let Ok(raw) = std::env::var("SPEED_DEBUG_RUN_DIR") {
            let dest = Path::new(&raw);
            if super::diagnostic_session::valid_debug_path(dest) && secure(dest).is_ok() {
                super::publish_file::publish_bytes_guarded(
                    &bytes,
                    &dest.join("operation-result.json"),
                    Some(0o600),
                    false,
                    &mut || secure(dest).map(|_| ()),
                )?;
            }
        }
    }
    Ok(outcome.into())
}
pub fn run(args: &[String]) -> i32 {
    if let [action, path, operation, owner] = args {
        if action == "verify" {
            let result = fs::read_to_string(path)
                .and_then(|raw| super::remote_ops::read_result(&raw, operation, "ok"));
            return match result {
                Ok(fields)
                    if operation == "run-state-cleanup"
                        && fields[6] == "true"
                        && fields[7] == "true" =>
                {
                    0
                }
                Ok(fields)
                    if operation == "install-auto-restore"
                        && fields[0] == *owner
                        && owner != "-" =>
                {
                    0
                }
                _ => 1,
            };
        }
    }
    match execute(args) {
        Ok(outcome) => {
            println!("{outcome}");
            0
        }
        Err(e) => {
            eprintln!("OPERATION_RESULT unavailable: {e}; original work unchanged");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_facts_and_exit_codes_only() {
        let mut s = State::default();
        assert_eq!(s.outcome(), "pending");
        s.finish(0);
        assert_eq!(s.outcome(), "success");
        s.report("cleanup_failed");
        assert_eq!(s.outcome(), "partial");
        s.finish(1);
        s.finish(0);
        assert_eq!(s.outcome(), "failed");
    }
    #[test]
    fn failed_report_cannot_write_outside_result_scope() {
        assert!(mark_unavailable(Path::new("/data/local/tmp")).is_err());
        let mut s = State::default();
        s.report("report_channel_unavailable");
        s.finish(0);
        assert_eq!(s.outcome(), "partial");
    }
    #[test]
    fn cancellation_is_not_partial() {
        for rc in [130, 137, 143] {
            let mut s = State::default();
            s.report("failure");
            s.finish(rc);
            assert_eq!(s.outcome(), "cancelled");
        }
    }
    #[test]
    fn bounded_reasons_preserve_failure_count() {
        let mut s = State::default();
        for i in 0..100 {
            s.report(&format!("failure_{i}"));
        }
        assert_eq!(s.reasons.len(), 64);
        assert_eq!(s.reports, 100);
        s.report("report_channel_unavailable");
        s.report("other_failure");
        assert!(s.reasons.iter().any(|s| s == "report_channel_unavailable"));
        s.finish(0);
        assert_eq!(s.outcome(), "partial");
    }
}

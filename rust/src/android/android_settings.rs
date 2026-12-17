//! Per-user Android settings and the screen timeout recovery record.
//! After sending a write, a lost acknowledgement is never grounds for replay.
use crate::speedscan::{command_lifecycle as life, publish_file};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, i32>;
const ORIGINAL: &str = ".screen_timeout_orig";
const REQUEST: &str = ".screen_timeout_requested";
const APPLIED: &str = ".screen_timeout_applied";
const USER: &str = ".screen_timeout_user";
const UNCERTAIN: &str = ".screen_timeout_dex_uncertain";
const TIMEOUT: &str = "screen_off_timeout";

fn decimal(s: &str) -> Result<i32> {
    let number = s.parse::<i32>().map_err(|_| 2)?;
    if number < 0 || number.to_string() != s {
        return Err(2);
    }
    Ok(number)
}
fn deadline(input: &str, default: u64) -> u64 {
    input
        .parse()
        .ok()
        .filter(|v| *v > 0)
        .unwrap_or(default)
        .min(5000)
}
fn command(args: &[&str], ms: u64) -> io::Result<String> {
    // Older Android Binder services reject a socket as cmd's stdout.
    // Use a one-way pipe, bounded by the same deadline as the child.
    use speedbackup_native_rs::{poll, PollFd, POLLIN};
    let (mut reader, writer) = io::pipe()?;
    let mut cmd = Command::new("/system/bin/cmd");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::null());
    life::parent_guard(&mut cmd);
    let until = Instant::now() + Duration::from_millis(ms);
    let mut child = life::OwnedChild::spawn(&mut cmd)?;
    drop(cmd);
    let mut out = Vec::new();
    let mut block = [0u8; 4096];
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut fd = PollFd {
            fd: reader.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        let ms = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
        // SAFETY: fd is a single live pollfd and reader is the only consumer.
        let ready = unsafe { poll(&mut fd, 1, ms) };
        if ready == 0 {
            continue;
        }
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let count = match reader.read(&mut block) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if count == 0 {
            break;
        }
        if out.len() + count > 65536 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        out.extend_from_slice(&block[..count]);
    }
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() || !life::wait_checked(&mut child, left, || Ok(()))?.success() {
        return Err(io::Error::other("settings command failed"));
    }
    Ok(String::from_utf8(out)
        .map_err(io::Error::other)?
        .trim_end_matches(['\r', '\n'])
        .to_owned())
}
struct Provider<'a> {
    socket: &'a str,
    get_ms: u64,
    put_ms: u64,
}
impl Provider<'_> {
    fn call(
        &self,
        op: &str,
        user: &str,
        ns: &str,
        key: &str,
        value: Option<&str>,
    ) -> Result<String> {
        if user != "current" {
            decimal(user)?;
        }
        let ms = if value.is_some() {
            self.put_ms
        } else {
            self.get_ms
        };
        let mut request = vec![user.to_owned(), ms.to_string()];
        if op.starts_with("settings") {
            request.extend([ns.to_owned(), key.to_owned()])
        }
        if let Some(v) = value {
            request.push(v.to_owned())
        }
        if !self.socket.is_empty() {
            match crate::unixsock::settings(self.socket, op, &request, ms + 1000) {
                Ok((0, body)) => {
                    return String::from_utf8(body)
                        .map(|s| s.trim_end_matches(['\r', '\n']).to_owned())
                        .map_err(|_| 74)
                }
                // A confirmed not-started reply or a failed connect cannot have performed a write.
                Ok((69, _)) | Err(69) => {}
                Ok((rc, _)) | Err(rc) => return Err(rc),
            }
        }
        // Startup and final recovery can run outside the RootDaemon lifetime.
        let mut args = if op == "displayTimeoutUser" {
            vec!["activity", "get-current-user"]
        } else {
            vec![
                "settings",
                "--user",
                user,
                if value.is_some() { "put" } else { "get" },
                ns,
                key,
            ]
        };
        if let Some(v) = value {
            args.push(v)
        }
        command(&args, ms).map_err(|_| 74)
    }
}
trait Screen {
    fn current(&self) -> Result<String>;
    fn get(&self, user: &str) -> Result<i32>;
    fn put(&self, user: &str, value: i32) -> Result<()>;
}
impl Screen for Provider<'_> {
    fn current(&self) -> Result<String> {
        let v = self.call("displayTimeoutUser", "current", "", "", None)?;
        decimal(&v)?;
        Ok(v)
    }
    fn get(&self, user: &str) -> Result<i32> {
        decimal(&self.call("displayTimeoutGet", user, "system", TIMEOUT, None)?)
    }
    fn put(&self, user: &str, value: i32) -> Result<()> {
        let result = self.call(
            "displayTimeoutPut",
            user,
            "system",
            TIMEOUT,
            Some(&value.to_string()),
        )?;
        if !result.is_empty() && result != value.to_string() {
            return Err(74);
        }
        Ok(())
    }
}
struct Lease<'a> {
    root: &'a Path,
    provider: &'a dyn Screen,
}
impl Lease<'_> {
    fn record(&self, key: &str, v: &str) -> Result<()> {
        publish_file::publish_bytes_guarded(
            format!("{v}\n").as_bytes(),
            &self.root.join(key),
            Some(0o600),
            false,
            &mut || Ok(()),
        )
        .map_err(|_| 1)?;
        File::open(self.root)
            .and_then(|f| f.sync_all())
            .map_err(|_| 1)
    }
    fn load(&self, key: &str) -> Result<Option<i32>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0o4000)
            .open(self.root.join(key))
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(1),
        };
        if !file.metadata().map_err(|_| 1)?.is_file() {
            return Err(1);
        }
        let mut data = String::new();
        file.take(32).read_to_string(&mut data).map_err(|_| 1)?;
        if data.len() >= 32 {
            return Err(1);
        }
        decimal(data.trim_end_matches('\n')).map(Some)
    }
    fn clear(&self) -> Result<()> {
        for name in [
            ORIGINAL,
            APPLIED,
            REQUEST,
            ".screen_timeout_backend",
            ".screen_timeout_session_id",
        ] {
            match fs::remove_file(self.root.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(1),
            }
        }
        if self.root.is_dir() {
            File::open(self.root)
                .and_then(|f| f.sync_all())
                .map_err(|_| 1)?;
        }
        Ok(())
    }
    fn write(&self, user: &str, value: i32) -> Result<()> {
        // Arm before dispatch. If killed between send and acknowledgement,
        // stale-run recovery checks the old daemon before comparing values.
        self.record(
            UNCERTAIN,
            &format!("user={user}\ntarget={value}\nresult=unknown"),
        )?;
        let result = self.provider.put(user, value);
        // Retire only on acknowledgement or an explicit pre-write rejection.
        if matches!(result, Ok(()) | Err(2 | 69 | 75)) {
            self.retire_marker()?;
        }
        result
    }
    fn retire_marker(&self) -> Result<()> {
        if let Err(error) = fs::remove_file(self.root.join(UNCERTAIN)) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(74);
            }
        }
        File::open(self.root)
            .and_then(|f| f.sync_all())
            .map_err(|_| 74)
    }
    fn retire_verified(&self) -> Result<()> {
        self.clear()?;
        if let Err(err) = fs::remove_file(self.root.join(USER)) {
            if err.kind() != io::ErrorKind::NotFound {
                return Err(1);
            }
        }
        self.retire_marker()
    }
    fn start(&self, requested: i32, default: i32, policy: &str) -> Result<String> {
        if self.load(ORIGINAL)?.is_some() {
            return Err(75);
        }
        let user = self.provider.current()?;
        let current = self.provider.get(&user)?;
        let original = if current == requested
            && !matches!(
                policy.to_ascii_lowercase().as_str(),
                "keep" | "0" | "false" | "no"
            ) {
            default
        } else {
            current
        };
        self.clear()?;
        self.record(USER, &user)?;
        self.record(REQUEST, &requested.to_string())?;
        self.record(ORIGINAL, &original.to_string())?;
        if let Err(rc) = self.write(&user, requested) {
            if matches!(rc, 2 | 69 | 75) {
                self.clear()?;
            }
            return Err(rc);
        }
        let applied = self.provider.get(&user)?;
        if applied != requested {
            // A concurrent settings change belongs to the user. Never replace it.
            self.clear()?;
            return Err(1);
        }
        self.record(APPLIED, &applied.to_string())?;
        Ok(format!("{original} {user}"))
    }
    fn finish(&self, requested: i32, cached: Option<(i32, i32, String)>) -> Result<String> {
        let (orig, applied, user) = match cached {
            Some((orig, applied, user)) => {
                // Persist cached restore intent before an uncertain provider write.
                if self.load(ORIGINAL)?.is_none() {
                    self.record(ORIGINAL, &orig.to_string())?;
                }
                if user != "current" {
                    self.record(USER, &user)?;
                }
                self.record(APPLIED, &applied.to_string())?;
                (orig, applied, user)
            }
            None => {
                let Some(orig) = self.load(ORIGINAL)? else {
                    self.clear()?;
                    return Ok("idle".into());
                };
                let applied = match self.load(APPLIED)? {
                    Some(v) => v,
                    None => self.load(REQUEST)?.unwrap_or(requested),
                };
                let user = self
                    .load(USER)?
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "current".into());
                (orig, applied, user)
            }
        };
        let user = if user == "current" {
            let id = self
                .load(USER)?
                .map(|id| id.to_string())
                .map(Ok)
                .unwrap_or_else(|| self.provider.current())?;
            decimal(&id)?;
            self.record(USER, &id)?;
            id
        } else {
            user
        };
        let current = self.provider.get(&user)?;
        let state = if current != applied && current != orig {
            "external"
        } else {
            if current != orig {
                self.write(&user, orig)?;
                if self.provider.get(&user)? != orig {
                    return Err(1);
                }
            }
            "restored"
        };
        self.clear()?;
        Ok(state.into())
    }
}

impl Lease<'_> {
    fn recover_uncertain(&self) -> Result<String> {
        let marker = self.root.join(UNCERTAIN);
        if !marker.try_exists().map_err(|_| 1)? {
            return Ok("idle".into());
        }
        let pid = self.root.join(".speedbackup_root_daemon.pid");
        if pid.try_exists().map_err(|_| 1)? {
            let pid = fs::read_to_string(pid)
                .map_err(|_| 1)?
                .trim()
                .parse::<u32>()
                .map_err(|_| 1)?;
            match fs::read(format!("/proc/{pid}/cmdline")) {
                Ok(data)
                    if String::from_utf8_lossy(&data)
                        .contains("com.xayah.dex.SpeedBackupRootDaemon") =>
                {
                    return Err(75)
                }
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(1),
                _ => {}
            }
        }
        let mut data = String::new();
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0o4000)
            .open(&marker)
            .map_err(|_| 1)?;
        if !file.metadata().map_err(|_| 1)?.is_file() {
            return Err(1);
        }
        file.take(256).read_to_string(&mut data).map_err(|_| 1)?;
        if data.len() >= 256 {
            return Err(1);
        }
        if data == "result=verified\n" {
            self.retire_verified()?;
            return Ok("verified".into());
        }
        let mut user = None;
        let mut target = None;
        for line in data.lines() {
            match line.split_once('=') {
                Some(("user", v)) if user.is_none() => user = Some(v),
                Some(("target", v)) if target.is_none() => target = Some(decimal(v)?),
                Some(("result", "unknown")) => {}
                _ => return Err(1),
            }
        }
        let pinned = self.load(USER)?;
        let user = match user.ok_or(1)? {
            "current" => pinned.ok_or(1)?,
            v => decimal(v)?,
        };
        if pinned.is_some_and(|id| id != user) {
            return Err(1);
        }
        let user = user.to_string();
        let target = target.ok_or(1)?;
        let orig = self.load(ORIGINAL)?.ok_or(1)?;
        let current = self.provider.get(&user)?;
        let previous = self.load(APPLIED)?.or(self.load(REQUEST)?);
        let status = if current == target || previous == Some(current) {
            if current != orig {
                self.provider.put(&user, orig)?;
                if self.provider.get(&user)? != orig {
                    return Err(1);
                }
            }
            "restored"
        } else {
            "external"
        };
        // A crash during retirement must not turn a verified transaction
        // back into a settings write on the next launch.
        self.record(UNCERTAIN, "result=verified")?;
        self.retire_verified()?;
        Ok(status.into())
    }
}
pub(crate) fn default_ime(socket: &str, user: &str) -> Result<String> {
    Provider {
        socket,
        get_ms: 2000,
        put_ms: 4000,
    }
    .call("settingsGet", user, "secure", "default_input_method", None)
}
pub(crate) fn locales(socket: &str) -> String {
    let provider = Provider {
        socket,
        get_ms: 2000,
        put_ms: 4000,
    };
    match provider.call("settingsGet", "current", "system", "system_locales", None) {
        Ok(v) if !v.is_empty() && v != "null" => v,
        _ => crate::speedscan::diagnostic_session::property("persist.sys.locale"),
    }
}

pub(crate) struct InputServices {
    socket: String,
    user: String,
    access: Option<String>,
    ime: Option<String>,
}
fn component(s: &str) -> bool {
    s.split_once('/').is_some_and(|(package, class)| {
        !class.is_empty()
            && !package.is_empty()
            && package
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_'))
            && class
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '$'))
    })
}
impl InputServices {
    pub(crate) fn capture(socket: String, selected: impl FnOnce(&str) -> bool) -> Result<Self> {
        let provider = Provider {
            socket: &socket,
            get_ms: 2000,
            put_ms: 4000,
        };
        let user = provider.current()?;
        let get = |key| {
            provider
                .call("settingsGet", &user, "secure", key, None)
                .ok()
        };
        // Keep the provider's list opaque. OEM names and empty separators are valid here.
        let (access, ime) = speedbackup_native_rs::read_pair(
            || get("enabled_accessibility_services"),
            || get("default_input_method"),
        )
        .map_err(|_| 74)?;
        let access =
            access.filter(|s| !s.is_empty() && s != "null" && !s.chars().any(char::is_control));
        let ime =
            ime.filter(|s| component(s) && s.split_once('/').is_some_and(|(p, _)| selected(p)));
        Ok(Self {
            socket,
            user,
            access,
            ime,
        })
    }
    fn restore(&mut self) {
        let p = Provider {
            socket: &self.socket,
            get_ms: 2000,
            put_ms: 4000,
        };
        let put =
            |key: &str, value: &str| p.call("settingsPut", &self.user, "secure", key, Some(value));
        if let Some(a) = self.access.take() {
            if put("enabled_accessibility_services", &a)
                .and_then(|_| put("accessibility_enabled", "1"))
                .is_err()
            {
                eprintln!("INPUT_RESTORE_FAILED accessibility");
            }
        }
        if let Some(ime) = self.ime.take() {
            for action in ["enable", "set"] {
                // Android 9 has no --user option. Never issue an implicit-user
                // command after a switch away from the captured user.
                let result = if matches!(std::env::var("sdk").as_deref(), Ok("26" | "27" | "28")) {
                    if p.current().as_ref() != Ok(&self.user) {
                        eprintln!("INPUT_RESTORE_SKIPPED user_changed");
                        break;
                    }
                    command(&["input_method", "ime", action, &ime], 4000)
                } else {
                    command(
                        &["input_method", "ime", action, "--user", &self.user, &ime],
                        4000,
                    )
                };
                if result.is_err() {
                    eprintln!("INPUT_RESTORE_FAILED ime {action}");
                }
            }
            if put("default_input_method", &ime).is_err() {
                eprintln!("INPUT_RESTORE_FAILED default ime");
            }
        }
    }
}
impl Drop for InputServices {
    fn drop(&mut self) {
        self.restore();
    }
}
#[test]
fn valid_service_components() {
    assert!(component("com.vendor.keys/.IME$Service"));
    for s in ["null", "/", "--user/0", "com.app/.Test\n", "a/b/c", "a/"] {
        assert!(!component(s));
    }
}

pub(crate) fn dispatch(args: &[String]) -> Result<String> {
    let [socket, mode, rest @ ..] = args else {
        return Err(2);
    };
    if matches!(mode.as_str(), "get" | "put") {
        let [user, ns, key, value] = rest else {
            return Err(2);
        };
        if !matches!(
            (ns.as_str(), key.as_str()),
            ("system", "system_locales")
                | (
                    "secure",
                    "enabled_accessibility_services"
                        | "accessibility_enabled"
                        | "default_input_method"
                )
        ) {
            return Err(2);
        }
        let p = Provider {
            socket,
            get_ms: 2000,
            put_ms: 4000,
        };
        return if mode == "get" {
            p.call("settingsGet", user, ns, key, None)
        } else {
            p.call("settingsPut", user, ns, key, Some(value))
                .map(|_| String::new())
        };
    }
    let [root, get, put, requested, opts @ ..] = rest else {
        return Err(2);
    };
    let root = Path::new(root);
    if !root.is_absolute() || root.parent().is_none() || root.is_symlink() {
        return Err(2);
    }
    let provider = Provider {
        socket,
        get_ms: deadline(get, 2000),
        put_ms: deadline(put, 5000),
    };
    let lease = Lease {
        root,
        provider: &provider,
    };
    if mode == "recover" {
        return lease.recover_uncertain();
    }
    if root.join(UNCERTAIN).try_exists().map_err(|_| 1)? {
        return Err(74);
    }
    let req = decimal(requested)?;
    match (mode.as_str(), opts) {
        ("start", [default, policy]) => lease.start(req, decimal(default).unwrap_or(15000), policy),
        ("finish", []) => lease.finish(req, None),
        ("snapshot", []) => {
            let orig = lease.load(ORIGINAL)?.ok_or(1)?;
            let applied = lease.load(APPLIED)?.or(lease.load(REQUEST)?).unwrap_or(req);
            let user = lease
                .load(USER)?
                .map(|id| id.to_string())
                .unwrap_or_else(|| "current".into());
            Ok(format!("{orig} {applied} {user}"))
        }
        ("cached", [original, applied, user]) => {
            if user != "current" {
                decimal(user)?;
            }
            let orig = decimal(original)?;
            if lease.load(ORIGINAL)?.is_some_and(|v| v != orig) {
                return Err(1);
            }
            lease.finish(req, Some((orig, decimal(applied)?, user.clone())))
        }
        _ => Err(2),
    }
}
pub(crate) fn run(args: &[String]) -> i32 {
    match dispatch(args) {
        Ok(line) if line.is_empty() => 0,
        Ok(line) => {
            if writeln!(io::stdout().lock(), "{line}").is_ok() {
                0
            } else {
                1
            }
        }
        Err(rc) => rc,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Fake {
        value: Cell<i32>,
        writes: Cell<u32>,
        lost: Cell<bool>,
    }
    impl Screen for Fake {
        fn current(&self) -> Result<String> {
            Ok("11".into())
        }
        fn get(&self, user: &str) -> Result<i32> {
            assert_eq!(user, "11");
            Ok(self.value.get())
        }
        fn put(&self, user: &str, v: i32) -> Result<()> {
            assert_eq!(user, "11");
            self.value.set(v);
            self.writes.set(self.writes.get() + 1);
            if self.lost.get() {
                Err(74)
            } else {
                Ok(())
            }
        }
    }
    #[test]
    fn timeout_lifecycle() -> Result<()> {
        let root = std::env::temp_dir().join(format!("screen-test-{}", std::process::id()));
        fs::create_dir(&root).map_err(|_| 1)?;
        let provider = Fake {
            value: Cell::new(30000),
            writes: Cell::new(0),
            lost: Cell::new(false),
        };
        let lease = Lease {
            root: &root,
            provider: &provider,
        };
        assert_eq!(lease.start(99999, 15000, "keep")?, "30000 11");
        assert_eq!(lease.start(99999, 15000, "keep"), Err(75));
        assert_eq!(lease.finish(99999, None)?, "restored");
        assert_eq!(provider.value.get(), 30000);
        lease.start(99999, 15000, "keep")?;
        provider.value.set(20000);
        assert_eq!(lease.finish(99999, None)?, "external");
        assert_eq!(provider.value.get(), 20000);
        provider.lost.set(true);
        assert_eq!(lease.start(99999, 15000, "keep"), Err(74));
        assert!(root.join(UNCERTAIN).is_file());
        assert_eq!(provider.writes.get(), 4);
        provider.lost.set(false);
        lease.recover_uncertain()?;
        assert_eq!(provider.value.get(), 20000);
        assert_eq!(provider.writes.get(), 5);
        // Recovery interrupted after verification but before marker removal.
        lease.record(UNCERTAIN, "result=verified")?;
        assert_eq!(lease.recover_uncertain()?, "verified");
        assert_eq!(provider.writes.get(), 5);
        fs::remove_dir(root).map_err(|_| 1)?;
        Ok(())
    }
}

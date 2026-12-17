//! The watcher publishes an atomic, read-only snapshot shared by all workers.
use super::root;
use std::{fs::OpenOptions, io::Read, os::unix::fs::OpenOptionsExt, path::Path};

fn read(path: &str, limit: u64) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut data = String::new();
    file.take(limit + 1).read_to_string(&mut data).ok()?;
    (data.len() as u64 <= limit).then_some(data)
}

#[derive(Debug, PartialEq)]
enum State {
    Playing,
    Idle,
    Unknown,
    Stale(String),
}
fn parse(data: &str, user: &str, pkg: &str, owner: impl FnOnce(u32) -> bool) -> State {
    let malformed = || State::Stale("format".into());
    if !data.ends_with('\n') {
        return malformed();
    }
    let mut lines = data.lines();
    let Some(header) = lines.next() else {
        return malformed();
    };
    let mut fields = header.split_ascii_whitespace();
    if fields.next() != Some("AUDIO_PLAYBACK_V1") {
        return malformed();
    }
    let Some(pid) = fields
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|p| *p > 1)
    else {
        return malformed();
    };
    if fields.next() != Some(user) {
        return malformed();
    }
    let ready = fields.next();
    if fields.next().is_some() {
        return malformed();
    }
    if !owner(pid) {
        return State::Stale(format!("pid:{pid}"));
    }
    match ready {
        Some("ready") if lines.any(|line| line == pkg) => State::Playing,
        Some("ready") => State::Idle,
        Some("unknown") => State::Unknown,
        _ => malformed(),
    }
}

struct Watch<'a> {
    socket: &'a str,
    user: &'a str,
    file: &'a str,
    pid_file: &'a str,
}
impl Watch<'_> {
    fn snapshot(&self, pkg: &str) -> State {
        let recorded = read(self.pid_file, 64).and_then(|v| v.trim().parse::<u32>().ok());
        let Some(data) = read(self.file, 1024 * 1024) else {
            return State::Stale(format!("missing:{}", recorded.unwrap_or_default()));
        };
        parse(&data, self.user, pkg, |pid| {
            let Some(start) = root::birth(pid) else {
                return false;
            };
            if recorded.is_some_and(|owner| owner != pid) {
                return false;
            }
            let id = format!("{}.identity", self.pid_file);
            if Path::new(&id).exists()
                && !read(&id, 128).is_some_and(|v| v.trim() == format!("{pid} {start}"))
            {
                return false;
            }
            recorded == Some(pid) || !Path::new(self.pid_file).exists()
        })
    }
    fn start(&self) -> bool {
        let client = root::Client {
            socket: self.socket,
        };
        client
            .args(
                "hiddenapi",
                "audioPlaybackWatch",
                &[self.user.to_owned(), self.file.to_owned()],
            )
            .is_ok_and(|reply| {
                reply.code == 0
                    && reply.body.starts_with(b"AUDIO_PLAYBACK_WATCH ready ")
                    && Path::new(self.file).is_file()
            })
    }
    fn check(&self, pkg: &str, last: &mut String) -> State {
        let mut state = self.snapshot(pkg);
        if let State::Stale(reason) = &state {
            let now = std::fs::read_to_string("/proc/uptime")
                .ok()
                .and_then(|v| v.split('.').next()?.parse::<u64>().ok());
            if retry(last, reason, now) {
                self.start();
                state = self.snapshot(pkg);
            }
        }
        if matches!(state, State::Playing | State::Idle) {
            last.clear()
        }
        state
    }
}

// Suppress retries for the same stale publication briefly, including across
// separate CLI probes. A changed reason or a restarted daemon bypasses the delay.
fn retry(last: &mut String, reason: &str, now: Option<u64>) -> bool {
    let Some(now) = now else {
        last.clear();
        return true;
    };
    if let Some((stamp, previous)) = last.split_once('|') {
        if previous == reason
            && stamp
                .parse::<u64>()
                .ok()
                .and_then(|at| now.checked_sub(at))
                .is_some_and(|age| age < 3)
        {
            return false;
        }
    }
    *last = format!("{now}|{reason}");
    true
}
#[test]
fn cooldown_allows_recovery() {
    let mut last = String::new();
    assert!(retry(&mut last, "missing:0", Some(100)));
    assert!(!retry(&mut last, "missing:0", Some(102)));
    assert!(retry(&mut last, "missing:0", Some(103)));
    assert!(retry(&mut last, "pid:25", Some(103)));
    assert!(retry(&mut last, "pid:25", Some(1)));
}

#[derive(Default)]
pub(in super::super) struct Playback {
    previous: String,
    warned: bool,
}
impl Playback {
    pub(in super::super) fn blocks(&mut self, pkg: &str) -> super::Result<bool> {
        let socket = std::env::var("SB_ROOT_SOCKET").unwrap_or_default();
        let user = root::current_user();
        let file = std::env::var("_AUDIO_PLAYBACK_FILE").unwrap_or_default();
        let pid_file = std::env::var("_ROOT_DAEMON_PID_FILE").unwrap_or_default();
        let state = if file.ends_with(&format!("/.audio_playback_{user}")) && !pid_file.is_empty() {
            Watch {
                socket: &socket,
                user: &user,
                file: &file,
                pid_file: &pid_file,
            }
            .check(pkg, &mut self.previous)
        } else {
            State::Unknown
        };
        if matches!(state, State::Unknown | State::Stale(_)) && !self.warned {
            super::ui("0", "音訊狀態無法確認，本輪不做播放保護")?;
            self.warned = true;
        }
        Ok(state == State::Playing)
    }
}
pub(super) fn run(args: &[String]) -> i32 {
    let [socket, user, file, pid_file, pkg, previous] = args else {
        return 2;
    };
    if !user.parse::<u32>().is_ok_and(|n| n <= i32::MAX as u32)
        || !file.ends_with(&format!("/.audio_playback_{user}"))
    {
        return 2;
    }
    let watch = Watch {
        socket,
        user,
        file,
        pid_file,
    };
    if pkg.is_empty() {
        return i32::from(!watch.start());
    }
    let mut last = previous.clone();
    match watch.check(pkg, &mut last) {
        State::Playing => 0,
        State::Idle => 1,
        _ => {
            println!("{last}");
            2
        }
    }
}

#[test]
fn exact_watcher_identity_and_package() {
    let body = "AUDIO_PLAYBACK_V1 47 10 ready\ncom.test.other\ncom.music\n";
    let check = |s: &str, pkg: &str| parse(s, "10", pkg, |p| p == 47);
    assert_eq!(check(body, "com.test"), State::Idle);
    assert_eq!(check(body, "com.music"), State::Playing);
    assert_eq!(
        check(&body.replace("ready", "unknown"), "com.music"),
        State::Unknown
    );
    for wrong in [
        body.replace("47", "48"),
        body.replace("10", "0"),
        body.trim_end().into(),
        body.replace("ready", "ready other"),
    ] {
        assert!(matches!(check(&wrong, "com.music"), State::Stale(_)));
    }
}

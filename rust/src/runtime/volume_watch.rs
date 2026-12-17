//! Event-driven display controls. Only keypad volume-down/up presses are acted on.
use speedbackup_native_rs::{
    inotify_add_watch, inotify_init1, poll, PollFd, IN_ATTRIB, IN_CLOEXEC, IN_CREATE,
    IN_DELETE_SELF, IN_IGNORED, IN_MOVED_TO, IN_MOVE_SELF, IN_NONBLOCK, O_NOFOLLOW_NATIVE, POLLIN,
};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Key {
    Up,
    Down,
    Unavailable,
}

const DOWN: u8 = 1 << 2;
const UP: u8 = 1 << 3;
// Linux arm64 input_event is two 64-bit time fields followed by type/code/value.
fn press(event: &[u8]) -> Option<Key> {
    if event.len() != 24 || event[16..18] != 1u16.to_ne_bytes() || event[20..] != 1i32.to_ne_bytes()
    {
        return None;
    }
    match u16::from_ne_bytes([event[18], event[19]]) {
        115 => Some(Key::Up),
        114 => Some(Key::Down),
        _ => None,
    }
}

fn volume_device(path: &Path) -> Option<(File, u8)> {
    extern "C" {
        fn ioctl(fd: i32, request: std::ffi::c_ulong, argp: *mut std::ffi::c_void) -> i32;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(IN_NONBLOCK | IN_CLOEXEC | O_NOFOLLOW_NATIVE)
        .open(path)
        .ok()?;
    if !file.metadata().ok()?.file_type().is_char_device() {
        return None;
    }
    let mut keys = [0u8; 96];
    // EVIOCGBIT(EV_KEY, 96), including devices implementing only one direction.
    if unsafe { ioctl(file.as_raw_fd(), 0x80604521, keys.as_mut_ptr().cast()) } < 15 {
        return None;
    }
    let mask = keys[14] & (UP | DOWN);
    if mask == 0 {
        return None;
    }
    // Ask evdev to filter at the source. Older kernels may lack EVIOCSMASK.
    #[repr(C)]
    struct Mask {
        kind: u32,
        bytes: u32,
        ptr: u64,
    }
    keys.fill(0);
    keys[14] = mask;
    let mut filter = Mask {
        kind: 1,
        bytes: 96,
        ptr: keys.as_ptr() as u64,
    };
    unsafe {
        ioctl(
            file.as_raw_fd(),
            0x40104593,
            std::ptr::from_mut(&mut filter).cast(),
        );
    }
    Some((file, mask))
}

struct Monitor {
    changes: File,
    state_watch: i32,
    devices: Vec<File>,
    polls: Vec<PollFd>,
}
fn interest(file: &File) -> PollFd {
    PollFd {
        fd: file.as_raw_fd(),
        events: POLLIN,
        revents: 0,
    }
}
impl Monitor {
    fn open(state: &Path) -> io::Result<Self> {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let changes = unsafe { File::from_raw_fd(fd) };
        let marker = CString::new(state.as_os_str().as_encoded_bytes())?;
        let state_watch =
            unsafe { inotify_add_watch(fd, marker.as_ptr(), IN_DELETE_SELF | IN_MOVE_SELF) };
        const DELETE: u32 = 0x200;
        const MOVED_FROM: u32 = 0x40;
        if state_watch < 0
            || unsafe {
                inotify_add_watch(
                    fd,
                    c"/dev/input".as_ptr(),
                    IN_CREATE
                        | IN_MOVED_TO
                        | IN_ATTRIB
                        | DELETE
                        | MOVED_FROM
                        | IN_DELETE_SELF
                        | IN_MOVE_SELF,
                )
            } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut watcher = Self {
            changes,
            state_watch,
            devices: Vec::new(),
            polls: Vec::new(),
        };
        watcher.scan()?;
        if watcher.devices.is_empty() {
            return Err(io::Error::other("volume up unavailable"));
        }
        Ok(watcher)
    }
    fn scan(&mut self) -> io::Result<()> {
        self.devices.clear();
        self.polls.clear();
        self.polls.push(interest(&self.changes));
        let mut supported = 0;
        for e in fs::read_dir("/dev/input")? {
            let entry = e?;
            let name = entry.file_name();
            let Some(id) = name.as_encoded_bytes().strip_prefix(b"event") else {
                continue;
            };
            if id.is_empty() || !id.iter().all(u8::is_ascii_digit) {
                continue;
            }
            if let Some((file, mask)) = volume_device(&entry.path()) {
                supported |= mask;
                self.polls.push(interest(&file));
                self.devices.push(file);
            }
        }
        if supported & UP == 0 {
            self.suspend();
        }
        Ok(())
    }
    // Never arm volume-down by itself. Keep inotify alive while nodes are
    // renumbered, and remove failed descriptors before blocking again.
    fn suspend(&mut self) {
        self.devices.clear();
        self.polls.truncate(1);
    }
    fn next(&mut self) -> io::Result<Option<Key>> {
        loop {
            if unsafe { poll(self.polls.as_mut_ptr(), self.polls.len() as _, -1) } < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if self.polls[0].revents != 0 {
                let mut b = [0u8; 4096];
                let n = self.changes.read(&mut b)?;
                let mut records = &b[..n];
                while records.len() >= 16 {
                    let i = |p| {
                        u32::from_ne_bytes([
                            records[p],
                            records[p + 1],
                            records[p + 2],
                            records[p + 3],
                        ])
                    };
                    if i(0) as i32 == self.state_watch {
                        return Ok(None);
                    }
                    if i(4) & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF) != 0 {
                        return Err(io::Error::other("input directory gone"));
                    }
                    records = records
                        .get(16 + i(12) as usize..)
                        .ok_or_else(|| io::Error::other("invalid watch frame"))?;
                }
                let was_armed = !self.devices.is_empty();
                self.scan()?;
                if was_armed && self.devices.is_empty() {
                    return Ok(Some(Key::Unavailable));
                }
                continue;
            }
            let mut pressed = None;
            for (fd, file) in self.polls[1..].iter().zip(&mut self.devices) {
                if fd.revents == 0 {
                    continue;
                }
                if fd.revents != POLLIN {
                    self.suspend();
                    return Ok(Some(Key::Unavailable));
                }
                let mut buf = [0u8; 24 * 32];
                match file.read(&mut buf) {
                    Ok(n) if n > 0 && n % 24 == 0 => {
                        for frame in buf[..n].chunks_exact(24) {
                            if let Some(k) = press(frame) {
                                pressed = Some(k);
                            }
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue
                    }
                    Err(e) if e.raw_os_error() == Some(19) => {
                        self.suspend();
                        return Ok(Some(Key::Unavailable));
                    }
                    Ok(0) => {
                        self.suspend();
                        return Ok(Some(Key::Unavailable));
                    }
                    Err(e) => return Err(e),
                    _ => return Err(io::Error::other("invalid volume frame")),
                }
            }
            if pressed.is_some() {
                return Ok(pressed);
            }
        }
    }
}
fn log(path: &str, offset: i64, text: &str) {
    if path.is_empty() || path == "/dev/null" {
        return;
    }
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let t = (t + offset).rem_euclid(86400);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let line = format!(
            "[{:02}:{:02}:{:02}] {text}\n",
            t / 3600,
            t / 60 % 60,
            t % 60
        );
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn run(args: &[String]) -> i32 {
    let [state, mode, classpath, app, base, main_log, offset] = args else {
        return 2;
    };
    let offset = offset
        .parse()
        .ok()
        .filter(|n: &i64| n.abs_diff(0) <= 86400)
        .unwrap_or(0);
    let path = Path::new(state);
    let Ok(marker) = path.symlink_metadata() else {
        return 1;
    };
    if !marker.is_file() || !Path::new(app).is_absolute() {
        return 2;
    }
    let active = || {
        path.symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.dev() == marker.dev() && m.ino() == marker.ino())
    };
    let mut monitor = match Monitor::open(path) {
        Ok(m) => m,
        Err(e) => {
            log(
                main_log,
                offset,
                &format!("DISPLAY_VOLUME_WATCH_SKIP error={e}"),
            );
            return 1;
        }
    };
    if !active() || io::stdout().write_all(b"1\n").is_err() {
        return 1;
    }
    log(
        main_log,
        offset,
        &format!(
            "DISPLAY_VOLUME_WATCH_START backend=rust devices={} displayMode={mode}",
            monitor.devices.len()
        ),
    );
    while active() {
        let event = monitor.next();
        if !active() {
            break;
        }
        let (action, button, value) = match &event {
            Ok(Some(Key::Up)) => ("screen_on", "vol+", "2"),
            Ok(Some(Key::Down)) => ("display_off", "vol-", mode.as_str()),
            Ok(Some(Key::Unavailable)) => ("screen_on", "waiting_for_volume_up", "2"),
            Ok(None) => break,
            Err(e) => {
                log(
                    main_log,
                    offset,
                    &format!("DISPLAY_VOLUME_WATCH_STOP error={e}"),
                );
                ("screen_on", "unavailable", "2")
            }
        };
        let mut child = Command::new(app);
        crate::speedscan::command_lifecycle::parent_guard(&mut child);
        let result = child
            .env("CLASSPATH", classpath)
            .args([
                base.as_str(),
                "com.xayah.dex.HiddenApiUtil",
                "setDisplayPowerMode",
                value,
            ])
            .stdin(Stdio::null())
            .output();
        let (rc, reply) = match result {
            Ok(r) => (
                r.status.code().unwrap_or(1),
                String::from_utf8_lossy(&r.stdout).trim_end().to_owned()
                    + String::from_utf8_lossy(&r.stderr).trim_end(),
            ),
            Err(_) => (127, "launch_failed".to_owned()),
        };
        log(
            main_log,
            offset,
            &format!(
                "DISPLAY_VOLUME_EVENT action={action} input={button} displayRc={rc} result={reply}"
            ),
        );

        if rc == 0 {
            let _ = io::stdout().write_all(if value == "2" { b"L\n" } else { b"D\n" });
        }
        if event.is_err() {
            return 1;
        }
    }
    log(
        main_log,
        offset,
        "DISPLAY_VOLUME_WATCH_STOP reason=state_removed",
    );
    0
}
#[test]
fn volume_press_only() {
    let mut event = [0u8; 24];
    event[16] = 1;
    event[18] = 115;
    event[20] = 1;
    assert_eq!(press(&event), Some(Key::Up));
    event[18] = 114;
    assert_eq!(press(&event), Some(Key::Down));
    for i in [0, 2, 3] {
        event[20] = i;
        assert_eq!(press(&event), None);
    }
    event[20] = 1;
    event[16] = 3;
    assert_eq!(press(&event), None);
    event[16] = 1;
    event[18] = 116;
    assert_eq!(press(&event), None);
    assert_eq!(press(&event[..23]), None);
}

#[test]
fn detached_listener_still_observes_cancellation() -> io::Result<()> {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    let (change, mut cancel) = UnixStream::pair()?;
    let changes = File::from(OwnedFd::from(change));
    let (input, writer) = UnixStream::pair()?;
    let device = File::from(OwnedFd::from(input));
    let polls = vec![interest(&changes), interest(&device)];
    let mut m = Monitor {
        changes,
        state_watch: 17,
        devices: vec![device],
        polls,
    };
    drop(writer);
    assert_eq!(m.next()?, Some(Key::Unavailable));
    assert!(m.devices.is_empty());
    assert_eq!(m.polls.len(), 1);
    let mut marker = [0; 16];
    marker[..4].copy_from_slice(&17i32.to_ne_bytes());
    cancel.write_all(&marker)?;
    assert_eq!(m.next()?, None);
    Ok(())
}

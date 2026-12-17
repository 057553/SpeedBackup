//! WebDavUtil daemon state. Validate the run owner and process birth before
//! accepting a cached endpoint or handing a stop request back to eventwait.
use super::{connect_unix_socket_timeout, read_header_line, DeadlineReader};
use speedbackup_native_rs::proc_stat;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    net::Shutdown,
    os::unix::fs::{FileTypeExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[path = "../android/dex_supervisor.rs"]
mod dex_supervisor;
#[path = "webdav_runtime.rs"]
mod webdav_runtime;
pub(crate) use webdav_runtime::reason;

pub(crate) fn managed(args: &[std::ffi::OsString]) -> i32 {
    webdav_runtime::run(args)
}
pub(crate) fn supervise_root(
    dir: &Path,
    pid_file: &str,
    socket: &str,
    owner: &str,
    configure: impl FnOnce(&mut std::process::Command),
) -> io::Result<Option<u32>> {
    dex_supervisor::Watch {
        dir,
        tag: "rootdex",
        pid_file,
        socket,
        owner,
    }
    .update(true, configure)
}
pub(super) fn supervisor(args: &[String]) -> i32 {
    dex_supervisor::run(args)
}

fn write_record(path: &Path, record: &str) -> io::Result<()> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(
        ".tmp.{}.{:?}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let tmp = PathBuf::from(name);
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        writeln!(f, "{record}")?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            File::open(dir)?.sync_all()?
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn line(path: &Path) -> Option<String> {
    let mut s = String::new();
    File::open(path)
        .ok()?
        .take(4097)
        .read_to_string(&mut s)
        .ok()?;
    if s.len() > 4096 {
        return None;
    }
    if s.ends_with('\n') {
        s.pop();
    }
    (!s.contains(['\n', '\r', '\0'])).then_some(s)
}

fn birth(pid: u32) -> Option<u64> {
    if pid < 2 {
        return None;
    }
    let data = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let text = String::from_utf8_lossy(&data);
    if matches!(proc_stat::field(&text, 0)?, "Z" | "X") {
        return None;
    }
    proc_stat::starttime(&text)?.parse().ok()
}

fn cmd_matches(data: &[u8], socket: &str, owner: &str) -> bool {
    let expected = [
        "com.xayah.dex.WebDavUtil",
        "daemonunix",
        socket,
        "1800",
        owner,
    ];
    let args: Vec<_> = data.split(|b| *b == 0).collect();
    args.windows(expected.len())
        .any(|w| w.iter().zip(expected).all(|(a, b)| *a == b.as_bytes()))
}

fn probe(socket: &str) -> io::Result<bool> {
    let limit = Duration::from_secs(3);
    let deadline = Instant::now() + limit;
    let mut conn = connect_unix_socket_timeout(socket, Some(limit))?;
    conn.set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
    conn.write_all(b"encodepath\n\n\nprobe\n\n0\n")?;
    conn.shutdown(Shutdown::Write)?;
    let mut reader = BufReader::new(DeadlineReader { conn, deadline });
    if read_header_line(&mut reader)? != b"HTTP 200" {
        return Ok(false);
    }
    let len = read_header_line(&mut reader)?;
    let Some(n) = std::str::from_utf8(&len)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| *n <= 65536)
    else {
        return Ok(false);
    };
    let mut body = vec![0; n];
    reader.read_exact(&mut body)?;
    Ok(reader.read(&mut [0])? == 0)
}

struct Endpoint<'a> {
    socket: &'a str,
    owner: &'a str,
    pid_file: &'a Path,
    state: PathBuf,
    cache: PathBuf,
    out: PathBuf,
}

impl Endpoint<'_> {
    fn state_line(&self, pid: u32, start: u64) -> String {
        format!("unix|{}|{}|{pid}|{start}", self.socket, self.owner)
    }
    fn valid(&self, pid: u32, start: u64) -> bool {
        line(&self.state).is_some_and(|s| s == self.state_line(pid, start))
            || fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|v| cmd_matches(&v, self.socket, self.owner))
    }
    fn socket_ready(&self) -> bool {
        fs::symlink_metadata(self.socket).is_ok_and(|m| m.file_type().is_socket())
    }
    fn cache_line(&self, pid: u32, start: u64) -> String {
        format!("unix|{}|{pid}|{start}", self.socket)
    }
    fn fresh(&self, pid: u32, start: u64, now: u64, ttl: u64) -> bool {
        let Some(record) = line(&self.cache) else {
            return false;
        };
        let Some((ts, v)) = record.split_once('|') else {
            return false;
        };
        v == self.cache_line(pid, start)
            && ts
                .parse()
                .ok()
                .and_then(|t| now.checked_sub(t))
                .is_some_and(|age| age <= ttl)
    }
    fn register(&self, pid: u32) -> Option<()> {
        let start = birth(pid)?;
        let deadline = Instant::now() + Duration::from_secs(8);
        let pattern = format!("DAEMON_READY_UNIX {}", self.socket);
        let mut watch = speedbackup_native_rs::event_condition::PathWake::new(&[
            Path::new(self.socket),
            &self.out,
        ]);
        let exit = crate::speedscan::command_lifecycle::ExitWait::new(pid);
        while Instant::now() < deadline && birth(pid) == Some(start) {
            if self.socket_ready()
                && fs::read_to_string(&self.out).is_ok_and(|s| s.lines().any(|l| l == pattern))
            {
                // Publish PID last so an incomplete startup is never
                // mistaken for a healthy daemon by a concurrent caller.
                let mut id = self.pid_file.as_os_str().to_owned();
                id.push(".identity");
                let state = self.state_line(pid, start);
                let identity = format!("{pid} {start}");
                let number = pid.to_string();
                let records = [
                    (self.state.as_path(), state),
                    (Path::new(&id), identity),
                    (self.pid_file, number),
                ];
                for (i, (path, data)) in records.iter().enumerate() {
                    if write_record(path, data).is_err()
                        || birth(pid) != Some(start)
                        || !self.socket_ready()
                    {
                        for (file, expected) in records[..=i].iter().rev() {
                            if line(file).as_ref() == Some(expected) {
                                let _ = fs::remove_file(file);
                            }
                        }
                        return None;
                    }
                }
                return Some(());
            }
            watch
                .wait(
                    exit.fd(),
                    deadline.saturating_duration_since(Instant::now()),
                    exit.fd().is_none(),
                )
                .ok()?;
            if exit.fd().is_some()
                && speedbackup_native_rs::event_condition::identity(pid as i32).is_none()
            {
                return None;
            }
        }
        None
    }
    #[cfg(test)]
    fn command(&self, op: &str, param: &str, ttl: &str) -> Option<()> {
        if op == "register" {
            return self.register(param.parse().ok()?);
        }
        if op == "probe" {
            return (self.socket_ready() && probe(self.socket).ok()?).then_some(());
        }
        let pid = line(self.pid_file)?.parse().ok()?;
        let start = birth(pid)?;
        if !self.valid(pid, start) {
            return None;
        }
        if op == "stop-id" {
            let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
            if boot.trim().is_empty() {
                return None;
            }
            println!("{pid} {}:{start}", boot.trim());
            return Some(());
        }
        if !self.socket_ready() {
            return None;
        }
        let now = param.parse::<u64>().ok()?;
        let ttl = ttl.parse::<u64>().ok().filter(|n| *n > 0).unwrap_or(10000);
        if op == "select" && self.fresh(pid, start, now, ttl) {
            return Some(());
        }
        if !matches!(op, "select" | "mark") {
            return None;
        }
        write_record(
            &self.cache,
            &format!("{now}|{}", self.cache_line(pid, start)),
        )
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_owner() {
        let args =
            b"app_process\0com.xayah.dex.WebDavUtil\0daemonunix\0/s\0\x31\x38\x30\x30\0\x31\x32\0";
        assert!(cmd_matches(args, "/s", "12"));
        assert!(!cmd_matches(args, "/s", "1"));
        assert!(!cmd_matches(args, "/s2", "12"));
    }
    #[test]
    fn validates_state_and_framed_reply() -> io::Result<()> {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("wd-test-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let sock = dir.join("s");
        let socket = sock.to_str().ok_or(io::ErrorKind::InvalidData)?;
        let listener = UnixListener::bind(socket)?;
        let ep = Endpoint {
            socket,
            owner: "45",
            pid_file: &dir.join("pid"),
            state: dir.join("state"),
            cache: dir.join("fast"),
            out: dir.join("out"),
        };
        let pid = std::process::id();
        let stamp = birth(pid).ok_or(io::ErrorKind::InvalidData)?;
        fs::write(&ep.out, format!("DAEMON_READY_UNIX {socket}\n"))?;
        assert!(ep.register(pid).is_some());
        assert!(ep.command("select", "500", "10").is_some());
        assert!(ep.fresh(pid, stamp, 510, 10));
        assert!(!ep.fresh(pid, stamp, 499, 10));
        assert!(!ep.fresh(pid, stamp, 511, 10));
        fs::write(&ep.state, format!("unix|{socket}|46|{pid}|{stamp}"))?;
        assert!(ep.command("select", "501", "10").is_none());
        assert!(ep.command("stop-id", "", "").is_none());
        let server = std::thread::spawn(move || -> io::Result<()> {
            for response in ["HTTP 200\n5\nprobe", "HTTP 200\n6\nprobe", "HTTP 401\n0\n"] {
                let (mut c, _) = listener.accept()?;
                let mut request = String::new();
                c.read_to_string(&mut request)?;
                assert_eq!(request, "encodepath\n\n\nprobe\n\n0\n");
                c.write_all(response.as_bytes())?;
            }
            Ok(())
        });
        assert!(probe(socket)?);
        assert!(probe(socket).is_err());
        assert!(!probe(socket)?);
        server.join().map_err(|_| io::ErrorKind::Other)??;
        fs::remove_dir_all(dir)
    }
}

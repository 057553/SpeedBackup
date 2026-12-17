//! Tracefs creates the controls. Never create files or recursively remove an instance.
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
const BASE: &str = "/sys/kernel/tracing/instances";
fn instance(owner: &str, id: &str) -> Option<PathBuf> {
    let pid = owner.parse::<u32>().ok()?;
    let nonce = id.strip_prefix(&format!("sb_{pid}_"))?;
    (pid > 1 && !nonce.is_empty() && nonce.bytes().all(|b| b.is_ascii_digit()))
        .then(|| Path::new(BASE).join(id))
}
fn set(dir: &Path, key: &str, value: &str) -> io::Result<()> {
    fs::OpenOptions::new()
        .write(true)
        .open(dir.join(key))?
        .write_all(format!("{value}\n").as_bytes())
}
fn remove(dir: &Path) -> io::Result<()> {
    let _ = set(dir, "tracing_on", "0");
    let _ = set(dir, "events/enable", "0");
    fs::remove_dir(dir)
}
fn reset(dir: &Path, port: u16) -> io::Result<()> {
    if let Err(e) = set(dir, "filter", &format!("dport == {port}")) {
        if !fs::read_to_string(dir.join("format"))?.contains("src=%pISpc dest=%pISpc") {
            return Err(e);
        }
        set(dir, "filter", "state != 0")?;
    }
    set(dir, "enable", "1")
}
fn configure(dir: &Path, port: u16, dav: bool) -> Result<(), i32> {
    if dav {
        set(dir, "trace_clock", "mono").map_err(|_| 2)?;
    }
    let sock = dir.join("events/sock/inet_sock_set_state");
    set(dir, "buffer_size_kb", "64")
        .and_then(|_| {
            set(
                &sock,
                "filter",
                &format!("protocol == 6 && dport == {port}"),
            )
        })
        .and_then(|_| set(&sock, "enable", "1"))
        .and_then(|_| set(dir, "tracing_on", "1"))
        .map_err(|_| 3)?;
    for event in ["tcp_receive_reset", "tcp_send_reset"] {
        let _ = reset(&dir.join("events/tcp").join(event), port);
    }
    Ok(())
}
fn report(dir: &Path, kind: &str, value: &str) -> String {
    let result = match value {
        "0" => "active",
        "1" => "mkdir_failed",
        "2" => "clock_failed",
        "3" => "enable_failed",
        "4" => "rollback_failed",
        "5" => "invalid_config",
        "6" => "no_tracefs",
        _ => "worker_failed",
    };
    let read = |name: &str| {
        if result != "active" {
            "?"
        } else if fs::read_to_string(dir.join(format!("events/tcp/tcp_{name}_reset/enable")))
            .is_ok_and(|s| s.trim() == "1")
        {
            "1"
        } else {
            "0"
        }
    };
    format!(
        "TCP_TRACE_INIT type={kind} status={result} rxReset={} txReset={} rc={value}",
        read("receive"),
        read("send")
    )
}

pub(in crate::speedscan) struct Trace {
    dir: PathBuf,
    kind: String,
    port: u16,
    code: i32,
}
impl Trace {
    pub(in crate::speedscan) fn begin(
        owner: &str,
        id: &str,
        kind: &str,
        port: u16,
    ) -> Option<Self> {
        let dir = instance(owner, id)?;
        let code = run(&[
            "start".into(),
            owner.into(),
            id.into(),
            kind.into(),
            port.to_string(),
        ]);
        Some(Self {
            dir,
            kind: kind.to_owned(),
            port,
            code,
        })
    }
    pub(in crate::speedscan) fn matches(&self, kind: &str, port: u16) -> bool {
        self.kind == kind && self.port == port
    }
    pub(in crate::speedscan) fn active(&self) -> Option<&Path> {
        (self.code == 0).then_some(&self.dir)
    }
    pub(in crate::speedscan) fn status(&self) -> String {
        report(&self.dir, &self.kind, &self.code.to_string())
    }
    pub(in crate::speedscan) fn close(&mut self) -> io::Result<()> {
        if matches!(self.code, 0 | 4) {
            remove(&self.dir)?;
            self.code = -1;
        }
        Ok(())
    }
}
impl Drop for Trace {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

pub(super) fn run(args: &[String]) -> i32 {
    let [action, owner, id, kind, value] = args else {
        return 5;
    };
    let Some(dir) = instance(owner, id) else {
        return 5;
    };
    match action.as_str() {
        "start" => {
            let Ok(port @ 1..) = value.parse::<u16>() else {
                return 5;
            };
            if !matches!(kind.as_str(), "webdav" | "smb") {
                return 5;
            }
            if !Path::new(BASE).is_dir() {
                return 6;
            }
            if fs::create_dir(&dir).is_err() {
                return 1;
            }
            if let Err(rc) = configure(&dir, port, kind == "webdav") {
                return if remove(&dir).is_ok() { rc } else { 4 };
            }
        }
        "stop" => return i32::from(remove(&dir).is_err()),
        "report" => {
            println!("{}", report(&dir, kind, value));
        }
        _ => return 5,
    }
    0
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_controls() -> io::Result<()> {
        assert!(instance("32", "sb_33_11").is_none());
        assert!(instance("32", "sb_32_11/..").is_none());
        assert!(instance("32", "sb_32_11").is_some());
        let root = std::env::temp_dir().join(format!("trace-{}", std::process::id()));
        fs::create_dir(&root)?;
        assert_eq!(configure(&root, 443, true), Err(2));
        let sock = root.join("events/sock/inet_sock_set_state");
        fs::create_dir_all(&sock)?;
        for key in [
            "trace_clock",
            "buffer_size_kb",
            "tracing_on",
            "events/sock/inet_sock_set_state/filter",
            "events/sock/inet_sock_set_state/enable",
        ] {
            fs::File::create(root.join(key))?;
        }
        assert_eq!(configure(&root, 443, true), Ok(()));
        assert_eq!(
            fs::read_to_string(sock.join("filter"))?,
            "protocol == 6 && dport == 443\n"
        );
        assert!(remove(&root).is_err());
        assert!(sock.is_dir());
        fs::remove_dir_all(root)
    }
}

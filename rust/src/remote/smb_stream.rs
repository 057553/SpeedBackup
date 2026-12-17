//! Direct SMB payload transport. stdin/stdout belong to the archive producer and consumer.
use super::{invalid, save, valid_path, wait_checked, OwnedChild, Publisher};
use crate::{
    eventwait::stream_state,
    speedscan::{process_helpers, remote_link::capture, shell_helpers, smb_groups},
};
use std::os::unix::fs::OpenOptionsExt;
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::{
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}
fn transient(text: &str) -> bool {
    ![
        "NT_STATUS_ACCESS_DENIED",
        "NT_STATUS_LOGON_FAILURE",
        "NT_STATUS_DISK_FULL",
    ]
    .iter()
    .any(|v| text.contains(v))
        && [
            "NT_STATUS_IO_TIMEOUT",
            "NT_STATUS_CONNECTION_ABORTED",
            "NT_STATUS_CONNECTION_RESET",
            "NT_STATUS_CONNECTION_DISCONNECTED",
            "NT_STATUS_NETWORK_UNREACHABLE",
            "NT_STATUS_HOST_UNREACHABLE",
            "NT_STATUS_CONNECTION_REFUSED",
            "Connection reset",
            "Connection refused",
            "Broken pipe",
            "timed out",
        ]
        .iter()
        .any(|v| text.contains(v))
}
fn stdin_diagnostic(error: &io::Error) -> String {
    format!("\nSMB stdin failed errno={:?}", error.raw_os_error())
}
fn mkdir_status(result: &Outcome) -> i32 {
    if result.rc != 0 || result.output.lines().any(mkdir_error) {
        result.rc.max(1)
    } else {
        0
    }
}
fn mkdir_error(line: &str) -> bool {
    let s = line.to_ascii_lowercase();
    ![
        "nt_status_object_name_collision",
        "nt_status_object_name_exists",
        "already exists",
        "file exists",
    ]
    .iter()
    .any(|v| s.contains(v))
        && crate::smb_publisher::failed(s.as_bytes())
}
struct PidNote {
    path: PathBuf,
    record: Vec<u8>,
}
impl PidNote {
    fn register(base: &str, id: &str) -> Option<Self> {
        if base.is_empty() {
            return None;
        }
        if stream_state::run(&[
            "note".into(),
            base.into(),
            id.into(),
            "smbclient_child".into(),
            millis().to_string(),
        ]) != 0
        {
            return None;
        }
        let path = Path::new(base).join(id);
        let record = fs::read(&path).ok()?;
        Some(Self { path, record })
    }
}
impl Drop for PidNote {
    fn drop(&mut self) {
        if fs::read(&self.path).is_ok_and(|v| v == self.record) {
            let _ = fs::remove_file(&self.path);
        }
    }
}
fn identity(pid: &str) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    Some(
        text.rsplit_once(") ")?
            .1
            .split_whitespace()
            .nth(19)?
            .to_owned(),
    )
}
fn append(log: &str, content: &str) {
    if log.is_empty() {
        return;
    }
    if let Ok(mut f) = fs::OpenOptions::new().append(true).create(true).open(log) {
        let _ = writeln!(f, "{content}");
    }
}
fn sample(pid: String, port: String, id: String, log: String) {
    let Some(start) = identity(&pid) else { return };
    let _=thread::Builder::new().spawn(move||{
 for delay in [50,100,200]{
 thread::sleep(Duration::from_millis(delay));
 if identity(&pid).as_ref()!=Some(&start){return}
 let Some(output)=capture("ss",&["-Htinmp","dport","=",&format!(":{port}")],1000,false)else{continue};
 if identity(&pid).as_ref()!=Some(&start){return}
 let mut buffer=Vec::new();
 let rows=output.lines().map(str::to_string).collect::<Vec<_>>();
 if process_helpers::ss_sample(&pid,&rows,&mut buffer)==0&&!buffer.is_empty(){
 let value=String::from_utf8_lossy(&buffer).replace('\n'," ");
 append(&log,&format!("id={id} protocol=smb phase=socket sampleMs={} scope=android_socket {value}",millis()));return
 }
 }
 });
}
fn counters() -> Option<String> {
    shell_helpers::tcp_counters(Path::new("/proc/net/snmp"), Path::new("/proc/net/netstat"))
        .ok()
        .map(|v| v.join("\n"))
}
pub(super) fn tie_owner(c: &mut Command) {
    for k in [
        "SB_SMB_PASS",
        "SB_SMB_USER",
        "remote_pass",
        "remote_user",
        "SB_DAV_PASSWORD",
        "smb_remote_pass",
        "webdav_remote_pass",
    ] {
        c.env_remove(k);
    }
    let parent = std::process::id() as i32;
    // Only async-signal-safe system calls run between fork and exec.
    unsafe {
        c.pre_exec(move || {
            extern "C" {
                fn prctl(
                    op: i32,
                    a: std::os::raw::c_ulong,
                    b: std::os::raw::c_ulong,
                    c: std::os::raw::c_ulong,
                    d: std::os::raw::c_ulong,
                ) -> i32;
                fn getppid() -> i32;
                fn fcntl(fd: i32, op: i32, ...) -> i32;
            }
            if prctl(1, 9, 0, 0, 0) != 0 || getppid() != parent {
                return Err(io::Error::from_raw_os_error(4));
            }
            // Do not leak the shell control/selection pipes. Marking CLOEXEC
            // also preserves the spawn-error pipe if a descriptor was reused.
            for fd in 3..=9 {
                fcntl(fd, 2, 1i32);
            }
            Ok(())
        });
    }
}
struct Transfer<'a> {
    client: Publisher<'a>,
    pids: &'a str,
    id: &'a str,
    log: &'a str,
    detail: &'a str,
    host: &'a str,
    tag: &'a str,
}
struct Outcome {
    pid: String,
    rc: i32,
    output: String,
}
pub(crate) enum SmbAction<'a> {
    Directory(&'a Path),
    File(&'a Path, &'a str, &'a str),
    Probe,
    List,
    Children,
    Mkdir(&'a Path, bool),
    Remove(&'a Path, &'a str),
}

impl SmbAction<'_> {
    fn configure(&self, cmd: &mut Command, dir: &str) -> io::Result<()> {
        let (dest, action) = match self {
            Self::Directory(path) => (Some(path), "prompt off; recurse on; mget *".to_owned()),
            Self::File(path, source, target) => {
                for name in [source, target] {
                    if name.is_empty() || name.contains('/') || !super::safe(name) {
                        return Err(invalid());
                    }
                }
                (
                    Some(path),
                    format!("prompt off; get \"{source}\" \"{target}\""),
                )
            }
            Self::Probe => (None, "pwd; exit".to_owned()),
            Self::Children => {
                cmd.arg("-g");
                (None, "ls; exit".to_owned())
            }
            Self::List => (None, "ls".to_owned()),
            Self::Mkdir(input, _) | Self::Remove(input, _) => {
                let file = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(
                        speedbackup_native_rs::O_NOFOLLOW_NATIVE
                            | speedbackup_native_rs::O_NONBLOCK,
                    )
                    .open(input)?;
                if !file.metadata()?.is_file() {
                    return Err(invalid());
                }
                cmd.stdin(file);
                return Ok(());
            }
        };
        if let Some(dest) = dest {
            if !dest.is_absolute() || !dest.symlink_metadata()?.is_dir() {
                return Err(invalid());
            }
            cmd.current_dir(dest);
        }
        cmd.stdin(Stdio::null()).args(["-D", dir, "-c", &action]);
        Ok(())
    }
}

pub(crate) struct SmbContext {
    pub bin: String,
    pub auth: String,
    pub conf: String,
    pub pids: String,
    pub watch: String,
    pub files: String,
    pub owner: String,
    pub url: String,
    pub user: String,
    pub binding: String,
}
pub(crate) fn manage(
    tmp: &Path,
    context: &SmbContext,
    rel: &str,
    operation: SmbAction<'_>,
) -> io::Result<(bool, String)> {
    let SmbContext {
        bin,
        auth,
        conf,
        pids,
        watch,
        files,
        owner,
        url,
        ..
    } = context;
    if let SmbAction::Remove(_, expected) = &operation {
        if url.as_str() != *expected {
            return Err(invalid());
        }
    }
    let root = matches!(operation, SmbAction::Children) && rel == ".";
    let binary = Path::new(bin);
    if !binary.is_absolute()
        || binary.file_name().and_then(|n| n.to_str()) != Some("smbclient")
        || !binary.symlink_metadata()?.is_file()
        || !Path::new(conf).is_absolute()
        || (!root && !super::safe(rel))
        || rel.starts_with('/')
        || rel.is_empty()
    {
        return Err(invalid());
    }
    let target = super::parse(url)?;
    let dir = if root {
        if target.remote.is_empty() {
            "/".into()
        } else {
            target.remote.to_owned()
        }
    } else {
        [target.remote.trim_matches('/'), rel]
            .into_iter()
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>()
            .join("/")
    };
    let args = [
        tmp.to_str().ok_or_else(invalid)?.to_owned(),
        files.to_string(),
        bin.to_string(),
        url.to_owned(),
        String::new(),
        auth.to_string(),
        conf.to_string(),
        owner.to_string(),
        watch.to_string(),
        String::new(),
    ];
    let transport = Transfer {
        client: Publisher::new(&args)?,
        pids,
        id: "",
        log: "",
        detail: "",
        host: &target.host,
        tag: "",
    };
    let batch = matches!(
        operation,
        SmbAction::Mkdir(..) | SmbAction::Remove(..) | SmbAction::List
    );
    let dir = if matches!(operation, SmbAction::Probe | SmbAction::List) {
        dir.replace('/', "\\")
    } else {
        dir
    };
    let allow_exists = matches!(operation, SmbAction::Mkdir(..));
    let result = transport.invoke_with(&dir, "fetch", "", None, Some(operation), None)?;
    let ok = if batch {
        classify(&result, allow_exists)
    } else {
        result.rc == 0 && !result.output.to_ascii_lowercase().contains("nt_status_")
    };
    Ok((ok, result.output))
}

impl Transfer<'_> {
    fn invoke(
        &self,
        dir: &str,
        op: &str,
        name: &str,
        script: Option<Vec<u8>>,
    ) -> io::Result<Outcome> {
        self.invoke_with(dir, op, name, script, None, None)
    }
    fn invoke_with(
        &self,
        dir: &str,
        op: &str,
        name: &str,
        script: Option<Vec<u8>>,
        fetch: Option<SmbAction<'_>>,
        source: Option<fs::File>,
    ) -> io::Result<Outcome> {
        let a = &self.client.common;
        let mut cmd = Command::new(&a[1]);
        cmd.arg(&a[2]);
        if a[3] == "-" {
            cmd.arg("-N");
        } else {
            cmd.arg("-A").arg(&a[3]);
        }
        let timeout = match op {
            "fetch" => match &fetch {
                Some(SmbAction::Children) => "5",
                Some(SmbAction::Probe | SmbAction::Mkdir(_, true)) => "10",
                Some(SmbAction::File(_, _, "payload")) => "60",
                _ => "300",
            },
            "target-check" => "3",
            "write-check" => "30",
            _ => "300",
        };
        cmd.args(["-t", timeout, "-s", &a[4], "-p", &a[5], "-m", "SMB3"]);
        let (mut read, write) = UnixStream::pair()?;
        match op {
            "fetch" => fetch.ok_or_else(invalid)?.configure(&mut cmd, dir)?,
            "mkdir" | "target-check" | "write-check" => {
                if !dir.is_empty() {
                    cmd.args(["-D", dir]);
                }
                cmd.stdin(Stdio::piped());
            }
            "upload" => {
                if let Some(file) = source {
                    cmd.stdin(file);
                }
                cmd.args(["-D", dir, "-c", &format!("put - \"{name}\"")]);
            }
            "download" => {
                if let Some(file) = source {
                    cmd.stdout(file);
                }
                cmd.stdin(Stdio::null()).args([
                    "-E",
                    "-D",
                    dir,
                    "-c",
                    &format!("get \"{name}\" -"),
                ]);
            }
            _ => return Err(invalid()),
        }
        if op != "download" {
            cmd.stdout(Stdio::from(OwnedFd::from(write.try_clone()?)));
        }
        cmd.stderr(Stdio::from(OwnedFd::from(write)));
        tie_owner(&mut cmd);
        let timed = op != "mkdir" && !self.id.is_empty();
        let start = millis();
        let before = if timed { counters() } else { None };
        if self.client.changed()
            || self
                .client
                .tmp
                .join(".remote_stream_fatal")
                .metadata()
                .is_ok_and(|m| m.len() > 0)
        {
            return Err(invalid());
        }
        let mut child = OwnedChild::spawn(&mut cmd)?;
        drop(cmd);
        let pid = child.id().to_string();
        let _note = PidNote::register(self.pids, &pid);
        if timed {
            sample(pid.clone(), a[5].clone(), self.id.into(), self.log.into());
        }
        let limit = if op == "mkdir" {
            256 * 1024usize
        } else {
            4 * 1024 * 1024usize
        };
        let reader = thread::Builder::new().spawn(move || -> io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            let mut buf = vec![0; 64 * 1024];
            loop {
                let n = read.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                // Drain the entire pipe even if diagnostics exceed the cap.
                let remaining = (limit + 1).saturating_sub(bytes.len());
                bytes.extend_from_slice(&buf[..n.min(remaining)]);
            }
            Ok(bytes)
        })?;
        let write_error = script.and_then(|data| {
            child
                .stdin
                .take()
                .ok_or_else(invalid)
                .and_then(|mut pipe| pipe.write_all(&data))
                .err()
        });
        if write_error.is_some() {
            let _ = child.kill();
        }
        let status = wait_checked(
            &mut child,
            Duration::from_secs(match op {
                "mkdir" => 310,
                "fetch" if timeout == "10" => 20,
                "target-check" => 10,
                "write-check" => 60,
                _ => 86400,
            }),
            || Ok(()),
        );
        if status.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let bytes = reader.join().map_err(|_| invalid())??;
        if bytes.len() > limit {
            return Ok(Outcome {
                pid,
                rc: 1,
                output: "SMB diagnostic limit exceeded".into(),
            });
        }
        let mut output = String::from_utf8_lossy(&bytes).into_owned();
        if let Some(error) = &write_error {
            output.push_str(&stdin_diagnostic(&error));
        }
        let rc = if write_error.is_some() {
            1
        } else {
            status.map_or(124, |s| {
                s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))
            })
        };
        if let Some(before) = before {
            let delta = counters()
                .map(|s| shell_helpers::tcp_delta(&before, &s))
                .unwrap_or_else(|| "counters=unavailable".into());
            append(self.log,&format!("id={} direction={op} protocol=smb endpoint={} port={} startMs={start} endMs={} transportRc={rc} http=na expectedBodyBytes=unknown scope=android_netns {delta}",self.id,self.host,a[5],millis()));
        }
        let clean = output
            .lines()
            .map(|v| redacted(v))
            .collect::<Vec<_>>()
            .join("\n");
        append(
            self.detail,
            &format!(
                "===== STREAM_SMB {} op={op} pid={pid} rc={rc} =====\n{clean}",
                self.tag
            ),
        );
        if rc != 0 {
            eprintln!("{clean}")
        }
        Ok(Outcome { pid, rc, output })
    }
}
fn execute(args: &[String], mut control: fs::File) -> io::Result<i32> {
    transfer(args, &mut control, None)
}
pub(crate) fn transfer(
    args: &[String],
    control: &mut dyn Write,
    source: Option<fs::File>,
) -> io::Result<i32> {
    let [op, _, _, _, url, _, _, _, _, _, _, rel, receipt, short, cache, pids, id, log, detail, tag] =
        args
    else {
        return Err(invalid());
    };
    let client = Publisher::new(&args[1..11])?;
    let target = super::parse(url)?;
    let root = target.remote.trim_matches('/');
    let path = if root.is_empty() {
        rel.clone()
    } else {
        format!("{root}/{rel}")
    };
    if path.contains('\\') || path.starts_with('/') || path.contains("//") {
        return Err(invalid());
    }
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
    let backslash = if dir.is_empty() {
        "\\".into()
    } else {
        dir.replace('/', "\\")
    };
    let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let part = format!(".speedbackup_{}.part", uuid.trim());
    if !valid_path(&backslash, name, &part) {
        return Err(invalid());
    }
    crate::dex_client::protect();
    let t = Transfer {
        client,
        pids,
        id,
        log,
        detail,
        host: &target.host,
        tag,
    };
    let start = Instant::now();
    let up = op == "upload";
    if up {
        if short.is_empty() || short.contains(['\r', '\n']) || !rel.ends_with(short.as_str()) {
            return Err(invalid());
        }
        let key = format!("{}\t{dir}", target.share);
        if !dir.is_empty() && !fs::read_to_string(cache).is_ok_and(|s| s.lines().any(|v| v == key))
        {
            let script = smb_groups::directory_script(dir)?;
            let result = match t.invoke("", "mkdir", "", Some(script)) {
                Ok(v) => v,
                Err(e) => {
                    writeln!(control, "mkdir|0|0|1")?;
                    return Err(e);
                }
            };
            let status = mkdir_status(&result);
            if status != 0 {
                writeln!(
                    control,
                    "mkdir|{}|{}|{}",
                    result.pid,
                    u8::from(transient(&result.output)),
                    status
                )?;
                return Ok(1);
            }
            append(cache, &key);
        }
        let _ = t.client.replay(&[backslash.clone(), name.into()]);
        save(
            Path::new(receipt),
            &format!("{backslash}\n{part}\n{name}\n{short}\n"),
        )?;
    }
    let result = match t.invoke_with(
        &backslash,
        op,
        if up { &part } else { name },
        None,
        None,
        source,
    ) {
        Ok(v) => v,
        Err(e) => {
            writeln!(control, "{op}|0|0|1")?;
            return Err(e);
        }
    };
    let mut rc = result.rc;
    if rc == 0 && up && crate::smb_publisher::failed(result.output.as_bytes()) {
        rc = 1
    }
    if rc == 0 && up {
        let mut record = fs::OpenOptions::new().append(true).open(receipt)?;
        record.write_all(b"ready\n")?;
        record.sync_all()?;
    }
    let retry = transient(&result.output)
        || (!up && result.output.contains("SMB download length mismatch:"));
    writeln!(
        control,
        "{op}|{}|{}|{}|{}",
        result.pid,
        u8::from(retry),
        rc,
        start.elapsed().as_secs()
    )?;
    Ok(rc)
}
pub(super) fn run(args: &[String]) -> i32 {
    extern "C" {
        fn dup(fd: i32) -> i32;
    }
    let fd = unsafe { dup(4) };
    if fd < 0 {
        return 125;
    }
    let control = unsafe { fs::File::from_raw_fd(fd) };
    execute(args, control).unwrap_or_else(|e| {
        eprintln!("SMB_STREAM_FAILED {e}");
        1
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_get_argv() -> io::Result<()> {
        let tmp = std::env::temp_dir();
        let mut cmd = Command::new("smbclient");
        SmbAction::File(&tmp, "a b.tar", "payload").configure(&mut cmd, "base")?;
        assert_eq!(cmd.get_current_dir(), Some(tmp.as_path()));
        assert_eq!(
            cmd.get_args().last(),
            Some(std::ffi::OsStr::new(
                "prompt off; get \"a b.tar\" \"payload\""
            ))
        );
        for item in ["../a", "a;b", "a*", "a\"b", "a\\b", "a\nb"] {
            assert!(SmbAction::File(&tmp, item, "payload")
                .configure(&mut cmd, "base")
                .is_err());
        }
        Ok(())
    }
    #[test]
    fn smb_control_status_and_diagnostics() {
        let mut out = Outcome {
            pid: String::new(),
            rc: 0,
            output: "NT_STATUS_ACCESS_DENIED".into(),
        };
        assert_eq!(mkdir_status(&out), 1);
        out.output = "NT_STATUS_OBJECT_NAME_COLLISION".into();
        assert!(classify(&out, true));
        assert!(!classify(&out, false));
        assert_eq!(mkdir_status(&out), 0);
        out.rc = 9;
        assert_eq!(mkdir_status(&out), 9);
        let input = stdin_diagnostic(&io::Error::from_raw_os_error(32));
        assert!(input.contains("32"));
        assert!(!transient(&input));
    }
    #[test]
    fn stream_errors() {
        assert!(!mkdir_error(
            "NT_STATUS_OBJECT_NAME_COLLISION creating directory"
        ));
        assert!(mkdir_error("NT_STATUS_ACCESS_DENIED"));
        assert!(transient("NT_STATUS_CONNECTION_RESET"));
        assert!(!transient("NT_STATUS_DISK_FULL Broken pipe"));
    }
}
/// Preserve the caller's descriptors for batch input and binary output. A
/// child can only execute the bundled client selected by the launcher.
pub(super) fn client(args: &[String]) -> io::Result<i32> {
    let [bin, pids, timeout, flow, report, arguments @ ..] = args else {
        return Err(invalid());
    };
    let program = Path::new(bin);
    if !program.is_absolute()
        || program.file_name().and_then(|v| v.to_str()) != Some("smbclient")
        || !program.symlink_metadata()?.is_file()
    {
        return Err(invalid());
    }
    crate::dex_client::protect();
    if timeout == "1" && flow == "remote" && !report.is_empty() {
        let id = std::process::id().to_string();
        let _note = PidNote::register(pids, &id);
        return Ok(crate::eventwait::selection_smb_read(
            &Path::new(report).join("cancel-read"),
            program,
            arguments,
        ));
    }
    let mut command = Command::new(program);
    command.args(arguments);
    tie_owner(&mut command);
    let mut child = OwnedChild::spawn(&mut command)?;
    let _note = PidNote::register(pids, &child.id().to_string());
    let status = if timeout == "1" {
        match wait_checked(&mut child, Duration::from_secs(10), || Ok(())) {
            Ok(v) => v,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if e.kind() == io::ErrorKind::TimedOut {
                    return Ok(137);
                }
                return Err(e);
            }
        }
    } else {
        child.wait()?
    };
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

// mkdir is idempotent. A collision during a write or a deletion is not.
fn redacted(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if lower.contains("password")
        || lower.contains("-u") && line.contains('%')
        || line.split_whitespace().any(|s| s.starts_with("-P"))
    {
        return "[REDACTED]".into();
    }
    shell_helpers::redact_diag_line(line, &[])
}
fn classify(out: &Outcome, allow_exists: bool) -> bool {
    out.rc == 0
        && !out.output.lines().any(|line| {
            if allow_exists {
                mkdir_error(line)
            } else {
                crate::smb_publisher::failed(line.as_bytes())
                    || line.to_ascii_lowercase().contains("already exists")
                    || line.to_ascii_lowercase().contains("file exists")
            }
        })
}
struct LocalProbe(PathBuf);
impl Drop for LocalProbe {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
pub(super) fn preflight(args: &[String]) -> io::Result<i32> {
    preflight_into(args, &mut io::stdout())
}
pub(crate) fn preflight_into(args: &[String], report: &mut dyn Write) -> io::Result<i32> {
    let [op, tmp, _, _, url, _, _, _, _, _, _, suffix, pids, log] = args else {
        return Err(invalid());
    };
    let t = super::parse(url)?;
    let root = t.remote.trim_matches('/');
    let base = [root, suffix.trim_matches('/')]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    if !super::safe(&base) || !Path::new(tmp).is_absolute() || !super::safe(tmp) {
        return Err(invalid());
    }
    let client = Publisher::new(&args[1..11])?;
    let x = Transfer {
        client,
        pids,
        id: "",
        log,
        detail: log,
        host: &t.host,
        tag: "preflight",
    };
    let dir = if base.is_empty() {
        "\\".to_owned()
    } else {
        base.replace('/', "\\")
    };
    if !base.is_empty() {
        let mut script = smb_groups::directory_script(&base)?;
        script.truncate(script.strip_suffix(b"exit\n").ok_or_else(invalid)?.len());
        writeln!(script, "cd \"{dir}\"\npwd\nexit")?;
        let result = x.invoke(
            "",
            if op == "target-check" {
                "target-check"
            } else {
                "write-check"
            },
            "",
            Some(script),
        )?;
        if !classify(&result, true) {
            append(
                log,
                &format!(
                    "stage=mkdir rc={} reason={}",
                    result.rc,
                    if result.rc == 0 {
                        "output_match"
                    } else {
                        "exit_code"
                    }
                ),
            );
            let (auth, msg, hint) = crate::speedscan::remote_control::smb_class(&result.output);
            let reason = crate::speedscan::remote_control::smb_reason(&result.output);
            writeln!(report, "{auth}\n{msg}\n{hint}\n{reason}")?;
            return Ok(1);
        }
    }
    if op == "target-check" {
        return Ok(0);
    }
    let uuid = fs::read_to_string("/proc/sys/kernel/random/uuid")?;
    let uuid = uuid.trim();
    if uuid.len() != 36 || !uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err(invalid());
    }
    let name = format!(".speedbackup_write_probe_{uuid}.tmp");
    let path = Path::new(tmp).join(&name);
    let mut local = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    let _owned = LocalProbe(path);
    local.write_all(b"speedbackup-smb-write-precheck\n")?;
    drop(local);
    let script = format!("lcd \"{tmp}\"\nput \"{name}\" \"{name}\"\ndel \"{name}\"\nexit\n");
    let result = x.invoke(&dir, "write-check", "", Some(script.into_bytes()))?;
    Ok(i32::from(!classify(&result, false)))
}

pub(super) fn classify_log(mode: &str) -> io::Result<i32> {
    use std::io::BufRead;
    let mut bad = false;
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        bad |= mkdir_error(&line);
        if mode == "filter"
            && ![
                "Try \"help\"",
                "Domain=",
                "OS=",
                "dos charset",
                "Can't load",
            ]
            .iter()
            .any(|prefix| line.starts_with(prefix))
            && ![
                "NT_STATUS_OBJECT_NAME_COLLISION",
                "NT_STATUS_OBJECT_NAME_EXISTS",
                "already exists",
                "File exists",
            ]
            .iter()
            .any(|p| line.contains(p))
        {
            writeln!(out, "{}", redacted(&line))?;
        }
    }
    Ok(i32::from(bad))
}

pub(super) fn inventory(args: &[String]) -> io::Result<()> {
    inventory_into(args, &mut io::stdout().lock(), None)
}
pub(crate) fn inventory_into(
    args: &[String],
    out: &mut dyn Write,
    key: Option<&[u8]>,
) -> io::Result<()> {
    let [tmp, _, bin, url, _, _, _, _, _, _, mode, path, before, after, capture, log, pids, timed, flow, report] =
        args
    else {
        return Err(invalid());
    };
    let pool = Path::new(tmp);
    if matches!(mode.as_str(), "list" | "delete-list") {
        clear_inventory(&pool.join(".remote_smb_last_list_ok"))?;
    } else if mode != "size" {
        return Err(invalid());
    }
    if capture == "1" {
        clear_inventory(&pool.join(".remote_smb_prescan.ok"))?;
    }
    let publisher = Publisher::new(&args[..10])?;
    let t = super::parse(url)?;
    let prefix = format!("{}/{}", t.remote, path);
    let prefix = prefix.strip_prefix('/').unwrap_or(&prefix);
    if !super::safe(prefix)
        || !Path::new(bin).is_absolute()
        || !fs::symlink_metadata(bin)?.is_file()
    {
        return Err(invalid());
    }
    let marker = (timed == "1" && flow == "remote" && !report.is_empty())
        .then(|| Path::new(report).join("cancel-read"));
    if let Some(m) = &marker {
        if m.try_exists()? {
            return Err(invalid());
        }
    }
    let [_, _, _, auth, config, port, _] = publisher.common.as_slice() else {
        return Err(invalid());
    };
    let mut cmd = Command::new(bin);
    cmd.args(["-g", &t.share]);
    if auth == "-" {
        cmd.arg("-N");
    } else {
        cmd.args(["-A", auth]);
    }
    cmd.args([
        "-t",
        "300",
        "-s",
        config,
        "-p",
        port,
        "-m",
        "SMB3",
        "-c",
        &format!(
            "recurse ON; prompt OFF; cd \"{}\"; ls",
            prefix.replace('/', "\\")
        ),
    ])
    .env_remove("SB_SMB_PASS")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    crate::dex_client::protect();
    tie_owner(&mut cmd);
    let mut child = OwnedChild::spawn(&mut cmd)?;
    let _note = PidNote::register(pids, &child.id().to_string());
    let data = inventory_reader(child.stdout.take().ok_or_else(invalid)?)?;
    let err = inventory_reader(child.stderr.take().ok_or_else(invalid)?)?;
    let result = if let Some(m) = &marker {
        crate::eventwait::selection_smb_wait(m, &mut child)
    } else {
        match wait_checked(
            &mut child,
            Duration::from_secs(if timed == "1" { 10 } else { 300 }),
            || Ok(()),
        ) {
            Ok(status) => status.code().unwrap_or(125),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    let data = data.join().map_err(|_| invalid())??;
    let err = err.join().map_err(|_| invalid())??;
    let stderr = String::from_utf8_lossy(&err);
    let input = String::from_utf8(data).map_err(|_| invalid())?;
    if !log.is_empty() && log != "/dev/null" {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(log)
        {
            let mut dest = io::BufWriter::new(file);
            for (kind, body) in [("stderr", stderr.as_ref()), ("stdout", input.as_str())] {
                if body.is_empty() {
                    continue;
                }
                let _ = writeln!(dest, "[SMB {mode} {kind} path={}]", redacted(path));
                for line in body.lines() {
                    let _ = writeln!(dest, "{}", redacted(line));
                }
            }
        }
    }
    if matches!(result, 124 | 125 | 130 | 137) {
        return Err(invalid());
    }
    let scan = super::super::remote_ops::InventoryScan {
        protocol: "smb",
        mode,
        success: result == 0,
        http: "0",
        prefix,
        base: pool,
        before,
        after,
        capture: capture == "1",
    };
    scan.write_bound(
        &input,
        &stderr,
        out,
        &mut || {
            if publisher.changed()
                || marker
                    .as_ref()
                    .map(|m| m.try_exists())
                    .transpose()?
                    .unwrap_or(false)
            {
                return Err(io::Error::other("inventory cancelled"));
            }
            Ok(())
        },
        key,
    )
}
fn clear_inventory(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        v => v,
    }
}
fn inventory_reader(
    mut pipe: impl Read + Send + 'static,
) -> io::Result<thread::JoinHandle<io::Result<Vec<u8>>>> {
    thread::Builder::new().spawn(move || {
        let mut data = Vec::new();
        const MAX: u64 = 128 * 1024 * 1024;
        pipe.by_ref().take(MAX + 1).read_to_end(&mut data)?;
        if data.len() as u64 > MAX {
            io::copy(&mut pipe, &mut io::sink())?;
            return Err(invalid());
        }
        Ok(data)
    })
}

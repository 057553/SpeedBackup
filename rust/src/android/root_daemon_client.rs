//! RootDaemon AF_UNIX client shared by application state, inventory and guard operations.
use super::{
    connect_unix_socket_timeout, prepare_root_file, read_header_line, root_args_request, root_ping,
    DeadlineReader, ROOT_BODY_MAX,
};
use crate::io_trace::IoTrace;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Write},
    net::Shutdown,
    os::{
        fd::FromRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(crate) struct Reply {
    pub code: u8,
    pub name: String,
    pub body: Vec<u8>,
}
pub(crate) struct Client<'a> {
    pub socket: &'a str,
}

fn replay_allowed(cmd: &str, args: &[String]) -> bool {
    match cmd {
        "restoreInternalClearQuiet"
        | "restoreInternalClearFrozen"
        | "restoreInternalClear"
        | "restoreInternalPermissions"
        | "restorePackageVisible"
        | "setDisplayPowerMode" => false,
        "externalRestorePolicy" => !matches!(
            args.first().map(String::as_str),
            Some("prepare-rpc" | "repair-rpc")
        ),
        _ => true,
    }
}

fn parse(reader: &mut impl Read) -> io::Result<Reply> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let header = read_header_line(reader)?;
    let header = std::str::from_utf8(&header).map_err(|_| bad())?;
    let mut parts = header.split(' ');
    if parts.next() != Some("RESULT") {
        return Err(bad());
    }
    let code = parts
        .next()
        .ok_or_else(bad)?
        .parse::<u8>()
        .map_err(|_| bad())?;
    let name = parts
        .next()
        .filter(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        })
        .ok_or_else(bad)?;
    if parts.next().is_some() {
        return Err(bad());
    }
    let len = read_header_line(reader)?;
    let len = std::str::from_utf8(&len)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|v| *v <= ROOT_BODY_MAX as usize)
        .ok_or_else(bad)?;
    let mut body = Vec::new();
    body.try_reserve_exact(len).map_err(|_| bad())?;
    body.resize(len, 0);
    reader.read_exact(&mut body)?;
    if reader.read(&mut [0])? != 0 {
        return Err(bad());
    }
    Ok(Reply {
        code,
        name: name.into(),
        body,
    })
}

impl Client<'_> {
    fn exchange(&self, header: &[u8], body: &[u8]) -> Result<Reply, i32> {
        let timeout = Duration::from_secs(300);
        let deadline = Instant::now() + timeout;
        let conn = connect_unix_socket_timeout(self.socket, Some(Duration::from_secs(6)))
            .trace("ipc.connect", "RootDaemon")
            .map_err(|_| 125)?;
        Self::exchange_on(conn, deadline, header, body)
    }
    /// Only connection failure is eligible for the dead-owner fallback. A
    /// missing reply after submission is uncertain, even if the JVM has died.
    pub(crate) fn guard_release(&self, dir: &str, properties: &str) -> Result<Reply, i32> {
        use std::os::fd::AsRawFd;
        if !Path::new(dir).is_absolute()
            || dir.contains(['\n', '\r', '\0'])
            || properties.is_empty()
            || properties.len() > 65536
        {
            return Err(2);
        }
        let header = root_args_request(
            "hiddenapi",
            "guardLifecycleInline",
            &[
                dir.to_owned(),
                properties
                    .strip_suffix('\n')
                    .unwrap_or(properties)
                    .to_owned(),
            ],
        )?;
        let deadline = Instant::now() + Duration::from_secs(300);
        let conn = connect_unix_socket_timeout(self.socket, Some(Duration::from_secs(6)))
            .trace("ipc.connect", "RootDaemon")
            .map_err(|_| 125)?;
        if crate::cgfreezer::root_peer_pid(conn.as_raw_fd()).is_none() {
            return Err(74);
        }
        Self::exchange_on(conn, deadline, &header, &[]).map_err(|_| 74)
    }
    fn exchange_on(
        mut conn: std::os::unix::net::UnixStream,
        deadline: Instant,
        header: &[u8],
        body: &[u8],
    ) -> Result<Reply, i32> {
        for mut data in [header, body] {
            while !data.is_empty() {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    crate::io_trace::report(
                        "ipc.write",
                        "RootDaemon",
                        &io::ErrorKind::TimedOut.into(),
                    );
                    return Err(125);
                }
                conn.set_write_timeout(Some(rem))
                    .trace("ipc.timeout", "RootDaemon")
                    .map_err(|_| 125)?;
                match conn.write(data) {
                    Ok(0) => {
                        crate::io_trace::report(
                            "ipc.write",
                            "RootDaemon",
                            &io::ErrorKind::WriteZero.into(),
                        );
                        return Err(125);
                    }
                    Ok(n) => data = &data[n..],
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        crate::io_trace::report("ipc.write", "RootDaemon", &e);
                        return Err(125);
                    }
                }
            }
        }
        conn.shutdown(Shutdown::Write)
            .trace("ipc.shutdown", "RootDaemon")
            .map_err(|_| 125)?;
        parse(&mut BufReader::new(DeadlineReader { conn, deadline }))
            .trace("ipc.reply", "RootDaemon")
            .map_err(|_| 125)
    }
    pub(crate) fn inventory(&self, cmd: &str, params: &[String]) -> Result<Reply, i32> {
        let args = inventory_args(cmd, params)?;
        let reply = self.exchange(&root_args_request("hiddenapi", cmd, &args)?, &[])?;
        if reply.code == 0 && !inventory_schema(cmd, &reply.body) {
            return Err(1);
        }
        Ok(reply)
    }
    pub(crate) fn args(&self, ns: &str, cmd: &str, args: &[String]) -> Result<Reply, i32> {
        if args.iter().any(String::is_empty) {
            return Err(2);
        }
        self.exchange(&root_args_request(ns, cmd, args)?, &[])
    }
    pub(crate) fn file(
        &self,
        ns: &str,
        cmd: &str,
        path: &str,
        app: Option<(&str, &str)>,
    ) -> Result<Reply, i32> {
        let (body, header) = prepare_root_file(ns, cmd, path, app)?;
        self.exchange(&header, &body)
    }
}

pub(crate) fn current_user() -> String {
    std::env::var("SB_ROOT_USER").unwrap_or_else(|_| "0".into())
}

pub(crate) fn display_power(mode: &str) -> io::Result<u8> {
    let socket = std::env::var("SB_ROOT_SOCKET").map_err(io::Error::other)?;
    Ok(Client { socket: &socket }
        .args("hiddenapi", "setDisplayPowerMode", &[mode.to_owned()])
        .map_or(125, |r| r.code))
}

pub(crate) fn hidden(command: &str, params: &[&str], out: &Path) -> io::Result<u8> {
    let socket = std::env::var("SB_ROOT_SOCKET").map_err(io::Error::other)?;
    let args: Vec<_> = params.iter().map(|v| v.to_string()).collect();
    let mut log = destination(out.to_str().ok_or(io::ErrorKind::InvalidData)?)?;
    let result = Client { socket: &socket }.args("hiddenapi", command, &args);
    match result {
        Ok(reply) => {
            log.write_all(&reply.body)?;
            Ok(reply.code)
        }
        Err(_) => Ok(125),
    }
}

pub(crate) fn application(
    command: &str,
    input: &str,
    output: &str,
    extra: &str,
) -> io::Result<(u8, String)> {
    let socket = std::env::var("SB_ROOT_SOCKET").map_err(io::Error::other)?;
    let user = current_user();
    let extra = if matches!(command, "restoreAppStateBatch" | "verifyAppStateBatch") {
        for suffix in [".summary", ".summary.tmp", ".issues", ".ssaid"] {
            if let Err(e) = fs::remove_file(format!("{output}{suffix}")) {
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
        }
        output
    } else {
        extra
    };
    let mut file = destination(output)?;
    let reply = Client { socket: &socket }.file("appstate", command, input, Some((&user, extra)));
    match reply {
        Ok(reply) => {
            file.write_all(&reply.body)?;
            Ok((
                if matches!(reply.code, 0 | 10 | 60) {
                    0
                } else {
                    1
                },
                format!("result={} name={}", reply.code, reply.name),
            ))
        }
        Err(2) => Ok((1, "result=70 name=CLIENT_REJECT".into())),
        Err(_) => Ok((125, "result=70 name=TRANSPORT_FAIL".into())),
    }
}

pub(crate) fn control(socket: &str, command: &str, path: &str) -> u8 {
    if socket.is_empty() || command.is_empty() || command.contains(['\n', '\r', '\0']) {
        return 2;
    }
    let Ok(mut output) = destination(path) else {
        return 2;
    };
    control_into(socket, command, &mut output)
}
pub(crate) fn control_into(socket: &str, command: &str, output: impl Write) -> u8 {
    checked_control(socket, command, output, |_| true)
}

pub(crate) fn stop_freezer(
    socket: &str,
    path: &str,
    expected: Option<u32>,
    same_socket: impl FnOnce() -> bool,
) -> u8 {
    use std::os::fd::AsRawFd;
    let Ok(output) = destination(path) else {
        return 2;
    };
    checked_control(socket, "STOP", output, |stream| {
        // Check the connected peer before sending any bytes. A pathname
        // lookup before connect alone cannot distinguish a replacement.
        crate::cgfreezer::root_peer_pid(stream.as_raw_fd())
            .is_some_and(|peer| peer > 1 && expected.is_none_or(|pid| pid == peer as u32))
            && same_socket()
    })
}

#[test]
fn lost_guard_receipt_does_not_authorize_cold_replay() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("guard-{}.sock", std::process::id()));
    let socket = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    let client = Client { socket };
    assert!(matches!(
        client.guard_release("/fixture", "user=0\n"),
        Err(125)
    ));
    let listener = std::os::unix::net::UnixListener::bind(&path)?;
    std::thread::scope(|scope| -> io::Result<()> {
        let server = scope.spawn(|| -> io::Result<()> {
            let (mut peer, _) = listener.accept()?;
            let mut request = Vec::new();
            peer.read_to_end(&mut request)?;
            if !request.is_empty() {
                assert_eq!(
                    request,
                    b"hiddenapi\nguardLifecycleInline\n1\n16\n/fixture\nuser=0\n"
                )
            }
            Ok(())
        });
        assert!(matches!(
            client.guard_release("/fixture", "user=0\n"),
            Err(74)
        ));
        server.join().map_err(|_| io::ErrorKind::Other)?
    })?;
    fs::remove_file(path)
}
#[test]
fn reject_rebound_controller_before_sending_stop() -> io::Result<()> {
    use std::os::unix::net::UnixListener;
    let socket = std::env::temp_dir().join(format!("sb-ctrl-test-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&socket)?;
    let rc = checked_control(
        socket.to_str().ok_or(io::ErrorKind::InvalidInput)?,
        "STOP",
        io::sink(),
        |_| false,
    );
    fs::remove_file(&socket)?;
    assert_eq!(rc, 74);
    listener.set_nonblocking(true)?;
    let (mut peer, _) = listener.accept()?;
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut peer, &mut buf)?;
    assert!(buf.is_empty());
    Ok(())
}
#[test]
fn freezer_control_rejects_oversize_frames_before_connect() {
    assert_eq!(
        control_into("/nonexistent/cg.sock", &"X".repeat(4095), io::sink()),
        2
    );
    assert_eq!(
        control_into("/nonexistent/cg.sock", &"X".repeat(4094), io::sink()),
        3
    );
}

fn checked_control(
    socket: &str,
    command: &str,
    mut output: impl Write,
    accept: impl FnOnce(&std::os::unix::net::UnixStream) -> bool,
) -> u8 {
    if socket.is_empty() || command.is_empty() || command.contains(['\n', '\r', '\0']) {
        return 2;
    }
    if command.len() >= 4095 {
        return 2;
    }
    let timeout = Duration::from_secs(30);
    let deadline = Instant::now() + timeout;
    let Ok(mut stream) = connect_unix_socket_timeout(socket, Some(Duration::from_secs(2)))
        .trace("ipc.connect", "cgfreezer")
    else {
        return 3;
    };
    if !accept(&stream) {
        return 74;
    }
    let result = (|| -> io::Result<()> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream.set_write_timeout(Some(remaining))?;
        // cgfreezer reads one frame (4095 bytes) per connection. Formatting
        // directly into the stream can send the newline after the peer closes.
        let frame = format!("{command}\n");
        if stream.write(frame.as_bytes())? != frame.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        stream.shutdown(Shutdown::Write)?;
        io::copy(
            &mut DeadlineReader {
                conn: stream,
                deadline,
            },
            &mut output,
        )?;
        Ok(())
    })();
    if result.trace("ipc.exchange", "cgfreezer").is_ok() {
        0
    } else {
        5
    }
}

fn destination(path: &str) -> io::Result<File> {
    if path == "-" {
        extern "C" {
            fn dup(fd: i32) -> i32;
        }
        let fd = unsafe { dup(4) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    file.set_len(0)?;
    Ok(file)
}

// Getlist's empty target is positional. Dropping it would turn "refresh" into a package.
fn inventory_args(cmd: &str, params: &[String]) -> Result<Vec<String>, i32> {
    let [user, rest @ ..] = params else {
        return Err(2);
    };
    if user.parse::<u32>().is_err() || rest.iter().any(|s| s.contains(['\n', '\r', '\0'])) {
        return Err(2);
    }
    let mut args = vec![user.clone()];
    let refresh = match (cmd, rest) {
        ("appInventoryGetlist", [target, refresh]) => {
            args.push(target.clone());
            refresh
        }
        ("appInventorySnapshot", [format, filter, refresh]) => {
            args.extend([format.clone(), filter.clone()]);
            refresh
        }
        ("appInventoryPackageStatus", [pkg, format, refresh])
            if !pkg.is_empty() && matches!(format.as_str(), "fields" | "enabled") =>
        {
            args.extend([pkg.clone(), format.clone()]);
            refresh
        }
        (
            "appInventoryPackageFactsBatch"
            | "preRestorePackageStateBatch"
            | "appInventoryPostInstallFactsBatch",
            [path, refresh],
        ) => {
            let file = File::open(path).map_err(|_| 1)?;
            if !file
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() > 0 && m.len() <= ROOT_BODY_MAX)
            {
                return Err(2);
            }
            let mut text = String::new();
            file.take(ROOT_BODY_MAX + 1)
                .read_to_string(&mut text)
                .map_err(|_| 1)?;
            if text.is_empty() || text.len() as u64 > ROOT_BODY_MAX {
                return Err(2);
            }
            for pkg in text.lines() {
                if pkg.is_empty()
                    || !pkg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
                {
                    return Err(2);
                }
                args.push(pkg.to_owned());
            }
            refresh
        }
        _ => return Err(2),
    };
    if !refresh.is_empty() {
        args.push(refresh.clone())
    }
    Ok(args)
}
fn inventory_schema(cmd: &str, body: &[u8]) -> bool {
    let schema: &[u8] = match cmd {
        "preRestorePackageStateBatch" => b"#schema\tspeedbackup.pre_restore_package_state.v1",
        "appInventoryPackageFactsBatch" | "appInventoryPostInstallFactsBatch" => {
            b"#schema\tspeedbackup.pm_facts.v1"
        }
        _ => return true,
    };
    body.split(|c| *c == b'\n').any(|line| line == schema)
}
#[test]
fn inventory_wire_and_schema() {
    let args = ["0".to_owned(), String::new(), "refresh".to_owned()];
    assert_eq!(
        inventory_args("appInventoryGetlist", &args).as_deref(),
        Ok(args.as_slice())
    );
    assert!(inventory_args("appInventoryPackageStatus", &args).is_err());
    let body = b"#schema\tspeedbackup.pm_facts.v1\n";
    assert!(inventory_schema("appInventoryPackageFactsBatch", body));
    assert!(!inventory_schema("preRestorePackageStateBatch", body));
    assert!(!inventory_schema(
        "appInventoryPostInstallFactsBatch",
        b"#schema\tspeedbackup.pm_facts.v10\n"
    ));
}

fn rpc(args: &[String]) -> Result<i32, i32> {
    let [socket, ns, cmd, out, kind, params @ ..] = args else {
        return Err(2);
    };
    let client = Client { socket };
    let mut dest = destination(out).map_err(|_| 1)?;
    let result = match (kind.as_str(), params) {
        ("inventory", _) if ns == "hiddenapi" => client.inventory(cmd, params),
        ("args" | "receipt", _) => client.args(ns, cmd, params),
        ("file", [path]) => client.file(ns, cmd, path, None),
        ("appstate", [path, user, extra]) if ns == "appstate" => {
            client.file(ns, cmd, path, Some((user, extra)))
        }
        _ => Err(2),
    };
    match result {
        Ok(reply) => {
            if kind == "receipt" {
                let body = match reply.body.as_slice() {
                    b"PKG_GONE_COMPLETE\n" | b"PKG_GONE_GUARD_REQUIRED\n" => {
                        std::str::from_utf8(&reply.body).ok()
                    }
                    b"INTERNAL_CLEAR_COMPLETE\n" | b"INTERNAL_CLEAR_GUARD_REQUIRED\n" => {
                        std::str::from_utf8(&reply.body).ok()
                    }
                    _ => None,
                };
                println!(
                    "{} {} {}",
                    reply.code,
                    reply.name,
                    body.unwrap_or("").trim_end()
                );
                return Ok(0);
            }
            dest.write_all(&reply.body).map_err(|_| 1)?;
            println!("{} {}", reply.code, reply.name);
            Ok(0)
        }
        Err(125) if cmd == "setDisplayPowerMode" => Err(127),
        Err(125) if !replay_allowed(cmd, params) => Err(126),
        Err(rc) => Err(rc),
    }
}

pub(crate) fn birth(pid: u32) -> Option<u64> {
    let raw = fs::read(format!("/proc/{pid}/stat")).ok()?;
    let s = String::from_utf8_lossy(&raw);
    if matches!(speedbackup_native_rs::proc_stat::field(&s, 0)?, "X" | "Z") {
        return None;
    }
    speedbackup_native_rs::proc_stat::starttime(&s)?
        .parse()
        .ok()
}
fn record(path: &Path, data: &str) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".new.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let mut output = OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(&tmp)?;
    let result = (|| {
        writeln!(output, "{data}")?;
        output.sync_all()?;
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
const CLASS: &str = "com.xayah.dex.SpeedBackupRootDaemon";
fn active(socket: &str) -> bool {
    fs::symlink_metadata(socket).is_ok_and(|s| s.file_type().is_socket())
        && root_ping(socket).is_ok()
}
pub(crate) enum Startup {
    Ready(&'static str),
    Started(u32),
}
fn ensure(args: &[String]) -> Result<i32, i32> {
    match start(args, |_| {})? {
        Startup::Ready(mode) => println!("{mode}"),
        Startup::Started(pid) => println!("start-new {pid}"),
    }
    Ok(0)
}
pub(crate) fn start(args: &[String], configure: impl FnOnce(&mut Command)) -> Result<Startup, i32> {
    let [socket, lock, pid_file, out, err, app, base, owner, session, pool] = args else {
        return Err(2);
    };
    if active(socket) {
        return Ok(Startup::Ready("probe-reuse"));
    }
    if pool == "1" || !owner.parse::<u32>().is_ok_and(|v| v > 0) {
        return Err(1);
    }
    use speedbackup_native_rs::event_condition::PathWake;
    let mut watch = PathWake::new(&[Path::new(socket), Path::new(lock), Path::new(out)]);
    // Keep a stable inode for peers. Kernel releases the advisory lock on death.
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .mode(0o600)
        .open(lock)
        .map_err(|_| 1)?;
    let metadata = lock.metadata().map_err(|_| 1)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
    {
        return Err(1);
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                if active(socket) {
                    return Ok(Startup::Ready("lock-peer-ready"));
                }
                // Closing the lock and creating the socket both wake peers.
                // Explicit unlock without close need not produce an event.
                watch
                    .wait(
                        None,
                        deadline.saturating_duration_since(Instant::now()),
                        true,
                    )
                    .map_err(|_| 1)?;
            }
            _ => return Err(1),
        }
    }
    if active(socket) {
        return Ok(Startup::Ready("lock-probe-reuse"));
    }
    retire(socket, pid_file, out, owner)?;
    if let Ok(m) = fs::symlink_metadata(socket) {
        if !m.file_type().is_socket() {
            return Err(1);
        }
        fs::remove_file(socket).map_err(|_| 1)?;
    }
    if out == "-" {
        return Err(2);
    }
    let stdout = destination(out).map_err(|_| 1)?;
    let stderr = speedbackup_native_rs::open_diagnostic_log(err)
        .or_else(|error| {
            eprintln!("ROOT_LOG_UNAVAILABLE error={error}");
            OpenOptions::new().write(true).open("/dev/null")
        })
        .map_err(|_| 1)?;
    let mut command = Command::new(app);
    command
        .args([base.as_str(), CLASS, "daemonunix", socket, "1800", owner])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    configure(&mut command);
    for key in [
        "SB_DAV_USER",
        "SB_DAV_PASSWORD",
        "SB_DAV_BASE",
        "remote_user",
        "remote_pass",
    ] {
        command.env_remove(key);
    }
    let inherited = fs::read_dir("/proc/self/fd")
        .map_err(|_| 1)?
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|fd| *fd > 2)
        .collect::<Vec<_>>();
    let detach = session == "/system/bin/setsid";
    unsafe {
        command.pre_exec(move || {
            extern "C" {
                fn setsid() -> i32;
            }
            unsafe extern "C" {
                fn fcntl(fd: i32, op: i32, ...) -> i32;
            }
            for fd in &inherited {
                fcntl(*fd, 2, 1i32);
            }
            if detach && setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            extern "C" {
                fn signal(sig: i32, handler: usize) -> usize;
            }
            if signal(1, 1) == usize::MAX {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| 1)?;
    let pid = child.id();
    let result = (|| {
        let start = birth(pid).ok_or(1)?;
        let id = format!("{pid_file}.identity");
        record(Path::new(&id), &format!("{pid} {start}")).map_err(|_| 1)?;
        record(Path::new(pid_file), &pid.to_string()).map_err(|_| 1)?;
        let exit = crate::speedscan::command_lifecycle::ExitWait::new(pid);
        let deadline = Instant::now() + Duration::from_secs(13);
        while Instant::now() < deadline && child.try_wait().map_err(|_| 1)?.is_none() {
            if active(socket) && birth(pid) == Some(start) {
                return Ok(Startup::Started(pid));
            }
            // A bind can precede listen. Keep a bounded recheck for that gap.
            watch
                .wait(
                    exit.fd(),
                    deadline.saturating_duration_since(Instant::now()),
                    exit.fd().is_none() || Path::new(socket).exists(),
                )
                .map_err(|_| 1)?;
        }
        if child.try_wait().map_err(|_| 1)?.is_none() && active(socket) && birth(pid) == Some(start)
        {
            return Ok(Startup::Started(pid));
        }
        Err(1)
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        if fs::read_to_string(pid_file)
            .ok()
            .is_some_and(|s| s.trim() == pid.to_string())
        {
            let _ = fs::remove_file(pid_file);
            let _ = fs::remove_file(format!("{pid_file}.identity"));
        }
    }
    result
}

fn retire(socket: &str, file: &str, out: &str, owner: &str) -> Result<i32, i32> {
    if let Some(pid) = fs::read_to_string(file)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|n| *n > 1)
    {
        if let Some(start) = birth(pid) {
            let data = match fs::read(format!("/proc/{pid}/cmdline")) {
                Ok(data) => data,
                Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(3) => {
                    Vec::new()
                }
                Err(_) => return Err(1),
            };
            let cmd = [CLASS, "daemonunix", socket, "1800", owner];
            let matched = data
                .split(|b| *b == 0)
                .collect::<Vec<_>>()
                .windows(cmd.len())
                .any(|v| v.iter().zip(cmd).all(|(s, e)| *s == e.as_bytes()));
            if matched {
                let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| 1)?;
                if crate::eventwait::stream_wait::run(&[
                    "terminate-job".into(),
                    pid.to_string(),
                    format!("{}:{start}", boot.trim()),
                ]) != 0
                {
                    return Err(1);
                }
            } else if active(socket) {
                return Err(3);
            }
        }
    }
    if active(socket) {
        return Err(3);
    }
    for f in [file, out, socket, &format!("{file}.identity")] {
        if let Err(e) = fs::remove_file(f) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(1);
            }
        }
    }
    Ok(0)
}

// The PID file is the commit point. Readers require both the matching
// sidecar PID and the current /proc birth tick before acting on this marker.
fn worker_record(file: &str, pid: &str) -> Result<i32, i32> {
    let pid = pid.parse::<u32>().ok().filter(|v| *v > 1).ok_or(2)?;
    let start = birth(pid).ok_or(1)?;
    record(
        Path::new(&format!("{file}.identity")),
        &format!("{pid} {start}"),
    )
    .map_err(|_| 1)?;
    record(Path::new(file), &pid.to_string()).map_err(|_| 1)?;
    Ok(0)
}
fn prewarm(args: &[String]) -> Result<i32, i32> {
    let [ok, fail, log, request @ ..] = args else {
        return Err(2);
    };
    if request.len() != 10 || [ok, fail, log].iter().any(|p| !Path::new(p).is_absolute()) {
        return Err(2);
    }
    for path in [ok, fail] {
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(_) => return Err(1),
        }
    }
    let start = Instant::now();
    let result = ensure(request);
    let (path, state) = if result.is_ok() {
        (ok, "ok")
    } else {
        (fail, "fail")
    };
    let _ = record(
        Path::new(log),
        &format!("prewarm {state} elapsedMs={}", start.elapsed().as_millis()),
    );
    // A marker is only an advisory wakeup. The receiver always verifies a real ping.
    let _ = record(Path::new(path), state);
    result
}
fn readiness(socket: &str, ok: &str, fail: &str, ticks: &str) -> Result<i32, i32> {
    if active(socket) {
        return Ok(0);
    }
    if Path::new(fail).is_file() {
        return Err(1);
    }
    let ms = ticks
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or(30)
        .saturating_mul(100);
    if speedbackup_native_rs::wait_file_condition(
        "sibling-created",
        Path::new(ok),
        fail,
        ms,
        "root-prewarm",
    ) == 0
        && active(socket)
    {
        Ok(0)
    } else {
        Err(1)
    }
}
pub(super) fn run(op: &str, args: &[String]) -> i32 {
    crate::dex_client::protect();
    let result = match op {
        "root-exchange" => rpc(args),
        "guard-control" => match args {
            [socket, cmd, path] => Ok(i32::from(control(socket, cmd, path))),
            _ => Err(2),
        },
        "root-retire" | "root-ready" => match args {
            [socket, a, b, c] if op == "root-retire" => retire(socket, a, b, c),
            [socket, a, b, c] => readiness(socket, a, b, c),
            _ => Err(2),
        },
        "root-ensure" => ensure(args),
        "root-prewarm" => prewarm(args),
        "root-worker" => match args {
            [file, pid] => worker_record(file, pid),
            _ => Err(2),
        },
        _ => Err(2),
    };
    result.unwrap_or_else(|rc| rc)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn late_prewarm_failure_wakes_waiter() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("sb-ready-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let fail = dir.join("failed");
        let start = Instant::now();
        let worker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            record(&fail, "failed")
        });
        let result = readiness(
            &dir.join("missing").to_string_lossy(),
            &dir.join("ok").to_string_lossy(),
            &dir.join("failed").to_string_lossy(),
            "50",
        );
        worker.join().map_err(|_| io::Error::other("worker"))??;
        fs::remove_file(dir.join("failed"))?;
        fs::remove_dir(dir)?;
        assert_eq!(result, Err(1));
        assert!(start.elapsed() < Duration::from_secs(4));
        Ok(())
    }
    #[test]
    fn receipts_are_complete() {
        let parsed = parse(&mut &b"RESULT 60 PARTIAL\n2\nOK"[..]).ok();
        assert!(parsed.is_some_and(|v| v.code == 60 && v.body == b"OK"));
        for s in [
            "RESULT 0 OK\n2\nA",
            "RESULT 0 OK\n0\nx",
            "RESULT 0 OK\n-1\n",
            "RESULT 0 OK extra\n0\n",
            "RESULT 256 OK\n0\n",
            "RESULT 0 OK\n67108865\n",
        ] {
            assert!(parse(&mut s.as_bytes()).is_err())
        }
    }
    #[test]
    fn no_replay_for_mutations() {
        assert!(!replay_allowed("restoreInternalClearQuiet", &[]));
        assert!(!replay_allowed(
            "externalRestorePolicy",
            &["repair-rpc".into()]
        ));
        assert!(replay_allowed("verifyPkgGone", &[]));
    }
}

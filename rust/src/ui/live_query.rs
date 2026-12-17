//! Per-loop queries and private temporary-file allocation. Live inputs are
//! reopened for every query; parsed rows are reused only for identical bytes.
use std::os::raw::{c_int, c_long, c_ulong};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
};
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}
extern "C" {
    fn syscall(n: c_long, ...) -> c_long;
    fn poll(p: *mut PollFd, n: usize, ms: c_int) -> c_int;
    fn getppid() -> c_int;
    fn prctl(op: c_int, a: c_ulong, b: c_ulong, c: c_ulong, d: c_ulong) -> c_int;
    fn _exit(rc: c_int) -> !;
}
#[derive(Default)]
struct QueryState {
    self_identity: Option<String>,
    rows: Option<(String, Vec<u8>, Vec<String>)>,
    root: String,
    seq: u64,
    resume_index: super::workflow::ResumeIndex,
}
fn row_query(state: &mut QueryState, path: &str, index: &str) -> io::Result<(i32, String)> {
    let bad = || io::Error::other("row fallback");
    let n = index.parse::<usize>().map_err(|_| bad())?;
    if n == 0 || n.to_string() != index {
        return Err(bad());
    }
    // Always reopen and read CURRENT bytes; same size/mtime/inode is not proof.
    let mut raw = Vec::new();
    File::open(path)?.take(1048577).read_to_end(&mut raw)?;
    if raw.len() > 1048576 || raw.contains(&0) {
        return Err(bad());
    }
    if let Some((cached_path, cached_bytes, rows)) = &state.rows {
        if cached_path == path && cached_bytes == &raw {
            return Ok((0, rows.get(n - 1).cloned().unwrap_or_default()));
        }
    }
    let rows: Vec<String> = std::str::from_utf8(&raw)
        .map_err(|_| bad())?
        .split('\n')
        .filter(|s| {
            let head = s.trim_start();
            !head.is_empty() && !head.starts_with(['#', '＃'])
        })
        .map(str::to_owned)
        .collect();
    let answer = rows.get(n - 1).cloned().unwrap_or_default();
    state.rows = Some((path.into(), raw, rows));
    Ok((0, answer))
}
fn native_match(path: &str, matches: impl Fn(&[u8]) -> bool) -> io::Result<bool> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut row = Vec::new();
    loop {
        row.clear();
        let n = Read::by_ref(&mut reader)
            .take(65537)
            .read_until(b'\n', &mut row)?;
        if n == 0 {
            return Ok(false);
        }
        if n > 65536 || row.contains(&0) {
            return Err(io::Error::other("prefix fallback"));
        }
        if row.last() == Some(&b'\n') {
            row.pop();
        }
        if matches(&row) {
            return Ok(true);
        }
    }
}

fn reserve_pair(state: &mut QueryState, path: &str) -> io::Result<(i32, String)> {
    let bad = || io::Error::other("temporary-file fallback");
    if path != state.root || path.contains(['|', '\n', '\r', '\t']) {
        return Err(bad());
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.uid() != 0
        || meta.mode() & 0o777 != 0o700
        || !speedbackup_native_rs::host_resolved_matches(
            std::path::Path::new(path),
            &fs::canonicalize(path)?,
        )
    {
        return Err(bad());
    }
    for _ in 0..4 {
        state.seq = state.seq.checked_add(1).ok_or_else(bad)?;
        let status = format!(
            "{path}/.webdav_daemon_status_Q{}_{}",
            std::process::id(),
            state.seq
        );
        let errors = format!(
            "{path}/.webdav_relay_err_Q{}_{}",
            std::process::id(),
            state.seq
        );
        let first = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&status)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&errors)
        {
            Ok(_) => return Ok((0, format!("{status}|{errors}"))),
            Err(e) => {
                let own = first.metadata()?;
                if fs::symlink_metadata(&status)
                    .map(|m| m.dev() == own.dev() && m.ino() == own.ino())
                    .unwrap_or(false)
                {
                    let _ = fs::remove_file(&status);
                }
                if e.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(e);
            }
        }
    }
    Err(bad())
}
fn identity(path: &str) -> io::Result<String> {
    let m = fs::metadata(path)?;
    if !m.is_file() || m.mode() & 0o111 == 0 {
        return Err(io::Error::other("query executable"));
    }
    Ok(format!(
        "{}:{}:{}:{}:{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
        m.mode()
    ))
}
fn regular(path: &str) -> bool {
    path.starts_with('/') && fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}
fn query(a: &[String], state: &mut QueryState) -> io::Result<(i32, String)> {
    let bad = || io::Error::other("query fallback");
    let (op, p, k, b, extra, err) = (&a[0], &a[1], &a[2], &a[3], &a[4], &a[5]);
    match op.as_str() {
        "resume-write" => {
            let (tag, identity) = extra.split_once(':').ok_or_else(bad)?;
            let payloads = decode_resume_field(err)?;
            super::workflow::save_resume_receipt(
                std::path::Path::new(p),
                k,
                std::path::Path::new(b),
                tag,
                identity,
                &payloads,
            )?;
            return Ok((0, String::new()));
        }
        "resume-match" => {
            let matched = super::workflow::restore_receipt_matches(
                std::path::Path::new(p),
                k,
                std::path::Path::new(b),
                extra,
            )?;
            return Ok((i32::from(!matched), String::new()));
        }
        "resume-payloads" => {
            return match state.resume_index.select(p, std::path::Path::new(k))? {
                Some(matches) => Ok((0, matches.replace('\\', "\\\\").replace('\n', "\\n"))),
                None => Ok((1, String::new())),
            };
        }
        _ => {}
    }
    if op == "progress-step" {
        return Ok((
            0,
            super::progress_steps::fields(std::path::Path::new(&state.root), p, k, b, extra)
                .ok_or_else(bad)?,
        ));
    }
    if op == "app-progress" {
        return Ok((
            0,
            super::progress_steps::app(std::path::Path::new(&state.root), p, k),
        ));
    }
    if op == "upload-progress" {
        return Ok((
            0,
            speedbackup_native_rs::handoff::upload_progress(p, k, b, extra),
        ));
    }
    if op == "progress-ui" {
        return Ok((0, speedbackup_native_rs::handoff::progress(p, k, b)));
    }
    if op == "dav-sidecar" {
        return Ok((0, speedbackup_native_rs::handoff::read_status(p, true)?));
    }
    if op == "temps" {
        return reserve_pair(state, p);
    }
    if op == "file-metrics" {
        if state.self_identity.as_ref() != Some(&identity(b)?) {
            return Err(bad());
        }
        return super::payload_stats::file_transfer_value(p, k)
            .map(|text| (0, text))
            .ok_or_else(bad);
    }
    if !err.starts_with('/') || !regular(p) {
        return Err(bad());
    }
    // The original shell redirection must succeed even on a native fast path.
    drop(OpenOptions::new().create(true).append(true).open(err)?);
    match op.as_str() {
        "entry" => {
            let (kind, keep) = super::media_entry_plan_value(p, k)?;
            Ok((0, format!("M1:{kind}:{}", u8::from(keep))))
        }
        "size" => Ok(
            match super::shell_helpers::restore_raw_payload_size(std::path::Path::new(p), k)? {
                Some(size) => (0, size),
                None => (1, String::new()),
            },
        ),
        "row" => row_query(state, p, k),
        "exact" | "prefix" | "any" => {
            let found = native_match(p, |row| match op.as_str() {
                "prefix" => row.starts_with(k.as_bytes()),
                "any" => row == k.as_bytes() || row == b.as_bytes(),
                _ => row == k.as_bytes(),
            })?;
            Ok((i32::from(!found), String::new()))
        }
        "selected" => {
            if k.is_empty() || (!extra.is_empty() && !regular(extra)) {
                return Err(bad());
            }
            let answer = if !native_match(p, |row| row == k.as_bytes())? {
                "K"
            } else if !extra.is_empty() && !native_match(extra, |row| row == b.as_bytes())? {
                "R"
            } else {
                "Y"
            };
            Ok((0, answer.into()))
        }
        _ => Err(bad()),
    }
}
fn decode_resume_field(value: &str) -> io::Result<String> {
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        decoded.push(if character == '\\' {
            match chars.next() {
                Some('\\') => '\\',
                Some('n') => '\n',
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "resume request framing",
                    ))
                }
            }
        } else {
            character
        });
    }
    Ok(decoded)
}

pub fn run(args: &[String]) -> i32 {
    let result = (|| -> io::Result<()> {
        if args.len() != 2 {
            return Err(io::Error::other("query arguments"));
        }
        let owner = args[0]
            .parse::<u32>()
            .map_err(|_| io::Error::other("query owner"))?;
        if owner <= 1 {
            return Err(io::Error::other("query owner"));
        }
        let parent = unsafe { getppid() };
        if unsafe { prctl(1, 9, 0, 0, 0) } != 0 || unsafe { getppid() } != parent {
            return Err(io::Error::other("query parent"));
        }
        // On Android 9 the real parent is already pinned by PR_SET_PDEATHSIG.
        // Indirect callers still require a pidfd for their distinct owner.
        if parent as u32 != owner {
            let fd = unsafe { syscall(434, owner, 0u32) } as i32;
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let ownerfd = unsafe { File::from_raw_fd(fd) };
            std::thread::spawn(move || {
                let mut p = PollFd {
                    fd: ownerfd.as_raw_fd(),
                    events: 1,
                    revents: 0,
                };
                loop {
                    let rc = unsafe { poll(&mut p, 1, -1) };
                    if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    unsafe {
                        _exit(125);
                    }
                }
            });
        }
        let mut input = BufReader::new(io::stdin().lock());
        let mut output = io::stdout().lock();
        let self_identity = identity("/proc/self/exe").ok();
        writeln!(output, "Q1:READY")?;
        output.flush()?;
        let mut state = QueryState {
            self_identity,
            root: args[1].clone(),
            ..QueryState::default()
        };
        loop {
            let mut args = Vec::new();
            let mut invalid = false;
            for field in 0..6 {
                let mut line = Vec::new();
                let n = Read::by_ref(&mut input)
                    .take(65537)
                    .read_until(b'\n', &mut line)?;
                if n == 0 && field == 0 {
                    return Ok(());
                }
                if n == 0 || n > 65536 || line.last() != Some(&b'\n') {
                    return Err(io::Error::other("query request"));
                }
                line.pop();
                if line.contains(&0) {
                    invalid = true;
                }
                let text = match String::from_utf8(line) {
                    Ok(s) => s,
                    Err(_) => {
                        invalid = true;
                        String::new()
                    }
                };
                if field == 0 && text == "QUIT" {
                    return Ok(());
                }
                if field == 0 && text.starts_with("FREE ") {
                    let path = std::path::Path::new(&text[5..]);
                    if !path.is_absolute() {
                        return Err(io::Error::other("capacity path"));
                    }
                    match super::restore_summary::available(path) {
                        Ok(free) => writeln!(output, "FREE {free}")?,
                        Err(_) => writeln!(output, "CAP ERROR")?,
                    }
                    output.flush()?;
                    break;
                }
                if field == 0 && text.starts_with("CAP ") {
                    let need = text[4..]
                        .parse::<u128>()
                        .map_err(|_| io::Error::other("capacity request"))?;
                    match super::restore_summary::available(std::path::Path::new("/data")) {
                        Ok(free) if free >= need => writeln!(output, "CAP OK")?,
                        Ok(free) => writeln!(output, "CAP LOW {free}")?,
                        Err(_) => writeln!(output, "CAP ERROR")?,
                    }
                    output.flush()?;
                    break;
                }
                args.push(text);
            }
            if args.is_empty() {
                continue;
            }
            match if invalid {
                Err(io::Error::other("query encoding"))
            } else {
                query(&args, &mut state)
            } {
                Ok((rc, text)) => writeln!(output, "Q1:R:{rc}:{text}")?,
                Err(_) => writeln!(output, "Q1:F")?,
            }
            output.flush()?;
        }
    })();
    if result.is_ok() {
        0
    } else {
        125
    }
}

// Mark the inherited request pipe nonblocking once, before the first request.
// The write end shares its open file description with the shell's FD 6.
pub fn configure_capacity_pipe(fd: c_int) -> i32 {
    use std::os::unix::fs::FileTypeExt;
    unsafe extern "C" {
        fn fcntl(fd: c_int, op: c_int, ...) -> c_int;
    }
    const F_GETFL: c_int = 3;
    const F_SETFL: c_int = 4;
    const O_NONBLOCK: c_int = 0x800;
    if !fs::metadata(format!("/proc/self/fd/{fd}")).is_ok_and(|m| m.file_type().is_fifo()) {
        return 1;
    }
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 || flags & 3 != 1 {
        return 1;
    }
    if unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } == 0 {
        0
    } else {
        1
    }
}

// The owning restore shell serializes requests. Only its single external tail
// may borrow the channel during data restore, after the APK phase and before
// the next app. Requests and results are framed separately from human logs.
pub(super) fn restore_worker(root: &str, debug: Option<&str>) -> i32 {
    use std::path::{Component, Path};
    let root = Path::new(root);
    let valid_child = |base: &Path, value: &str| {
        Path::new(value).strip_prefix(base).is_ok_and(|path| {
            !path.as_os_str().is_empty()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
        })
    };
    let protocol = || -> io::Result<()> {
        let info = fs::symlink_metadata(root)?;
        if !info.is_dir()
            || info.uid() != 0
            || info.mode() & 0o777 != 0o700
            || !speedbackup_native_rs::host_resolved_matches(root, &fs::canonicalize(root)?)
        {
            return Err(io::Error::other("restore worker scope"));
        }
        let parent = unsafe { getppid() };
        if parent <= 1 || unsafe { prctl(1, 9, 0, 0, 0) } != 0 || unsafe { getppid() } != parent {
            return Err(io::Error::other("restore worker owner"));
        }
        crate::pm_process::seal_inherited_fds()?;
        let debug = debug.map(Path::new).filter(|path| {
            super::diagnostic_session::valid_debug_path(path)
                && fs::symlink_metadata(path)
                    .is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o777 == 0o700)
                && fs::canonicalize(path).is_ok_and(|resolved| {
                    speedbackup_native_rs::host_resolved_matches(path, &resolved)
                })
        });
        println!("SBRESTORE1 READY");
        io::stdout().flush()?;
        let mut frame = String::new();
        loop {
            frame.clear();
            let n = Read::by_ref(&mut io::stdin().lock())
                .take(65537)
                .read_line(&mut frame)?;
            if n == 0 {
                return Ok(());
            }
            if n > 65536 || !frame.ends_with('\n') || frame.contains(['\r', '\0']) {
                return Err(io::Error::other("restore worker frame"));
            }
            frame.pop();
            let fields: Vec<_> = frame.split('\t').collect();
            match fields.as_slice() {
                ["STOP"] => return Ok(()),
                ["PLAN" | "SOURCE" | "CHECK", ..] => {
                    match super::workflow::stream_query(root, &fields) {
                        Ok(reply) => println!("SBRESTORE1 {} 0 {reply}", fields[0]),
                        Err(_) => println!("SBRESTORE1 {} 1 -", fields[0]),
                    }
                }
                ["META", stage, cache]
                    if valid_child(root, stage)
                        && valid_child(root, cache)
                        && Path::new(stage) == root.join(".restore_stage") =>
                {
                    match super::profile::restore_metadata_batch(Path::new(stage), Path::new(cache))
                    {
                        Ok(rows) => println!("SBRESTORE1 META 0 {rows}"),
                        Err(e) => {
                            eprintln!("restore metadata batch: {e}");
                            println!("SBRESTORE1 META 1 0");
                        }
                    }
                }
                ["REPORT", "verify", _, prefix, ..] => {
                    let result = if valid_child(root, prefix)
                        || debug.is_some_and(|dir| {
                            Path::new(prefix).parent() == Some(dir) && valid_child(dir, prefix)
                        }) {
                        super::restore_report::verify(&fields[2..])
                    } else {
                        "unhandled"
                    };
                    println!("{result}");
                }
                ["REPORT", args @ ..] => println!(
                    "{}",
                    super::restore_report::report(debug.unwrap_or(Path::new("")), args)
                ),
                ["INSTALL", args @ ..] => super::pm_install::install(args),
                _ => return Err(io::Error::other("restore worker request")),
            }
            io::stdout().flush()?;
        }
    };
    match protocol() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("restore worker: {error}");
            2
        }
    }
}

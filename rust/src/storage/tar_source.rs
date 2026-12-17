//! Read the persisted source facts from the exact tar stream sent to extraction.
//! File names and link targets are hex encoded bytes, never shell text records.
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
#[path = "../guard/owner_policy.rs"]
mod owner_policy;
#[cfg(unix)]
use std::path::Path;

const HEADER: &str = "#schema\tspeedbackup.tar_source.v1";
fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
// Keep UTF-8 names readable while preventing forged log lines.
fn diagnostic_path(path: &[u8]) -> String {
    match std::str::from_utf8(path) {
        Ok(value) => format!("{value:?}"),
        Err(_) => format!("b\"{}\"", path.escape_ascii()),
    }
}
#[derive(Debug)]
struct RejectedMember(String);
impl std::fmt::Display for RejectedMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for RejectedMember {}

fn path_error(
    error: io::Error,
    expected: Option<&str>,
    path: &[u8],
    link: Option<&[u8]>,
) -> io::Error {
    let target = link
        .map(|v| format!(" target={}", diagnostic_path(v)))
        .unwrap_or_default();
    io::Error::new(
        io::ErrorKind::InvalidData,
        RejectedMember(format!(
            "{error} expected={:?} member={}{target}",
            expected.unwrap_or(""),
            diagnostic_path(path)
        )),
    )
}
fn bytes(s: &str) -> io::Result<Vec<u8>> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("invalid hex"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad("invalid hex")))
        .collect()
}
fn encoded(b: &[u8]) -> String {
    if b.is_empty() {
        "-".into()
    } else {
        super::restore_manifest::hex(b)
    }
}
fn cstr(b: &[u8]) -> Vec<u8> {
    b.split(|b| *b == 0).next().unwrap_or_default().to_vec()
}
fn number(b: &[u8]) -> io::Result<u64> {
    if b[0] & 0x80 != 0 {
        if b[0] & 0x40 != 0 {
            return Err(bad("negative tar number"));
        }
        return b.iter().enumerate().try_fold(0u64, |n, (i, v)| {
            n.checked_mul(256)
                .and_then(|n| n.checked_add(if i == 0 { (v & 0x7f) as u64 } else { *v as u64 }))
                .ok_or_else(|| bad("tar number overflow"))
        });
    }
    let t = std::str::from_utf8(b)
        .map_err(|_| bad("tar number"))?
        .trim_matches(|c| c == '\0' || c == ' ');
    if t.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(t, 8).map_err(|_| bad("tar octal"))
}
fn clean(b: &[u8]) -> io::Result<Vec<u8>> {
    if b.contains(&0) || b.starts_with(b"/") {
        return Err(bad("unsafe member path"));
    }
    let mut out = Vec::new();
    for part in b.split(|b| *b == b'/') {
        if part == b".." {
            return Err(bad("parent member path"));
        }
        if part.is_empty() || part == b"." {
            continue;
        }
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(part);
    }
    Ok(out)
}
#[derive(Clone, Debug)]
struct Member {
    path: Vec<u8>,
    kind: u8,
    size: u64,
    mode: u64,
    uid: u64,
    gid: u64,
    mtime: u64,
    link: Vec<u8>,
    major: u64,
    minor: u64,
}
impl Member {
    fn row(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            encoded(&self.path),
            self.kind as char,
            self.size,
            self.mode,
            self.uid,
            self.gid,
            self.mtime,
            encoded(&self.link),
            self.major,
            self.minor
        )
    }
    fn parse(line: &str) -> io::Result<Self> {
        let f: Vec<_> = line.split('\t').collect();
        if f.len() != 10 || f[1].len() != 1 {
            return Err(bad("manifest columns"));
        }
        let n = |i: usize| f[i].parse::<u64>().map_err(|_| bad("manifest number"));
        let path = bytes(f[0])?;
        if clean(&path)? != path {
            return Err(bad("noncanonical manifest path"));
        }
        let kind = f[1].as_bytes()[0];
        if !b"01256".contains(&kind) {
            return Err(bad("manifest type"));
        }
        let link = bytes(f[7])?;
        if kind == b'1' && clean(&link)? != link {
            return Err(bad("unsafe hardlink"));
        }
        Ok(Self {
            path,
            kind,
            size: n(2)?,
            mode: n(3)?,
            uid: n(4)?,
            gid: n(5)?,
            mtime: n(6)?,
            link,
            major: n(8)?,
            minor: n(9)?,
        })
    }
}
fn pax(data: &[u8], values: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> io::Result<()> {
    let mut pos = 0;
    while pos < data.len() {
        let space = data[pos..]
            .iter()
            .position(|b| *b == b' ')
            .ok_or_else(|| bad("pax length"))?
            + pos;
        let len = std::str::from_utf8(&data[pos..space])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or_else(|| bad("pax number"))?;
        let end = pos.checked_add(len).ok_or_else(|| bad("pax overflow"))?;
        if end > data.len() || end <= space + 2 || data[end - 1] != b'\n' {
            return Err(bad("pax record"));
        }
        let record = &data[space + 1..end - 1];
        let eq = record
            .iter()
            .position(|b| *b == b'=')
            .ok_or_else(|| bad("pax key"))?;
        values.insert(record[..eq].to_vec(), record[eq + 1..].to_vec());
        pos = end;
    }
    Ok(())
}

fn matches_source(
    m: &Member,
    a: &Member,
    hardlink_ok: bool,
    mode: bool,
    owner: Option<(u32, u32)>,
    mtime: bool,
) -> bool {
    // chown clears privilege bits on regular files; compare the permissions that
    // the restore policy preserves, rather than demanding obsolete set-id bits.
    let mode_mask = if owner.is_some() && a.kind == b'0' {
        0o1777
    } else {
        0o7777
    };
    let kind = if m.kind == b'1' {
        a.kind != b'5' && hardlink_ok
    } else if m.kind == b'7' {
        a.kind == b'0'
    } else {
        m.kind == a.kind
    };
    kind && (!matches!(m.kind, b'0' | b'7') || a.size == m.size)
        && (!mode || a.kind == b'2' || (a.mode & mode_mask) == (m.mode & mode_mask))
        && owner.is_none_or(|(u, g)| a.uid == u64::from(u) && a.gid == u64::from(g))
        && (!mtime || a.mtime == m.mtime)
        && (m.kind != b'2' || a.link == m.link)
        && (!matches!(m.kind, b'3' | b'4') || (a.major, a.minor) == (m.major, m.minor))
}
fn transfer(
    r: &mut impl Read,
    w: &mut (impl Write + ?Sized),
    mut count: u64,
    capture: bool,
    buf: &mut [u8; 65536],
) -> io::Result<Vec<u8>> {
    if capture && count > 1024 * 1024 {
        return Err(bad("oversized extended header"));
    }
    let mut data = Vec::new();
    while count > 0 {
        let n = count.min(buf.len() as u64) as usize;
        r.read_exact(&mut buf[..n])?;
        w.write_all(&buf[..n])?;
        if capture {
            data.extend_from_slice(&buf[..n]);
        }
        count -= n as u64;
    }
    Ok(data)
}
fn allowed_top(path: &[u8], expected: &str) -> bool {
    if path.is_empty() {
        return true;
    }
    let top = path.split(|b| *b == b'/').next().unwrap_or_default();
    match expected {
        "thanos*" => top.starts_with(b"thanos"),
        "hide_my_applist_*" => top.starts_with(b"hide_my_applist_"),
        "@apk" => !path.contains(&b'/') && top.ends_with(b".apk"),
        _ => top == expected.as_bytes(),
    }
}
fn check_member_scope(
    m: &Member,
    expected: &str,
    prior: &BTreeMap<Vec<u8>, Member>,
) -> io::Result<()> {
    if expected.is_empty() || expected.contains('/') || expected == "." || expected == ".." {
        return Err(bad("invalid expected top directory"));
    }
    if !allowed_top(&m.path, expected) {
        return Err(bad("member outside expected top directory"));
    }
    // Never let a previously extracted symlink redirect a later member.
    for (i, byte) in m.path.iter().enumerate() {
        if *byte == b'/'
            && prior
                .get(&m.path[..i])
                .is_some_and(|v| matches!(v.kind, b'1' | b'2' | b'6'))
        {
            return Err(bad("member beneath symlink"));
        }
    }
    if m.kind == b'1' {
        let target = clean(&m.link)?;
        if target.is_empty() || !allowed_top(&target, expected) {
            return Err(bad("link outside expected top directory"));
        }
        if prior
            .get(&target)
            .is_some_and(|v| matches!(v.kind, b'2' | b'6'))
        {
            return Err(bad("hardlink to symlink or FIFO"));
        }
        for (i, byte) in target.iter().enumerate() {
            if *byte == b'/'
                && prior
                    .get(&target[..i])
                    .is_some_and(|v| matches!(v.kind, b'2' | b'6'))
            {
                return Err(bad("link target beneath symlink"));
            }
        }
    }
    Ok(())
}
#[cfg(test)]
fn capture(
    r: &mut impl Read,
    w: &mut impl Write,
) -> io::Result<(BTreeMap<Vec<u8>, Member>, usize)> {
    capture_scoped(r, w, None)
}
/// Returns unique final member facts and the count of unsupported metadata fields.
pub(super) fn measure(input: impl Read, scope: &str) -> io::Result<u64> {
    #[derive(Default)]
    struct Count(u64);
    impl Write for Count {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_add(b.len() as u64)
                .ok_or_else(|| bad("archive too large"))?;
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut bytes = Count::default();
    let (rows, _) = capture_scoped(&mut io::BufReader::new(input), &mut bytes, Some(scope))?;
    if rows.is_empty()
        || scope == "@apk"
            && !rows
                .values()
                .any(|m| matches!(m.kind, b'0' | b'7') && m.size > 0)
    {
        return Err(bad("missing payload"));
    }
    Ok(bytes.0)
}
fn capture_scoped(
    r: &mut impl Read,
    w: &mut impl Write,
    expected: Option<&str>,
) -> io::Result<(BTreeMap<Vec<u8>, Member>, usize)> {
    let result = capture_stream(r, w, expected, false, copy_member)?;
    drain_archive_padding(r, |padding| w.write_all(padding))?;
    Ok(result)
}

fn copy_member(
    r: &mut impl Read,
    w: &mut impl Write,
    size: u64,
    buf: &mut [u8; 65536],
) -> io::Result<()> {
    transfer(r, w, size, false, buf).map(|_| ())
}

// Only the already validated member body may bypass userspace. Drain read-ahead
// and flush preceding headers before using the underlying pipe descriptors.
fn pipe_member(
    r: &mut io::BufReader<fs::File>,
    w: &mut io::BufWriter<fs::File>,
    mut left: u64,
    buf: &mut [u8; 65536],
) -> io::Result<()> {
    use std::io::BufRead;
    use std::os::fd::AsRawFd;
    if left < 131072 || left <= r.buffer().len() as u64 {
        return copy_member(r, w, left, buf);
    }
    let buffered = r.buffer().len();
    w.write_all(r.buffer())?;
    r.consume(buffered);
    left -= buffered as u64;
    w.flush()?;
    unsafe extern "C" {
        fn splice(
            src: i32,
            src_off: *mut i64,
            dst: i32,
            dst_off: *mut i64,
            len: usize,
            flags: u32,
        ) -> isize;
    }
    while left > 0 {
        // Null offsets advance the same descriptors used by the buffered I/O.
        let n = unsafe {
            splice(
                r.get_ref().as_raw_fd(),
                std::ptr::null_mut(),
                w.get_ref().as_raw_fd(),
                std::ptr::null_mut(),
                left.min(1048576) as usize,
                0,
            )
        };
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // FUSE and some Android kernels lack splice support.
            if matches!(e.raw_os_error(), Some(1 | 22 | 38 | 95)) {
                return copy_member(r, w, left, buf);
            }
            return Err(e);
        }
        left -= n as u64;
    }
    Ok(())
}

// Withhold metadata until a real package member passes the normal scope checks.
// The shell consumes exactly one control line before handing the pipe to tar.
fn capture_stream<R: Read, W: Write>(
    r: &mut R,
    w: &mut W,
    expected: Option<&str>,
    gated: bool,
    body: fn(&mut R, &mut W, u64, &mut [u8; 65536]) -> io::Result<()>,
) -> io::Result<(BTreeMap<Vec<u8>, Member>, usize)> {
    let mut pending = gated.then(Vec::new);
    const PREFIX_LIMIT: usize = 4 * 1024 * 1024;
    let mut members = BTreeMap::new();
    let mut hard_targets = std::collections::BTreeSet::new();
    let mut global = BTreeMap::new();
    let mut local = BTreeMap::new();
    let mut longname = None;
    let mut longlink = None;
    let mut limited = 0;
    let mut buf = [0u8; 65536];
    loop {
        let mut h = [0u8; 512];
        r.read_exact(&mut h)?;
        if h.iter().all(|b| *b == 0) {
            if pending.is_some() {
                return Err(path_error(
                    bad("missing package member"),
                    expected,
                    b"",
                    None,
                ));
            }
            w.write_all(&h)?;
            r.read_exact(&mut h)?;
            if h.iter().any(|b| *b != 0) {
                return Err(bad("missing second EOF block"));
            }
            w.write_all(&h)?;
            if !local.is_empty() || longname.is_some() || longlink.is_some() {
                return Err(bad("orphan extended header"));
            }
            w.flush()?;
            return Ok((members, limited));
        }
        let sum: u64 = h
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    *b as u64
                }
            })
            .sum();
        if number(&h[148..156])? != sum {
            return Err(bad("tar checksum"));
        }
        let rawsize = number(&h[124..136])?;
        let kind = if h[156] == 0 { b'0' } else { h[156] };
        if matches!(kind, b'L' | b'K' | b'x' | b'g') {
            let sink: &mut dyn Write = if let Some(buf) = pending.as_mut() {
                if rawsize > 1024 * 1024
                    || buf.len() + 512 + (rawsize as usize).next_multiple_of(512) > PREFIX_LIMIT
                {
                    return Err(bad("oversized tar preamble"));
                }
                buf
            } else {
                w
            };
            sink.write_all(&h)?;
            let d = transfer(r, sink, rawsize, true, &mut buf)?;
            transfer(r, sink, (512 - rawsize % 512) % 512, false, &mut buf)?;
            match kind {
                b'L' => longname = Some(cstr(&d)),
                b'K' => longlink = Some(cstr(&d)),
                b'x' => pax(&d, &mut local)?,
                _ => pax(&d, &mut global)?,
            }
            continue;
        }
        if !b"01256".contains(&kind) {
            return Err(bad(&format!(
                "unsupported tar member type=0x{kind:02x} size={rawsize}"
            )));
        }
        let mut path = longname.take().unwrap_or_else(|| cstr(&h[..100]));
        if h[257..263] == *b"ustar\0" && h[345] != 0 {
            let mut p = cstr(&h[345..500]);
            p.push(b'/');
            p.extend_from_slice(&path);
            path = p;
        }
        let mut m = Member {
            path,
            kind,
            size: rawsize,
            mode: number(&h[100..108])?,
            uid: number(&h[108..116])?,
            gid: number(&h[116..124])?,
            mtime: number(&h[136..148])?,
            link: longlink.take().unwrap_or_else(|| cstr(&h[157..257])),
            major: number(&h[329..337])?,
            minor: number(&h[337..345])?,
        };
        let mut attrs = global.clone();
        attrs.append(&mut local);
        for (k, v) in attrs {
            match k.as_slice() {
                b"path" => m.path = v,
                b"linkpath" => m.link = v,
                b"size" | b"uid" | b"gid" | b"mtime" => {
                    let s = std::str::from_utf8(&v).map_err(|_| bad("pax numeric"))?;
                    let n = if k == b"mtime" {
                        s.split('.').next().unwrap_or("")
                    } else {
                        s
                    };
                    let n = n.parse().map_err(|_| bad("pax numeric"))?;
                    match k.as_slice() {
                        b"size" => m.size = n,
                        b"uid" => m.uid = n,
                        b"gid" => m.gid = n,
                        _ => m.mtime = n,
                    }
                }
                b"atime" | b"ctime" | b"uname" | b"gname" => {}
                _ => {
                    if k.starts_with(b"GNU.sparse") {
                        return Err(bad("unsupported sparse archive"));
                    }
                    limited += 1;
                }
            }
        }
        m.path = clean(&m.path).map_err(|e| path_error(e, expected, &m.path, None))?;
        if kind == b'1' {
            m.link = clean(&m.link).map_err(|e| path_error(e, expected, &m.path, Some(&m.link)))?;
        }
        if m.path.is_empty() && kind != b'5' {
            return Err(path_error(
                bad("non-directory archive root"),
                expected,
                &m.path,
                None,
            ));
        }
        if let Some(top) = expected {
            check_member_scope(&m, top, &members).map_err(|e| {
                path_error(
                    e,
                    expected,
                    &m.path,
                    (m.kind == b'1').then_some(m.link.as_slice()),
                )
            })?;
        }
        // Only empty named pipes inside an application's files directory.
        // Never allow a later member to write through one, even via a link.
        if kind == b'6' {
            let inside_files = expected.is_some_and(|pkg| {
                pkg.contains('.')
                    && pkg
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
                    && m.path
                        .strip_prefix(pkg.as_bytes())
                        .is_some_and(|tail| tail.starts_with(b"/files/"))
            });
            if !inside_files
                || rawsize != 0
                || m.size != 0
                || !m.link.is_empty()
                || m.major != 0
                || m.minor != 0
                || members.contains_key(&m.path)
                || hard_targets.contains(&m.path)
            {
                return Err(bad("invalid or unscoped FIFO member"));
            }
        } else if members.get(&m.path).is_some_and(|prev| prev.kind == b'6') {
            return Err(bad("cannot overwrite FIFO member"));
        }
        if kind == b'1' {
            hard_targets.insert(m.link.clone());
        }
        if let Some(mut prefix) = pending.take() {
            if m.path.is_empty() {
                if m.size != 0 || prefix.len() + h.len() > PREFIX_LIMIT {
                    return Err(bad("invalid tar root preamble"));
                }
                prefix.extend_from_slice(&h);
                pending = Some(prefix);
                members.insert(m.path.clone(), m);
                continue;
            }
            if !m.path.contains(&b'/') && kind != b'5' {
                return Err(path_error(
                    bad("package root is not a directory"),
                    expected,
                    &m.path,
                    None,
                ));
            }
            w.write_all(b"SB-PACKAGE-OK\n")?;
            w.flush()?;
            w.write_all(&prefix)?;
        }
        w.write_all(&h)?;
        body(r, w, m.size, &mut buf)?;
        transfer(r, w, (512 - m.size % 512) % 512, false, &mut buf)?;
        members.insert(m.path.clone(), m);
    }
}
// The archive ends at the two zero blocks. Continue consuming upstream bytes
// so the decoder, transport and trailing-padding checks keep their exit status.
fn drain_archive_padding(
    input: &mut impl Read,
    mut forward: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = [0; 65536];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        let padding = &buffer[..count];
        if padding.iter().any(|&byte| byte != 0) {
            return Err(bad("nonzero trailing archive"));
        }
        forward(padding)?;
    }
}

fn detach_archive_stdout() -> io::Result<()> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn dup2(old: i32, new: i32) -> i32;
    }
    let null = fs::OpenOptions::new().write(true).open("/dev/null")?;
    // Replace fd 1 before releasing the buffered writer's duplicate. Keep a
    // valid stdout descriptor while the command drains input and publishes its receipt.
    let rc = unsafe { dup2(null.as_raw_fd(), 1) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn check_restore_stream_size(expected: u64) -> i32 {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let actual = (|| -> io::Result<u64> {
        let mut output = io::stdout().lock();
        let copied = io::copy(&mut (&mut input).take(expected), &mut output)?;
        output.flush()?;
        drop(output);
        // zstd can finish after the declared payload. The source still has
        // to close cleanly, and bytes beyond the declared size are rejected.
        detach_archive_stdout()?;
        Ok(copied.saturating_add(io::copy(&mut input, &mut io::sink())?))
    })();
    match actual {
        Ok(actual) if actual == expected => 0,
        Ok(actual) => {
            eprintln!("stream length mismatch: expected={expected} actual={actual}");
            75
        }
        Err(err) => {
            eprintln!("restore stream size: {err}");
            1
        }
    }
}

pub fn capture_command(prefix: &str, expected: &str, gated: bool) -> i32 {
    use std::os::fd::AsFd;
    match io::stdin().as_fd().try_clone_to_owned() {
        Ok(input) => capture_from(fs::File::from(input), prefix, expected, gated),
        Err(err) => {
            eprintln!("tar input: {err}");
            2
        }
    }
}

fn capture_from(input: fs::File, prefix: &str, expected: &str, gated: bool) -> i32 {
    capture_into(input, prefix, expected, gated, None)
}
pub(super) fn capture_into(
    input: fs::File,
    prefix: &str,
    expected: &str,
    gated: bool,
    sink: Option<fs::File>,
) -> i32 {
    let run = || -> io::Result<()> {
        let marker = format!("{prefix}.source");
        match fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::fs::FileTypeExt;
        let standalone = sink.is_none();
        let output = match sink {
            Some(writer) => writer,
            None => fs::File::from(io::stdout().as_fd().try_clone_to_owned()?),
        };
        let streaming_output = (!standalone
            || std::env::var_os("SPEEDBACKUP_TAR_CLOSE_OUTPUT").as_deref()
                == Some(std::ffi::OsStr::new("1")))
            && output.metadata()?.file_type().is_fifo();
        if gated {
            // Best effort only. Restricted kernels retain their default size.
            unsafe extern "C" {
                fn fcntl(fd: i32, cmd: i32, ...) -> i32;
            }
            const F_SETPIPE_SZ: i32 = 1031;
            for fd in [input.as_raw_fd(), output.as_raw_fd()] {
                unsafe {
                    fcntl(fd, F_SETPIPE_SZ, 1048576i32);
                }
            }
        }
        let mut input = io::BufReader::with_capacity(65536, input);
        let mut output = io::BufWriter::with_capacity(131072, output);
        let body = if gated { pipe_member } else { copy_member };
        let (rows, limited) = capture_stream(&mut input, &mut output, Some(expected), gated, body)?;
        if streaming_output {
            if standalone {
                detach_archive_stdout()?;
            }
            drop(output);
            drain_archive_padding(&mut input, |_| Ok(()))?;
        } else {
            drain_archive_padding(&mut input, |padding| output.write_all(padding))?;
            output.flush()?;
        }
        let mut out = io::BufWriter::new(fs::File::create(format!("{prefix}.manifest.tmp"))?);
        writeln!(out, "{HEADER}")?;
        let mut pipes = 0usize;
        for m in rows.values() {
            pipes += usize::from(m.kind == b'6');
            out.write_all(m.row().as_bytes())?;
        }
        if pipes != 0 {
            eprintln!("RESTORE_TAR_FIFO scope={expected} count={pipes}");
        }
        out.flush()?;
        drop(out);
        fs::rename(
            format!("{prefix}.manifest.tmp"),
            format!("{prefix}.manifest"),
        )?;
        fs::write(
            marker,
            format!(
                "SBRESULT\t1\ttar-source\t{}\t{}\t{limited}\n",
                if limited == 0 { "ok" } else { "limited" },
                rows.len()
            ),
        )?;
        Ok(())
    };
    match run() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("tar source: {e}");
            match e.kind() {
                io::ErrorKind::InvalidData
                    if e.get_ref().is_some_and(|e| e.is::<RejectedMember>()) =>
                {
                    65
                }
                io::ErrorKind::InvalidData => 66,
                io::ErrorKind::UnexpectedEof => 66,
                io::ErrorKind::BrokenPipe => 141,
                _ => 2,
            }
        }
    }
}

/// One streaming worker owns the decoder and reuses the archive validator in
/// process. The consumer still gates mutation on the validated package header.
pub fn decode_command(decoder: &str, prefix: &str, expected: &str, gated: bool) -> i32 {
    super::archive_pipeline::decode_stream(decoder, |output| {
        capture_from(output, prefix, expected, gated)
    })
}

// Only touch app-owned media directories listed by the just-completed tar.
// Pin each component and never walk unrelated shared storage.
#[cfg(unix)]
pub(crate) fn remap_media_dirs(
    root: &Path,
    prefix: &str,
    pkg: &str,
    uid: u32,
) -> io::Result<(usize, usize)> {
    use std::io::BufRead;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt};
    if !(10000..=19999).contains(&(uid % 100000))
        || uid > i32::MAX as u32
        || root != Path::new(&format!("/data/media/{}/Android/media", uid / 100000))
        || !pkg.contains('.')
        || pkg
            .split('.')
            .any(|v| v.is_empty() || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        return Err(bad("media identity"));
    }
    let open = |p: &Path| {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE
                    | speedbackup_native_rs::O_DIRECTORY_NATIVE,
            )
            .open(p)
    };
    let mut base = open(Path::new("/"))?;
    let child = |dir: &fs::File, name: &std::ffi::OsStr| {
        open(&Path::new(&format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name))
    };
    for part in root.iter().skip(1) {
        base = child(&base, part)?;
    }
    let dev = base.metadata()?.dev();
    let mut rows = io::BufReader::new(fs::File::open(format!("{prefix}.manifest"))?).lines();
    if rows.next().transpose()?.as_deref() != Some(HEADER) {
        return Err(bad("media manifest"));
    }
    let mut changed = 0;
    let mut skipped = 0;
    for line in rows {
        let m = Member::parse(&line?)?;
        if m.kind != b'5'
            || m.gid != 1023
            || !(10000..=19999).contains(&(m.uid % 100000))
            || m.uid == u64::from(uid)
        {
            continue;
        }
        if m.path.split(|b| *b == b'/').next() != Some(pkg.as_bytes()) {
            return Err(bad("media scope"));
        }
        let mut dir = base.try_clone()?;
        for part in m.path.split(|b| *b == b'/') {
            dir = child(&dir, std::ffi::OsStr::from_bytes(part))?;
            if dir.metadata()?.dev() != dev {
                return Err(bad("media device"));
            }
        }
        let meta = dir.metadata()?;
        if meta.uid() == uid || meta.uid() == 1023 {
            continue;
        }
        if u64::from(meta.uid()) != m.uid || meta.gid() != 1023 {
            skipped += 1;
            continue;
        }
        fchown(&dir, Some(uid), None)?;
        if dir.metadata()?.uid() != uid {
            return Err(bad("media readback"));
        }
        changed += 1;
    }
    Ok((changed, skipped))
}

#[cfg(unix)]
pub fn verify_command(root: &str, prefix: &str, mode: &str, owner: &str, mtime: &str) -> i32 {
    verify_receipt(root, prefix, mode, owner, mtime, true)
}

#[cfg(unix)]
pub(crate) fn verify_receipt(
    root: &str,
    prefix: &str,
    mode: &str,
    owner: &str,
    mtime: &str,
    emit: bool,
) -> i32 {
    use std::io::BufRead;
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt},
    };
    let run = || -> io::Result<i32> {
        match fs::remove_file(format!("{prefix}.verify")) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        if !matches!(mode, "keep" | "ignore") || !matches!(mtime, "keep" | "ignore") {
            return Err(bad("verification policy"));
        }
        let android = if let Some(policy) = owner.strip_prefix("android:") {
            let f: Vec<_> = policy.split(':').collect();
            if f.len() != 3 {
                return Err(bad("android owner policy"));
            }
            Some((
                f[0].parse::<u32>().map_err(|_| bad("target uid"))?,
                f[1].parse::<u32>().map_err(|_| bad("previous uid"))?,
                f[2].parse::<i32>().map_err(|_| bad("android api"))?,
            ))
        } else {
            None
        };
        let uid = if owner == "ignore" || android.is_some() {
            None
        } else {
            let f: Vec<_> = owner.split(':').collect();
            if f.len() != 2 {
                return Err(bad("owner policy"));
            }
            Some((
                f[0].parse::<u32>().map_err(|_| bad("uid"))?,
                f[1].parse::<u32>().map_err(|_| bad("gid"))?,
            ))
        };
        let marker = fs::read_to_string(format!("{prefix}.source"))?;
        let f: Vec<_> = marker.trim_end().split('\t').collect();
        if f.len() != 6
            || f[..3] != ["SBRESULT", "1", "tar-source"]
            || !matches!(f[3], "ok" | "limited")
        {
            return Err(bad("source receipt"));
        }
        let expected: usize = f[4].parse().map_err(|_| bad("source count"))?;
        let mut limited: u64 = f[5].parse().map_err(|_| bad("source limitations"))?;
        let mut lines = io::BufReader::new(fs::File::open(format!("{prefix}.manifest"))?).lines();
        if lines.next().transpose()?.as_deref() != Some(HEADER) {
            return Err(bad("manifest schema"));
        }
        let canonical_root = fs::canonicalize(Path::new(root))?;
        let root = canonical_root.as_path();
        if !fs::symlink_metadata(root)?.is_dir() {
            return Err(bad("root must be a real directory"));
        }
        let safe = |rel: &[u8]| -> io::Result<std::path::PathBuf> {
            let mut p = root.to_path_buf();
            let parts: Vec<_> = rel
                .split(|b| *b == b'/')
                .filter(|p| !p.is_empty())
                .collect();
            for (i, c) in parts.iter().enumerate() {
                p.push(std::ffi::OsStr::from_bytes(c));
                if i + 1 < parts.len() && !fs::symlink_metadata(&p)?.is_dir() {
                    return Err(bad("non-directory ancestor"));
                }
            }
            Ok(p)
        };
        let mut out = io::BufWriter::new(fs::File::create(format!("{prefix}.diff.tsv"))?);
        let (mut count, mut mismatch) = (0, 0);
        for line in lines {
            let m = Member::parse(&line?)?;
            count += 1;
            let mut managed_marker = false;
            let mut check = || -> io::Result<bool> {
                let p = safe(&m.path)?;
                let a = fs::symlink_metadata(&p)?;
                let t = a.file_type();
                let kind = if a.is_file() {
                    b'0'
                } else if a.is_dir() {
                    b'5'
                } else if t.is_symlink() {
                    b'2'
                } else if t.is_char_device() {
                    b'3'
                } else if t.is_block_device() {
                    b'4'
                } else if t.is_fifo() {
                    b'6'
                } else {
                    b'?'
                };
                let hardlink_ok = if m.kind == b'1' {
                    let b = fs::symlink_metadata(safe(&m.link)?)?;
                    a.dev() == b.dev() && a.ino() == b.ino()
                } else {
                    true
                };
                let d = a.rdev();
                let observed_dev = a.dev();
                let observed_ino = a.ino();
                let actual = Member {
                    path: m.path.clone(),
                    kind,
                    size: a.len(),
                    mode: u64::from(a.mode()),
                    uid: u64::from(a.uid()),
                    gid: u64::from(a.gid()),
                    mtime: a.mtime() as u64,
                    link: if t.is_symlink() {
                        fs::read_link(&p)?.as_os_str().as_bytes().to_vec()
                    } else {
                        Vec::new()
                    },
                    major: ((d >> 8) & 0xfff) | ((d >> 32) & 0xfffff000),
                    minor: (d & 0xff) | ((d >> 12) & 0xffffff00),
                };
                let expected_owner = if let Some((target, previous, api)) = android {
                    let parts: Vec<_> = m
                        .path
                        .split(|b| *b == b'/')
                        .filter(|p| !p.is_empty())
                        .collect();
                    let cache = parts
                        .get(1)
                        .is_some_and(|p| *p == b"cache" || *p == b"code_cache");
                    Some(owner_policy::mapped(
                        target,
                        previous,
                        u32::try_from(m.uid).map_err(|_| bad("source uid"))?,
                        u32::try_from(m.gid).map_err(|_| bad("source gid"))?,
                        parts.len() == 1,
                        cache,
                        api,
                    ))
                } else {
                    uid
                };
                let matched = matches_source(
                    &m,
                    &actual,
                    hardlink_ok,
                    mode == "keep",
                    expected_owner,
                    mtime == "keep",
                );
                if !matched
                    && mode == "ignore"
                    && owner == "ignore"
                    && mtime == "ignore"
                    && (root.starts_with("/data/media") || root.starts_with("/storage/emulated"))
                    && m.kind == b'0'
                    && m.size == 0
                    && actual.kind == b'0'
                    && p.file_name().is_some_and(|n| n == ".nomedia")
                    && actual.size > 0
                    && actual.size <= 4096
                {
                    // MediaProvider.setDirectoryDirty(false) writes the directory
                    // path to an empty .nomedia. Accept only an inode-verified
                    // alias of this exact directory; report a limitation, not
                    // byte equivalence. A bind-mounted Download alias is valid.
                    use std::os::unix::fs::OpenOptionsExt;
                    #[cfg(target_arch = "aarch64")]
                    const NOFOLLOW: i32 = 0o100000;
                    #[cfg(not(target_arch = "aarch64"))]
                    const NOFOLLOW: i32 = 0o400000;
                    let mut file = fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(NOFOLLOW | 0x800)
                        .open(&p)?;
                    let opened = file.metadata()?;
                    if !opened.is_file()
                        || opened.dev() != observed_dev
                        || opened.ino() != observed_ino
                    {
                        return Ok(false);
                    }
                    let mut data = Vec::new();
                    (&mut file).take(4097).read_to_end(&mut data)?;
                    if data.len() <= 4096 {
                        if let Ok(text) = std::str::from_utf8(&data) {
                            let alias = Path::new(text);
                            if alias.is_absolute()
                                && (alias.starts_with("/storage/emulated")
                                    || alias.starts_with("/data/media"))
                            {
                                // FUSE has a different st_dev from its backing
                                // filesystem. Compare both storage views using
                                // the documented emulated-user backing path.
                                let backing = |path: &Path| {
                                    path.strip_prefix("/storage/emulated")
                                        .map(|rest| Path::new("/data/media").join(rest))
                                        .unwrap_or_else(|_| path.to_path_buf())
                                };
                                if let (Ok(left), Ok(right)) = (
                                    fs::metadata(backing(alias)),
                                    fs::metadata(backing(
                                        p.parent().ok_or_else(|| bad("marker parent"))?,
                                    )),
                                ) {
                                    managed_marker = left.is_dir()
                                        && right.is_dir()
                                        && left.dev() == right.dev()
                                        && left.ino() == right.ino();
                                }
                            }
                        }
                    }
                }
                Ok(matched || managed_marker)
            };
            match check() {
                Ok(true) => {
                    if managed_marker {
                        limited += 1;
                        writeln!(
                            out,
                            "{}\tplatform-managed-nomedia-directory-marker",
                            encoded(&m.path)
                        )?;
                    }
                }
                Ok(false) => {
                    mismatch += 1;
                    writeln!(out, "{}\tmismatch", encoded(&m.path))?;
                }
                Err(e) => {
                    mismatch += 1;
                    writeln!(out, "{}\t{:?}", encoded(&m.path), e.kind())?;
                }
            }
        }
        if count != expected {
            return Err(bad("manifest count mismatch"));
        }
        out.flush()?;
        let state = if mismatch > 0 {
            "failed"
        } else if limited > 0 {
            "limited"
        } else {
            "ok"
        };
        let receipt=format!("SBRESULT\t1\trestore-source\t{state}\t{count}\t{mismatch}\t{limited}\tmode={mode}\towner={owner}\tmtime={mtime}\tscope=archive-members-no-content-hash\n");
        fs::write(format!("{prefix}.verify"), &receipt)?;
        if emit {
            print!("{receipt}");
        }
        Ok(if mismatch > 0 { 1 } else { 0 })
    };
    match run() {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("restore source: {e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_gate_releases_only_after_scoped_member() {
        for name in [b"other/file".as_slice(), b"./", b"pkg/file"] {
            let kind = if name == b"./" { b'5' } else { b'0' };
            let mut a = archive(name, kind, b"", b"");
            a.resize(a.len() + 1024, 0);
            let mut out = Vec::new();
            let result =
                capture_stream(&mut a.as_slice(), &mut out, Some("pkg"), true, copy_member);
            if name == b"pkg/file" {
                assert!(result.is_ok());
                assert_eq!(out.strip_prefix(b"SB-PACKAGE-OK\n"), Some(a.as_slice()));
            } else {
                assert!(result.is_err());
                assert!(out.is_empty());
            }
        }
    }
    #[test]
    fn gate_uses_effective_name_and_forwards_the_original_preamble() {
        for (kind, data) in [
            (b'L', b"pkg/file\0".as_slice()),
            (b'x', b"17 path=pkg/file\n".as_slice()),
        ] {
            let mut a = archive(b"./", b'5', b"", b"");
            a.extend(archive(b"extension", kind, data, b""));
            a.extend(archive(b"placeholder", b'0', b"bytes", b""));
            a.resize(a.len() + 1024, 0);
            let mut out = Vec::new();
            assert!(
                capture_stream(&mut a.as_slice(), &mut out, Some("pkg"), true, copy_member).is_ok()
            );
            assert_eq!(out.strip_prefix(b"SB-PACKAGE-OK\n"), Some(a.as_slice()));
        }
    }

    #[test]
    fn expected_top_rejects_siblings_and_escaping_links() {
        for (name, kind, link) in [
            (b"other/file".as_slice(), b'0', b"".as_slice()),
            (b"pkg/link", b'1', b"other/file"),
        ] {
            let a = archive(name, kind, b"", link);
            let mut out = Vec::new();
            let err = capture_scoped(&mut a.as_slice(), &mut out, Some("pkg"))
                .err()
                .expect("rejected");
            assert!(err.get_ref().is_some_and(|e| e.is::<RejectedMember>()));
            let message = err.to_string();
            assert!(message.contains("expected=\"pkg\""));
            assert!(message.contains(&format!("member={}", diagnostic_path(name))));
            if kind == b'1' {
                assert!(message.contains(&format!("target={}", diagnostic_path(link))));
            }
            assert!(out.is_empty());
        }
        for target in [
            b"../other/file".as_slice(),
            b"/data/data/com.termux/files/usr",
        ] {
            let mut a = archive(b"pkg/link", b'2', b"", target);
            a.resize(a.len() + 1024, 0);
            assert!(capture_scoped(&mut a.as_slice(), &mut Vec::new(), Some("pkg")).is_ok());
        }
        for (name, expected) in [
            (b"pkg/file".as_slice(), "pkg"),
            (b"thanos/a", "thanos*"),
            (b"base.apk", "@apk"),
        ] {
            let mut a = archive(name, b'0', b"ok", b"");
            a.resize(a.len() + 1024, 0);
            assert!(capture_scoped(&mut a.as_slice(), &mut Vec::new(), Some(expected)).is_ok());
        }
    }

    #[test]
    fn expected_top_rejects_member_through_symlink() {
        let link = archive(b"pkg/link", b'2', b"", b"target");
        let child = archive(b"pkg/link/file", b'0', b"bad", b"");
        let mut a = link[..512].to_vec();
        a.extend_from_slice(&child);
        a.resize(a.len() + 1024, 0);
        assert!(capture_scoped(&mut a.as_slice(), &mut Vec::new(), Some("pkg")).is_err());
    }
    #[test]
    fn expected_top_rejects_hardlink_alias_escape() {
        let mut a = archive(b"pkg/link", b'2', b"", b"/outside");
        a.extend(archive(b"pkg/alias", b'1', b"", b"pkg/link"));
        a.resize(a.len() + 1024, 0);
        assert!(capture_scoped(&mut a.as_slice(), &mut Vec::new(), Some("pkg")).is_err());
        let mut a = archive(b"pkg/alias", b'1', b"", b"pkg/later");
        a.extend(archive(b"pkg/alias/file", b'0', b"bad", b""));
        a.resize(a.len() + 1024, 0);
        assert!(capture_scoped(&mut a.as_slice(), &mut Vec::new(), Some("pkg")).is_err());
    }
    #[test]
    fn scoped_fifo_is_empty_and_never_a_write_target() {
        let path = b"org.app/files/default.realm.note";
        let fifo = archive(path, b'6', b"", b"");
        let check = |mut a: Vec<u8>| {
            a.resize(a.len() + 1024, 0);
            capture_scoped(&mut a.as_slice(), &mut Vec::new(), Some("org.app")).is_ok()
        };
        assert!(check(fifo.clone()));
        for bad in [
            archive(path, b'6', b"x", b""),
            archive(path, b'6', b"", b"link"),
            archive(b"org.app/x", b'6', b"", b""),
            archive(path, b'3', b"", b""),
        ] {
            assert!(!check(bad));
        }
        for other in [
            archive(path, b'0', b"x", b""),
            archive(b"org.app/link", b'1', b"", path),
        ] {
            assert!(!check([fifo.clone(), other.clone()].concat()));
            assert!(!check([other, fifo.clone()].concat()));
        }
    }
    fn archive(name: &[u8], kind: u8, data: &[u8], link: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[156] = kind;
        h[157..157 + link.len()].copy_from_slice(link);
        for (start, len, n) in [
            (100, 8, 0o755),
            (108, 8, 0),
            (116, 8, 0),
            (124, 12, data.len() as u64),
            (136, 12, 1),
        ] {
            let s = format!("{:0width$o}\0", n, width = len - 1);
            h[start..start + len].copy_from_slice(s.as_bytes());
        }
        h[148..156].fill(b' ');
        let sum: u64 = h.iter().map(|b| *b as u64).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut out = h.to_vec();
        out.extend_from_slice(data);
        out.resize(512 + data.len().div_ceil(512) * 512, 0);
        out
    }
    #[test]
    fn lossless_names_links_and_forwarding() {
        let mut a = archive(b"./pkg/", b'5', b"", b"");
        a.extend(archive(b"pkg/a\n\t\xff", b'0', b"abc", b""));
        a.extend(archive(b"pkg/link", b'2', b"", b"a\n\t\xff"));
        a.extend(archive(b"pkg/hard", b'1', b"", b"pkg/a\n\t\xff"));
        a.resize(a.len() + 1024, 0);
        let mut out = Vec::new();
        let (rows, l) = capture(&mut a.as_slice(), &mut out).unwrap();
        assert_eq!(a, out);
        assert_eq!((rows.len(), l), (4, 0));
        for m in rows.values() {
            assert_eq!(
                Member::parse(m.row().trim_end_matches('\n')).unwrap().path,
                m.path
            );
        }
    }
    #[test]
    fn forwarding_uses_only_bytes_read_after_a_full_buffer() {
        let mut a = archive(b"pkg/large", b'0', &vec![0xad; 65537], b"");
        a.extend(archive(b"pkg/link", b'2', b"", b"\xff"));
        a.resize(a.len() + 1024 + 13, 0);
        let mut out = Vec::new();
        let (rows, _) = capture(&mut a.as_slice(), &mut out).unwrap();
        assert_eq!(out, a);
        assert_eq!(
            rows[b"pkg/link".as_slice()].row(),
            "706b672f6c696e6b\t2\t0\t493\t0\t0\t1\tff\t0\t0\n"
        );
    }
    #[test]
    fn longname_and_longlink() {
        let name = vec![b'n'; 300];
        let link = vec![b'l'; 400];
        let mut a = archive(
            b"././@LongLink",
            b'L',
            &[name.clone(), vec![0]].concat(),
            b"",
        );
        a.extend(archive(
            b"././@LongLink",
            b'K',
            &[link.clone(), vec![0]].concat(),
            b"",
        ));
        a.extend(archive(b"short", b'2', b"", b"short"));
        a.resize(a.len() + 1024, 0);
        let (r, _) = capture(&mut a.as_slice(), &mut Vec::new()).unwrap();
        assert_eq!(r[&name].link, link);
    }
    #[test]
    fn truncation_checksum_escape_and_tail_rejected() {
        for mut a in [
            archive(b"../bad", b'0', b"", b""),
            archive(b"/bad", b'0', b"", b""),
        ] {
            a.resize(a.len() + 1024, 0);
            assert!(capture(&mut a.as_slice(), &mut Vec::new()).is_err());
        }
        let mut a = archive(b"x", b'0', b"hello", b"");
        assert!(capture(&mut a.as_slice(), &mut Vec::new()).is_err());
        a.resize(a.len() + 1024, 0);
        a[10] ^= 1;
        assert!(capture(&mut a.as_slice(), &mut Vec::new()).is_err());
    }
    #[test]
    fn base256_and_pax() {
        assert_eq!(number(&[0x80, 0, 1]).unwrap(), 1);
        let mut v = BTreeMap::new();
        pax(b"12 path=a/b\n", &mut v).unwrap();
        assert_eq!(v[b"path".as_slice()], b"a/b");
        assert!(pax(b"0 a=b\n", &mut v).is_err());
    }
    #[test]
    fn symlink_owner_is_required_without_weakening_target_or_type_checks() {
        let m = Member {
            path: b"link".to_vec(),
            kind: b'2',
            size: 0,
            mode: 0o777,
            uid: 10001,
            gid: 10001,
            mtime: 1,
            link: b"/old/target".to_vec(),
            major: 0,
            minor: 0,
        };
        let mut actual = m.clone();
        assert!(!matches_source(
            &m,
            &actual,
            true,
            true,
            Some((10002, 10002)),
            false
        ));
        actual.uid = 10002;
        actual.gid = 10002;
        assert!(matches_source(
            &m,
            &actual,
            true,
            true,
            Some((10002, 10002)),
            false
        ));
        actual.link = b"/wrong/target".to_vec();
        assert!(!matches_source(
            &m,
            &actual,
            true,
            true,
            Some((10002, 10002)),
            false
        ));
        actual.link = m.link.clone();
        actual.kind = b'0';
        assert!(!matches_source(
            &m,
            &actual,
            true,
            true,
            Some((10002, 10002)),
            false
        ));
    }
    #[test]
    fn policy_and_source_mismatch() {
        let m = Member {
            path: b"x".to_vec(),
            kind: b'0',
            size: 17,
            mode: 0o640,
            uid: 99,
            gid: 99,
            mtime: 1,
            link: Vec::new(),
            major: 0,
            minor: 0,
        };
        let mut actual = m.clone();
        actual.uid = 42;
        actual.gid = 42;
        actual.mtime = 9;
        assert!(matches_source(
            &m,
            &actual,
            true,
            true,
            Some((42, 42)),
            false
        ));
        assert!(!matches_source(
            &m,
            &actual,
            true,
            true,
            Some((99, 99)),
            false
        ));
        assert!(!matches_source(&m, &actual, true, true, None, true));
        actual.size = 16;
        assert!(!matches_source(&m, &actual, true, false, None, false));
        actual.size = 17;
        actual.mode = 0o600;
        assert!(!matches_source(&m, &actual, true, true, None, false));
        assert!(matches_source(&m, &actual, true, false, None, false));
        let mut hard = m.clone();
        hard.kind = b'1';
        actual.kind = b'6';
        assert!(matches_source(&hard, &actual, true, false, None, false));
        assert!(!matches_source(&hard, &actual, false, false, None, false));
        hard.kind = b'2';
        hard.link = b"one".to_vec();
        actual.kind = b'2';
        actual.link = b"two".to_vec();
        assert!(!matches_source(&hard, &actual, true, false, None, false));
    }
}

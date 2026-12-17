//! Best-effort remote diagnostics. Never borrow the archive stream for log text.
use super::{ensure, log};
use speedbackup_native_rs::{O_NOFOLLOW_NATIVE, O_NONBLOCK};
use std::{
    fs::OpenOptions,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(crate) use crate::speedscan::local_clock::{since_backup, stamp};

fn redact(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut text = line;
    let mut hidden = false;
    for (idx, _) in lower.match_indices("password") {
        let rest = line[idx + 8..].trim_start();
        if let Some(value) = rest.strip_prefix('=') {
            text = &line[..line.len() - value.trim_start().len()];
            hidden = true;
            break;
        }
    }
    let mut out = crate::speedscan::shell_helpers::redact_diag_line(text, &[]);
    if hidden {
        out.push_str("[REDACTED]");
    }
    out
}

fn message() -> io::Result<String> {
    // The launcher binds only this invocation's stdin to an mksh here-string.
    let mut s = String::new();
    io::stdin().take(1024 * 1024 + 1).read_to_string(&mut s)?;
    ensure(s.len() <= 1024 * 1024 && s.ends_with('\n'))?;
    s.pop();
    Ok(s)
}

pub(super) fn token(mode: &str) -> io::Result<()> {
    let value = message()?;
    let limit = match mode {
        "kv" => 700,
        "safe-kv" => 500,
        _ => return ensure(false),
    };
    let mut result = String::new();
    for ch in value.chars().take(limit) {
        match ch {
            ' ' | '\t' | '\n' | '\r' => result.push('_'),
            '=' => result.push_str("％3D"),
            _ => result.push(ch),
        }
    }
    write!(
        io::stdout().lock(),
        "{}",
        result.chars().take(700).collect::<String>()
    )
}

pub(super) fn append(run: &Path, name: &str, source: Option<&str>, text: &str) -> io::Result<()> {
    ensure(
        name.ends_with(".log")
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
    )?;
    let dest = run.join(name);
    let prefix = text.lines().map(redact).collect::<Vec<_>>().join("\n");
    let Some(source) = source else {
        let entry = format!("[{}] {prefix}\n", stamp()?);
        return log(&dest, true)?.write_all(entry.as_bytes());
    };
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | O_NONBLOCK)
        .open(source)?;
    let m = input.metadata()?;
    ensure(m.is_file())?;
    if m.len() == 0 {
        return Ok(());
    }
    let file = log(&dest, true)?;
    let d = file.metadata()?;
    ensure((m.dev(), m.ino()) != (d.dev(), d.ino()))?;
    let mut out = BufWriter::new(file);
    if !prefix.is_empty() {
        writeln!(out, "{prefix}")?;
    }
    // Bound memory even for binary responses with no newline. Discard the
    // whole oversized line so a credential cannot span two redaction windows.
    let mut reader = BufReader::new(input.take(m.len()));
    let mut row = Vec::new();
    const LIMIT: u64 = 1024 * 1024;
    loop {
        row.clear();
        if reader
            .by_ref()
            .take(LIMIT + 1)
            .read_until(b'\n', &mut row)?
            == 0
        {
            break;
        }
        if row.len() as u64 > LIMIT {
            if !row.ends_with(b"\n") {
                reader.skip_until(b'\n')?;
            }
            writeln!(out, "[oversized diagnostic line omitted]")?;
            continue;
        }
        if row.ends_with(b"\n") {
            row.pop();
        }
        writeln!(out, "{}", redact(&String::from_utf8_lossy(&row)))?;
    }
    out.flush()
}
pub(super) fn run(dir: &Path, args: &[String]) -> io::Result<()> {
    let (name, source) = match args {
        [name] => (name, None),
        [name, src] => (name, Some(src.as_str())),
        _ => return ensure(false),
    };
    append(dir, name, source, &message()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_logs_redact_credentials_and_bound_input() -> io::Result<()> {
        use std::os::unix::fs::symlink;
        assert_eq!(
            redact("url=https://account:secret@nas/data ok"),
            "url=[URL REDACTED] ok"
        );
        assert_eq!(
            redact("多個 password=a password=b"),
            "多個 password=[REDACTED]"
        );
        assert_eq!(redact("PASSWORD = secret"), "PASSWORD = [REDACTED]");
        let dir = std::env::temp_dir().join(format!("sb-log-{}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let src = dir.join("source");
        let mut bytes = vec![b'a'; 1024 * 1024 + 2];
        bytes.extend_from_slice(b"hidden\nok\nPassword=hidden\n");
        std::fs::write(&src, bytes)?;
        let src = src.to_str().ok_or_else(|| io::Error::other("path"))?;
        append(&dir, "test.log", Some(src), "start")?;
        let dest = dir.join("test.log");
        assert_eq!(
            std::fs::read_to_string(&dest)?,
            "start\n[oversized diagnostic line omitted]\nok\nPassword=[REDACTED]\n"
        );
        assert!(append(&dir, "test.log", dest.to_str(), "copy").is_err());
        assert!(append(&dir, "../bad.log", None, "test").is_err());
        symlink(&dest, dir.join("bad.log"))?;
        assert!(append(&dir, "bad.log", None, "test").is_err());
        append(&dir, "test.log", None, "finish")?;
        assert!(std::fs::read_to_string(dest)?.ends_with("] finish\n"));
        std::fs::remove_dir_all(dir)
    }
}

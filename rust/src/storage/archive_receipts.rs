//! Judge the last tar invocation only. Never reopen the archive payload.
use std::fs::File;
use std::io::{self, BufRead, BufReader};

#[derive(Default)]
struct Receipts {
    count: [usize; 3],
    last_ok: [bool; 3],
    invalid_warning: bool,
}
impl Receipts {
    fn read(reader: impl BufRead) -> io::Result<Self> {
        let mut result = Self::default();
        for line in reader.split(b'\n') {
            let line = line?;
            let mut fields = line.split(|&b| b == b'\t');
            if fields.next() != Some(b"child".as_slice()) {
                continue;
            }
            let index = match fields.next() {
                Some(b"tar") => 0,
                Some(b"zstd") => 1,
                Some(b"upload") => 2,
                _ => continue,
            };
            let rc = fields.nth(4).unwrap_or_default();
            result.count[index] += 1;
            result.last_ok[index] = rc == b"0";
            result.invalid_warning |= rc != if index == 0 { b"1" } else { b"0" };
        }
        Ok(result)
    }
    fn warning(&self, compressed: bool, stream: bool) -> bool {
        !self.invalid_warning
            && self.count[0] == 1
            && self.count[1] == usize::from(compressed)
            && self.count[2] == usize::from(stream)
    }
    fn ready(&self, cmd: &str) -> bool {
        self.last_ok[0] && (cmd == "tar" || cmd == "zstd" && self.last_ok[1])
    }
}
fn changed(reader: impl BufRead, xlog_only: bool) -> io::Result<bool> {
    let (mut hit, mut invalid) = (false, false);
    for line in reader.split(b'\n') {
        let line = line?;
        if line.starts_with(b"BEGIN kind=compress") {
            hit = false;
            invalid = false;
            continue;
        }
        // Android invokes the bundled tar by absolute path. Match only
        // the program prefix, never a warning embedded in another message.
        let Some(text) = line.strip_prefix(b"tar: ").or_else(|| {
            let end = line.iter().position(|&b| b == b':')?;
            (line.starts_with(b"/") && line[..end].ends_with(b"/tar"))
                .then(|| line[end..].strip_prefix(b": ")).flatten()
        }) else {
            continue;
        };
        let Some(path) = text.strip_suffix(b": file changed as we read it") else {
            invalid = true;
            continue;
        };
        if xlog_only {
            let Some(stem) = path.strip_suffix(b".xlog") else {
                invalid = true;
                continue;
            };
            let Some(split) = stem.iter().rposition(|&b| b == b'/') else {
                invalid = true;
                continue;
            };
            if !stem[..split].ends_with(b"/files/xlog") || stem.len() == split + 1 {
                invalid = true;
                continue;
            }
        }
        hit = true;
    }
    Ok(hit && !invalid)
}
fn xlog_allowed(pkg: &str, entry: &str, enabled: &str) -> bool {
    matches!(entry, "user" | "user_de")
        && matches!(
            pkg,
            "com.tencent.mm" | "com.tencent.mobileqq" | "com.tencent.tim" | "com.tencent.wework"
        )
        && !matches!(
            enabled,
            "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
        )
}
// Only a tar-only warning may be retried. Never reinterpret an upload or compressor
// failure just because tar also happened to report a changed file.
pub(super) fn decision(args: &[String]) -> io::Result<i32> {
    let [perf, comp, stream, raw, pkg, entry, enabled, allow, retry, guard, payload] = args else {
        return Ok(1);
    };
    if !matches!(stream.as_str(), "0" | "1")
        || !matches!(guard.as_str(), "0" | "1")
        || !matches!(comp.to_ascii_lowercase().as_str(), "tar" | "zstd")
    {
        return Ok(1);
    }
    let streaming = stream == "1";
    let receipts = Receipts::read(BufReader::new(File::open(perf)?))?;
    if !receipts.warning(!comp.eq_ignore_ascii_case("tar"), streaming) {
        return Ok(1);
    }
    let strict = streaming || allow != "1";
    let can_accept =
        guard == "0" && payload == "1" && (!strict || xlog_allowed(pkg, entry, enabled));
    let log = || File::open(raw).map(BufReader::new);
    if can_accept && changed(log()?, strict)? {
        return Ok(0);
    }
    if !matches!(
        retry.as_str(),
        "0" | "false" | "FALSE" | "no" | "NO" | "off" | "OFF" | "disable" | "DISABLE"
    ) && changed(log()?, false)?
    {
        return Ok(75);
    }
    Ok(1)
}

pub(super) fn check(args: &[String]) -> io::Result<bool> {
    let reader = |path: &str| File::open(path).map(BufReader::new);
    match args {
        [op, perf, cmd] if op == "ready" => Ok(Receipts::read(reader(perf)?)?.ready(cmd)),
        [op, raw] if op == "changed" => changed(reader(raw)?, false),
        [op, rest @ ..] if op == "warning" && rest.len() == 8 => {
            // Old CLI clients have no retry request. Share the same receipt classifier.
            let mut args = rest.to_vec();
            args.extend(["0".into(), "0".into(), "1".into()]);
            Ok(decision(&args)? == 0)
        }
        _ => Ok(false),
    }
}
pub(super) fn input_size(raw: &str, lenient: bool) -> Option<u64> {
    let lines = BufReader::new(File::open(raw).ok()?).split(b'\n');
    let mut last = None;
    for line in lines {
        let data = line.ok()?;
        let line = String::from_utf8_lossy(&data);
        let Some((before, _)) = line.split_once(" B =>") else {
            continue;
        };
        let Some((_, tail)) = before.rsplit_once('(') else {
            continue;
        };
        let token = if lenient {
            tail.split_ascii_whitespace().next_back().unwrap_or("")
        } else {
            tail.trim()
        };
        if !token.is_empty() && token.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = token.parse() {
                last = Some(n);
            }
        }
    }
    last
}
pub(super) fn verify(path: &str, bin: &str, debug: &str) -> io::Result<()> {
    use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt, path::Path};
    let compressed = path.ends_with(".zst");
    if bin.is_empty() || (!compressed && !path.ends_with(".tar")) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if compressed && !debug.is_empty() {
        let facts = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(Path::new(debug).join("native_zst_file_facts.tsv"))
            .and_then(|mut out| super::zst_file_facts(path, &mut out));
        if let Err(e) = facts {
            eprintln!("ARCHIVE_FACTS_UNAVAILABLE {e}");
        }
    }
    let tool = |name: &str| {
        Path::new(bin)
            .join(name)
            .into_os_string()
            .into_string()
            .map_err(|_| io::ErrorKind::InvalidData)
    };
    crate::dex_client::protect();
    super::archive_pipeline::check_listing(
        Path::new(path),
        &tool("zstd")?,
        &tool("tar")?,
        compressed,
        true,
    )
}
fn bytes(value: &str) -> Option<u128> {
    if !value.bytes().all(|v| v.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}
pub(super) fn stream_summary(args: &[String]) -> Option<String> {
    use super::{shell_helpers::format_human_bytes, terminal_text as tr};
    let [entry, compression, expected, actual, input, output, source] = args else {
        return None;
    };
    if !actual.is_empty() && actual != expected {
        return None;
    }
    let title = tr("數據已串流上傳遠端");
    let Some(sent) = bytes(output).filter(|n| *n > 0 && actual == expected) else {
        let amount = format_human_bytes(bytes(source).unwrap_or(0) as f64);
        return Some(format!("{entry}{title} ({} {amount})", tr("來源目錄大小")));
    };
    let out = format_human_bytes(sent as f64);
    let Some(origin) = bytes(input).filter(|n| *n > 0) else {
        return Some(format!("{entry}{title} ({} {out})", tr("實傳")));
    };
    let input = format_human_bytes(origin as f64);
    let ratio = if compression.eq_ignore_ascii_case("tar") {
        String::new()
    } else {
        let rate = super::payload_stats::metrics(origin, sent)
            .map(|p| p.0)
            .unwrap_or_else(|_| "-".into());
        format!("，{}{rate}%", tr("壓縮率"))
    };
    Some(format!(
        "{entry}{title} (input:{input} → output:{out}{ratio})"
    ))
}
pub(super) fn local_summary(input: &str, stored: &str, path: &str) -> io::Result<String> {
    use super::terminal_text as tr;
    let Some(input) = bytes(input).filter(|n| *n > 0) else {
        return Ok(String::new());
    };
    let output = match bytes(stored) {
        Some(v) => v,
        None => u128::from(std::fs::symlink_metadata(path)?.len()),
    };
    let (rate, _) = super::payload_stats::metrics(input, output)?;
    Ok(format!(
        "{}{rate}% {}{}",
        tr("壓縮率"),
        tr("大小"),
        super::shell_helpers::format_human_bytes(output as f64)
    ))
}
#[test]
fn receipt_identity_and_formats() -> io::Result<()> {
    let mut args = ["user", "zstd", "A/user", "A/user", "2048", "1024", "8192"].map(String::from);
    let summary =
        |a: &[String]| stream_summary(a).ok_or_else(|| io::Error::other("missing summary"));
    assert!(summary(&args)?.contains("50.00%"));
    args[1] = "tar".into();
    assert!(!summary(&args)?.contains('%'));
    args[3] = "B/user".into();
    assert!(stream_summary(&args).is_none());
    args[3].clear();
    assert!(!summary(&args)?.contains("output:"));
    assert_eq!(local_summary("-", "1024", "")?, "");
    Ok(())
}
pub fn run(args: &[String]) -> i32 {
    if let [op, comp, stored, raw] = args {
        if op == "input-size" {
            let value = if comp.eq_ignore_ascii_case("tar") {
                stored.parse().ok()
            } else {
                input_size(raw, true)
            };
            println!(
                "{}",
                value.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
            );
            return 0;
        }
    }
    match args {
        [op, path, bin, debug] if op == "verify" => {
            return match verify(path, bin, debug) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("ARCHIVE_CHECK_FAILED {e}");
                    1
                }
            }
        }
        [op, rest @ ..] if op == "stream-summary" => {
            return match stream_summary(rest) {
                Some(message) => {
                    println!("{message}");
                    0
                }
                None => 2,
            }
        }
        [op, input, stored, path] if op == "local-summary" => {
            return match local_summary(input, stored, path) {
                Ok(message) => {
                    println!("{message}");
                    0
                }
                Err(_) => 1,
            }
        }
        _ => {}
    }
    if let [op, rest @ ..] = args {
        if op == "decision" {
            return decision(rest).unwrap_or(1);
        }
    }
    if check(args).unwrap_or(false) {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_needs_complete_receipts_and_accept_needs_clean_guard() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("sb-decision-{}", std::process::id()));
        std::fs::create_dir(&root)?;
        let perf = root.join("perf");
        let raw = root.join("raw");
        let rows = "child\ttar\tt\t0\t1\t1\t1\nchild\tzstd\tz\t0\t1\t1\t0\n";
        std::fs::write(&perf, rows)?;
        std::fs::write(
            &raw,
            "tar: pkg/files/xlog/a.xlog: file changed as we read it\n",
        )?;
        let mut args = [
            perf.to_str().unwrap(),
            "zstd",
            "0",
            raw.to_str().unwrap(),
            "com.tencent.mm",
            "user",
            "1",
            "0",
            "1",
            "0",
            "1",
        ]
        .map(String::from);
        assert_eq!(decision(&args)?, 0);
        args[9] = "1".into();
        assert_eq!(decision(&args)?, 75);
        args[8] = "off".into();
        assert_eq!(decision(&args)?, 1);
        args[8] = "1".into();
        args[9] = "0".into();
        std::fs::write(&raw, "tar: pkg/data.db: file changed as we read it\n")?;
        assert_eq!(decision(&args)?, 75);
        std::fs::write(&perf, rows.replace("\t0\n", "\t1\n"))?;
        assert_eq!(decision(&args)?, 1);
        args[2] = "1".into();
        std::fs::write(&perf, rows)?;
        assert_eq!(decision(&args)?, 1);
        std::fs::write(&perf, format!("{rows}child\tupload\tu\t0\t0\t0\t0\n"))?;
        assert_eq!(decision(&args)?, 75);
        args[4] = "com.heytap.health".into();
        let warning = "/data/user/0/app/files/.speedbackup/tools/tar: pkg/files: file changed as we read it\n";
        std::fs::write(&raw, warning.repeat(2))?;
        assert_eq!(decision(&args)?, 75);
        std::fs::write(&raw, format!("{warning}/tmp/tar: pkg/a: Permission denied\n"))?;
        assert_eq!(decision(&args)?, 1);
        std::fs::remove_dir_all(root)
    }
    #[test]
    fn exact_receipts() {
        let tar = "child\ttar\tt\t1\t2\t1\t1\n";
        let z = "child\tzstd\tz\t1\t2\t1\t0\n";
        let u = "child\tupload\tu\t0\t0\t0\t0\n";
        let verify = |s: &str| Receipts::read(s.as_bytes()).unwrap().warning(true, true);
        let valid = format!("{u}{tar}{z}");
        assert!(verify(&valid));
        for bad in [
            format!("{valid}{tar}"),
            format!("{valid}{u}"),
            format!("{tar}{z}"),
            format!("{tar}{u}"),
            valid.replace("\t0\n", "\t1\n"),
            valid.replace("\t0\n", "\t\n"),
        ] {
            assert!(!verify(&bad))
        }
        assert!(Receipts::read(tar.as_bytes())
            .unwrap()
            .warning(false, false));
        assert!(!Receipts::read(valid.as_bytes()).unwrap().ready("zstd"));
        assert!(Receipts::read(valid.replace("\t1\n", "\t0\n").as_bytes())
            .unwrap()
            .ready("zstd"));
    }
    #[test]
    fn last_attempt_and_scope() {
        let clean = "tar: a/files/xlog/b.xlog: file changed as we read it\n";
        assert!(changed(
            format!("tar: error\nBEGIN kind=compress\n{clean}").as_bytes(),
            true
        )
        .unwrap());
        assert!(!changed(format!("{clean}tar: error\n").as_bytes(), false).unwrap());
        assert!(!changed(format!("{clean}BEGIN kind=compress\n").as_bytes(), true).unwrap());
        for bad in [".xlog", "dir/b.xlog", "b.log"] {
            let log = clean.replace("b.xlog", bad);
            assert!(!changed(log.as_bytes(), true).unwrap());
            assert!(changed(log.as_bytes(), false).unwrap());
        }
        assert!(xlog_allowed("com.tencent.mm", "user_de", "1"));
        assert!(!xlog_allowed("com.tencent.mm", "data", "1"));
        assert!(!xlog_allowed("com.tencent.mm", "user", "off"));
        assert!(!xlog_allowed("other", "user", "1"));
    }
}

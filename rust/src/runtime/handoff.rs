//! Fixed contracts between mksh and the native progress / status consumers.
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
fn number(s: &str) -> u64 {
    if digits(s) {
        s.parse().unwrap_or(0)
    } else {
        0
    }
}

pub fn progress(current: &str, total: &str, mode: &str) -> String {
    let total = number(total);
    let pct = if total == 0 {
        0
    } else {
        (number(current).min(total) as u128 * 100 / total as u128) as usize
    };
    if mode == "pct" {
        return pct.to_string();
    }
    if mode == "compact" {
        return format!("{pct}|");
    }
    let filled = pct / 5;
    let bar = format!("[{}{}]", "█".repeat(filled), "░".repeat(20 - filled));
    if mode == "bar" {
        bar
    } else {
        format!("{pct}|{bar}")
    }
}

pub fn upload_progress(pct: &str, bytes: &str, seconds: &str, compact: &str) -> String {
    let mut line = if compact == "1" {
        String::new()
    } else {
        progress(pct, "100", "bar")
    };
    let seconds = number(seconds);
    if seconds == 0 || !digits(bytes) {
        return line;
    }
    let rate = bytes.parse::<u128>().unwrap_or(0) as f64 / seconds as f64;
    let speed = if rate >= 1073741824.0 {
        format!("{:.2} GB/s", rate / 1073741824.0)
    } else if rate >= 1048576.0 {
        format!("{:.2} MB/s", rate / 1048576.0)
    } else if rate >= 1024.0 {
        format!("{:.1} KB/s", rate / 1024.0)
    } else if rate > 0.0 {
        format!("{} B/s", rate as u64)
    } else {
        return line;
    };
    line.push_str(&format!(" ({speed})"));
    line
}

#[test]
fn upload_units() {
    for (b, s, want) in [
        ("1", "0", ""),
        ("1023", "1", " (1023 B/s)"),
        ("2048", "2", " (1.0 KB/s)"),
        ("1048576", "1", " (1.00 MB/s)"),
        ("4294967296", "2", " (2.00 GB/s)"),
    ] {
        assert_eq!(upload_progress("55", b, s, "1"), want);
        assert_eq!(
            upload_progress("55", b, s, "0"),
            progress("55", "100", "bar") + want
        );
    }
}

// Live status preserves the two streaming sentinels. A sidecar is only
// used for byte accounting after transfer and never exposes a negative size.
pub fn status<'a>(code: &'a str, len: &'a str, sidecar: bool) -> Option<(&'a str, &'a str)> {
    let code = if sidecar {
        code
    } else {
        code.strip_prefix("HTTP ")?
    };
    if !digits(code) || code.len() > 16 {
        return None;
    }
    let n = if (digits(len) && len.len() <= 20) || (!sidecar && matches!(len, "-1" | "-2")) {
        len
    } else {
        "0"
    };
    Some((code, n))
}

pub fn read_status(path: &str, sidecar: bool) -> io::Result<String> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::O_NOFOLLOW_NATIVE | crate::O_NONBLOCK)
        .open(path)?;
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid WebDAV status");
    if !file.metadata()?.is_file() {
        return Err(bad());
    }
    let mut buf = String::new();
    file.take(8193).read_to_string(&mut buf)?;
    if buf.len() > 8192 {
        return Err(bad());
    }
    let mut lines = buf.split('\n');
    let (code, n) = status(
        lines.next().unwrap_or(""),
        lines.next().unwrap_or(""),
        sidecar,
    )
    .ok_or_else(bad)?;
    Ok(format!("{code}|{n}"))
}

// Never interpret text supplied by an app as a second protocol command.
pub fn batch(args: &[String], text: &str) -> Option<String> {
    let [event, channel, max, progress, indef, ongoing, auto, once, operation, language, pkg, log, dir, throttle] =
        args
    else {
        return None;
    };
    if args.iter().any(|s| s.contains(['\r', '\n', '\0'])) {
        return None;
    }
    if ![max, progress, throttle]
        .iter()
        .all(|s| digits(s) && s.len() <= 20)
        || ![indef, ongoing, auto, once]
            .iter()
            .all(|s| matches!(s.as_str(), "0" | "1"))
    {
        return None;
    }
    let text = text.replace(['\r', '\n', '\0'], " ");
    let mut b = format!("EVENT|{event}\n");
    if event.starts_with("OPERATION_") && event.ends_with("_FINISH") {
        b += &format!("OPERATION_ID|{operation}\n");
    }
    b += &format!(
        "LANGUAGE|{language}\nCHANNEL|{channel}\nTITLE|SpeedBackup\nTEXT|{text}\nBIGTEXT|{text}\n"
    );
    for (key, value) in [("PACKAGE", pkg), ("LOG_PATH", log), ("DIR_PATH", dir)] {
        if !value.is_empty() {
            b += &format!("{key}|{value}\n");
        }
    }
    b += &format!(
        "INBOX|1\nERROR_AGGREGATE|1\nNO_ACTIONS|1\nSINGLE_MAIN|1\nTHROTTLE_MS|{throttle}\n"
    );
    if event == "PROGRESS" || number(max) > 0 || indef == "1" {
        b += &format!("PROGRESS|{max}|{progress}|{indef}\n");
        if indef != "1" {
            b += &format!("ITEMS|{progress}|{max}\n");
        }
    }
    b += &format!("ONGOING|{ongoing}\nAUTO_CANCEL|{auto}\nONLY_ALERT_ONCE|{once}\nEND\n");
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn progress_limits() {
        assert_eq!(progress("9", "0", "pct"), "0");
        assert_eq!(progress("6", "5", "compact"), "100|");
        assert_eq!(
            progress("18446744073709551615", "18446744073709551615", "pct"),
            "100"
        );
        assert_eq!(progress("1", "4", "bar"), "[█████░░░░░░░░░░░░░░░]");
    }
    #[test]
    fn status_modes() {
        assert_eq!(status("HTTP 206", "-2", false), Some(("206", "-2")));
        assert_eq!(status("207", "-1", true), Some(("207", "0")));
        assert_eq!(status("HTTP 401", "?", false), Some(("401", "0")));
        assert_eq!(status("HTTP 20x", "5", false), None);
        assert_eq!(status("200", "4", false), None);
    }
    #[test]
    fn batch_fields() {
        let mut args: Vec<String> = "PROGRESS progress 10 2 0 1 0 1 x TW pkg log dir 500"
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        let b = batch(&args, "abc\nEND\nEVENT|oops").unwrap();
        assert_eq!(b.matches("\nEND\n").count(), 1);
        assert!(b.contains("PROGRESS|10|2|0\nITEMS|2|10\n"));
        args[0] = "OPERATION_BACKUP_FINISH".into();
        assert!(batch(&args, "").unwrap().contains("OPERATION_ID|x\n"));
        args[1] = "bad\nchannel".into();
        assert!(batch(&args, "").is_none());
    }
}

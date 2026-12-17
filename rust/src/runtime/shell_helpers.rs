//! Shared parsers and the small set of commands still used by the controller and fixtures.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;

pub(crate) fn handles(cmd: &str) -> bool {
    matches!(
        cmd,
        "file-has-exact-line"
            | "count-nonempty"
            | "count-noncomment"
            | "prepare-inventory-maps"
            | "transfer-link-events"
            | "show-boottime"
            | "package-lookup-index"
    )
}

pub(crate) fn run(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("shell_helpers: missing subcommand");
        return 2;
    };
    match cmd.as_str() {
        "file-has-exact-line" if rest.len() >= 2 => {
            match file_has_exact_line(Path::new(&rest[0]), &rest[1..]) {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(_) => 2,
            }
        }
        "count-nonempty" if rest.len() <= 1 => {
            let path = rest
                .first()
                .map(|s| Path::new(s.as_str()))
                .unwrap_or_else(|| Path::new("-"));
            let Ok(count) = count_nonempty(path) else {
                return 2;
            };
            println!("{count}");
            0
        }
        "count-noncomment" if rest.len() <= 1 => {
            let path = rest
                .first()
                .map(|s| Path::new(s.as_str()))
                .unwrap_or_else(|| Path::new("-"));
            let Ok(count) = count_noncomment(path) else {
                return 2;
            };
            println!("{count}");
            0
        }
        "prepare-inventory-maps" if rest.len() == 4 => {
            match prepare_inventory_maps(
                Path::new(&rest[0]),
                &rest[1],
                Path::new(&rest[2]),
                &rest[3],
            ) {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        "transfer-link-events" if rest.len() == 4 => {
            let Ok(start) = rest[2].parse::<f64>() else {
                return 2;
            };
            let Ok(end) = rest[3].parse::<f64>() else {
                return 2;
            };
            let stdin = io::stdin();
            let mut input = String::new();
            if io::Read::read_to_string(&mut stdin.lock(), &mut input).is_err() {
                return 1;
            }
            if let Some(line) = transfer_link_events(&rest[0], &rest[1], start, end, &input) {
                println!("{line}");
            }
            0
        }
        "show-boottime" if rest.is_empty() || rest.len() == 2 => {
            let uptime = rest
                .first()
                .map(|s| Path::new(s.as_str()))
                .unwrap_or_else(|| Path::new("/proc/uptime"));
            let timer = rest
                .get(1)
                .map(|s| Path::new(s.as_str()))
                .unwrap_or_else(|| Path::new("/proc/timer_list"));
            match show_boottime(uptime, timer) {
                Ok(out) => {
                    print!("{out}");
                    0
                }
                Err(_) => 1,
            }
        }
        "package-lookup-index" if rest.len() == 2 => {
            match package_lookup_index(Path::new(&rest[0]), &rest[1]) {
                Ok(lines) => {
                    for l in lines {
                        println!("{l}");
                    }
                    0
                }
                Err(_) => 1,
            }
        }
        _ => {
            eprintln!("shell_helpers: invalid arguments for {cmd}");
            2
        }
    }
}

fn extract_token<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(" {key}=");
    let pos = line.find(&needle)?;
    let rest = &line[pos + needle.len()..];
    let val = rest.split(' ').next().unwrap_or("");
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

fn extract_digits<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let val = extract_token(line, key)?;
    if val.bytes().all(|b| b.is_ascii_digit()) {
        Some(val)
    } else {
        None
    }
}

/// Bind the failure to the latest WEBDAV_STREAM_BEGIN for this exact `rel` target,
/// matching the exact semantics of `_webdav_stream_last_fail_summary`.
pub(crate) fn webdav_last_fail_summary(log_path: &Path, rel: &str) -> io::Result<Option<String>> {
    if rel.is_empty() {
        return Ok(None);
    }
    let meta = fs::metadata(log_path)?;
    if !meta.is_file() || meta.len() == 0 {
        return Ok(None);
    }
    let file = File::open(log_path)?;
    let reader = BufReader::new(file);
    let begin_needle = format!(" rel={rel} target=");
    let mut current_tag = String::new();
    let mut matched_fail: Option<String> = None;

    for raw in reader.lines() {
        let line = raw?;
        if line.starts_with("WEBDAV_STREAM_BEGIN tag=") && line.contains(&begin_needle) {
            if let Some(tag_tok) = line.split_whitespace().nth(1) {
                current_tag.clear();
                current_tag.push_str(tag_tok);
                matched_fail = None;
            }
        } else if line.starts_with("WEBDAV_STREAM_FAIL tag=") && !current_tag.is_empty() {
            if line.split_whitespace().nth(1) == Some(current_tag.as_str()) {
                matched_fail = Some(line);
            }
        }
    }

    let Some(line) = matched_fail else {
        return Ok(None);
    };
    let kind = extract_token(&line, "kind").unwrap_or("unknown");
    let tcp_first = match extract_token(&line, "tcpFirst") {
        Some(v @ ("rx_rst" | "tx_rst" | "rx_fin" | "local_close")) => v,
        _ => "unknown",
    };
    let mut out = format!("kind={kind} tcpFirst={tcp_first}");
    if let Some(v) = extract_digits(&line, "sentBytes") {
        out.push_str(" sentBytes=");
        out.push_str(v);
    }
    if let Some(v) = extract_digits(&line, "elapsedMs") {
        out.push_str(" elapsedMs=");
        out.push_str(v);
    }
    if let Some(v) = extract_digits(&line, "http") {
        out.push_str(" http=");
        out.push_str(v);
    }
    if let Some(v) = extract_token(&line, "error") {
        out.push_str(" error=");
        out.push_str(v);
    }
    Ok(Some(out))
}

/// Deduplicate & sort target packages (from args or stdin `txt` second column),
/// write `<pkgs_out>`, compute exact line count + body bytes, and check whether
/// `<pkg_appstate>` already covers every package.
pub(crate) fn appstate_prescan_prep(
    pkgs_out: &Path,
    pkg_appstate: &Path,
    explicit_pkgs: &[String],
) -> io::Result<String> {
    let mut pkgs: BTreeSet<String> = BTreeSet::new();
    if !explicit_pkgs.is_empty() {
        for p in explicit_pkgs {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                pkgs.insert(trimmed.to_owned());
            }
        }
    } else {
        let stdin = io::stdin();
        for raw in stdin.lock().lines() {
            let line = raw?;
            let mut it = line.split_whitespace();
            let _name = it.next();
            if let Some(pkg) = it.next() {
                if !pkg.is_empty() {
                    pkgs.insert(pkg.to_owned());
                }
            }
        }
    }

    if pkgs.is_empty() {
        let _ = fs::remove_file(pkgs_out);
        return Ok("total=0 bodyBytes=0 cacheHit=0 firstMissing=-".to_owned());
    }

    let mut body_bytes: usize = 0;
    {
        let f = File::create(pkgs_out)?;
        let mut w = BufWriter::new(f);
        for pkg in &pkgs {
            w.write_all(pkg.as_bytes())?;
            w.write_all(b"\n")?;
            body_bytes = body_bytes.saturating_add(pkg.len() + 1);
        }
        w.flush()?;
    }

    let mut cache_hit = 0u8;
    let mut first_missing = "-".to_owned();
    if let Ok(meta) = fs::metadata(pkg_appstate) {
        if meta.is_file() && meta.len() > 0 {
            if let Ok(f) = File::open(pkg_appstate) {
                let mut seen: HashSet<String> = HashSet::new();
                for raw in BufReader::new(f).lines() {
                    if let Ok(line) = raw {
                        if let Some(first) = line.split_whitespace().next() {
                            if !first.is_empty() {
                                seen.insert(first.to_owned());
                            }
                        }
                    }
                }
                match pkgs.iter().find(|p| !seen.contains(p.as_str())) {
                    None => cache_hit = 1,
                    Some(miss) => first_missing = miss.clone(),
                }
            }
        }
    }

    Ok(format!(
        "total={} bodyBytes={} cacheHit={} firstMissing={}",
        pkgs.len(),
        body_bytes,
        cache_hit,
        first_missing
    ))
}

/// Return true if `<file>` contains an exact line matching any of `<needles>`.
pub(crate) fn file_has_exact_line(file: &Path, needles: &[String]) -> io::Result<bool> {
    if needles.is_empty() || needles.iter().all(|s| s.is_empty()) {
        return Ok(false);
    }
    let f = File::open(file)?;
    let mut reader = BufReader::new(f);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            return Ok(false);
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if needles
            .iter()
            .any(|needle| !needle.is_empty() && buf.as_slice() == needle.as_bytes())
        {
            return Ok(true);
        }
    }
}

/// Validate a 5-column TSV display cache plan has exactly 5 tab-separated fields per line
/// and unique `(col2, col4)` pairs (matching `_backup_display_cache_load`).
pub(crate) fn display_cache_valid(file: &Path) -> io::Result<bool> {
    let f = File::open(file)?;
    let reader = BufReader::new(f);
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for raw in reader.lines() {
        let line = raw?;
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 5 {
            return Ok(false);
        }
        if !seen.insert((cols[1].to_owned(), cols[3].to_owned())) {
            return Ok(false);
        }
    }
    Ok(true)
}

const TCP_WANTED: &[&str] = &[
    "RetransSegs",
    "TCPBacklogDrop",
    "TCPRcvQDrop",
    "TCPOFOQueue",
    "TCPOFODrop",
    "TCPDSACKOldSent",
    "TCPDSACKOfoSent",
    "TCPTimeouts",
];

/// Read `/proc/net/snmp` and `/proc/net/netstat` and extract the wanted Tcp/TcpExt counters.
pub(crate) fn tcp_counters(snmp: &Path, netstat: &Path) -> io::Result<Vec<String>> {
    use std::collections::HashMap;
    let mut values: HashMap<String, String> = HashMap::new();

    for path in [snmp, netstat] {
        let Ok(f) = File::open(path) else {
            continue;
        };
        let mut columns: HashMap<(String, String), usize> = HashMap::new();
        for raw in BufReader::new(f).lines() {
            let Ok(line) = raw else {
                continue;
            };
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 2 || (fields[0] != "Tcp:" && fields[0] != "TcpExt:") {
                continue;
            }
            let group = fields[0];
            if !fields[1].bytes().all(|b| b.is_ascii_digit()) {
                for (i, name) in fields.iter().enumerate().skip(1) {
                    columns.insert((group.to_owned(), (*name).to_owned()), i);
                }
            } else {
                for &wanted in TCP_WANTED {
                    if let Some(&idx) = columns.get(&(group.to_owned(), wanted.to_owned())) {
                        if let Some(&val) = fields.get(idx) {
                            if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
                                values.insert(wanted.to_owned(), val.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for &wanted in TCP_WANTED {
        if let Some(val) = values.get(wanted) {
            out.push(format!("{wanted} {val}"));
        }
    }
    Ok(out)
}

/// Compute `key=delta` pairs between two `tcp_counters` snapshots.
pub(crate) fn tcp_delta(before: &str, after: &str) -> String {
    use std::collections::HashMap;
    let mut old: HashMap<&str, u128> = HashMap::new();
    for line in before.lines() {
        let mut it = line.split_whitespace();
        if let (Some(k), Some(v), None) = (it.next(), it.next(), it.next()) {
            if let Ok(n) = v.parse::<u128>() {
                old.insert(k, n);
            }
        }
    }
    let mut parts = Vec::new();
    for line in after.lines() {
        let mut it = line.split_whitespace();
        if let (Some(k), Some(v), None) = (it.next(), it.next(), it.next()) {
            if let (Some(&prev), Ok(cur)) = (old.get(k), v.parse::<u128>()) {
                if cur >= prev {
                    parts.push(format!("{k}={}", cur - prev));
                }
            }
        }
    }
    parts.join(" ")
}

pub(crate) fn extract_restore_pkg_from_line(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('＃') {
        return None;
    }
    let body = if let Some(rest) = trimmed.strip_prefix("!play") {
        if rest.starts_with(char::is_whitespace) {
            rest.trim_start()
        } else {
            trimmed.strip_prefix('!').unwrap_or(trimmed).trim_start()
        }
    } else if let Some(rest) = trimmed.strip_prefix("！play") {
        if rest.starts_with(char::is_whitespace) {
            rest.trim_start()
        } else {
            trimmed.strip_prefix('！').unwrap_or(trimmed).trim_start()
        }
    } else if let Some(rest) = trimmed
        .strip_prefix('!')
        .or_else(|| trimmed.strip_prefix('！'))
    {
        rest.trim_start()
    } else {
        trimmed
    };
    let mut it = body.split_whitespace();
    let _label = it.next()?;
    let pkg = it.next()?;
    if pkg.is_empty() {
        None
    } else {
        Some(pkg)
    }
}

/// Extract sorted unique package names from a restore list file (or `-` for stdin)
/// into `<out>`, returning the count of unique packages.
#[cfg(test)]
pub(crate) fn restore_facts_extract_list(src: &Path, out: &Path) -> io::Result<usize> {
    let mut pkgs: BTreeSet<String> = BTreeSet::new();
    if src == Path::new("-") {
        let stdin = io::stdin();
        for raw in stdin.lock().lines() {
            let line = raw?;
            if let Some(pkg) = extract_restore_pkg_from_line(&line) {
                pkgs.insert(pkg.to_owned());
            }
        }
    } else {
        let f = File::open(src)?;
        for raw in BufReader::new(f).lines() {
            let line = raw?;
            if let Some(pkg) = extract_restore_pkg_from_line(&line) {
                pkgs.insert(pkg.to_owned());
            }
        }
    }
    let f = File::create(out)?;
    let mut w = BufWriter::new(f);
    for pkg in &pkgs {
        w.write_all(pkg.as_bytes())?;
        w.write_all(b"\n")?;
    }
    w.flush()?;
    Ok(pkgs.len())
}

/// Count `(ok, missing, total)` rows from a restore package facts TSV file.
#[cfg(test)]
pub(crate) fn restore_facts_counts(file: &Path) -> io::Result<(usize, usize, usize)> {
    let f = File::open(file)?;
    let mut ok = 0usize;
    let mut missing = 0usize;
    let mut total = 0usize;
    for raw in BufReader::new(f).lines() {
        let line = raw?;
        let mut it = line.split('\t');
        let c1 = it.next().unwrap_or("");
        let _c2 = it.next();
        let c3 = it.next().unwrap_or("");
        if c1 == "OK" && c3 == "true" {
            ok += 1;
        }
        if c1 != "#schema" && c1 != "#fields" {
            total += 1;
            if c1 != "OK" {
                missing += 1;
            }
        }
    }
    Ok((ok, missing, total))
}

/// Return true if any line in TSV `<file>` has 1-based tab-separated column `col` equal to `needle`.
#[cfg(test)]
pub(crate) fn tsv_col_has(file: &Path, col_1based: usize, needle: &str) -> io::Result<bool> {
    if col_1based == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "col must be >= 1",
        ));
    }
    let f = File::open(file)?;
    for raw in BufReader::new(f).lines() {
        let line = raw?;
        if line.split('\t').nth(col_1based - 1) == Some(needle) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Count lines containing at least one non-whitespace character (matching `awk 'NF{n++} END{print n+0}'`).
/// Supports `-` to read from stdin.
pub(crate) fn count_nonempty(file: &Path) -> io::Result<usize> {
    let mut count = 0usize;
    if file == Path::new("-") {
        let stdin = io::stdin();
        for raw in stdin.lock().lines() {
            let line = raw?;
            if line.split_whitespace().next().is_some() {
                count += 1;
            }
        }
    } else {
        let f = File::open(file)?;
        for raw in BufReader::new(f).lines() {
            let line = raw?;
            if line.split_whitespace().next().is_some() {
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Filter parsed SMB ls TSV entries (`flags\tsize\tname`):
/// - `dirs`: directory names excluding `.` and `..`
/// - `top`: depth-1 entries formatted as `D <name>` or `N <name>` (excluding paths containing `/`)
#[cfg(test)]
pub(crate) fn smb_entries_filter(mode: &str, file: &Path) -> io::Result<Vec<String>> {
    if mode != "dirs" && mode != "top" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown smb_entries_filter mode",
        ));
    }
    let mut out = Vec::new();
    let mut handle = |line: &str| {
        let mut it = line.split('\t');
        let flags = it.next().unwrap_or("");
        let _size = it.next();
        let name = it.next().unwrap_or("");
        if name.is_empty() {
            return;
        }
        match mode {
            "dirs" => {
                if flags.contains('D') && name != "." && name != ".." {
                    out.push(name.to_owned());
                }
            }
            "top" => {
                if name.contains('/') {
                    return;
                }
                if flags.contains('D') {
                    out.push(format!("D {name}"));
                } else {
                    out.push(format!("N {name}"));
                }
            }
            _ => {}
        }
    };
    if file == Path::new("-") {
        let stdin = io::stdin();
        for raw in stdin.lock().lines() {
            let line = raw?;
            handle(&line);
        }
    } else {
        let f = File::open(file)?;
        for raw in BufReader::new(f).lines() {
            let line = raw?;
            handle(&line);
        }
    }
    Ok(out)
}

/// Write all lines from TSV `<src>` whose 1-based column `col` does NOT equal `exclude` into `<dst>`.
/// Buffer filtered output before opening `<dst>` so `src == dst` never truncates unread input.
#[cfg(test)]
pub(crate) fn tsv_col_filter_out(
    src: &Path,
    col_1based: usize,
    exclude: &str,
    dst: &Path,
) -> io::Result<()> {
    if col_1based == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "col must be >= 1",
        ));
    }
    let kept: Vec<String> = {
        let input = File::open(src)?;
        let mut lines = Vec::new();
        for raw in BufReader::new(input).lines() {
            let line = raw?;
            if line.split('\t').nth(col_1based - 1) != Some(exclude) {
                lines.push(line);
            }
        }
        lines
    };
    let output = File::create(dst)?;
    let mut w = BufWriter::new(output);
    for line in kept {
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
    }
    w.flush()
}

/// Parse `PROCESS_OBSERVER_BATCH_START_ITEM` records (delimited by `\n` or `|`) from `<raw_out>`,
/// write TSV rows to `<state_out>`, and return the number of emitted rows.
pub(crate) fn observer_parse_batch_start(
    raw_out: &Path,
    state_out: &Path,
    mode: &str,
) -> io::Result<usize> {
    let text = fs::read_to_string(raw_out)?;
    let mut rows: Vec<String> = Vec::new();
    for segment in text.split(['\n', '|']) {
        let mut it = segment.split_whitespace();
        if it.next() != Some("PROCESS_OBSERVER_BATCH_START_ITEM") {
            continue;
        }
        let (mut token, mut pkg, mut label, mut logp, mut action, mut action_reason) =
            ("", "", "", "", "", "");
        for field in it {
            if let Some((k, v)) = field.split_once('=') {
                match k {
                    "token" => token = v,
                    "package" => pkg = v,
                    "label" => label = v,
                    "log" => logp = v,
                    "action" => action = v,
                    "actionReason" => action_reason = v,
                    _ => {}
                }
            }
        }
        if !token.is_empty() && !pkg.is_empty() {
            match mode {
                "restore_action" => rows.push(format!(
                    "{token}\t{pkg}\t{label}\tapp\trestore_app_scope\t{logp}\trestore_session\t{action}\t{action_reason}"
                )),
                "backup" => rows.push(format!(
                    "{token}\t{pkg}\t{label}\tapp\tbackup_batch_scope\t{logp}\tbatch"
                )),
                _ => rows.push(format!(
                    "{token}\t{pkg}\t{label}\tapp\trestore_app_scope\t{logp}\trestore_session"
                )),
            }
        }
    }
    let out = File::create(state_out)?;
    let mut w = BufWriter::new(out);
    for r in &rows {
        w.write_all(r.as_bytes())?;
        w.write_all(b"\n")?;
    }
    w.flush()?;
    Ok(rows.len())
}

/// Count non-empty lines that do not start with `#` or `＃` (after trimming leading whitespace).
/// Supports `-` to read from stdin.
pub(crate) fn count_noncomment(file: &Path) -> io::Result<usize> {
    let mut count = 0usize;
    let mut check = |line: &str| {
        let trimmed = line.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with('＃') {
            count += 1;
        }
    };
    if file == Path::new("-") {
        let stdin = io::stdin();
        for raw in stdin.lock().lines() {
            let line = raw?;
            check(&line);
        }
    } else {
        let f = File::open(file)?;
        for raw in BufReader::new(f).lines() {
            let line = raw?;
            check(&line);
        }
    }
    Ok(count)
}

fn is_valid_pkg_name(s: &str) -> bool {
    let mut parts = s.split('.');
    let mut count = 0usize;
    for part in &mut parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Count TSV rows whose 1-based column `col` matches `[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+`.
#[cfg(test)]
pub(crate) fn count_valid_pkg_col(
    file: &Path,
    col_1based: usize,
    skip_header: bool,
) -> io::Result<usize> {
    if col_1based == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "col must be >= 1",
        ));
    }
    let f = File::open(file)?;
    let mut count = 0usize;
    for (idx, raw) in BufReader::new(f).lines().enumerate() {
        let line = raw?;
        if skip_header && idx == 0 {
            continue;
        }
        if let Some(col) = line.split('\t').nth(col_1based - 1) {
            if is_valid_pkg_name(col) {
                count += 1;
            }
        }
    }
    Ok(count)
}

/// Remove lines from `<applist_in>` whose 2nd whitespace-delimited field appears as the 1st field of `<drop_pkgs>`.
pub(crate) fn filter_applist_drop(
    drop_pkgs: &Path,
    applist_in: &Path,
    applist_out: &Path,
) -> io::Result<()> {
    let mut drop_set: HashSet<String> = HashSet::new();
    for raw in BufReader::new(File::open(drop_pkgs)?).lines() {
        let line = raw?;
        if let Some(p) = line.split_whitespace().next() {
            if !p.is_empty() {
                drop_set.insert(p.to_owned());
            }
        }
    }
    let kept: Vec<String> = {
        let mut lines = Vec::new();
        for raw in BufReader::new(File::open(applist_in)?).lines() {
            let line = raw?;
            let pkg = line.split_whitespace().nth(1).unwrap_or("");
            if !pkg.is_empty() && drop_set.contains(pkg) {
                continue;
            }
            lines.push(line);
        }
        lines
    };
    let mut w = BufWriter::new(File::create(applist_out)?);
    for line in kept {
        w.write_all(line.as_bytes())?;
        w.write_all(b"\n")?;
    }
    w.flush()
}

/// Collect unique sorted `pkg\tlabel` pairs for `restore_app_scope` across cgroup (col 4),
/// observer (col 5), and netblock (col 4) token state files.
pub(crate) fn restore_guard_rows(
    cg_state: &Path,
    obs_state: &Path,
    net_state: &Path,
) -> io::Result<BTreeSet<(String, String)>> {
    let mut rows: BTreeSet<(String, String)> = BTreeSet::new();
    for (path, scope_col_0based) in [(cg_state, 3usize), (obs_state, 4usize), (net_state, 3usize)] {
        if path == Path::new("-") {
            continue;
        }
        let f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for raw in BufReader::new(f).lines() {
            let line = raw?;
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.get(scope_col_0based).copied() == Some("restore_app_scope") {
                let pkg = cols.get(1).copied().unwrap_or("");
                if !pkg.is_empty() {
                    let label = cols
                        .get(2)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(pkg);
                    rows.insert((pkg.to_owned(), label.to_owned()));
                }
            }
        }
    }
    Ok(rows)
}
#[cfg(test)]
pub(crate) fn restore_guard_collect_pkgs(
    cg_state: &Path,
    obs_state: &Path,
    net_state: &Path,
    out_path: &Path,
) -> io::Result<()> {
    let rows = restore_guard_rows(cg_state, obs_state, net_state)?;
    let mut w = BufWriter::new(File::create(out_path)?);
    for (pkg, label) in rows {
        w.write_all(pkg.as_bytes())?;
        w.write_all(b"\t")?;
        w.write_all(label.as_bytes())?;
        w.write_all(b"\n")?;
    }
    w.flush()
}

/// Verify compare map TSV (`idx\tlabel\tpackage`) has a 1-to-1 bijection with the effective
/// selection lines in `txt_input`. Returns `(exit_code, "cmpRows=N selectedRows=M")`:
/// - `0`: exact bijection
/// - `1`: count mismatch (`selectedRows == 0 || cmpRows > selectedRows`)
/// - `42`: identity mismatch or malformed compare header/rows
pub(crate) fn restore_compare_scope_ok(
    cmp_tsv: &Path,
    txt_input: &str,
) -> io::Result<(i32, String)> {
    use std::collections::HashMap;
    let cmp_text = fs::read_to_string(cmp_tsv)?;
    let mut cmp_rows = 0usize;
    let mut bad = false;
    let mut packages: HashMap<String, usize> = HashMap::new();
    let mut labels: HashMap<String, String> = HashMap::new();
    let mut total = 0usize;

    for (idx, line) in cmp_text.lines().enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        if idx == 0 {
            if cols.first().copied() != Some("idx")
                || cols.get(1).copied() != Some("label")
                || cols.get(2).copied() != Some("package")
            {
                bad = true;
            }
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let pkg = cols.get(2).copied().unwrap_or("");
        if cols.len() >= 3 && is_valid_pkg_name(pkg) {
            cmp_rows += 1;
        }
        let label = cols.get(1).copied().unwrap_or("");
        if cols.len() < 3 || !is_valid_pkg_name(pkg) || labels.contains_key(label) {
            bad = true;
            continue;
        }
        let entry = packages.entry(pkg.to_owned()).or_insert(0);
        *entry += 1;
        if *entry > 1 {
            bad = true;
            continue;
        }
        labels.insert(label.to_owned(), pkg.to_owned());
        total += 1;
    }

    let sel_rows = txt_input
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.is_empty() && !t.starts_with('#') && !t.starts_with('＃')
        })
        .count();
    let summary = format!("cmpRows={cmp_rows} selectedRows={sel_rows}");
    if bad {
        return Ok((42, summary));
    }
    if sel_rows == 0 || cmp_rows > sel_rows {
        return Ok((1, summary));
    }

    let mut selected: HashMap<String, usize> = HashMap::new();
    let mut count = 0usize;
    for raw in txt_input.lines() {
        let mut line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('＃') {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("!play")
            .or_else(|| line.strip_prefix("！play"))
        {
            if rest.starts_with([' ', '\t']) {
                line = rest.trim_start_matches([' ', '\t']);
            }
        }
        if let Some(rest) = line.strip_prefix('!').or_else(|| line.strip_prefix('！')) {
            line = rest.trim_start_matches([' ', '\t']);
        }
        let mut fields = line.split_whitespace();
        let label = fields.next().unwrap_or_default();
        let pkg = match fields.next() {
            Some(raw) => raw
                .trim_start_matches(['!', '！', '(', '（'])
                .trim_end_matches([')', '）', ',', ';'])
                .to_owned(),
            None => labels
                .get(label)
                .cloned()
                .unwrap_or_else(|| label.to_owned()),
        };
        if pkg.is_empty() || !packages.contains_key(&pkg) {
            bad = true;
        } else {
            let e = selected.entry(pkg).or_insert(0);
            *e += 1;
            if *e > 1 {
                bad = true;
            }
        }
        count += 1;
    }

    if bad || count != total || count < 1 || packages.keys().any(|p| !selected.contains_key(p)) {
        return Ok((42, summary));
    }
    Ok((0, summary))
}

/// Extract sorted unique child relative paths under `prefix` (if non-empty, strips `<prefix>/`).
/// When `depth1_only` is true, keeps only direct children containing no `/`.
#[cfg(test)]
pub(crate) fn remote_rel_children(
    prefix: &str,
    file: &Path,
    depth1_only: bool,
) -> io::Result<Vec<String>> {
    let mut items: BTreeSet<String> = BTreeSet::new();
    let prefix_trimmed = prefix.trim_end_matches('/');
    let prefix_slash = if prefix_trimmed.is_empty() {
        String::new()
    } else {
        format!("{prefix_trimmed}/")
    };
    let mut handle = |line: &str| {
        let rel = if prefix_slash.is_empty() {
            line
        } else if let Some(rest) = line.strip_prefix(&prefix_slash) {
            rest
        } else {
            return;
        };
        if rel.is_empty() {
            return;
        }
        if depth1_only && rel.contains('/') {
            return;
        }
        items.insert(rel.to_owned());
    };
    if file == Path::new("-") {
        let stdin = io::stdin();
        for raw in stdin.lock().lines() {
            let line = raw?;
            handle(&line);
        }
    } else {
        let f = File::open(file)?;
        for raw in BufReader::new(f).lines() {
            let line = raw?;
            handle(&line);
        }
    }
    Ok(items.into_iter().collect())
}

pub(crate) fn is_alpha_pkg_name(s: &str) -> bool {
    let Some(first) = s.bytes().next() else {
        return false;
    };
    first.is_ascii_alphabetic() && is_valid_pkg_name(s)
}

/// Reorder appList lines from `input` so default IME comes before default HOME at the end,
/// deduplicating active entries by package and inactive/comment lines verbatim, matching
/// `_applist_home_last_filter`.
pub(crate) fn applist_home_last(
    home: &str,
    map_path: &Path,
    ime: &str,
    input: &str,
) -> io::Result<Vec<String>> {
    use std::collections::HashMap;
    let mut mapped: HashMap<String, String> = HashMap::new();
    let mut ambiguous: HashSet<String> = HashSet::new();
    if map_path != Path::new("/dev/null") && map_path != Path::new("-") {
        {
            let f = File::open(map_path)?;
            for raw in BufReader::new(f).lines() {
                let line = raw?;
                let trimmed = line.strip_suffix('\r').unwrap_or(&line);
                let mut it = trimmed.split('\t');
                let k = it.next().unwrap_or("");
                let v = it.next().unwrap_or("");
                if !k.is_empty() && is_alpha_pkg_name(v) {
                    if let Some(prev) = mapped.get(k) {
                        if prev != v {
                            ambiguous.insert(k.to_owned());
                        }
                    }
                    mapped.insert(k.to_owned(), v.to_owned());
                }
            }
        }
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut normal: Vec<String> = Vec::new();
    let mut ime_lines: Vec<String> = Vec::new();
    let mut home_lines: Vec<String> = Vec::new();
    let mut bad = false;

    for raw in input.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        let s = line.trim_start_matches([' ', '\t']);
        let (kind, pkg): (&str, String) = if s.is_empty() {
            ("line", String::new())
        } else if s.starts_with('#') || s.starts_with('＃') {
            let p = s
                .split([' ', '\t'])
                .filter(|x| !x.is_empty())
                .nth(1)
                .filter(|x| is_alpha_pkg_name(x))
                .unwrap_or("")
                .to_owned();
            ("comment", p)
        } else {
            let mut body = s;
            if let Some(rest) = body
                .strip_prefix("!play")
                .or_else(|| body.strip_prefix("！play"))
            {
                if rest.starts_with([' ', '\t']) {
                    body = rest.trim_start_matches([' ', '\t']);
                } else if let Some(r) = body.strip_prefix('!').or_else(|| body.strip_prefix('！'))
                {
                    body = r.trim_start_matches([' ', '\t']);
                }
            } else if let Some(r) = body.strip_prefix('!').or_else(|| body.strip_prefix('！')) {
                body = r.trim_start_matches([' ', '\t']);
            }
            body = body.trim_end_matches([' ', '\t']);
            let p = if let Some(m) = mapped.get(body) {
                if ambiguous.contains(body) {
                    bad = true;
                    String::new()
                } else {
                    m.clone()
                }
            } else {
                let parts: Vec<&str> = body.split([' ', '\t']).filter(|x| !x.is_empty()).collect();
                if let Some(first) = parts.first().copied() {
                    if let Some(m) = mapped.get(first) {
                        if ambiguous.contains(first) {
                            bad = true;
                            String::new()
                        } else {
                            m.clone()
                        }
                    } else if let Some(second) =
                        parts.get(1).copied().filter(|x| is_alpha_pkg_name(x))
                    {
                        second.to_owned()
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            };
            ("active", p)
        };

        let key = if kind == "active" && !pkg.is_empty() {
            format!("A:{pkg}")
        } else {
            format!("L:{line}")
        };
        if !seen.insert(key) {
            continue;
        }
        if !home.is_empty() && pkg == home {
            home_lines.push(line.to_owned());
        } else if !ime.is_empty() && pkg == ime {
            ime_lines.push(line.to_owned());
        } else {
            normal.push(line.to_owned());
        }
    }

    if bad {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ambiguous label mapping",
        ));
    }
    normal.extend(ime_lines);
    normal.extend(home_lines);
    Ok(normal)
}

fn filter_compare_skip_reason(
    pkg: &str,
    sys: &str,
    home: &str,
    ime: &str,
    termux_nonhost: bool,
) -> &'static str {
    if pkg.is_empty() || !is_valid_pkg_name(pkg) {
        return "invalid_pkg";
    }
    if pkg == "bin.mt.plus"
        || pkg == "bin.mt.plus.canary"
        || (pkg == "com.termux" && !termux_nonhost)
    {
        return "self";
    }
    if !home.is_empty() && pkg == home {
        return "default_home_defer_scoped";
    }
    if !ime.is_empty() && pkg == ime {
        return "default_ime_defer_scoped";
    }
    if matches!(
        pkg,
        "android"
            | "system"
            | "com.android.systemui"
            | "com.android.phone"
            | "com.android.server.telecom"
            | "com.android.nfc"
            | "com.android.bluetooth"
            | "com.android.shell"
            | "com.android.permissioncontroller"
            | "com.google.android.permissioncontroller"
            | "com.android.vending"
            | "com.google.android.gms"
            | "com.google.android.gsf"
    ) || pkg.starts_with("com.android.providers.")
    {
        return "critical_system_defer_scoped";
    }
    if pkg.starts_with("com.android.launcher")
        || matches!(
            pkg,
            "com.google.android.apps.nexuslauncher"
                | "com.miui.home"
                | "net.oneplus.launcher"
                | "com.sec.android.app.launcher"
                | "com.oppo.launcher"
                | "com.coloros.launcher"
                | "com.huawei.android.launcher"
                | "com.vivo.launcher"
        )
    {
        return "launcher_family_defer_scoped";
    }
    if pkg == "com.google.android.inputmethod.latin"
        || pkg.starts_with("com.baidu.input")
        || pkg.starts_with("com.sohu.inputmethod.sogou")
    {
        return "ime_family_defer_scoped";
    }
    if sys.eq_ignore_ascii_case("true") || sys == "1" || sys.eq_ignore_ascii_case("yes") {
        return "system_flag_defer_scoped";
    }
    ""
}

/// Filter a restore compare map TSV, deferring self/home/ime/critical-system/launcher/system packages
/// to per-app scoped cgroups. Returns `(kept, skipped, total, skip_sample)`.
pub(crate) fn restore_filter_compare_map(
    cmp_path: &Path,
    out_path: &Path,
    home: &str,
    ime: &str,
    termux_nonhost: bool,
) -> io::Result<(usize, usize, usize, String)> {
    let raw = fs::read_to_string(cmp_path)?;
    let mut pkg_idx: usize = 2; // 0-based (awk default 3)
    let mut sys_idx: Option<usize> = None;
    let mut updated_idx: Option<usize> = None;
    let mut header_seen = false;
    let mut kept = 0usize;
    let mut skipped = 0usize;
    let mut total = 0usize;
    let mut samples: Vec<String> = Vec::new();
    let mut out_lines: Vec<&str> = Vec::new();

    for line in raw.lines() {
        if line.is_empty() || line.starts_with('#') {
            out_lines.push(line);
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if !header_seen {
            header_seen = true;
            let mut has_pkg_header = false;
            for (i, col) in cols.iter().enumerate() {
                let h = col.trim_matches([' ', '\t']);
                if h == "package" {
                    pkg_idx = i;
                    has_pkg_header = true;
                } else if h == "system" || h == "localSystem" {
                    sys_idx = Some(i);
                } else if h == "localUpdatedSystem" {
                    updated_idx = Some(i);
                }
            }
            if has_pkg_header {
                out_lines.push(line);
                continue;
            }
        }
        let pkg = cols
            .get(pkg_idx)
            .map(|s| s.trim_matches([' ', '\t']))
            .unwrap_or("");
        let mut sys = sys_idx
            .and_then(|i| cols.get(i))
            .map(|s| s.trim_matches([' ', '\t']))
            .unwrap_or("");
        if let Some(u_idx) = updated_idx {
            if let Some(u_val) = cols.get(u_idx) {
                let u = u_val.trim_matches([' ', '\t']);
                if u.eq_ignore_ascii_case("true") || u == "1" || u.eq_ignore_ascii_case("yes") {
                    sys = "true";
                }
            }
        }
        if !is_valid_pkg_name(pkg) {
            continue;
        }
        total += 1;
        let reason = filter_compare_skip_reason(pkg, sys, home, ime, termux_nonhost);
        if !reason.is_empty() {
            skipped += 1;
            if samples.len() < 5 {
                samples.push(format!("{pkg}:{reason}"));
            }
            continue;
        }
        kept += 1;
        out_lines.push(line);
    }

    let mut out = BufWriter::new(File::create(out_path)?);
    for line in out_lines {
        writeln!(out, "{line}")?;
    }
    out.flush()?;
    Ok((kept, skipped, total, samples.join(",")))
}

/// Dedupe `(pkg, label)` rows from a restore compare map TSV (skipping header line 1 and `#` comments).
pub(crate) fn restore_compare_dedupe_pkgs(cmp_path: &Path, out_path: &Path) -> io::Result<()> {
    let raw = fs::read_to_string(cmp_path)?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut rows: Vec<(&str, &str)> = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if idx == 0 || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 3 {
            let pkg = cols[2];
            let label = cols[1];
            if is_valid_pkg_name(pkg) && seen.insert(pkg.to_owned()) {
                rows.push((pkg, label));
            }
        }
    }
    let mut out = BufWriter::new(File::create(out_path)?);
    for (pkg, label) in rows {
        writeln!(out, "{pkg}\t{label}")?;
    }
    out.flush()
}

/// Build `.installed_pkgs`, `.pkg_uid`, and `.pkg_ver` maps from a restore facts TSV in one pass.
pub(crate) fn restore_facts_build_maps(
    facts_path: &Path,
    installed_out: &Path,
    uid_out: &Path,
    ver_out: &Path,
) -> io::Result<()> {
    let raw = fs::read_to_string(facts_path)?;
    let mut installed: BTreeSet<String> = BTreeSet::new();
    let mut uids: BTreeSet<String> = BTreeSet::new();
    let mut vers: BTreeSet<String> = BTreeSet::new();

    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 3 && cols[0] == "OK" && cols[2] == "true" && !cols[1].is_empty() {
            let pkg = cols[1];
            installed.insert(pkg.to_owned());
            if let Some(uid) = cols.get(3) {
                if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
                    uids.insert(format!("{pkg}\t{uid}"));
                }
            }
            if let Some(ver) = cols.get(4) {
                if !ver.is_empty() && ver.bytes().all(|b| b.is_ascii_digit()) {
                    vers.insert(format!("{pkg}\t{ver}"));
                }
            }
        }
    }

    let write_set = |path: &Path, items: &BTreeSet<String>| -> io::Result<()> {
        let mut out = BufWriter::new(File::create(path)?);
        for item in items {
            writeln!(out, "{item}")?;
        }
        out.flush()
    };
    write_set(installed_out, &installed)?;
    write_set(uid_out, &uids)?;
    write_set(ver_out, &vers)?;
    Ok(())
}

/// Parse `verifyuploadmaprel` TSV output: extracts SUMMARY fields and writes MISSING/MISMATCH
/// entries to `bad_out` when `state == "failed"`.
pub(crate) fn webdav_verify_parse(out_path: &Path, bad_out: &Path) -> io::Result<String> {
    let raw = fs::read_to_string(out_path)?;
    let mut total: Option<&str> = None;
    let mut verified: Option<&str> = None;
    let mut missing: Option<&str> = None;
    let mut mismatch: Option<&str> = None;
    let mut unverifiable: Option<&str> = None;
    let mut state: Option<&str> = None;
    let mut summary_seen = false;
    let mut bad_items: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let mut cols = line.split('\t');
        let Some(tag) = cols.next() else {
            continue;
        };
        if tag == "SUMMARY" && !summary_seen {
            summary_seen = true;
            for field in cols {
                if let Some(v) = field.strip_prefix("total=") {
                    if total.is_none() {
                        total = Some(v);
                    }
                } else if let Some(v) = field.strip_prefix("verified=") {
                    if verified.is_none() {
                        verified = Some(v);
                    }
                } else if let Some(v) = field.strip_prefix("missing=") {
                    if missing.is_none() {
                        missing = Some(v);
                    }
                } else if let Some(v) = field.strip_prefix("mismatch=") {
                    if mismatch.is_none() {
                        mismatch = Some(v);
                    }
                } else if let Some(v) = field.strip_prefix("unverifiable=") {
                    if unverifiable.is_none() {
                        unverifiable = Some(v);
                    }
                } else if let Some(v) = field.strip_prefix("state=") {
                    if state.is_none() {
                        state = Some(v);
                    }
                }
            }
        } else if tag == "MISSING" || tag == "MISMATCH" {
            bad_items.push(cols.next().unwrap_or(""));
        }
    }

    if state == Some("failed") {
        let mut out = BufWriter::new(File::create(bad_out)?);
        for item in bad_items {
            writeln!(out, "{item}")?;
        }
        out.flush()?;
    }

    Ok(format!(
        "{}\t{}\t{}\t{}\t{}\t{}",
        total.unwrap_or(""),
        verified.unwrap_or(""),
        missing.unwrap_or(""),
        mismatch.unwrap_or(""),
        unverifiable.unwrap_or(""),
        state.unwrap_or(""),
    ))
}

/// Split a tagged `snapshot-reduce` mux stream into `states_out` and `errors_out` in one pass,
/// returning `"workers\telapsed\tpolicy\torder"` from the `SUMMARY` row.
#[cfg(test)]
pub(crate) fn appstate_mux_split(
    mux_path: &Path,
    states_out: &Path,
    errors_out: &Path,
) -> io::Result<String> {
    let raw = fs::read_to_string(mux_path)?;
    let mut states: Vec<&str> = Vec::new();
    let mut errors: Vec<&str> = Vec::new();
    let mut summary_count = 0usize;
    let mut bad = false;
    let mut workers = "";
    let mut elapsed = "";
    let mut policy = "";
    let mut order = "";

    for line in raw.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some((tag, rest)) = line.split_once('\t') {
            match tag {
                "STATE" => states.push(rest),
                "ERROR" => errors.push(rest),
                "SUMMARY" => {
                    let cols: Vec<&str> = rest.split('\t').collect();
                    if cols.len() < 4 {
                        bad = true;
                    } else {
                        summary_count += 1;
                        workers = cols[0];
                        elapsed = cols[1];
                        policy = cols[2];
                        order = cols[3];
                    }
                }
                _ => bad = true,
            }
        } else {
            bad = true;
        }
    }

    if bad || summary_count < 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid mux stream",
        ));
    }

    let mut s_out = BufWriter::new(File::create(states_out)?);
    for row in states {
        writeln!(s_out, "{row}")?;
    }
    s_out.flush()?;

    let mut e_out = BufWriter::new(File::create(errors_out)?);
    for row in errors {
        writeln!(e_out, "{row}")?;
    }
    e_out.flush()?;

    Ok(format!("{workers}\t{elapsed}\t{policy}\t{order}"))
}

/// Select complete compare rows by exact stream folder name. Never infer a wider set.
/// Returns `Ok(count)` on success or `Err(42)` on invalid/missing/ambiguous selection.
pub(crate) fn restore_select_compare(
    cmp_path: &Path,
    out_path: &Path,
    selection_text: &str,
) -> Result<usize, i32> {
    use std::collections::HashMap;
    let cmp_raw = fs::read_to_string(cmp_path).map_err(|_| 1)?;
    let mut bad = false;
    let mut header = "";
    let mut expected_cols = 0usize;
    let mut folders: HashMap<&str, usize> = HashMap::new();
    let mut rows: HashMap<&str, &str> = HashMap::new();
    let mut pkgs: HashMap<&str, &str> = HashMap::new();

    for (idx, line) in cmp_raw.lines().enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        if idx == 0 {
            if cols.first().copied() != Some("idx")
                || cols.get(1).copied() != Some("label")
                || cols.get(2).copied() != Some("package")
            {
                bad = true;
            }
            header = line;
            expected_cols = cols.len();
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if cols.len() != expected_cols || cols[1].is_empty() || !is_valid_pkg_name(cols[2]) {
            bad = true;
            continue;
        }
        let cnt = folders.entry(cols[1]).or_insert(0);
        *cnt += 1;
        if *cnt != 1 {
            bad = true;
        }
        rows.insert(cols[1], line);
        pkgs.insert(cols[1], cols[2]);
    }

    const FORBIDDEN: &str = "/\\ :\t\r\n\"`$;|&()<>!*?[]{}=#~^%'";
    let mut chosen: HashSet<&str> = HashSet::new();
    let mut chosen_pkg: HashSet<&str> = HashSet::new();
    let mut selected: Vec<&str> = Vec::new();

    for line in selection_text.lines() {
        if line.is_empty() || line.starts_with('#') || line.starts_with('＃') {
            continue;
        }
        if line.starts_with([' ', '\t']) || line.trim_end_matches(' ').ends_with('\t') {
            bad = true;
            continue;
        }
        let mut key = line.trim_matches([' ', '\t']);
        if let Some(rest) = key
            .strip_prefix("!play")
            .or_else(|| key.strip_prefix("！play"))
            .filter(|r| r.starts_with([' ', '\t']))
        {
            key = rest.trim_matches([' ', '\t']);
        } else {
            if key
                .strip_prefix('!')
                .or_else(|| key.strip_prefix('！'))
                .is_some_and(|r| r.starts_with([' ', '\t']))
            {
                bad = true;
                continue;
            }
            if let Some(r) = key.strip_prefix('!') {
                key = r;
            }
            if let Some(r) = key.strip_prefix('！') {
                key = r;
            }
            key = key.trim_matches([' ', '\t']);
        }
        let unsafe_key = key == "."
            || key.contains("..")
            || key.contains('！')
            || key.chars().any(|c| FORBIDDEN.contains(c));
        if unsafe_key {
            bad = true;
            continue;
        }
        let Some(&row) = rows.get(key) else {
            bad = true;
            continue;
        };
        let Some(&pkg) = pkgs.get(key) else {
            bad = true;
            continue;
        };
        if key.is_empty()
            || folders.get(key).copied() != Some(1)
            || !chosen.insert(key)
            || !chosen_pkg.insert(pkg)
        {
            bad = true;
            continue;
        }
        selected.push(row);
    }

    if bad || selected.is_empty() || header.is_empty() {
        return Err(42);
    }

    let file = File::create(out_path).map_err(|_| 1)?;
    let mut out = BufWriter::new(file);
    writeln!(out, "{header}").map_err(|_| 1)?;
    for row in &selected {
        writeln!(out, "{row}").map_err(|_| 1)?;
    }
    out.flush().map_err(|_| 1)?;
    Ok(selected.len())
}

/// Reduce `preparedirs` TSV in one pass and append to the MKCOL cache file in one open.
pub(crate) fn webdav_prepare_dirs_reduce(
    base: &str,
    out_path: &Path,
    cache_path: &Path,
    meta_path: &Path,
    summary_path: &Path,
) -> io::Result<()> {
    let raw = fs::read_to_string(out_path)?;
    let mut existing = 0u64;
    let mut created = 0u64;
    let mut ok = 0u64;
    let mut failed = 0u64;
    let mut workers = 0u64;
    let mut dex_elapsed = 0u64;
    let mut cache_rows = 0u64;
    let mut root_list = 0u64;
    let mut root_parse = 0u64;
    let mut create_ms = 0u64;
    let mut timing_scope = "legacy-create-only";
    let mut summary = "";
    let mut cache_entries: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        let Some(&tag) = cols.first() else {
            continue;
        };
        match tag {
            "EXISTING" | "CREATED" | "OK" => {
                let rel = cols.get(1).copied().unwrap_or("");
                if !rel.is_empty() {
                    cache_entries.push(rel);
                    cache_rows += 1;
                }
                ok += 1;
                if tag == "EXISTING" {
                    existing += 1;
                } else {
                    created += 1;
                }
            }
            "FAIL" | "MISSING" => {
                failed += 1;
            }
            "SUMMARY" => {
                summary = line;
                for &field in cols.iter().skip(1) {
                    if let Some(v) = field.strip_prefix("workers=") {
                        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                            workers = v.parse().unwrap_or(0);
                        }
                    } else if let Some(v) = field.strip_prefix("elapsedMs=") {
                        if timing_scope != "full"
                            && !v.is_empty()
                            && v.bytes().all(|b| b.is_ascii_digit())
                        {
                            dex_elapsed = v.parse().unwrap_or(0);
                        }
                    } else if let Some(v) = field.strip_prefix("totalMs=") {
                        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                            dex_elapsed = v.parse().unwrap_or(0);
                            timing_scope = "full";
                        }
                    } else if let Some(v) = field.strip_prefix("rootListMs=") {
                        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                            root_list = v.parse().unwrap_or(0);
                        }
                    } else if let Some(v) = field.strip_prefix("rootParseMs=") {
                        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                            root_parse = v.parse().unwrap_or(0);
                        }
                    } else if let Some(v) = field.strip_prefix("createMs=") {
                        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                            create_ms = v.parse().unwrap_or(0);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !cache_entries.is_empty() {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(cache_path)?;
        let mut w = BufWriter::new(file);
        for rel in cache_entries {
            writeln!(w, "{base}\t{rel}")?;
        }
        w.flush()?;
    }

    let mut meta = BufWriter::new(File::create(meta_path)?);
    writeln!(
        meta,
        "{existing}\t{created}\t{ok}\t{failed}\t{workers}\t{dex_elapsed}\t{cache_rows}\t{root_list}\t{root_parse}\t{create_ms}\t{timing_scope}"
    )?;
    meta.flush()?;

    if !summary.is_empty() {
        let mut sf = BufWriter::new(File::create(summary_path)?);
        writeln!(sf, "{summary}")?;
        sf.flush()?;
    }
    Ok(())
}

fn is_inventory_pkg_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn is_uint_or_neg1(s: &str) -> bool {
    s == "-1" || (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Validate and split `appinventory backupMaps|restoreMaps` raw output into `.installed_pkgs`,
/// `.pkg_uid`, `.pkg_ver`, and (for `BACKUP_MAPS_1`) `.pkg_apk_paths` inside `stage_dir`.
pub(crate) fn prepare_inventory_maps(
    raw_path: &Path,
    user_id: &str,
    stage_dir: &Path,
    schema: &str,
) -> io::Result<()> {
    let raw = fs::read_to_string(raw_path)?;
    inventory_text(&raw, user_id, stage_dir, schema)
}

pub(crate) fn inventory_text(
    raw: &str,
    user_id: &str,
    stage_dir: &Path,
    schema: &str,
) -> io::Result<()> {
    let end_tag = format!("END_{schema}");
    let mut bad = false;
    let mut ended = false;
    let mut count = 0u64;
    let mut seen: HashSet<&str> = HashSet::new();
    let mut installed: Vec<&str> = Vec::new();
    let mut apk_paths: Vec<(&str, &str)> = Vec::new();
    let mut uids: Vec<(&str, &str)> = Vec::new();
    let mut vers: Vec<(&str, &str)> = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let cols: Vec<&str> = line.split('\t').collect();
        if idx == 0 {
            if cols.len() != 2 || cols[0] != schema || cols[1] != user_id {
                bad = true;
            }
            continue;
        }
        if cols.first().copied() == Some(end_tag.as_str()) {
            let valid_count = cols.len() == 2
                && !cols[1].is_empty()
                && cols[1].bytes().all(|b| b.is_ascii_digit())
                && cols[1].parse::<u64>().ok() == Some(count);
            if ended || !valid_count {
                bad = true;
            }
            ended = true;
            continue;
        }
        if ended
            || cols.len() < 3
            || (schema == "RESTORE_MAPS_1" && cols.len() != 3)
            || !is_inventory_pkg_name(cols[0])
            || !seen.insert(cols[0])
            || !is_uint_or_neg1(cols[1])
            || !is_uint_or_neg1(cols[2])
        {
            bad = true;
            continue;
        }
        let pkg = cols[0];
        installed.push(pkg);
        if schema == "BACKUP_MAPS_1" {
            for &apk in cols.iter().skip(3) {
                if !apk.starts_with('/') {
                    bad = true;
                    break;
                }
                apk_paths.push((pkg, apk));
            }
        }
        if cols[1] != "-1" {
            uids.push((pkg, cols[1]));
        }
        if cols[2] != "-1" {
            vers.push((pkg, cols[2]));
        }
        count += 1;
    }

    if bad || !ended || count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid inventory maps",
        ));
    }

    let publish = |name: &str, bytes: &[u8]| -> io::Result<()> {
        crate::speedscan::publish_file::publish_bytes_guarded(
            bytes,
            &stage_dir.join(name),
            Some(0o600),
            false,
            &mut || Ok(()),
        )
        .map(drop)
    };
    for (name, entries) in [
        (".pkg_apk_paths", apk_paths),
        (".pkg_uid", uids),
        (".pkg_ver", vers),
    ] {
        let mut bytes = Vec::new();
        for (pkg, value) in entries {
            writeln!(bytes, "{pkg}\t{value}")?;
        }
        publish(name, &bytes)?;
    }
    let mut names = Vec::new();
    for pkg in installed {
        writeln!(names, "{pkg}")?;
    }
    publish(".installed_pkgs", &names)?;
    Ok(())
}

/// Join `.local_selected_apps.tsv` + `.local_fast_skip_ok` against stdin `txt`, splitting into
/// `keep_out`, `skip_out`, and `skip2_out` (`safe\tpkg`). Returns `(skip_count, keep_count)`.
pub(crate) fn local_fast_skip_collapse(
    selected_tsv: &Path,
    fast_ok_path: &Path,
    txt_input: &str,
    keep_out: &Path,
    skip_out: &Path,
    skip2_out: &Path,
) -> io::Result<(usize, usize)> {
    use std::collections::HashMap;
    let sel_raw = fs::read_to_string(selected_tsv)?;
    let fast_raw = fs::read_to_string(fast_ok_path)?;

    let mut safe_map: HashMap<&str, &str> = HashMap::new();
    for line in sel_raw.lines() {
        let mut cols = line.split('\t');
        if let (Some(c1), Some(c2)) = (cols.next(), cols.next()) {
            if !c1.is_empty() && !c2.is_empty() {
                safe_map.insert(c2, c1);
            }
        }
    }
    let fast_set: HashSet<&str> = fast_raw.lines().filter(|l| !l.is_empty()).collect();

    let mut keep_w = BufWriter::new(File::create(keep_out)?);
    let mut skip_w = BufWriter::new(File::create(skip_out)?);
    let mut skip2_w = BufWriter::new(File::create(skip2_out)?);
    let mut skip_count = 0usize;
    let mut keep_count = 0usize;

    for line in txt_input.lines() {
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') || line.starts_with('＃') {
            writeln!(keep_w, "{line}")?;
            if !line.trim().is_empty() {
                keep_count += 1;
            }
            continue;
        }
        let Some(sp) = line.find(' ') else {
            writeln!(keep_w, "{line}")?;
            if !line.trim().is_empty() {
                keep_count += 1;
            }
            continue;
        };
        if sp == 0 {
            writeln!(keep_w, "{line}")?;
            if !line.trim().is_empty() {
                keep_count += 1;
            }
            continue;
        }
        let rest = &line[sp + 1..];
        let pkg = rest.split_once(' ').map(|(p, _)| p).unwrap_or(rest);
        if let Some(&safe) = (!pkg.is_empty()).then(|| safe_map.get(pkg)).flatten() {
            if fast_set.contains(safe) {
                writeln!(skip_w, "{line}")?;
                writeln!(skip2_w, "{safe}\t{pkg}")?;
                skip_count += 1;
                continue;
            }
        }
        writeln!(keep_w, "{line}")?;
        if !line.trim().is_empty() {
            keep_count += 1;
        }
    }

    keep_w.flush()?;
    skip_w.flush()?;
    skip2_w.flush()?;
    Ok((skip_count, keep_count))
}

fn clean_raw_rel_path(x: &str) -> String {
    let cleaned = x.replace('\r', "");
    let without_scheme = if let Some(rest) = cleaned
        .strip_prefix("http://")
        .or_else(|| cleaned.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx + 1..],
            None => "",
        }
    } else {
        cleaned.as_str()
    };
    without_scheme.trim_start_matches('/').to_owned()
}

fn is_suffix_path(p: &str, r: &str) -> bool {
    if p == r {
        return true;
    }
    p.len() > r.len() && p.ends_with(r) && p.as_bytes().get(p.len() - r.len() - 1) == Some(&b'/')
}

/// Look up exact or suffix-matched file payload size from a remote raw list TSV.
pub(crate) fn restore_raw_payload_size(raw_path: &Path, rel: &str) -> io::Result<Option<String>> {
    let raw = fs::read_to_string(raw_path)?;
    let target = clean_raw_rel_path(rel);
    for line in raw.lines() {
        let cols: Vec<String> = line.split('\t').map(|c| c.replace('\r', "")).collect();
        let (p, sz, typ) = if (cols.first().map(String::as_str) == Some("F")
            || cols.first().map(String::as_str) == Some("FILE"))
            && cols.len() >= 3
        {
            (cols[2].as_str(), cols[1].as_str(), cols[0].as_str())
        } else if (cols.first().map(String::as_str) == Some("D")
            || cols.first().map(String::as_str) == Some("DIR"))
            && cols.len() >= 3
        {
            continue;
        } else if cols.len() >= 2 {
            (
                cols[0].as_str(),
                cols[1].as_str(),
                cols.get(2).map(String::as_str).unwrap_or(""),
            )
        } else {
            continue;
        };
        if typ == "D" || typ == "DIR" {
            continue;
        }
        if sz.is_empty() || !sz.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let cleaned_p = clean_raw_rel_path(p);
        if is_suffix_path(&cleaned_p, &target) {
            return Ok(Some(sz.to_owned()));
        }
    }
    Ok(None)
}

/// Extract valid `@telephony:messages` / `@telephony:calls` lines into `selected_out` and write
/// remaining lines to `filtered_out`. Returns `Err(2)` on malformed `@telephony:` lines.
#[cfg(test)]
pub(crate) fn telephony_restore_filter(
    list_path: &Path,
    selected_out: &Path,
    filtered_out: &Path,
) -> Result<(), i32> {
    let raw = fs::read_to_string(list_path).map_err(|_| 1)?;
    let (selected, filtered) = communication_rows(&raw)?;
    let mut sel_w = BufWriter::new(File::create(selected_out).map_err(|_| 1)?);
    for k in selected {
        writeln!(sel_w, "{k}").map_err(|_| 1)?;
    }
    sel_w.flush().map_err(|_| 1)?;

    let mut filt_w = BufWriter::new(File::create(filtered_out).map_err(|_| 1)?);
    filt_w.write_all(filtered.as_bytes()).map_err(|_| 1)?;
    filt_w.flush().map_err(|_| 1)?;

    Ok(())
}

pub(crate) fn communication_rows(raw: &str) -> Result<(Vec<&str>, String), i32> {
    let mut bad = false;
    let mut seen: HashSet<&str> = HashSet::new();
    let mut selected: Vec<&str> = Vec::new();
    let mut filtered: Vec<&str> = Vec::new();

    for line in raw.lines() {
        let mut body = line.strip_prefix('\u{feff}').unwrap_or(line);
        body = body.strip_suffix('\r').unwrap_or(body).trim();
        if body.starts_with("@telephony:") {
            let (token, rest) = match body.find(char::is_whitespace) {
                Some(idx) => (&body[..idx], body[idx..].trim_start()),
                None => (body, ""),
            };
            let valid_token = token == "@telephony:messages" || token == "@telephony:calls";
            let valid_rest = rest.is_empty() || rest.starts_with('#') || rest.starts_with('＃');
            if !valid_token || !valid_rest {
                bad = true;
                continue;
            }
            let kind = &token["@telephony:".len()..];
            if seen.insert(kind) {
                selected.push(kind);
            }
            continue;
        }
        filtered.push(line);
    }

    if bad {
        return Err(2);
    }
    let mut body = String::new();
    for row in filtered {
        body.push_str(row);
        body.push('\n');
    }
    Ok((selected, body))
}

#[cfg(test)]
fn unescape_mountinfo_path(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Find the filesystem type of the longest-prefix mountpoint for `target` in `/proc/self/mountinfo`.
#[cfg(test)]
pub(crate) fn mountinfo_fs_type(mountinfo_path: &Path, target: &str) -> io::Result<Option<String>> {
    let raw = fs::read_to_string(mountinfo_path)?;
    let mut best_len = 0usize;
    let mut best: Option<String> = None;

    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = cols.iter().position(|&c| c == "-") else {
            continue;
        };
        if sep + 1 >= cols.len() || cols.len() < 5 {
            continue;
        }
        let mp = unescape_mountinfo_path(cols[4]);
        let fs_type = cols[sep + 1];
        let is_prefix = mp == "/"
            || target == mp
            || (target.starts_with(&mp) && target.as_bytes().get(mp.len()) == Some(&b'/'));
        if is_prefix && mp.len() >= best_len {
            best_len = mp.len();
            best = Some(fs_type.to_owned());
        }
    }
    Ok(best)
}

#[cfg(test)]
fn decimal_add_str(a: &str, b: &str) -> String {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut i = ab.len();
    let mut j = bb.len();
    let mut carry = 0u8;
    let mut out = Vec::with_capacity(ab.len().max(bb.len()) + 1);
    while i > 0 || j > 0 || carry > 0 {
        let da = if i > 0 {
            i -= 1;
            ab[i] - b'0'
        } else {
            0
        };
        let db = if j > 0 {
            j -= 1;
            bb[j] - b'0'
        } else {
            0
        };
        let sum = da + db + carry;
        out.push(b'0' + (sum % 10));
        carry = sum / 10;
    }
    while out.len() > 1 && out.last() == Some(&b'0') {
        out.pop();
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_else(|_| "0".to_owned())
}

/// Arbitrary-precision sum of ASCII unsigned integer lines (`^[0-9]+$`).
#[cfg(test)]
pub(crate) fn decimal_sum_uint(input: &str) -> String {
    let mut sum = String::from("0");
    for line in input.lines() {
        if !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()) {
            sum = decimal_add_str(&sum, line);
        }
    }
    sum
}

/// Find the filesystem type of the strictly longest-prefix mountpoint for `target` in `/proc/mounts`.
pub(crate) fn mounts_fs_type(mounts_path: &Path, target: &str) -> io::Result<Option<String>> {
    let raw = fs::read_to_string(mounts_path)?;
    let mut best_len: isize = -1;
    let mut best: Option<String> = None;
    for line in raw.lines() {
        let mut cols = line.split_whitespace();
        let _dev = cols.next();
        let (Some(m), Some(t)) = (cols.next(), cols.next()) else {
            continue;
        };
        let is_prefix = m == "/"
            || target == m
            || (target.starts_with(m) && target.as_bytes().get(m.len()) == Some(&b'/'));
        if is_prefix && (m.len() as isize) >= best_len {
            best_len = m.len() as isize;
            best = Some(t.to_owned());
        }
    }
    Ok(best)
}

fn is_appstate_issue_pkg(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let mut fb = first.bytes();
    let Some(f0) = fb.next() else {
        return false;
    };
    if !f0.is_ascii_alphabetic() || !fb.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return false;
    }
    parts.all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn is_appstate_issue_code(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes[0].is_ascii_uppercase()
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Format AppState verify & restore issue TSV files into human-readable summary lines.
pub(crate) fn appstate_format_issues(
    verify_path: &Path,
    restore_path: &Path,
) -> io::Result<Vec<String>> {
    let mut verified_issue: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for path in [verify_path, restore_path] {
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        for line in raw.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            let (Some(&c1), Some(&c2), Some(&c3)) = (cols.first(), cols.get(1), cols.get(2)) else {
                continue;
            };
            if !is_appstate_issue_pkg(c2) || !is_appstate_issue_code(c3) || c3 == "OK" {
                continue;
            }
            match c1 {
                "VERIFY_VENDOR" => out.push(format!("AppState 疑似系統限制：{c2}")),
                "VERIFY" => {
                    verified_issue.insert(c2.to_owned());
                    if c3 == "VERIFY_MISMATCH" {
                        out.push(format!("AppState 驗證不一致：{c2}"));
                    } else {
                        out.push(format!("AppState 驗證失敗 [{c3}]：{c2}"));
                    }
                }
                "RESTORE" if !verified_issue.contains(c2) => {
                    if c3 == "PARTIAL" || c3 == "VERIFY_MISMATCH" {
                        out.push(format!("AppState 套用時未能確認：{c2}"));
                    } else {
                        out.push(format!("AppState 還原失敗 [{c3}]：{c2}"));
                    }
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

fn is_trace_ts(tok: &str) -> Option<f64> {
    let body = tok.strip_suffix(':')?;
    let (a, b) = body.split_once('.')?;
    if !a.is_empty()
        && !b.is_empty()
        && a.bytes().all(|c| c.is_ascii_digit())
        && b.bytes().all(|c| c.is_ascii_digit())
    {
        body.parse::<f64>().ok()
    } else {
        None
    }
}

fn strip_sport_from_key(key: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut removed = false;
    for tok in key.split(' ') {
        if !removed
            && tok.starts_with("sport=")
            && tok.len() > 6
            && tok[6..].bytes().all(|b| b.is_ascii_digit())
        {
            removed = true;
            continue;
        }
        parts.push(tok);
    }
    parts.join(" ")
}

/// Analyze kernel TCP trace events for a specific `pid` to determine first failure cause & state history.
pub(crate) fn smb_tcp_trace(trace_path: &Path, pid: &str) -> io::Result<Option<String>> {
    use std::collections::HashMap;
    let raw = fs::read_to_string(trace_path)?;
    let pid_suffix = format!("-{pid}");
    let mut pending: HashMap<String, usize> = HashMap::new();
    let mut want = String::new();
    let mut flow = String::new();
    let mut closed: f64 = 0.0;
    let mut ambiguous = false;
    let mut first = String::new();
    let mut history = String::new();

    for line in raw.lines() {
        let has_set_state = line.contains("inet_sock_set_state:");
        let has_rx_rst = line.contains("tcp_receive_reset:");
        let has_tx_rst = line.contains("tcp_send_reset:");
        if !(has_set_state || has_rx_rst || has_tx_rst) {
            continue;
        }
        let mut key = String::new();
        let mut state = String::new();
        let mut owner = false;
        let mut src = String::new();
        let mut dst = String::new();
        let mut ts: f64 = 0.0;

        for tok in line.split_whitespace() {
            if tok.ends_with(&pid_suffix) {
                owner = true;
            }
            if tok.starts_with("sport=")
                || tok.starts_with("dport=")
                || tok.starts_with("saddr=")
                || tok.starts_with("daddr=")
                || tok.starts_with("saddrv6=")
                || tok.starts_with("daddrv6=")
            {
                key.push(' ');
                key.push_str(tok);
            }
            if let Some(t) = is_trace_ts(tok) {
                ts = t;
            }
            if let Some(val) = tok
                .strip_prefix("src=")
                .or_else(|| tok.strip_prefix("dest="))
            {
                let mut v = val.strip_prefix("[::ffff:").unwrap_or(val).to_owned();
                if let Some(pos) = v.find("]:") {
                    v.replace_range(pos..pos + 2, ":");
                }
                if tok.starts_with("src=") {
                    src = v;
                } else {
                    dst = v;
                }
            }
            if let Some(st) = tok.strip_prefix("newstate=") {
                state = st.to_owned();
            }
        }

        if key.is_empty()
            && !flow.is_empty()
            && !src.is_empty()
            && !dst.is_empty()
            && (has_tx_rst || has_rx_rst)
        {
            let a: Vec<&str> = src.split(':').collect();
            let b: Vec<&str> = dst.split(':').collect();
            if a.len() == 2 && b.len() == 2 && !a[1].is_empty() && !b[1].is_empty() {
                let flow_padded = format!("{flow} ");
                if flow_padded.contains(&format!(" sport={} ", a[1]))
                    && flow_padded.contains(&format!(" dport={} ", b[1]))
                    && flow_padded.contains(&format!(" saddr={} ", a[0]))
                    && flow_padded.contains(&format!(" daddr={} ", b[0]))
                {
                    key = flow.clone();
                }
            } else {
                continue;
            }
        }
        if key.is_empty() {
            continue;
        }
        let peer = strip_sport_from_key(&key);
        if state == "TCP_SYN_SENT" {
            let cnt = pending.entry(peer.clone()).or_insert(0);
            *cnt += 1;
            if owner {
                want = peer;
                flow.clear();
                closed = 0.0;
                first = "unknown".to_owned();
                history = "SYN_SENT".to_owned();
                ambiguous = *cnt > 1;
                let key_padded = format!("{key} ");
                if !key_padded.contains(" sport=0 ") {
                    flow = key;
                }
            } else if peer == want && flow.is_empty() {
                ambiguous = true;
            }
            continue;
        }
        if line.contains("oldstate=TCP_SYN_SENT") {
            if let Some(cnt) = pending.get_mut(&peer) {
                if *cnt > 0 {
                    *cnt -= 1;
                }
            }
            if peer == want && !ambiguous && flow.is_empty() {
                flow = key.clone();
            }
        }
        if peer == want && flow.is_empty() && !ambiguous && owner && has_rx_rst {
            flow = key.clone();
        }
        if key != flow {
            continue;
        }
        if has_rx_rst {
            state = "RX_RST".to_owned();
        }
        if has_tx_rst {
            state = "TX_RST".to_owned();
        }
        if closed != 0.0 && (state != "TX_RST" || ts < closed || ts - closed > 0.005) {
            continue;
        }
        history.push('>');
        history.push_str(&state);
        if state == "TCP_CLOSE" {
            closed = ts;
            want.clear();
        }
        if first != "unknown" {
            continue;
        }
        if state == "TCP_CLOSE_WAIT" {
            first = "rx_fin".to_owned();
        } else if state == "TCP_FIN_WAIT1" {
            first = "local_close".to_owned();
        } else if state == "RX_RST" || state == "TX_RST" {
            first = state.to_ascii_lowercase();
        }
    }

    if history.is_empty() {
        Ok(None)
    } else {
        Ok(Some(format!("first={first} states={history}")))
    }
}

/// Parse epoch-timestamped logcat output for AP/client/driver link events in `[start, end + 1]`.
pub(crate) fn transfer_link_events(
    dev: &str,
    peer: &str,
    start: f64,
    end: f64,
    input: &str,
) -> Option<String> {
    let mut done = false;
    let mut ap = "none_seen";
    let mut client = "none_seen";
    let mut driver = "none_seen";
    let dev_lower = dev.to_ascii_lowercase();
    let peer_lower = peer.to_ascii_lowercase();

    for line in input.lines() {
        if line == "__complete__" {
            done = true;
            continue;
        }
        let Some(first_tok) = line.split_whitespace().next() else {
            continue;
        };
        let Some((a, b)) = first_tok.split_once('.') else {
            continue;
        };
        if a.is_empty()
            || b.is_empty()
            || !a.bytes().all(|c| c.is_ascii_digit())
            || !b.bytes().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        let Ok(ts) = first_tok.parse::<f64>() else {
            continue;
        };
        if ts < start || ts > end + 1.0 {
            continue;
        }
        let s = line.to_ascii_lowercase();
        let matched = s
            .split(|c: char| {
                !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
            })
            .any(|f| f == dev_lower);
        if matched
            && (s.contains("ap-disabled")
                || s.contains("interface disabled")
                || s.contains("softap stopped")
                || s.contains("softap is stopped")
                || s.contains("hotspot stopped")
                || s.contains("ap interface down"))
        {
            ap = "down";
        }
        if matched
            && (s.contains("ap-enabled")
                || s.contains("softap started")
                || s.contains("hotspot started"))
        {
            ap = if ap == "down" { "restarted" } else { "started" };
        }
        if matched
            && (s.contains("driver hang")
                || s.contains("firmware crash")
                || s.contains("driver failure")
                || s.contains("interface destroyed"))
        {
            driver = "fault";
        }
        if !peer_lower.is_empty() && s.contains(&peer_lower) {
            if s.contains("ap-sta-disconnected")
                || s.contains("disassociated")
                || s.contains("deauthenticated")
                || s.contains("client disconnected")
            {
                client = "left";
            } else if s.contains("ap-sta-connected") || s.contains("client connected") {
                client = if client == "left" {
                    "rejoined"
                } else {
                    "joined"
                };
            }
        }
    }

    if done {
        Some(format!("{ap} {client} {driver}"))
    } else {
        None
    }
}

fn is_df_metric_token(v: &str) -> bool {
    let bytes = v.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return false;
    }
    let mut idx = 1usize;
    while idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
        idx += 1;
    }
    let suffix = &v[idx..];
    suffix.is_empty()
        || matches!(
            suffix,
            "K" | "M" | "G" | "T" | "P" | "E" | "Ki" | "Mi" | "Gi" | "Ti" | "Pi" | "Ei"
        )
}

fn is_df_pct_token(v: &str) -> bool {
    v.strip_suffix('%')
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Parse `df` (`mode == "summary"`) or `df -T` (`mode == "fstype"`) output, handling wrapped lines.
pub(crate) fn df_parse(mode: &str, input: &str) -> io::Result<Option<String>> {
    let is_header = |v: &str| {
        matches!(
            v,
            "Size" | "Used" | "Avail" | "Available" | "Use%" | "1K-blocks" | "1024-blocks"
        )
    };
    match mode {
        "summary" => {
            for line in input.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                for i in 0..=cols.len() - 4 {
                    if is_df_pct_token(cols[i + 3])
                        && !is_header(cols[i])
                        && is_df_metric_token(cols[i])
                        && is_df_metric_token(cols[i + 1])
                        && is_df_metric_token(cols[i + 2])
                    {
                        return Ok(Some(format!(
                            "總共:{}已用:{}剩餘:{}使用率:{}",
                            cols[i],
                            cols[i + 1],
                            cols[i + 2],
                            cols[i + 3]
                        )));
                    }
                }
            }
            Ok(None)
        }
        "fstype" => {
            for line in input.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 5 {
                    continue;
                }
                for i in 1..=cols.len() - 4 {
                    if is_df_pct_token(cols[i + 3])
                        && is_df_metric_token(cols[i])
                        && is_df_metric_token(cols[i + 1])
                        && is_df_metric_token(cols[i + 2])
                    {
                        return Ok(Some(cols[i - 1].to_owned()));
                    }
                }
            }
            Ok(None)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unknown df-parse mode",
        )),
    }
}

/// Filter or count app rows from a stream restore list (skipping comments, blank, `wifi`, `Media`, `*.tar`, `*.tar.zst`).
pub(crate) fn stream_app_lines(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('＃') {
            continue;
        }
        if trimmed == "wifi"
            || trimmed == "Media"
            || trimmed.ends_with(".tar")
            || trimmed.ends_with(".tar.zst")
        {
            continue;
        }
        out.push(trimmed.to_owned());
    }
    out
}

fn redact_urls(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() {
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'+' | b'.' | b'-'))
            {
                j += 1;
            }
            if s[j..].starts_with("://") {
                let mut k = j + 3;
                if k < bytes.len() && !s[k..].chars().next().is_some_and(char::is_whitespace) {
                    while let Some(ch) = s[k..].chars().next() {
                        if ch.is_whitespace() {
                            break;
                        }
                        k += ch.len_utf8();
                    }
                    out.push_str("[URL REDACTED]");
                    i = k;
                    continue;
                }
            }
        }
        if let Some(ch) = s[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(crate) fn redact_diag_line(line: &str, secrets: &[String]) -> String {
    let mut s = line.to_owned();
    for secret in secrets {
        if !secret.is_empty() {
            s = s.replace(secret.as_str(), "[REDACTED]");
        }
    }
    redact_urls(&s)
}

pub(crate) fn format_hms(t: i64) -> String {
    let d = t / 86400;
    let h = (t % 86400) / 3600;
    let m = (t % 3600) / 60;
    let s = t % 60;
    let mut o = String::new();
    if d > 0 {
        o.push_str(&format!("{d}天 "));
    }
    if !o.is_empty() || h > 0 {
        o.push_str(&format!("{h}小時 "));
    }
    if !o.is_empty() || m > 0 {
        o.push_str(&format!("{m}分鐘 "));
    }
    o.push_str(&format!("{s}秒"));
    o
}

pub(crate) fn show_boottime(uptime_path: &Path, timer_list_path: &Path) -> io::Result<String> {
    let boot = fs::read_to_string(uptime_path)
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|w| w.parse::<f64>().ok())
        })
        .unwrap_or(0.0);
    let mono = fs::read_to_string(timer_list_path).ok().and_then(|s| {
        for line in s.lines() {
            if line.contains("now at") {
                if let Some(tok) = line.split_whitespace().nth(2) {
                    if let Ok(v) = tok.parse::<f64>() {
                        return Some(v);
                    }
                }
                break;
            }
        }
        None
    });
    match mono {
        None => Ok(format_hms(boot.trunc() as i64)),
        Some(mono_ns) => {
            let mut susp = boot - mono_ns / 1e9;
            if susp < 0.0 {
                susp = 0.0;
            }
            let pct = if boot > 0.0 { susp / boot * 100.0 } else { 0.0 };
            Ok(format!(
                "{}\n 深度睡眠:{} ({pct:.1}%)",
                format_hms(boot.round() as i64),
                format_hms(susp.round() as i64)
            ))
        }
    }
}

pub(crate) fn remote_bench_report(bytes: f64, up_ms: f64, down_ms: f64) -> String {
    if up_ms <= 0.0 || down_ms <= 0.0 {
        return "測速資料無效\n".to_owned();
    }
    let u = bytes / 1_048_576.0 / (up_ms / 1000.0);
    let d = bytes / 1_048_576.0 / (down_ms / 1000.0);
    let q = u.min(d);
    let grade = if q < 5.0 {
        "低速"
    } else if q < 25.0 {
        "普通"
    } else if q < 80.0 {
        "高速"
    } else {
        "極高速"
    };
    format!(
        "============== 串流測速結果 ==============\n\
         上傳：{u:.2} MiB/s（{:.1} Mbps）\n\
         下載：{d:.2} MiB/s（{:.1} Mbps）\n\
         連線品質：{grade}（以上下傳較慢的一側評級）\n\
         此為端到端傳輸均速，包含資料產生、協議及遠端儲存／快取影響。\n",
        u * 8.388_608,
        d * 8.388_608
    )
}

/// Given `ps -e -o pid=,ppid=` output, return all descendant PIDs of `root`.
#[cfg(test)]
pub(crate) fn ps_descendants(root: &str, ps_output: &str) -> Vec<String> {
    use std::collections::HashMap;
    let mut ppid_map: HashMap<&str, &str> = HashMap::new();
    for line in ps_output.lines() {
        let mut it = line.split_whitespace();
        if let (Some(pid), Some(ppid)) = (it.next(), it.next()) {
            ppid_map.insert(pid, ppid);
        }
    }
    let mut marked: HashSet<&str> = HashSet::new();
    marked.insert(root);
    let mut changed = true;
    while changed {
        changed = false;
        for (&p, &pp) in &ppid_map {
            if !marked.contains(p) && marked.contains(pp) {
                marked.insert(p);
                changed = true;
            }
        }
    }
    let mut out: Vec<String> = marked
        .into_iter()
        .filter(|&p| p != root)
        .map(str::to_owned)
        .collect();
    out.sort();
    out
}

fn is_lookup_index_pkg(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    s.contains('.')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}

/// Build a byte-sorted (`LC_ALL=C`) deduplicated lookup index for `plan` or `list` snapshots.
pub(crate) fn package_lookup_index(path: &Path, format: &str) -> io::Result<Vec<String>> {
    let raw = fs::read_to_string(path)?;
    let mut seen: HashSet<&str> = HashSet::new();
    let mut rows: Vec<String> = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if format == "plan" && idx == 0 {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let key = if format == "plan" {
            cols.get(2).copied().unwrap_or("")
        } else {
            line
        };
        if !is_lookup_index_pkg(key) || !seen.insert(key) {
            continue;
        }
        if format == "plan" {
            let c25 = cols.get(24).copied().unwrap_or("");
            let c26 = cols.get(25).copied().unwrap_or("");
            rows.push(format!("{key}\t{c25}\t{c26}"));
        } else {
            rows.push(format!("{key}\t"));
        }
    }
    rows.sort();
    Ok(rows)
}

pub(crate) fn format_human_bytes(mut n: f64) -> String {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut i = 0usize;
    while i < 6 && (n >= 1024.0 || (n * 100.0 + 0.5).floor() >= 102400.0) {
        n /= 1024.0;
        i += 1;
    }
    let rounded = (n * 100.0 + 0.5).floor() / 100.0;
    format!("{rounded:.2} {}", UNITS[i])
}

fn norm_smb_rel(s: &str) -> String {
    let replaced = s.replace('\\', "/");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out.trim_matches('/').to_owned()
}

/// Filter `_smb_parse_ls_entries` TSV output for direct child directories under `base`.
pub(crate) fn smb_existing_child_dirs(base: &str, input: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in input.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 {
            continue;
        }
        if !cols[0].contains('D') || cols[2].is_empty() {
            continue;
        }
        let r = norm_smb_rel(cols[2]);
        if r.is_empty() || r == "." || r == ".." || r.contains('/') {
            continue;
        }
        if base.is_empty() {
            out.push(r);
        } else {
            out.push(norm_smb_rel(&format!("{base}/{r}")));
        }
    }
    out
}

pub(super) fn format_commas_u128(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (s.len() - idx) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Look up the first row in a tab-separated KV file where col 1 == `key`, returning col 2.
/// When `out_path` is provided, writes directly to `out_path` (avoiding shell argv limits for large JSON).
pub(crate) fn tsv_kv_get(
    file_path: &Path,
    key: &str,
    out_path: Option<&Path>,
) -> io::Result<Option<String>> {
    let file = match File::open(file_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for raw in BufReader::new(file).lines() {
        let line = raw?;
        let mut cols = line.split('\t');
        if cols.next() == Some(key) {
            let val = cols.next().unwrap_or("").to_owned();
            if let Some(dst) = out_path {
                let mut w = BufWriter::new(File::create(dst)?);
                writeln!(w, "{val}")?;
                w.flush()?;
            }
            return Ok(Some(val));
        }
    }
    if let Some(dst) = out_path {
        let _ = File::create(dst)?;
    }
    Ok(None)
}

pub(crate) fn is_wifi_directive_line(line: &str) -> bool {
    let after_bom = line.strip_prefix('\u{feff}').unwrap_or(line);
    let s = after_bom
        .strip_suffix('\r')
        .unwrap_or(after_bom)
        .trim_start();
    let Some(rest) = s.strip_prefix("wifi") else {
        return false;
    };
    let rest_trim = rest.trim_start();
    rest_trim.is_empty() || rest_trim.starts_with('#') || rest_trim.starts_with('＃')
}

/// Finalize local/remote fast-skip presize stats, markers, and debug copies in one Rust call.
/// Args: `[scope, stats, manifest, tiny, diag, native_out, facts_ok, firstfull_marker, summary,
///        debug_dir, exists, archives, engine, schema, plan_source, extra_csv]`
/// where `extra_csv` is `"remote_firstfull,facts_reuse,input_prep_ms,rust_invoke_ms"`.
pub(crate) fn presize_plan_finalize(args: &[String]) -> io::Result<Vec<String>> {
    use std::collections::HashMap;
    if args.len() < 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "need 16 args"));
    }
    let scope = args[0].as_str(); // "local" or "remote"
    let stats_p = Path::new(&args[1]);
    let manifest_p = Path::new(&args[2]);
    let tiny_p = Path::new(&args[3]);
    let diag_p = Path::new(&args[4]);
    let native_out_p = Path::new(&args[5]);
    let facts_ok_p = Path::new(&args[6]);
    let firstfull_marker_p = Path::new(&args[7]);
    let summary_p = Path::new(&args[8]);
    let debug_dir = args[9].as_str();
    let exists_s = args[10].as_str();
    let archives_s = args[11].as_str();
    let engine = args[12].as_str();
    let schema = args[13].as_str();
    let plan_source = args[14].as_str();
    let extra: Vec<&str> = args[15].split(',').collect();
    let remote_firstfull = extra.first().copied() == Some("1");
    let facts_reuse = extra.get(1).copied().unwrap_or("ready");
    let input_prep_ms = extra.get(2).copied().unwrap_or("0");
    let rust_invoke_ms = extra.get(3).copied().unwrap_or("0");

    let mut kv: HashMap<String, String> = HashMap::new();
    if let Ok(raw) = fs::read_to_string(stats_p) {
        for line in raw.lines() {
            let mut cols = line.split('\t');
            if let (Some(k), Some(v)) = (cols.next(), cols.next()) {
                kv.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    let get_u64 = |k: &str, fallback_file: Option<&Path>| -> u64 {
        if let Some(v) = kv.get(k) {
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = v.parse::<u64>() {
                    return n;
                }
            }
        }
        if let Some(fp) = fallback_file {
            if let Ok(s) = fs::read_to_string(fp) {
                return s.lines().filter(|l| !l.is_empty()).count() as u64;
            }
        }
        0
    };
    let get_str = |k: &str, def: &str| -> String {
        kv.get(k)
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| def.to_owned())
    };

    let selected = get_u64("selected", None);
    let candidates = get_u64("candidates", None);
    let rows = get_u64("manifestRows", Some(manifest_p));
    let primary = get_u64("primaryRows", None);
    let aux = get_u64("auxiliaryRows", None);
    let tiny_rows = get_u64("tinyRows", Some(tiny_p));
    let tiny_primary = get_u64("tinyPrimaryRows", None);
    let tiny_aux = get_u64("tinyAuxiliaryRows", None);
    let first_full = get_u64("firstFull", None);
    let non_size_miss = get_u64("nonSizeMiss", None);
    let full_rows = get_u64("fullDirsizeRows", None);
    let compare_rows = get_u64("compareRows", None);
    let plan_mode = get_str("planMode", "unknown");
    let presence_ms = get_str("presenceElapsedMs", "unknown");
    let archive_ms = get_str("archiveElapsedMs", "unknown");
    let planner_ms = get_str("plannerElapsedMs", "unknown");
    let tiny_ms = get_str("tinyProbeElapsedMs", "unknown");
    let total_ms = get_str("totalElapsedMs", "unknown");
    let b_sel = get_str("bundleSelectedElapsedMs", "unknown");
    let b_sum = get_str("bundleSummaryElapsedMs", "unknown");
    let b_app = get_str("bundleAppstateElapsedMs", "unknown");
    let b_pres = get_str("bundlePresenceElapsedMs", "unknown");
    let b_pay = get_str("bundlePayloadElapsedMs", "unknown");
    let b_psz = get_str("bundlePresizeElapsedMs", "unknown");
    let b_tot = get_str("bundleTotalElapsedMs", "unknown");
    let b_starts = get_str("bundleProcessStarts", "unknown");

    let tag = if scope == "remote" { "REMOTE" } else { "LOCAL" };
    let mut logs: Vec<String> = Vec::new();
    logs.push(format!(
        "{tag}_FAST_SKIP_PRESIZE_STATS_SINGLEPASS rows={rows} tinyRows={tiny_rows} parseMs=0 externalAwk=0 schema=speedbackup.{scope}_presize_stats_singlepass.v1"
    ));

    if scope == "remote" && rows == 0 && tiny_rows == 0 {
        logs.push(format!(
            "REMOTE_FAST_SKIP_PRESIZE_PLAN_SKIP reason=empty_manifest action=full-dirsize selected={selected} candidates={candidates} planMode={plan_mode} engine={engine}"
        ));
        for p in [manifest_p, stats_p, diag_p, tiny_p, facts_ok_p] {
            let _ = fs::remove_file(p);
        }
        return Ok(logs);
    }

    if scope == "remote" && remote_firstfull {
        let _ = fs::remove_file(facts_ok_p);
        let _ = fs::remove_file(summary_p);
        File::create(firstfull_marker_p)?.sync_data()?;
        logs.push("REMOTE_FIRST_FULL_PRESIZE_FACTS_REUSE_DISABLED reason=no-remote-baseline compare=disabled hints=disabled".to_owned());
        logs.push(format!(
            "REMOTE_FIRST_FULL_PRESIZE_PLAN_OK selected={selected} scanManifestRows={rows} primaryRows={primary} auxiliaryRows={aux} tinyRows={tiny_rows} firstFull={first_full} planMode={plan_mode} manifest={} exists={exists_s} engine={engine} schema={schema} processStarts={b_starts}",
            manifest_p.display()
        ));
    } else {
        File::create(facts_ok_p)?.sync_data()?;
    }

    if scope == "remote" {
        logs.push(format!(
            "REMOTE_FAST_SKIP_PRESIZE_PLAN_OK selected={selected} candidates={candidates} scanManifestRows={rows} primaryRows={primary} auxiliaryRows={aux} tinyRows={tiny_rows} tinyPrimaryRows={tiny_primary} tinyAuxiliaryRows={tiny_aux} firstFull={first_full} nonSizeMiss={non_size_miss} fullDirsizeRows={full_rows} compareRows={compare_rows} planMode={plan_mode} presenceElapsedMs={presence_ms} archiveElapsedMs={archive_ms} plannerElapsedMs={planner_ms} tinyProbeElapsedMs={tiny_ms} totalElapsedMs={total_ms} manifest={} exists={exists_s} source={plan_source} engine={engine} schema={schema} factsReuse={facts_reuse} bundleSelectedMs={b_sel} bundleSummaryMs={b_sum} bundleAppstateMs={b_app} bundlePresenceMs={b_pres} bundlePayloadMs={b_pay} bundlePresizeMs={b_psz} bundleTotalMs={b_tot} processStarts={b_starts}",
            manifest_p.display()
        ));
    } else {
        logs.push(format!(
            "LOCAL_FAST_SKIP_PRESIZE_PLAN_OK selected={selected} candidates={candidates} scanManifestRows={rows} primaryRows={primary} auxiliaryRows={aux} tinyRows={tiny_rows} tinyPrimaryRows={tiny_primary} tinyAuxiliaryRows={tiny_aux} firstFull={first_full} nonSizeMiss={non_size_miss} fullDirsizeRows={full_rows} compareRows={compare_rows} planMode={plan_mode} presenceElapsedMs={presence_ms} archiveElapsedMs={archive_ms} plannerElapsedMs={planner_ms} tinyProbeElapsedMs={tiny_ms} totalElapsedMs={total_ms} manifest={} exists={exists_s} archives={archives_s} engine={engine} schema={schema} factsReuse=ready bundleSelectedMs={b_sel} bundleSummaryMs={b_sum} bundleAppstateMs={b_app} bundlePresizeMs={b_psz} bundleTotalMs={b_tot} processStarts={b_starts}",
            manifest_p.display()
        ));
    }

    if !debug_dir.is_empty() && debug_dir != "-" {
        let ddir = Path::new(debug_dir);
        if ddir.is_dir() {
            let prefix = format!("{scope}_fastskip_presize");
            for (src, dst_name) in [
                (native_out_p, format!("{prefix}_stdout.log")),
                (diag_p, format!("{prefix}_diag.tsv")),
                (tiny_p, format!("{prefix}_tiny.tsv")),
            ] {
                if fs::metadata(src).is_ok_and(|m| m.len() > 0) {
                    let _ = fs::copy(src, ddir.join(dst_name));
                }
            }
        }
    }

    logs.push(format!(
        "{tag}_FAST_SKIP_PRESIZE_WRAPPER_TIMING inputPrepMs={input_prep_ms} factsPrepMs=0 rustInvokeMs={rust_invoke_ms} parseMs=0 debugCopyMs=0 rustCoreMs={total_ms} bundleSelectedCoreMs={b_sel} bundleSummaryCoreMs={b_sum} bundleAppstateCoreMs={b_app} bundlePresizeCoreMs={b_psz} bundleCoreMs={b_tot} processStarts={b_starts} engine={engine} schema=speedbackup.{scope}_presize_wrapper_timing.v2"
    ));
    Ok(logs)
}

/// Evaluate the 21-field `webdav-contract` output into tier, strategies, feature summary, and profile identity.
/// Returns a 11-field TSV row:
/// `tier\tput\tlist\tpublish\tverify\tcleanup\tsummary\tkind\tfamily\tdisplay\tbehavior`
pub(crate) fn webdav_contract_eval(f: &[String]) -> String {
    if f.len() < 21 {
        return "EXPERIMENTAL\tnone\tnone\tdirect\tbasic\tno-delete\tunknown\t\t\t\t".to_owned();
    }
    let profile = f[0].as_str();
    let stream = f[1].as_str();
    let fixed = f[2].as_str();
    let get = f[3].as_str();
    let mv = f[4].as_str();
    let copy = f[5].as_str();
    let stat = f[6].as_str();
    let size = f[7].as_str();
    let atomic = f[8].as_str();
    let overwrite = f[9].as_str();
    let mkcol = f[10].as_str();
    let delete = f[11].as_str();
    let depth_inf = f[12].as_str();
    let depth1 = f[13].as_str();
    let walk = f[14].as_str();
    let quota = f[15].as_str();
    let pacer = f[16].as_str();
    let dircache = f[17].as_str();
    let body = f[18].as_str();
    let copy_stat = f[19].as_str();
    let cleanup = f[20].as_str();

    let list_strategy = if depth_inf == "1" {
        "infinity"
    } else if depth1 == "1" && walk == "1" {
        "depth1-walk"
    } else {
        "none"
    };
    let put_strategy = if stream == "1" {
        "chunked"
    } else if fixed == "1" {
        "fixed"
    } else {
        "none"
    };
    let publish_strategy = if atomic == "1" { "atomic" } else { "direct" };
    let verify_strategy = if body == "1" && size == "1" {
        "size-body"
    } else if body == "1" {
        "body"
    } else if size == "1" || stat == "1" {
        "size"
    } else {
        "basic"
    };
    let cleanup_policy = if delete == "1" && cleanup == "1" {
        "delete-verified"
    } else if delete == "1" {
        "delete-best-effort"
    } else {
        "no-delete"
    };
    let tier = if (stream == "0" && fixed == "0")
        || get == "0"
        || mkcol == "0"
        || delete == "0"
        || cleanup == "0"
    {
        "EXPERIMENTAL"
    } else if (stream == "1" || fixed == "1")
        && get == "1"
        && mkcol == "1"
        && delete == "1"
        && (depth_inf == "1" || (depth1 == "1" && walk == "1"))
    {
        if stat == "1" && size == "1" && body == "1" && cleanup == "1" {
            "VERIFIED"
        } else {
            "COMPATIBLE"
        }
    } else {
        "EXPERIMENTAL"
    };

    let summary = format!(
        "streamPut={stream};fixedPut={fixed};getStream={get};list={list_strategy};move={mv};copy={copy};stat={stat};size={size};atomic={atomic};overwriteMove={overwrite};mkcol={mkcol};delete={delete};quota={quota};pacer={pacer};dirCache={dircache};body={body};copyStat={copy_stat};cleanup={cleanup}"
    );
    let (kind, family, display, behavior) = match profile {
        "speedbackup" => (
            "speedbackup",
            "speedbackup",
            "SpeedBackup WebDAV",
            "capability_driven_webdav",
        ),
        "rclone" => ("rclone", "rclone", "rclone WebDAV", "direct_put_managed"),
        "nextcloud" => (
            "nextcloud_compatible",
            "nextcloud_owncloud",
            "Nextcloud/ownCloud 相容端",
            "capability_driven_webdav",
        ),
        "123pan" => ("123pan", "123pan", "123雲盤 WebDAV", "direct_put_managed"),
        "jianguoyun" => (
            "jianguoyun",
            "jianguoyun",
            "堅果雲 WebDAV",
            "capability_driven_webdav",
        ),
        _ => ("", "", "", ""),
    };
    format!(
        "{tier}\t{put_strategy}\t{list_strategy}\t{publish_strategy}\t{verify_strategy}\t{cleanup_policy}\t{summary}\t{kind}\t{family}\t{display}\t{behavior}"
    )
}

/// Finalize `speedscan dir-size-map` output: parse stats, validate row count, append tiny rows,
/// sort/dedupe `.local_dir_exists.tsv`, copy root stats to debug dir, and emit debug log lines.
/// Args: `[stats, map, exists, filter_tiny, root_stats, debug_dir, bin,
///        rows, tiny_rows, two_phase, two_phase_source, manifest_meta_csv, requested_workers]`
/// where `manifest_meta_csv` is `"manifest_source,manifest_elapsed_ms,primary_rows,aux_rows"`.
pub(crate) fn dirsize_map_finalize(args: &[String]) -> io::Result<(i32, Vec<String>)> {
    use std::collections::HashMap;
    if args.len() < 13 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "need 13 args"));
    }
    let stats_p = Path::new(&args[0]);
    let map_p = Path::new(&args[1]);
    let exists_p = Path::new(&args[2]);
    let tiny_p = Path::new(&args[3]);
    let root_stats_p = Path::new(&args[4]);
    let debug_dir = args[5].as_str();
    let ss_bin = args[6].as_str();
    let rows: u64 = args[7].parse().unwrap_or(0);
    let tiny_rows: u64 = args[8].parse().unwrap_or(0);
    let two_phase = args[9] == "1";
    let two_phase_source = args[10].as_str();
    let mmeta: Vec<&str> = args[11].split(',').collect();
    let manifest_source = mmeta.first().copied().unwrap_or("unknown");
    let manifest_elapsed_ms = mmeta.get(1).copied().unwrap_or("unknown");
    let manifest_primary = mmeta.get(2).copied().unwrap_or("0");
    let manifest_aux = mmeta.get(3).copied().unwrap_or("0");
    let req_workers_default = if args[12].is_empty() {
        "auto"
    } else {
        args[12].as_str()
    };

    let mut kv: HashMap<String, String> = HashMap::new();
    if let Ok(raw) = fs::read_to_string(stats_p) {
        for line in raw.lines() {
            let mut cols = line.split('\t');
            if let (Some(k), Some(v)) = (cols.next(), cols.next()) {
                kv.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    let get_s = |k: &str, def: &str| -> String {
        kv.get(k)
            .filter(|v| !v.is_empty())
            .cloned()
            .unwrap_or_else(|| def.to_owned())
    };
    let output_rows_s = get_s("outputRows", "unknown");
    let scan_roots = get_s("scanRoots", "unknown");
    let nested_collapsed = get_s("nestedCollapsed", "unknown");
    let actual_workers = get_s("workers", "unknown");
    let requested_workers = get_s("requestedWorkers", req_workers_default);
    let worker_policy = get_s("workerPolicy", "auto-scanroots");
    let schedule_policy = get_s("schedulePolicy", "unknown");
    let hint_rows = get_s("hintRows", "0");
    let hinted_roots = get_s("hintedRoots", "0");
    let files = get_s("files", "unknown");
    let target_checks = get_s("targetChecks", "unknown");
    let route_dir_lookups = get_s("routeDirLookups", "unknown");
    let nested_activations = get_s("nestedTargetActivations", "unknown");
    let file_meta_calls = get_s("fileMetadataCalls", "unknown");
    let file_paths_avoided = get_s("filePathBuildsAvoided", "unknown");
    let legacy_fallback_roots = get_s("legacyFallbackRoots", "unknown");
    let plan_elapsed_ms = get_s("planElapsedMs", "unknown");
    let elapsed_ms = get_s("elapsedMs", "unknown");
    let output_elapsed_ms = get_s("outputElapsedMs", "unknown");
    let native_total_ms = get_s("totalElapsedMs", "unknown");
    let root_top1 = get_s("rootTop1", "na");
    let root_top2 = get_s("rootTop2", "na");
    let root_top3 = get_s("rootTop3", "na");

    let mut logs: Vec<String> = Vec::new();
    logs.push(format!(
        "DIRSIZE_MAP_STATS_SINGLEPASS outputRows={output_rows_s} scanRoots={scan_roots} nestedCollapsed={nested_collapsed} workers={actual_workers} schedulePolicy={schedule_policy} hintRows={hint_rows} hintedRoots={hinted_roots} files={files} targetChecks={target_checks} routeDirLookups={route_dir_lookups} nestedTargetActivations={nested_activations} fileMetadataCalls={file_meta_calls} filePathBuildsAvoided={file_paths_avoided} legacyFallbackRoots={legacy_fallback_roots} planElapsedMs={plan_elapsed_ms} scanElapsedMs={elapsed_ms} outputElapsedMs={output_elapsed_ms} nativeTotalMs={native_total_ms}"
    ));

    let map_rows: u64 = output_rows_s.parse::<u64>().unwrap_or_else(|_| {
        fs::read_to_string(map_p)
            .map(|s| s.lines().filter(|l| !l.is_empty()).count() as u64)
            .unwrap_or(0)
    });

    if rows > 0 && map_rows != rows {
        logs.push(format!(
            "DIRSIZE_MAP_SPEEDSCAN_ROW_MISMATCH rows={map_rows} manifestRows={rows} scanRoots={scan_roots} nestedCollapsed={nested_collapsed} action=clear-invalid-map reason=unexpected-output-row-count twoPhase={} twoPhaseSource={two_phase_source} bin={ss_bin}",
            if two_phase { 1 } else { 0 }
        ));
        let _ = File::create(map_p);
        let _ = File::create(exists_p);
        return Ok((2, logs));
    }

    if tiny_rows > 0 {
        let tiny_bytes = fs::read(tiny_p)?;
        if tiny_bytes
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .count() as u64
            != tiny_rows
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "tiny rows mismatch",
            ));
        }
        let mut combined = fs::read(map_p)?;
        if !combined.ends_with(&tiny_bytes) {
            combined.extend_from_slice(&tiny_bytes);
            crate::speedscan::publish_file::publish_bytes_guarded(
                &combined,
                map_p,
                Some(0o600),
                false,
                &mut || Ok(()),
            )?;
        }
    }
    let ex_raw = match fs::read(exists_p) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let exists = ex_raw.split(|b| *b == 10).filter(|line| !line.is_empty());
    let exists_rows = if !two_phase {
        let set: BTreeSet<&[u8]> = exists.collect();
        let mut out = Vec::new();
        for line in set.iter() {
            out.extend_from_slice(line);
            out.push(10);
        }
        crate::speedscan::publish_file::publish_bytes_guarded(
            &out,
            exists_p,
            Some(0o600),
            false,
            &mut || Ok(()),
        )?;
        set.len()
    } else {
        exists.count()
    };
    logs.push(format!(
        "DIRSIZE_LOCAL_EXISTS_FACTS rows={exists_rows} source=native-manifest"
    ));

    if !debug_dir.is_empty() && debug_dir != "-" {
        let ddir = Path::new(debug_dir);
        if ddir.is_dir() && fs::metadata(root_stats_p).is_ok_and(|m| m.len() > 0) {
            let dst = ddir.join("dir_size_root_stats.tsv");
            if fs::hard_link(root_stats_p, &dst).is_err() {
                let _ = fs::copy(root_stats_p, &dst);
            }
        }
    }

    let final_map_rows = map_rows + tiny_rows;
    let logical_rows = rows + tiny_rows;
    logs.push(format!(
        "DIRSIZE_MAP_SPEEDSCAN_OK rows={final_map_rows} scanRows={map_rows} tinyRows={tiny_rows} logicalRows={logical_rows} manifestRows={rows} scanRoots={scan_roots} nestedCollapsed={nested_collapsed} workers={actual_workers} requestedWorkers={requested_workers} workerPolicy={worker_policy} workerBasis=scanRoots schedulePolicy={schedule_policy} hintRows={hint_rows} hintedRoots={hinted_roots} files={files} targetChecks={target_checks} routeDirLookups={route_dir_lookups} nestedTargetActivations={nested_activations} fileMetadataCalls={file_meta_calls} filePathBuildsAvoided={file_paths_avoided} legacyFallbackRoots={legacy_fallback_roots} planElapsedMs={plan_elapsed_ms} scanElapsedMs={elapsed_ms} outputElapsedMs={output_elapsed_ms} nativeTotalMs={native_total_ms} elapsedMs={elapsed_ms} manifestSource={manifest_source} manifestElapsedMs={manifest_elapsed_ms} manifestPrimaryRows={manifest_primary} manifestAuxiliaryRows={manifest_aux} twoPhase={} twoPhaseSource={two_phase_source} tinyMergeMs=0 rootStatsFile={} rootTop1={root_top1} rootTop2={root_top2} rootTop3={root_top3} bin={ss_bin}",
        if two_phase { 1 } else { 0 },
        root_stats_p.display()
    ));
    Ok((0, logs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn webdav_fail_summary_binds_latest_begin_for_exact_rel() {
        let dir = tmp_dir("sb_webdav_fail");
        let log = dir.join("webdav_daemon_info.log");
        fs::write(
            &log,
            concat!(
                "WEBDAV_STREAM_BEGIN tag=t1 rel=Backup/a/user.tar.zst target=http://x\n",
                "WEBDAV_STREAM_FAIL tag=t1 kind=io tcpFirst=rx_rst sentBytes=100 elapsedMs=50 http=500 error=old\n",
                "WEBDAV_STREAM_BEGIN tag=t2 rel=Backup/a/user.tar.zst target=http://x\n",
                "WEBDAV_STREAM_FAIL tag=t2 kind=timeout tcpFirst=tx_rst sentBytes=4096 elapsedMs=1200 http=503 error=reset\n",
                "WEBDAV_STREAM_BEGIN tag=t3 rel=Backup/other/user.tar.zst target=http://x\n",
                "WEBDAV_STREAM_FAIL tag=t3 kind=other tcpFirst=rx_fin sentBytes=1\n",
            ),
        )
        .expect("write log");
        let got = webdav_last_fail_summary(&log, "Backup/a/user.tar.zst")
            .expect("ok")
            .expect("some");
        assert_eq!(
            got,
            "kind=timeout tcpFirst=tx_rst sentBytes=4096 elapsedMs=1200 http=503 error=reset"
        );
        assert!(webdav_last_fail_summary(&log, "Backup/missing")
            .expect("ok")
            .is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn appstate_prescan_prep_dedupes_and_checks_cache() {
        let dir = tmp_dir("sb_appstate_prep");
        let pkgs_out = dir.join("pkgs.lst");
        let cache = dir.join("pkg_appstate");
        fs::write(&cache, "com.a\t{}\ncom.b\t{}\n").expect("write cache");
        let res = appstate_prescan_prep(
            &pkgs_out,
            &cache,
            &["com.b".into(), "com.a".into(), "com.b".into()],
        )
        .expect("ok");
        assert_eq!(res, "total=2 bodyBytes=12 cacheHit=1 firstMissing=-");
        assert_eq!(
            fs::read_to_string(&pkgs_out).expect("read"),
            "com.a\ncom.b\n"
        );

        let miss = appstate_prescan_prep(&pkgs_out, &cache, &["com.a".into(), "com.c".into()])
            .expect("ok");
        assert_eq!(miss, "total=2 bodyBytes=12 cacheHit=0 firstMissing=com.c");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_has_exact_line_and_display_cache_valid_work() {
        let dir = tmp_dir("sb_exact_line");
        let f = dir.join("remote_files.txt");
        fs::write(&f, "AppA/apk.tar.zst\nAppB/user.tar.zst\n").expect("write");
        assert!(
            file_has_exact_line(&f, &["AppA/apk.tar".into(), "AppA/apk.tar.zst".into()])
                .expect("ok")
        );
        assert!(!file_has_exact_line(&f, &["AppA/apk.ta".into()]).expect("ok"));

        let plan = dir.join("plan.tsv");
        fs::write(
            &plan,
            "DIR\tAppA\tcom.a\tuser\t123\nAPK\tAppA\tcom.a\tapk\t456\n",
        )
        .expect("write");
        assert!(display_cache_valid(&plan).expect("ok"));
        fs::write(
            &plan,
            "DIR\tAppA\tcom.a\tuser\t123\nDIR\tAppA\tcom.a2\tuser\t789\n",
        )
        .expect("write");
        assert!(!display_cache_valid(&plan).expect("ok"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcp_counters_and_delta_work() {
        let dir = tmp_dir("sb_tcp");
        let snmp = dir.join("snmp");
        let netstat = dir.join("netstat");
        fs::write(&snmp, "Tcp: RtoAlgorithm RetransSegs\nTcp: 1 42\n").expect("write");
        fs::write(&netstat, "TcpExt: TCPTimeouts TCPOFOQueue\nTcpExt: 7 3\n").expect("write");
        let before = tcp_counters(&snmp, &netstat).expect("ok").join("\n");
        assert_eq!(before, "RetransSegs 42\nTCPOFOQueue 3\nTCPTimeouts 7");
        let after = "RetransSegs 50\nTCPOFOQueue 3\nTCPTimeouts 9";
        assert_eq!(
            tcp_delta(&before, after),
            "RetransSegs=8 TCPOFOQueue=0 TCPTimeouts=2"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_facts_extract_and_counts_work() {
        let dir = tmp_dir("sb_rfacts");
        let src = dir.join("appList.txt");
        let out = dir.join("pkgs.lst");
        fs::write(
            &src,
            "# comment\n!play AppOne com.one\n！AppTwo com.two\nAppOne com.one\nLabelOnly\n",
        )
        .expect("write");
        let n = restore_facts_extract_list(&src, &out).expect("ok");
        assert_eq!(n, 2);
        assert_eq!(
            fs::read_to_string(&out).expect("read"),
            "com.one\ncom.two\n"
        );

        let facts = dir.join("facts.tsv");
        fs::write(
            &facts,
            "#schema\tv1\n#fields\tstatus\tpkg\tinstalled\nOK\tcom.one\ttrue\nOK\tcom.two\tfalse\nMISS\tcom.three\tfalse\n",
        )
        .expect("write");
        assert_eq!(restore_facts_counts(&facts).expect("ok"), (1, 1, 3));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tsv_col_has_count_nonempty_and_smb_filter_work() {
        let dir = tmp_dir("sb_batch2");
        let tsv = dir.join("tokens.tsv");
        fs::write(
            &tsv,
            "1\t0\tpkg\trestore_app_scope\n\n   \n2\t0\tpkg2\tbackup\n",
        )
        .expect("write");
        assert!(tsv_col_has(&tsv, 4, "restore_app_scope").expect("ok"));
        assert!(!tsv_col_has(&tsv, 5, "restore_app_scope").expect("ok"));
        assert_eq!(count_nonempty(&tsv).expect("ok"), 2);

        let smb = dir.join("smb.tsv");
        fs::write(
            &smb,
            "D\t0\t.\nD\t0\t..\nD\t0\tAppA\nA\t123\tapp_details.json\nD\t0\tAppA/sub\n",
        )
        .expect("write");
        assert_eq!(
            smb_entries_filter("dirs", &smb).expect("ok"),
            vec!["AppA", "AppA/sub"]
        );
        assert_eq!(
            smb_entries_filter("top", &smb).expect("ok"),
            vec!["D .", "D ..", "D AppA", "N app_details.json"]
        );

        let filtered = dir.join("filtered.tsv");
        tsv_col_filter_out(&tsv, 3, "pkg", &filtered).expect("ok");
        let got = fs::read_to_string(&filtered).expect("read");
        assert!(!got.contains("\tpkg\t"));
        assert!(got.contains("\tpkg2\t"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch4_observer_and_applist_drop_work() {
        let dir = tmp_dir("sb_batch4");
        let raw = dir.join("raw.out");
        let state = dir.join("state.tsv");
        fs::write(
            &raw,
            "OTHER line|PROCESS_OBSERVER_BATCH_START_ITEM token=42 package=com.a label=AppA log=/tmp/a action=freeze actionReason=high_risk\n",
        )
        .expect("write");
        assert_eq!(
            observer_parse_batch_start(&raw, &state, "restore_action").expect("ok"),
            1
        );
        assert_eq!(
            fs::read_to_string(&state).expect("read"),
            "42\tcom.a\tAppA\tapp\trestore_app_scope\t/tmp/a\trestore_session\tfreeze\thigh_risk\n"
        );
        assert_eq!(count_noncomment(&state).expect("ok"), 1);
        assert_eq!(count_valid_pkg_col(&state, 2, false).expect("ok"), 1);

        let drop = dir.join("drop.lst");
        let list_in = dir.join("applist.txt");
        let list_out = dir.join("applist.out");
        fs::write(&drop, "com.drop\n").expect("write");
        fs::write(&list_in, "# hdr\nKeep com.keep\nDrop com.drop\n").expect("write");
        filter_applist_drop(&drop, &list_in, &list_out).expect("ok");
        assert_eq!(
            fs::read_to_string(&list_out).expect("read"),
            "# hdr\nKeep com.keep\n"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch6_guard_collect_compare_scope_and_rel_children_work() {
        let dir = tmp_dir("sb_batch6");
        let cg = dir.join("cg.tsv");
        let obs = dir.join("obs.tsv");
        let out = dir.join("out.tsv");
        fs::write(
            &cg,
            "1\tcom.a\tAppA\trestore_app_scope\n2\tcom.b\t\tbackup\n",
        )
        .expect("write");
        fs::write(&obs, "3\tcom.c\t\tapp\trestore_app_scope\n").expect("write");
        restore_guard_collect_pkgs(&cg, &obs, Path::new("-"), &out).expect("ok");
        assert_eq!(
            fs::read_to_string(&out).expect("read"),
            "com.a\tAppA\ncom.c\tcom.c\n"
        );

        let cmp = dir.join("cmp.tsv");
        fs::write(&cmp, "idx\tlabel\tpackage\n1\tAppA\tcom.a\n").expect("write");
        let (rc, _) = restore_compare_scope_ok(&cmp, "AppA com.a\n").expect("ok");
        assert_eq!(rc, 0);
        let (rc_bad, _) = restore_compare_scope_ok(&cmp, "AppB com.b\n").expect("ok");
        assert_eq!(rc_bad, 42);

        let rfiles = dir.join("rfiles.txt");
        fs::write(
            &rfiles,
            "Media/a.tar.zst\nMedia/sub/b.tar.zst\nMedia/a.tar.zst\n",
        )
        .expect("write");
        assert_eq!(
            remote_rel_children("Media", &rfiles, true).expect("ok"),
            vec!["a.tar.zst"]
        );

        let reordered = applist_home_last(
            "com.home.app",
            Path::new("-"),
            "com.ime.app",
            "Home com.home.app\nNormal com.norm.app\nIME com.ime.app\nNormal com.norm.app\n",
        )
        .expect("ok");
        assert_eq!(
            reordered,
            vec![
                "Normal com.norm.app",
                "IME com.ime.app",
                "Home com.home.app"
            ]
        );

        let cmp_f = dir.join("cmp_filter.tsv");
        let cmp_out = dir.join("cmp_filter_out.tsv");
        fs::write(
            &cmp_f,
            "idx\tlabel\tpackage\tlocalSystem\n1\tNormal\tcom.norm.app\tfalse\n2\tHome\tcom.home.app\tfalse\n3\tSys\tcom.sys.app\ttrue\n",
        )
        .expect("write");
        let (kept, skipped, total, sample) =
            restore_filter_compare_map(&cmp_f, &cmp_out, "com.home.app", "", false).expect("ok");
        assert_eq!((kept, skipped, total), (1, 2, 3));
        assert!(sample.contains("com.home.app:default_home_defer_scoped"));
        assert!(sample.contains("com.sys.app:system_flag_defer_scoped"));

        let dedup_out = dir.join("dedup.tsv");
        restore_compare_dedupe_pkgs(&cmp_f, &dedup_out).expect("ok");
        assert_eq!(
            fs::read_to_string(&dedup_out).expect("read"),
            "com.norm.app\tNormal\ncom.home.app\tHome\ncom.sys.app\tSys\n"
        );

        let facts = dir.join("facts.tsv");
        let inst = dir.join("installed");
        let uids = dir.join("uids");
        let vers = dir.join("vers");
        fs::write(
            &facts,
            "OK\tcom.b\ttrue\t10002\t20\nOK\tcom.a\ttrue\t10001\t10\nMISSING\tcom.c\tfalse\t\t\n",
        )
        .expect("write");
        restore_facts_build_maps(&facts, &inst, &uids, &vers).expect("ok");
        assert_eq!(fs::read_to_string(&inst).expect("read"), "com.a\ncom.b\n");
        assert_eq!(
            fs::read_to_string(&uids).expect("read"),
            "com.a\t10001\ncom.b\t10002\n"
        );
        assert_eq!(
            fs::read_to_string(&vers).expect("read"),
            "com.a\t10\ncom.b\t20\n"
        );

        let vout = dir.join("verify.out");
        let vbad = dir.join("verify.bad");
        fs::write(&vout, "MISSING\tAppA/data.tar.zst\nSUMMARY\ttotal=2\tverified=1\tmissing=1\tmismatch=0\tunverifiable=0\tstate=failed\n").expect("write");
        let vsum = webdav_verify_parse(&vout, &vbad).expect("ok");
        assert_eq!(vsum, "2\t1\t1\t0\t0\tfailed");
        assert_eq!(
            fs::read_to_string(&vbad).expect("read"),
            "AppA/data.tar.zst\n"
        );

        let mux = dir.join("mux.tsv");
        let st = dir.join("states.tsv");
        let er = dir.join("errors.tsv");
        fs::write(
            &mux,
            "STATE\tcom.a\tok\nERROR\tcom.b\tfail\nSUMMARY\t4\t12\tauto\tsize\n",
        )
        .expect("write");
        let meta = appstate_mux_split(&mux, &st, &er).expect("ok");
        assert_eq!(meta, "4\t12\tauto\tsize");
        assert_eq!(fs::read_to_string(&st).expect("read"), "com.a\tok\n");
        assert_eq!(fs::read_to_string(&er).expect("read"), "com.b\tfail\n");

        let sel_cmp = dir.join("sel_cmp.tsv");
        let sel_out = dir.join("sel_out.tsv");
        fs::write(
            &sel_cmp,
            "idx\tlabel\tpackage\n1\tAppA\tcom.a\n2\tAppB\tcom.b\n",
        )
        .expect("write");
        assert_eq!(
            restore_select_compare(&sel_cmp, &sel_out, "!play AppA\n# skip\n").expect("ok"),
            1
        );
        assert_eq!(
            fs::read_to_string(&sel_out).expect("read"),
            "idx\tlabel\tpackage\n1\tAppA\tcom.a\n"
        );
        assert_eq!(
            restore_select_compare(&sel_cmp, &sel_out, "bad/path\n"),
            Err(42)
        );

        let pd_out = dir.join("pd.tsv");
        let pd_cache = dir.join("pd.cache");
        let pd_meta = dir.join("pd.meta");
        let pd_sum = dir.join("pd.sum");
        fs::write(
            &pd_out,
            "EXISTING\tAppA\nCREATED\tAppB\nSUMMARY\tworkers=4\ttotalMs=55\tcreateMs=12\n",
        )
        .expect("write");
        webdav_prepare_dirs_reduce("http://h/b", &pd_out, &pd_cache, &pd_meta, &pd_sum)
            .expect("ok");
        assert_eq!(
            fs::read_to_string(&pd_cache).expect("read"),
            "http://h/b\tAppA\nhttp://h/b\tAppB\n"
        );
        assert!(fs::read_to_string(&pd_meta)
            .expect("read")
            .starts_with("1\t1\t2\t0\t4\t55\t2\t0\t0\t12\tfull"));

        let inv_raw = dir.join("inv.raw");
        let inv_stage = dir.join("inv_stage");
        fs::create_dir_all(&inv_stage).expect("mkdir");
        fs::write(
            &inv_raw,
            "BACKUP_MAPS_1\t0\ncom.a\t10001\t10\t/data/app/a.apk\nEND_BACKUP_MAPS_1\t1\n",
        )
        .expect("write");
        prepare_inventory_maps(&inv_raw, "0", &inv_stage, "BACKUP_MAPS_1").expect("ok");
        assert_eq!(
            fs::read_to_string(inv_stage.join(".pkg_apk_paths")).expect("read"),
            "com.a\t/data/app/a.apk\n"
        );

        let raw_list = dir.join("raw_list.tsv");
        fs::write(
            &raw_list,
            "D\t0\tMedia\nF\t12345\thttp://h/dav/Backup/Media/foo.tar.zst\n",
        )
        .expect("write");
        assert_eq!(
            restore_raw_payload_size(&raw_list, "Media/foo.tar.zst").expect("ok"),
            Some("12345".to_owned())
        );

        let tel_in = dir.join("tel.in");
        let tel_sel = dir.join("tel.sel");
        let tel_flt = dir.join("tel.flt");
        fs::write(&tel_in, "\u{feff}@telephony:messages # sms\nAppA com.a\n").expect("write");
        telephony_restore_filter(&tel_in, &tel_sel, &tel_flt).expect("ok");
        assert_eq!(fs::read_to_string(&tel_sel).expect("read"), "messages\n");
        assert_eq!(fs::read_to_string(&tel_flt).expect("read"), "AppA com.a\n");

        let mi = dir.join("mountinfo");
        fs::write(
            &mi,
            "1 0 8:1 / / rw - ext4 /dev/root rw\n2 1 8:2 / /data rw - f2fs /dev/data rw\n",
        )
        .expect("write");
        assert_eq!(
            mountinfo_fs_type(&mi, "/data/media/0").expect("ok"),
            Some("f2fs".to_owned())
        );

        assert_eq!(
            decimal_sum_uint("999999999999999999999999999999\n1\nbad\n0005\n"),
            "1000000000000000000000000000005"
        );
        let mounts = dir.join("mounts");
        fs::write(
            &mounts,
            "/dev/a /data ext4 rw 0 0\n/dev/b /data/media f2fs rw 0 0\n",
        )
        .expect("write");
        assert_eq!(
            mounts_fs_type(&mounts, "/data/media/0").expect("ok"),
            Some("f2fs".to_owned())
        );

        let vi = dir.join("v.issues");
        let ri = dir.join("r.issues");
        fs::write(
            &vi,
            "VERIFY\tcom.a\tVERIFY_MISMATCH\nVERIFY_VENDOR\tcom.b\tVENDOR_LIMIT\n",
        )
        .expect("write");
        fs::write(&ri, "RESTORE\tcom.a\tPARTIAL\nRESTORE\tcom.c\tPARTIAL\n").expect("write");
        assert_eq!(
            appstate_format_issues(&vi, &ri).expect("ok"),
            vec![
                "AppState 驗證不一致：com.a",
                "AppState 疑似系統限制：com.b",
                "AppState 套用時未能確認：com.c",
            ]
        );

        let tr = dir.join("trace");
        fs::write(
            &tr,
            "smbclient-1234 [001] .... 10.000: inet_sock_set_state: sport=40000 dport=445 saddr=10.0.0.2 daddr=10.0.0.1 newstate=TCP_SYN_SENT\n\
             smbclient-1234 [001] .... 10.010: tcp_receive_reset: sport=40000 dport=445 saddr=10.0.0.2 daddr=10.0.0.1\n",
        )
        .expect("write");
        assert_eq!(
            smb_tcp_trace(&tr, "1234").expect("ok"),
            Some("first=rx_rst states=SYN_SENT>RX_RST".to_owned())
        );

        assert_eq!(
            transfer_link_events(
                "wlan0",
                "aa:bb",
                100.0,
                110.0,
                "105.000 hostapd: wlan0: AP-STA-DISCONNECTED aa:bb\n__complete__\n"
            ),
            Some("none_seen left none_seen".to_owned())
        );
        assert_eq!(
            df_parse(
                "summary",
                "Filesystem Size Used Avail Use% Mounted\n/dev/a 100G 40G 60G 40% /data\n"
            )
            .expect("ok"),
            Some("總共:100G已用:40G剩餘:60G使用率:40%".to_owned())
        );
        assert_eq!(
            df_parse("fstype", "/dev/a f2fs 100G 40G 60G 40% /data\n").expect("ok"),
            Some("f2fs".to_owned())
        );
        assert_eq!(
            redact_diag_line(
                "pass=s3cr3t url=http://127.0.0.1:8080/tok?a=1 ok",
                &["s3cr3t".to_owned()]
            ),
            "pass=[REDACTED] url=[URL REDACTED] ok"
        );
        assert_eq!(format_hms(90061), "1天 1小時 1分鐘 1秒");
        assert!(remote_bench_report(104_857_600.0, 1000.0, 2000.0).contains("高速"));
        assert_eq!(
            ps_descendants("10", "10 1\n11 10\n12 11\n99 1\n"),
            vec!["11", "12"]
        );
        assert_eq!(format_human_bytes(0.0), "0.00 B");
        assert_eq!(format_human_bytes(1048576.0), "1.00 MB");
        assert_eq!(
            smb_existing_child_dirs("Backup/", "D\t0\tAppA\nD\t0\t.\nA\t10\tfoo\nD\t0\ta/b\n"),
            vec!["Backup/AppA"]
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

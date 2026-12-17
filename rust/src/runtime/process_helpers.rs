use std::collections::{BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::Path;

#[path = "process_policy.rs"]
mod process_policy;

/// Diagnostics must not be written to a controller's framed stdout.
pub(crate) fn protect_worker(pid: u32, tag: &str) {
    let root = crate::native_ui::env("SPEEDBACKUP_RUN_TMPDIR");
    if let Ok(report) = process_policy::protect(pid, tag, std::path::Path::new(&root)) {
        let _ = crate::speedscan::debug_archive::session_log(&report);
    }
}

pub(crate) fn handles(cmd: &str) -> bool {
    matches!(
        cmd,
        "process-protect"
            | "dumpsys-proc-pids"
            | "cgfreezer-caps-ok"
            | "speedscan-caps-missing"
            | "restore-frozen-writers"
            | "pkg-list-validate"
            | "mountinfo-real-mount"
            | "changed-apps-merge"
            | "tsv-prune-by-set"
            | "tsv-filter-col-eq"
            | "proc-stat-starttime"
            | "payload-owner-uid"
            | "rate-calc"
            | "duration-hms"
            | "observer-stop-eval"
            | "ss-pid-sample"
            | "ps-first-pkg"
    )
}

pub(crate) fn run(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("process-protect") => process_policy::run(&args[1..]),
        Some("dumpsys-proc-pids") => cmd_dumpsys_proc_pids(&args[1..]),
        Some("cgfreezer-caps-ok") => cmd_cgfreezer_caps_ok(&args[1..]),
        Some("speedscan-caps-missing") => cmd_speedscan_caps_missing(&args[1..]),
        Some("restore-frozen-writers") => frozen(&args[1..]),
        Some("pkg-list-validate") => cmd_pkg_list_validate(&args[1..]),
        Some("mountinfo-real-mount") => cmd_mountinfo_real_mount(&args[1..]),
        Some("changed-apps-merge") => cmd_changed_apps_merge(&args[1..]),
        Some("tsv-prune-by-set") => cmd_tsv_prune_by_set(&args[1..]),
        Some("tsv-filter-col-eq") => cmd_tsv_filter_col_eq(&args[1..]),
        Some("proc-stat-starttime") => cmd_proc_stat_starttime(&args[1..]),
        Some("payload-owner-uid") => cmd_payload_owner_uid(&args[1..]),
        Some("rate-calc") => cmd_rate_calc(&args[1..]),
        Some("duration-hms") => cmd_duration_hms(&args[1..]),
        Some("observer-stop-eval") => cmd_observer_stop_eval(&args[1..]),
        Some("ss-pid-sample") => cmd_ss_pid_sample(&args[1..]),
        Some("ps-first-pkg") => cmd_ps_first_pkg(),
        _ => 2,
    }
}

fn read_lines_lossy(path: &Path) -> io::Result<Vec<String>> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut lines = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        lines.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(lines)
}

fn read_stdin_lines_lossy() -> io::Result<Vec<String>> {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut lines = Vec::new();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        lines.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(lines)
}

/// Replaces `Process_Information` dumpsys activity processes awk parser.
/// Args: [pkg_key] [user_id] (reads dumpsys output from stdin)
fn cmd_dumpsys_proc_pids(args: &[String]) -> i32 {
    let key = args.first().map(String::as_str).unwrap_or("");
    let user_filter = args.get(1).map(String::as_str).unwrap_or("");
    let lines = match read_stdin_lines_lossy() {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    i32::from(write_proc_pids(key, user_filter, &lines, &mut out).is_err())
}

pub(super) fn write_proc_pids(
    key: &str,
    user_filter: &str,
    lines: &[String],
    mut out: impl Write,
) -> io::Result<()> {
    let mut pid = String::new();
    let mut uid = String::new();

    for line in lines {
        if let Some(pos) = line.find("ProcessRecord{") {
            let after = &line[pos + "ProcessRecord{".len()..];
            pid.clear();
            uid.clear();
            if let Some(sp) = after.find(' ') {
                let rest = &after[sp + 1..];
                let p = rest.split(':').next().unwrap_or("");
                pid.push_str(p);
            }
            continue;
        }
        let trimmed = line.trim_start_matches(' ');
        if trimmed.starts_with("user #") {
            let after_hash = &trimmed["user #".len()..];
            let digit_end = after_hash
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if digit_end > 0 && after_hash[digit_end..].starts_with(" uid=") {
                if let Some(iso_pos) = line.find("ISOLATED uid=") {
                    let after_iso = &line[iso_pos + "ISOLATED uid=".len()..];
                    if after_iso.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                        uid.clear();
                        continue;
                    }
                }
                if let Some(u_pos) = line.find("uid=") {
                    let after_u = &line[u_pos + "uid=".len()..];
                    uid = after_u.split(' ').next().unwrap_or("").to_string();
                }
            }
        }
        if let Some(pl_pos) = line.find("packageList={") {
            let after_pl = &line[pl_pos + "packageList={".len()..];
            let pkg = after_pl.split('}').next().unwrap_or("");
            if !pkg.is_empty() && !uid.is_empty() && !pid.is_empty() {
                let key_ok = key.is_empty() || pkg == key;
                let user_ok = if user_filter.is_empty() {
                    true
                } else if let Ok(uid_num) = uid.parse::<u64>() {
                    (uid_num / 100_000).to_string() == user_filter
                } else {
                    false
                };
                if key_ok && user_ok {
                    writeln!(out, "{pid}")?;
                }
            }
        }
    }
    out.flush()
}

fn is_cap_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn accepts_caps_csv(csv: &str, required: &str) -> bool {
    if csv.is_empty() {
        return false;
    }
    let mut offered: HashSet<&str> = HashSet::new();
    for part in csv.split(',') {
        if !is_cap_token(part) {
            return false;
        }
        offered.insert(part);
    }
    for need in required.split_whitespace() {
        if !need.is_empty() && !offered.contains(need) {
            return false;
        }
    }
    true
}

/// Replaces `_speedbackup_cgfreezer_caps_file_ok` awk.
/// Args: file required_caps
pub(crate) fn cmd_cgfreezer_caps_ok(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let lines = match read_lines_lossy(Path::new(&args[0])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let required = &args[1];
    let mut raw = 0u64;
    let mut raw_ok = false;
    let mut legacy = 0u64;
    let mut legacy_ok = false;

    for line in &lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        if fields[0] == "CGFREEZER_DAEMON_CAPS" {
            raw += 1;
            let proto_ok = fields
                .get(2)
                .and_then(|s| s.strip_prefix("protocol="))
                .is_some_and(is_cap_token);
            let caps_val = fields.get(3).and_then(|s| s.strip_prefix("caps="));
            let nf_ok = fields.len() == 4
                || (fields.len() == 5 && fields.get(4).copied() == Some("parentDirect=true"));
            if fields.get(1).copied() == Some("ok=true") && proto_ok && nf_ok {
                if let Some(csv) = caps_val {
                    raw_ok = accepts_caps_csv(csv, required);
                }
            }
        }
        if fields[0] == "CGROUP_FREEZE_DAEMON_ENSURE" && fields.get(1).copied() == Some("ok=true") {
            const PREFIX: &str = " caps=CGFREEZER_DAEMON_CAPS_ok=true_protocol=";
            if let Some(pos) = line.find(PREFIX) {
                let after = &line[pos + PREFIX.len()..];
                if let Some(caps_idx) = after.find("_caps=") {
                    let proto = &after[..caps_idx];
                    if is_cap_token(proto) {
                        legacy += 1;
                        let mut csv = &after[caps_idx + "_caps=".len()..];
                        csv = csv.strip_suffix('|').unwrap_or(csv);
                        csv = csv.strip_suffix("_parentDirect=true").unwrap_or(csv);
                        legacy_ok = accepts_caps_csv(csv, required);
                    }
                }
            }
        }
    }
    if raw > 0 {
        if raw == 1 && raw_ok {
            0
        } else {
            1
        }
    } else if legacy == 1 && legacy_ok {
        0
    } else {
        1
    }
}

/// Replaces `_speedscan_required_caps_missing_summary` awk.
/// Args: required_caps (reads capabilities cache from stdin)
/// Prints comma-separated missing caps (or empty line) and exits 0 if none missing, else 1.
pub(crate) fn missing_caps(required: &str, available: &str) -> String {
    let offered: HashSet<_> = available.split_ascii_whitespace().collect();
    required
        .split_ascii_whitespace()
        .filter(|need| !offered.contains(need))
        .collect::<Vec<_>>()
        .join(",")
}
fn cmd_speedscan_caps_missing(args: &[String]) -> i32 {
    let required = args.first().map(String::as_str).unwrap_or("");
    let lines = match read_stdin_lines_lossy() {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let missing = missing_caps(required, &lines.join("\n"));
    println!("{missing}");
    if missing.is_empty() {
        0
    } else {
        1
    }
}

fn parse_identity(row: &str, user: i32) -> io::Result<(i32, u64, i32)> {
    let invalid = || io::Error::from(io::ErrorKind::InvalidData);
    let mut parts = row.split(':');
    let pid = parts
        .next()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|v| *v > 1)
        .ok_or_else(invalid)?;
    let birth = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let uid = parts
        .next()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|v| *v >= 0 && *v / 100000 == user)
        .ok_or_else(invalid)?;
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok((pid, birth, uid))
}

fn mark_dirty(pkg: &str, label: &str, snapshot: &str, path: &Path, user: i32) -> io::Result<()> {
    use std::fs;
    let mut text = match fs::read_to_string(path) {
        Ok(s) if s.ends_with('\n') && s.split_once('\t').is_some_and(|(p, _)| p == pkg) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            format!("{pkg}\t{}\n", label.replace(['\n', '\r', '\t'], " "))
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    for row in fs::read_to_string(snapshot)?.lines() {
        let fields: Vec<_> = row.split(':').collect();
        if fields.len() != 4 || fields[2].parse::<u64>().is_err() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let id = format!("{}:{}:{}", fields[0], fields[1], fields[3]);
        parse_identity(&id, user)?;
        text.push_str(&id);
        text.push('\n');
    }
    super::publish_file::publish_bytes_guarded(
        text.as_bytes(),
        path,
        Some(0o600),
        false,
        &mut || Ok(()),
    )?;
    File::open(path)?.sync_all()?;
    File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

fn reap_dirty(pkg: &str, path: &Path, user: i32) -> io::Result<()> {
    use std::fs;
    use std::time::{Duration, Instant};
    let original = match fs::read_to_string(path) {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut rows = original.lines();
    let saved = rows
        .next()
        .and_then(|s| s.split_once('\t'))
        .map(|(p, _)| p)
        .ok_or(io::ErrorKind::InvalidData)?;
    if !original.ends_with('\n')
        || !is_valid_android_pkg(saved)
        || (!pkg.is_empty() && saved != pkg)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut ids = BTreeSet::new();
    for row in rows {
        ids.insert(parse_identity(row, user)?);
    }
    if !ids.is_empty() {
        let list = ids
            .iter()
            .map(|(pid, birth, uid)| format!("{pid}:{birth}:{uid}"))
            .collect::<Vec<_>>()
            .join(",");
        if crate::cgfreezer::cmd_kill_pid_list(user, &list, 9) != 0 {
            return Err(io::ErrorKind::Other.into());
        }
        let start = Instant::now();
        loop {
            let mut live = false;
            for (pid, birth, _) in &ids {
                let stat = match fs::read(format!("/proc/{pid}/stat")) {
                    Ok(s) => s,
                    Err(e)
                        if e.raw_os_error() == Some(3) || e.kind() == io::ErrorKind::NotFound =>
                    {
                        continue
                    }
                    Err(e) => return Err(e),
                };
                let text = String::from_utf8_lossy(&stat);
                let stamp = speedbackup_native_rs::proc_stat::starttime(&text)
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or(io::ErrorKind::InvalidData)?;
                live |= stamp == *birth;
            }
            if !live {
                break;
            }
            if start.elapsed() >= Duration::from_millis(700) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    if fs::read_to_string(path)? != original {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::remove_file(path)?;
    File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

pub(super) fn frozen(args: &[String]) -> i32 {
    let [dir, user, pkg, rest @ ..] = args else {
        return 2;
    };
    let Ok(user) = user.parse::<i32>() else {
        return 2;
    };
    if user < 0 || !Path::new(dir).is_absolute() {
        return 2;
    }
    // All marker writers must serialize through deletion, including the PID wait.
    let Ok(lock) = File::open(dir) else { return 1 };
    if lock.try_lock().is_err() {
        return 1;
    }
    let path = Path::new(dir).join(".restore_frozen_uid_dirty");
    let result = match rest {
        [label, snapshot] if is_valid_android_pkg(pkg) => {
            mark_dirty(pkg, label, snapshot, &path, user)
        }
        [] => reap_dirty(pkg, &path, user),
        _ => return 2,
    };
    if result.is_ok() {
        0
    } else {
        1
    }
}

#[test]
fn frozen_identity_requires_exact_user_pid_and_start() {
    assert_eq!(
        parse_identity("230:100:1012345", 10).ok(),
        Some((230, 100, 1012345))
    );
    for bad in [
        "1:34:10001",
        "0:2:12345",
        "23:1:1012345",
        "23:1",
        "32:1:12345:2",
        "22::10000",
    ] {
        assert!(parse_identity(bad, 0).is_err())
    }
}

pub(crate) fn is_valid_android_pkg(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

// Catalog generation and plain package lists share the same legacy exclusions.
pub(crate) fn included_in_plain_inventory(pkg: &str) -> bool {
    !matches!(pkg, "ice.message" | "com.topjohnwu.magisk")
}

/// Replaces `_installed_app_packages` and `_backup_installed_app_packages` awk | sort -u.
/// Args: mode (`plain-filter` | `strip-package-prefix`) (reads stdin)
fn cmd_pkg_list_validate(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    let mode = args[0].as_str();
    let lines = match read_stdin_lines_lossy() {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut set: BTreeSet<String> = BTreeSet::new();
    match mode {
        "plain-filter" => {
            for line in lines {
                if !is_valid_android_pkg(&line) {
                    return 1;
                }
                if included_in_plain_inventory(&line) {
                    set.insert(line);
                }
            }
        }
        "strip-package-prefix" => {
            for line in lines {
                let Some(pkg) = line.strip_prefix("package:") else {
                    return 1;
                };
                if !is_valid_android_pkg(pkg) {
                    return 1;
                }
                set.insert(pkg.to_string());
            }
        }
        _ => return 2,
    }
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for pkg in set {
        if writeln!(out, "{pkg}").is_err() {
            return 1;
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_resolve_real_mount` /proc/self/mountinfo awk.
/// Args: target [mountinfo_path]
fn cmd_mountinfo_real_mount(args: &[String]) -> i32 {
    if args.is_empty() {
        return 2;
    }
    let target = &args[0];
    let mi_path = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("/proc/self/mountinfo");
    let lines = match read_lines_lossy(Path::new(mi_path)) {
        Ok(v) => v,
        Err(error) => {
            eprintln!("mountinfo read failed path={mi_path} error={error}");
            return 1;
        }
    };
    let unesc = |s: &str| {
        s.replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    };
    let mut entries: Vec<(String, String, String)> = Vec::new();
    for line in &lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 7 {
            continue;
        }
        let root = unesc(fields[3]);
        let mp = unesc(fields[4]);
        let Some(dash_idx) = fields[5..].iter().position(|&f| f == "-") else {
            continue;
        };
        let src_idx = 5 + dash_idx + 2;
        let src = fields.get(src_idx).map(|s| unesc(s)).unwrap_or_default();
        entries.push((root, mp, src));
    }

    let mut best_len: isize = -1;
    let mut best_src = String::new();
    for (_, mp, src) in &entries {
        let matches_target = mp == target
            || (mp == "/" && target.starts_with('/'))
            || (mp != "/"
                && target.starts_with(mp.as_str())
                && target.as_bytes().get(mp.len()) == Some(&b'/'));
        if matches_target {
            let l = mp.len() as isize;
            if l > best_len {
                best_len = l;
                best_src = src.clone();
            }
        }
    }
    if best_len < 0 {
        return 0;
    }
    for (root, mp, src) in &entries {
        if src == &best_src && root == "/" {
            println!("{mp}");
            return 0;
        }
    }
    if best_src.starts_with('/') && !best_src.starts_with("/dev/") {
        println!("{best_src}");
    }
    0
}

/// Replaces `_backup_icons_attach_batch` awk merging status=1 names into `.changed_apps`.
/// Args: changed_apps_file report_tsv_file
fn cmd_changed_apps_merge(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let changed_path = Path::new(&args[0]);
    let report_path = Path::new(&args[1]);
    let mut seen: HashSet<String> = HashSet::new();
    if let Ok(lines) = read_lines_lossy(changed_path) {
        for line in lines {
            seen.insert(line);
        }
    }
    let report_lines = match read_lines_lossy(report_path) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut to_append: Vec<String> = Vec::new();
    for line in report_lines {
        let mut cols = line.split('\t');
        let c0 = cols.next().unwrap_or("");
        let c1 = cols.next().unwrap_or("");
        if c0 == "1" && !c1.is_empty() && seen.insert(c1.to_string()) {
            to_append.push(c1.to_string());
        }
    }
    if !to_append.is_empty() {
        let mut out = match OpenOptions::new()
            .create(true)
            .append(true)
            .open(changed_path)
        {
            Ok(f) => BufWriter::new(f),
            Err(_) => return 1,
        };
        for name in &to_append {
            if writeln!(out, "{name}").is_err() {
                return 1;
            }
        }
        if out.flush().is_err() {
            return 1;
        }
    }
    0
}

/// Replaces `awk -F '\t' 'NR==FNR{del[$1]=1; next} !($1 in del){print $0}' batch state > out`.
/// Args: del_set_file state_file out_file
fn cmd_tsv_prune_by_set(args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }
    let del_lines = match read_lines_lossy(Path::new(&args[0])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut del: HashSet<String> = HashSet::with_capacity(del_lines.len());
    for line in del_lines {
        let c0 = line.split('\t').next().unwrap_or("");
        del.insert(c0.to_string());
    }
    let state_lines = match read_lines_lossy(Path::new(&args[1])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut out = match File::create(&args[2]) {
        Ok(f) => BufWriter::new(f),
        Err(_) => return 1,
    };
    for line in state_lines {
        let c0 = line.split('\t').next().unwrap_or("");
        if !del.contains(c0) {
            if writeln!(out, "{line}").is_err() {
                return 1;
            }
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `awk -F '\t' -v v="$val" '$col==v {print $0}' in_file > out_file`.
/// Args: col_1based value in_file out_file
fn cmd_tsv_filter_col_eq(args: &[String]) -> i32 {
    if args.len() < 4 {
        return 2;
    }
    let col: usize = match args[0].parse::<usize>() {
        Ok(n) if n >= 1 => n - 1,
        _ => return 2,
    };
    let val = args[1].as_str();
    let lines = match read_lines_lossy(Path::new(&args[2])) {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let mut out = match File::create(&args[3]) {
        Ok(f) => BufWriter::new(f),
        Err(_) => return 1,
    };
    for line in lines {
        if line.split('\t').nth(col).unwrap_or("") == val {
            if writeln!(out, "{line}").is_err() {
                return 1;
            }
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `awk '{print $22}' /proc/<pid>/stat` (handles spaces inside `(comm)` safely).
/// Args: pid
fn cmd_proc_stat_starttime(args: &[String]) -> i32 {
    let Some(pid) = args.first() else { return 2 };
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return 1;
    }
    let content = match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(s) => String::from_utf8_lossy(&s).into_owned(),
        Err(_) => return 1,
    };
    let Some(rparen) = content.rfind(')') else {
        return 1;
    };
    // Field 22 in /proc/<pid>/stat is index 19 (0-based) after field 2 `(comm)`.
    let Some(start) = content[rparen + 1..].split_whitespace().nth(19) else {
        return 1;
    };
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if writeln!(out, "{start}").is_err() || out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_restore_payload_owner_set` 64-bit safe `u*100000+g <= 4294967294`.
/// Args: u g
fn cmd_payload_owner_uid(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let Ok(u) = args[0].parse::<u64>() else {
        return 1;
    };
    let Ok(g) = args[1].parse::<u64>() else {
        return 1;
    };
    let Some(n) = u.checked_mul(100_000).and_then(|v| v.checked_add(g)) else {
        return 1;
    };
    if n > 4_294_967_294 {
        return 1;
    }
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if writeln!(out, "{n}").is_err() || out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_restore_speed_mib_set` (`mibps`) and `_stream_entry_perf_emit` (`kibps`).
/// Args: mode (`mibps` | `kibps`) bytes ms
fn cmd_rate_calc(args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }
    let mode = args[0].as_str();
    let Ok(bytes) = args[1].parse::<f64>() else {
        return 1;
    };
    let Ok(ms) = args[2].parse::<f64>() else {
        return 1;
    };
    if !bytes.is_finite() || !ms.is_finite() || ms <= 0.0 {
        return 1;
    }
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let res = match mode {
        "mibps" => write!(out, "{:.2}", (bytes / 1_048_576.0) / (ms / 1000.0)),
        "kibps" => write!(out, "{:.0}", bytes * 1000.0 / 1024.0 / ms),
        _ => return 2,
    };
    if res.is_err() || out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_endtime_text_set` duration formatter (handles negative values like awk).
/// Args: seconds
fn cmd_duration_hms(args: &[String]) -> i32 {
    let Some(raw) = args.first() else { return 2 };
    let Ok(n) = raw.parse::<i64>() else {
        return 1;
    };
    let s = duration_text(n);
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if writeln!(out, "{s}").is_err() || out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_process_observer_stop_token` 9-fork `tr`/`cut`/`grep` chain on `$_out`.
/// Args: out_file rc
/// Emits `<verdict>\t<flat_500>` where verdict is one of:
/// `RETAIN`, `DEFER`, `MISSING`, `PERSISTENT_DONE`, `STOP_OK`, `PLAIN_OK`.
pub(super) fn observer_verdict(text: &str, rc: &str) -> &'static str {
    let has_retain = rc != "0"
        || text.contains("_FAILED")
        || text.contains("_REJECTED")
        || text.contains("stateRetained=true")
        || text.contains("stateDeleted=false");

    if has_retain {
        "RETAIN"
    } else if text.contains("stateDeferred=true") {
        "DEFER"
    } else if text.contains("PROCESS_OBSERVER_STOP_MISSING")
        || text.contains("APP_WAKE_BLOCK_STOP_MISSING")
        || text.contains("APP_WAKE_BLOCK_PERSISTENT_RESTORE_MISSING")
    {
        "MISSING"
    } else if text.contains("APP_WAKE_BLOCK_PERSISTENT_RESTORE_DONE")
        && text.contains("stateDeleted=true")
    {
        "PERSISTENT_DONE"
    } else if text.contains("APP_WAKE_BLOCK_STOP_OK") && text.contains("stateDeleted=true") {
        "STOP_OK"
    } else {
        "PLAIN_OK"
    }
}
fn cmd_observer_stop_eval(args: &[String]) -> i32 {
    if args.len() < 2 {
        return 2;
    }
    let raw = std::fs::read(&args[0]).unwrap_or_default();
    let text = String::from_utf8_lossy(&raw);
    let rc = args[1].as_str();

    let flat: String = text
        .chars()
        .map(|c| match c {
            '\n' => '|',
            '\t' | '\r' => ' ',
            other => other,
        })
        .take(500)
        .collect();

    let verdict = observer_verdict(&text, rc);
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    if writeln!(out, "{verdict}\t{flat}").is_err() || out.flush().is_err() {
        return 1;
    }
    0
}

/// Replaces `_smbclient_bin_set` `ss -Htinmp` awk parser.
/// Args: pid (reads ss output from stdin)
fn cmd_ss_pid_sample(args: &[String]) -> i32 {
    let Some(pid) = args.first() else { return 2 };
    let lines = match read_stdin_lines_lossy() {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let stdout = io::stdout();
    ss_sample(pid, &lines, BufWriter::new(stdout.lock()))
}

pub(super) fn ss_sample(pid: &str, lines: &[String], mut out: impl Write) -> i32 {
    let needle_comma = format!("pid={pid},");
    let needle_paren = format!("pid={pid})");
    let mut owned = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let starts_ws = line.bytes().next().is_some_and(|b| b.is_ascii_whitespace());
        if !starts_ws {
            let fields: Vec<&str> = line.split_whitespace().collect();
            owned = fields.first().copied() == Some("ESTAB")
                && (line.contains(&needle_comma) || line.contains(&needle_paren));
            if owned {
                let local = fields.get(3).copied().unwrap_or("");
                let peer = fields.get(4).copied().unwrap_or("");
                let recv_q = fields.get(1).copied().unwrap_or("");
                let send_q = fields.get(2).copied().unwrap_or("");
                if writeln!(
                    out,
                    "local={local} peer={peer} recvQ={recv_q} sendQ={send_q}"
                )
                .is_err()
                {
                    return 1;
                }
            }
            continue;
        }
        if owned {
            for tok in line.split_whitespace() {
                if tok.starts_with("skmem:")
                    || tok.starts_with("rtt:")
                    || tok.starts_with("rcv_rtt:")
                    || tok.starts_with("rcv_space:")
                    || tok.starts_with("bytes_received:")
                    || tok.starts_with("bytes_acked:")
                    || tok.starts_with("retrans:")
                    || tok.starts_with("dsack_dups:")
                    || tok.starts_with("reord_seen:")
                    || tok.starts_with("cwnd:")
                {
                    if write!(out, "{tok} ").is_err() {
                        return 1;
                    }
                }
            }
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    0
}

pub(super) fn is_dotted_pkg(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty()
        || !first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let mut count = 1usize;
    for p in parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        count += 1;
    }
    count >= 2
}

/// Replaces `_speed_debug_first_pid_pkg` `ps -A -o pid=,args= | awk`.
fn cmd_ps_first_pkg() -> i32 {
    let lines = match read_stdin_lines_lossy() {
        Ok(v) => v,
        Err(_) => return 1,
    };
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    for line in &lines {
        if let Some(pkg) = line.split_whitespace().nth(1) {
            if is_dotted_pkg(pkg) && pkg != "com.android.shell" && pkg != "com.android.systemui" {
                if writeln!(out, "{pkg}").is_err() || out.flush().is_err() {
                    return 1;
                }
                return 0;
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_accepts_caps_csv() {
        assert!(accepts_caps_csv(
            "cgroup-v2-uid-root-fallback,kill-pkg",
            "cgroup-v2-uid-root-fallback"
        ));
        assert!(!accepts_caps_csv("other", "cgroup-v2-uid-root-fallback"));
        assert!(!accepts_caps_csv("bad cap!", "bad"));
    }

    #[test]
    fn test_valid_android_pkg() {
        assert!(is_valid_android_pkg("com.example.app_1"));
        assert!(!is_valid_android_pkg(".com.bad"));
        assert!(!is_valid_android_pkg("com/bad"));
    }
}

pub(super) fn duration_text(mut n: i64) -> String {
    let units = [(60i64, "秒"), (60, "分"), (24, "時"), (i64::MAX, "天")];
    let mut s = String::new();
    for (div, label) in units {
        if n == 0 {
            break;
        }
        let rem = if label == "天" { n } else { n % div };
        s = format!("{rem}{label}{s}");
        n /= div;
    }
    s
}

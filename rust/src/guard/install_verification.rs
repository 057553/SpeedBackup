//! Install-verification settings lease, Android developer verification, and durable recovery ledger.
//! Decoupled from `unixsock.rs` socket transport via `VerifyTransport`.

use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

const VERIFY_SETTINGS_KEYS: [(&str, &str, &str); 7] = [
    ("global", "verifier_verify_adb_installs", "0"),
    ("global", "package_verifier_enable", "0"),
    ("secure", "install_non_market_apps", "1"),
    ("global", "package_verifier_user_consent", "-1"),
    ("global", "upload_apk_enable", "0"),
    ("global", "harmful_app_warning_on", "0"),
    ("secure", "enhanced_confirmation_states", "0"),
];

fn verify_is_valid_pkg(pkg: &str) -> bool {
    !pkg.is_empty()
        && !pkg.starts_with('.')
        && !pkg.contains("..")
        && pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn verify_is_allowed_journal_entry(ns: &str, key: &str) -> bool {
    matches!(
        (ns, key),
        ("global", "verifier_verify_adb_installs")
            | ("global", "package_verifier_enable")
            | ("global", "package_verifier_user_consent")
            | ("global", "upload_apk_enable")
            | ("global", "harmful_app_warning_on")
            | ("secure", "install_non_market_apps")
            | ("secure", "enhanced_confirmation_states")
    ) || matches!(ns, "developer" | "policy")
}

fn verify_write_blocked(journal: &std::path::Path, op: &str, rc: i32) {
    let blocked = format!("{}.blocked", journal.display());
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&blocked)
    {
        let _ = writeln!(f, "op={op} rc={rc}");
        let _ = f.sync_all();
    }
}

pub(crate) type VerifyTransport = fn(&str, &[String]) -> (i32, String);

fn verify_api_call(
    transport: VerifyTransport,
    socket: &str,
    journal: &std::path::Path,
    args: &[String],
) -> (i32, String) {
    let op = args.first().map(String::as_str).unwrap_or("");
    let mut attempt = 0u8;
    let (rc, body_str) = loop {
        let (rc, body) = transport(socket, args);
        if rc == 75 && attempt < 2 {
            attempt += 1;
            std::thread::sleep(std::time::Duration::from_secs(1));
            continue;
        }
        break (rc, body);
    };
    if rc != 0 && rc != 69 && rc != 75 && !matches!(op, "get" | "probe" | "clear") {
        verify_write_blocked(journal, op, rc);
    }
    (rc, body_str)
}

fn verify_session_restore(transport: VerifyTransport, socket: &str, journal: &std::path::Path) -> i32 {
    let blocked = format!("{}.blocked", journal.display());
    if !journal.exists() {
        let _ = std::fs::remove_file(&blocked);
        return 0;
    }
    let Ok(raw) = std::fs::read_to_string(journal) else {
        return 1;
    };
    // Pass 1: legacy v1231 policy rows
    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 3 && cols[1] == "policy" {
            let (rc, _) = verify_api_call(
                transport,
                socket,
                journal,
                &["policy-end".to_owned(), cols[0].to_owned(), cols[2].to_owned()],
            );
            if rc != 0 {
                return 1;
            }
        }
    }
    // Pass 2: validate and restore all recorded settings and per-package developer leases
    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 {
            return 1;
        }
        let (u, ns, key) = (cols[0], cols[1], cols[2]);
        let val = cols.get(3).copied().unwrap_or("");
        if u.is_empty() || !u.bytes().all(|b| b.is_ascii_digit()) {
            return 1;
        }
        if !verify_is_allowed_journal_entry(ns, key) {
            return 1;
        }
        if ns == "policy" {
            continue;
        }
        let (rc, _) = if ns == "developer" {
            verify_api_call(transport, socket, journal, &["clear".to_owned(), key.to_owned()])
        } else {
            verify_api_call(
                transport,
                socket,
                journal,
                &[
                    "set".to_owned(),
                    u.to_owned(),
                    ns.to_owned(),
                    key.to_owned(),
                    val.to_owned(),
                ],
            )
        };
        if rc != 0 {
            return 1;
        }
    }
    if std::fs::remove_file(journal).is_err() {
        return 1;
    }
    let _ = std::fs::remove_file(&blocked);
    0
}

fn verify_session_probe(transport: VerifyTransport, socket: &str, user_id: &str, journal: &std::path::Path) -> i32 {
    let mut dev_mode = "unknown";
    let mut dev_policy = "unknown";
    let (rc, reply) = verify_api_call(
        transport,
        socket,
        journal,
        &["probe".to_owned(), user_id.to_owned()],
    );
    if rc == 0 {
        let parts: Vec<&str> = reply.split(' ').collect();
        if parts.len() <= 7
            && parts.first().copied() == Some("VERIFY_PLAN")
            && parts.get(1).copied() == Some(user_id)
        {
            let uid_mode = parts.get(2).copied().unwrap_or("");
            let dev = parts.get(3).copied().unwrap_or("");
            let pol = parts.get(4).copied().unwrap_or("unknown");
            if matches!(uid_mode, "skip" | "required" | "unknown")
                && matches!(dev, "skip" | "required" | "unknown")
            {
                dev_mode = dev;
                dev_policy = pol;
            }
        }
    } else if rc == 74 {
        return 1;
    }
    let detail = if reply.is_empty() { "probe_failed" } else { reply.as_str() };
    println!("{dev_mode}\t{dev_policy}\t{detail}");
    0
}

fn verify_session_disable(transport: VerifyTransport, socket: &str, user_id: &str, journal: &std::path::Path) -> i32 {
    if verify_session_restore(transport, socket, journal) != 0 {
        return 1;
    }
    let tmp_path = format!("{}.tmp", journal.display());
    let mut saved: Vec<(String, String, String, String)> = Vec::with_capacity(VERIFY_SETTINGS_KEYS.len());
    for &(ns, key, _) in &VERIFY_SETTINGS_KEYS {
        let (rc, val) = verify_api_call(
            transport,
            socket,
            journal,
            &["get".to_owned(), user_id.to_owned(), ns.to_owned(), key.to_owned()],
        );
        if rc != 0 {
            return 1;
        }
        saved.push((user_id.to_owned(), ns.to_owned(), key.to_owned(), val));
    }
    let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
    else {
        return 1;
    };
    for (u, ns, key, val) in &saved {
        if writeln!(f, "{u}\t{ns}\t{key}\t{val}").is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return 1;
        }
    }
    if f.sync_all().is_err() || publish_journal(&tmp_path, journal).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return 1;
    }
    for &(ns, key, target_val) in &VERIFY_SETTINGS_KEYS {
        let (rc, _) = verify_api_call(
            transport,
            socket,
            journal,
            &[
                "set".to_owned(),
                user_id.to_owned(),
                ns.to_owned(),
                key.to_owned(),
                target_val.to_owned(),
            ],
        );
        if rc != 0 {
            let _ = verify_session_restore(transport, socket, journal);
            return 1;
        }
    }
    verify_session_probe(transport, socket, user_id, journal)
}

fn publish_journal(
    stage: impl AsRef<std::path::Path>,
    journal: &std::path::Path,
) -> std::io::Result<()> {
    std::fs::rename(stage, journal)?;
    let parent = journal
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

fn verify_session_begin(transport: VerifyTransport, socket: &str, user_id: &str, journal: &std::path::Path, pkg: &str) -> i32 {
    let blocked = format!("{}.blocked", journal.display());
    if !journal.exists() || std::path::Path::new(&blocked).exists() {
        return 74;
    }
    if !verify_is_valid_pkg(pkg) {
        return 2;
    }
    let Ok(existing) = std::fs::read_to_string(journal) else {
        return 1;
    };
    let next_path = format!("{}.begin.tmp", journal.display());
    let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&next_path)
    else {
        return 1;
    };
    if f.write_all(existing.as_bytes()).is_err()
        || (!existing.is_empty() && !existing.ends_with('\n') && f.write_all(b"\n").is_err())
        || writeln!(f, "{user_id}\tdeveloper\t{pkg}\tnull").is_err()
        || f.sync_all().is_err()
        || publish_journal(&next_path, journal).is_err()
    {
        let _ = std::fs::remove_file(&next_path);
        return 1;
    }
    let (rc, _) = verify_api_call(transport, socket, journal, &["developer".to_owned(), pkg.to_owned()]);
    rc
}

fn verify_session_clear(transport: VerifyTransport, socket: &str, journal: &std::path::Path, pkg: &str) -> i32 {
    if !journal.exists() {
        return 0;
    }
    let Ok(raw) = std::fs::read_to_string(journal) else {
        return 1;
    };
    let mut found = false;
    let mut kept: Vec<&str> = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 3 && cols[1] == "developer" && cols[2] == pkg {
            found = true;
            continue;
        }
        kept.push(line);
    }
    if !found {
        return 0;
    }
    let (rc, _) = verify_api_call(transport, socket, journal, &["clear".to_owned(), pkg.to_owned()]);
    if rc != 0 {
        return rc;
    }
    let next_path = format!("{}.next", journal.display());
    let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&next_path)
    else {
        return 1;
    };
    for line in kept {
        if writeln!(f, "{line}").is_err() {
            let _ = std::fs::remove_file(&next_path);
            return 1;
        }
    }
    if f.sync_all().is_err() || publish_journal(&next_path, journal).is_err() {
        let _ = std::fs::remove_file(&next_path);
        return 1;
    }
    0
}

fn verify_dir_root_700(path: &std::path::Path, check_canonical: bool) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    if meta.uid() != 0 || (meta.mode() & 0o7777) != 0o700 {
        return false;
    }
    if check_canonical {
        match std::fs::canonicalize(path) {
            Ok(canon) => canon == path,
            Err(_) => false,
        }
    } else {
        true
    }
}

fn verify_owner_identity(pid: &str) -> Option<String> {
    if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(") ")?;
    let tail = &stat[rparen + 2..];
    let start = tail.split_whitespace().nth(19)?;
    if start.is_empty() || !start.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let boot = boot.trim();
    if boot.is_empty() {
        return None;
    }
    Some(format!("{boot}:{start}"))
}

fn verify_owner_alive(pid: &str, run_dir: &std::path::Path) -> bool {
    let Ok(pid_num) = pid.parse::<i32>() else {
        return false;
    };
    if pid_num <= 0 {
        return false;
    }
    if unsafe { kill(pid_num, 0) } != 0 {
        return false;
    }
    let id_path = run_dir.join("owner.identity");
    if id_path.is_file() {
        let Ok(saved) = std::fs::read_to_string(&id_path) else {
            return true;
        };
        let saved = saved.trim();
        if saved.is_empty() {
            return true;
        }
        let Some(current) = verify_owner_identity(pid) else {
            return true;
        };
        return saved == current;
    }
    let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
        return false;
    };
    let text = String::from_utf8_lossy(&cmdline).replace('\0', " ");
    ["tools.sh", "start.sh", "recover.sh", "backup.sh", "upload.sh", "SpeedBackup"]
        .iter()
        .any(|needle| text.contains(needle))
}

fn verify_ledger_retire(journal: &std::path::Path) -> i32 {
    const BASE: &str = "/data/misc/speedbackup-verification";
    let Some(dir) = journal.parent() else {
        return 0;
    };
    let is_ledger = journal.file_name().and_then(|n| n.to_str()) == Some(".verify_settings.tsv")
        && dir.parent() == Some(std::path::Path::new(BASE))
        && dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".run_"));
    if !is_ledger || std::fs::symlink_metadata(dir).is_err() {
        return 0;
    }
    if !verify_dir_root_700(dir, true) || std::fs::symlink_metadata(journal).is_ok() {
        return 1;
    }
    let j_disp = journal.display();
    for p in [
        dir.join("owner.pid"),
        dir.join("owner.identity"),
        std::path::PathBuf::from(format!("{j_disp}.blocked")),
        std::path::PathBuf::from(format!("{j_disp}.tmp")),
        std::path::PathBuf::from(format!("{j_disp}.next")),
        std::path::PathBuf::from(format!("{j_disp}.begin.tmp")),
    ] {
        if let Err(e) = std::fs::remove_file(&p) {
            if e.kind() != ErrorKind::NotFound {
                return 1;
            }
        }
    }
    if std::fs::remove_dir(dir).is_err() {
        return 1;
    }
    0
}

fn verify_ledger_prepare(journal: &std::path::Path, owner_pid: &str) -> i32 {
    const BASE: &str = "/data/misc/speedbackup-verification";
    let base = std::path::Path::new(BASE);
    if std::fs::symlink_metadata(base).is_err() {
        if std::fs::DirBuilder::new().mode(0o700).create(base).is_err() {
            return 1;
        }
    }
    if !verify_dir_root_700(base, true) {
        return 1;
    }
    let Some(dir) = journal.parent() else {
        return 1;
    };
    if dir.parent() != Some(base)
        || !dir
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".run_"))
    {
        return 1;
    }
    if std::fs::symlink_metadata(dir).is_err() {
        if std::fs::DirBuilder::new().mode(0o700).create(dir).is_err() {
            return 1;
        }
    }
    if !verify_dir_root_700(dir, false) {
        return 1;
    }
    let Some(identity) = verify_owner_identity(owner_pid) else {
        return 1;
    };
    let write_0600 = |p: std::path::PathBuf, content: &str| -> bool {
        let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(p)
        else {
            return false;
        };
        writeln!(f, "{content}").is_ok() && f.sync_all().is_ok()
    };
    if !write_0600(dir.join("owner.pid"), owner_pid)
        || !write_0600(dir.join("owner.identity"), &identity)
    {
        return 1;
    }
    0
}

fn verify_recover_legacy_dir(transport: VerifyTransport, socket: &str, dir: &std::path::Path) -> i32 {
    if !verify_dir_root_700(dir, false) {
        return 0;
    }
    let tsv = dir.join(".verify_settings.tsv");
    let tsv_meta = match std::fs::symlink_metadata(&tsv) {
        Err(e) if e.kind() == ErrorKind::NotFound => return 0,
        Err(_) => return 1,
        Ok(m) => m,
    };
    if !tsv_meta.is_file() {
        return 1;
    }
    let Ok(owner) = std::fs::read_to_string(dir.join("owner.pid")) else {
        return 1;
    };
    let owner = owner.trim();
    if verify_owner_alive(owner, dir) {
        eprintln!("{}",crate::speedscan::applist_web::terminal_text("舊版工作仍在執行，請先結束後重試"));
        return 10;
    }
    if tsv_meta.file_type().is_symlink() || tsv_meta.uid() != 0 {
        return 1;
    }
    verify_session_restore(transport, socket, &tsv)
}

fn scan_optional(
    path: &std::path::Path,
    mut visit: impl FnMut(std::fs::DirEntry) -> i32,
) -> i32 {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return 0,
        Err(_) => return 1,
    };
    for entry in entries {
        let Ok(entry) = entry else { return 1 };
        let rc = visit(entry);
        if rc != 0 {
            return rc;
        }
    }
    0
}

#[test]
fn verify_scan_distinguishes_absence_from_unreadable_directory() {
    let root = std::env::temp_dir().join(format!("verify-read-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let child = root.join("entry");
    assert_eq!(scan_optional(&child, |_| 10), 0);
    std::fs::write(&child, b"x").unwrap();
    assert_eq!(scan_optional(&child, |_| 10), 1);
    assert_eq!(scan_optional(&root, |_| 10), 10);
    std::fs::remove_dir_all(root).unwrap();
}

fn verify_ledger_recover(transport: VerifyTransport, socket: &str, current_journal: &std::path::Path) -> i32 {
    const BASE: &str = "/data/misc/speedbackup-verification";
    let base = std::path::Path::new(BASE);
    let present = match std::fs::symlink_metadata(base) {
        Ok(_) => true,
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(_) => return 1,
    };
    if present {
        if !verify_dir_root_700(base, true) {
            return 1;
        }
        let current_dir = current_journal.parent();
        let Ok(entries) = std::fs::read_dir(base) else { return 1 };
        {
            for entry in entries {
                let Ok(entry) = entry else { return 1 };
                let name = entry.file_name();
                if !name.to_str().is_some_and(|n| n.starts_with(".run_")) {
                    continue;
                }
                let dir = entry.path();
                if !verify_dir_root_700(&dir, false) {
                    return 1;
                }
                let tsv = dir.join(".verify_settings.tsv");
                let is_current = current_dir == Some(dir.as_path());
                match std::fs::symlink_metadata(&tsv) {
                    Err(e) if e.kind() != ErrorKind::NotFound => return 1,
                    Err(_) => {
                        if is_current {
                            continue;
                        }
                        let owner = match std::fs::read_to_string(dir.join("owner.pid")) {
                            Ok(v) => v,
                            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
                            Err(_) => return 1,
                        };
                        if verify_owner_alive(owner.trim(), &dir) {
                            continue;
                        }
                        if verify_ledger_retire(&tsv) != 0 {
                            return 1;
                        }
                    }
                    Ok(tsv_meta) => {
                        if tsv_meta.file_type().is_symlink() || tsv_meta.uid() != 0 {
                            return 1;
                        }
                        if !is_current {
                            let owner=match std::fs::read_to_string(dir.join("owner.pid")){
                                Ok(owner)=>owner,
                                Err(e) if e.kind()==ErrorKind::NotFound=>String::new(),
                                Err(_)=>return 1,
                            };
                            if verify_owner_alive(owner.trim(), &dir) {
                                eprintln!("{}",crate::speedscan::applist_web::terminal_text("其他工作仍有待復原的安裝設定，請先停止該工作"));
                                return 10;
                            }
                        }
                        if verify_session_restore(transport, socket, &tsv) != 0 || verify_ledger_retire(&tsv) != 0 {
                            return 1;
                        }
                    }
                }
            }
        }
    }

    // Recover legacy run directories
    let legacy_roots: [(&str, &str); 2] = [
        ("/data/.speedbackup/tmp", ".speedbackup_run_"),
        ("/data/.speedbackup_tmp", ".speedbackup_run_"),
    ];
    let scan = |root: &std::path::Path, prefix: &str| {
        scan_optional(root, |entry| {
            if entry.file_name().to_str().is_some_and(|n| n.starts_with(prefix)) {
                verify_recover_legacy_dir(transport, socket, &entry.path())
            } else {
                0
            }
        })
    };
    for (root, prefix) in legacy_roots {
        let rc = scan(std::path::Path::new(root), prefix);
        if rc != 0 {
            return rc;
        }
    }
    scan_optional(std::path::Path::new("/data/user"), |u| {
        for sub in [
            "io.github.yawasau.speedbackup.webview/files/.r/t",
            "io.github.yawasau.speedbackup.webview/files/.speedbackup_tmp",
        ] {
            let rc = scan(&u.path().join(sub), ".run_");
            if rc != 0 {
                return rc;
            }
        }
        0
    })
}

pub(crate) fn run(transport: VerifyTransport, socket: &str, args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("disable") if args.len() == 3 => {
            verify_session_disable(transport, socket, &args[1], std::path::Path::new(&args[2]))
        }
        Some("restore") if args.len() == 2 => {
            let p = std::path::Path::new(&args[1]);
            let rc = verify_session_restore(transport, socket, p);
            if rc != 0 {
                return rc;
            }
            verify_ledger_retire(p)
        }
        Some("probe") if args.len() == 3 => {
            verify_session_probe(transport, socket, &args[1], std::path::Path::new(&args[2]))
        }
        Some("begin") if args.len() == 4 => {
            verify_session_begin(transport, socket, &args[1], std::path::Path::new(&args[2]), &args[3])
        }
        Some("clear") if args.len() == 3 => {
            verify_session_clear(transport, socket, std::path::Path::new(&args[1]), &args[2])
        }
        Some("prepare") if args.len() == 3 => {
            verify_ledger_prepare(std::path::Path::new(&args[1]), &args[2])
        }
        Some("recover") if args.len() == 2 => {
            verify_ledger_recover(transport, socket, std::path::Path::new(&args[1]))
        }
        _ => 2,
    }
}

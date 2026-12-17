//! Shared payload presence rules and bounded streaming transport. No Android APIs.
use std::{
    collections::HashSet,
    fs,
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn lines(path: &str) -> io::Result<HashSet<String>> {
    if path == "-" {
        return Ok(HashSet::new());
    }
    Ok(fs::read_to_string(path)?
        .lines()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect())
}
pub(super) fn safe(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.contains(['\0', '\n', '\r'])
        && rel
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}
pub(super) fn present(
    mode: &str,
    rel: &str,
    remote: &HashSet<String>,
    receipts: &HashSet<String>,
    root: &Path,
) -> bool {
    match mode {
        "remote" | "restore" => remote.contains(rel),
        "local" => root.join(rel).is_file() || (receipts.contains(rel) && remote.contains(rel)),
        _ => false,
    }
}
pub fn frame(mut input: impl Read, mut output: impl Write) -> io::Result<()> {
    let mut buf = [0u8; 65536];
    loop {
        let n = match input.read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        output.write_all(&(n as u32).to_be_bytes())?;
        if n == 0 {
            return output.flush();
        }
        output.write_all(&buf[..n])?;
    }
}

pub(crate) fn valid_package(package: &str) -> bool {
    !package.is_empty()
        && package.len() <= 255
        && !package.starts_with('.')
        && !package.ends_with('.')
        && !package.contains("..")
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._".contains(&byte))
}

fn app_identity(user: &str, package: &str) -> io::Result<String> {
    if user.parse::<u32>().is_err()
        || !user.bytes().all(|byte| byte.is_ascii_digit())
        || !valid_package(package)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid restore app",
        ));
    }
    let metadata = fs::symlink_metadata(Path::new("/data/user").join(user).join(package))?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid app directory",
        ));
    }
    Ok(format!(
        "{}:{}:{}",
        metadata.dev(),
        metadata.ino(),
        metadata.uid()
    ))
}

pub(super) fn read_regular(path: &Path) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected regular file",
        ));
    }
    Ok(file)
}

fn receipt_json(package: &str, tag: &str, identity: &str) -> String {
    format!("{{\"schema\":1,\"package\":\"{package}\",\"stage\":\"{tag}\",\"identity\":\"{identity}\",\"data\":true}}\n")
}

pub(super) fn restore_receipt_matches(
    dir: &Path,
    package: &str,
    metadata: &Path,
    user: &str,
) -> io::Result<bool> {
    match check_restore_receipt(dir, package, metadata, user) {
        // The app may have been uninstalled or an old receipt retired between runs.
        // Missing state cannot authorize skipping data restore.
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        result => result,
    }
}

fn check_restore_receipt(
    dir: &Path,
    package: &str,
    metadata: &Path,
    user: &str,
) -> io::Result<bool> {
    let identity = app_identity(user, package)?;
    let receipt = dir.join(format!("{package}.restored"));
    if !fs::symlink_metadata(&receipt)?.is_dir() {
        return Ok(false);
    }
    let mut marker = String::new();
    read_regular(&receipt.join("record.json"))?
        .take(1024)
        .read_to_string(&mut marker)?;
    if marker != receipt_json(package, "restored", &identity) {
        return Ok(false);
    }
    let mut original = read_regular(&receipt.join("app_details.json"))?;
    let mut current = read_regular(metadata)?;
    let size = original.metadata()?.len();
    if size == 0 || current.metadata()?.len() != size {
        return Ok(false);
    }
    let mut left = [0; 8192];
    let mut right = [0; 8192];
    let mut remaining = size;
    while remaining != 0 {
        let count = remaining.min(left.len() as u64) as usize;
        original.read_exact(&mut left[..count])?;
        current.read_exact(&mut right[..count])?;
        if left[..count] != right[..count] {
            return Ok(false);
        }
        remaining -= count as u64;
    }
    Ok(original.read(&mut left[..1])? == 0
        && current.read(&mut right[..1])? == 0
        && app_identity(user, package)? == identity)
}

pub(super) fn save_resume_receipt(
    dir: &Path,
    package: &str,
    metadata: &Path,
    tag: &str,
    identity: &str,
    payloads: &str,
) -> io::Result<()> {
    if !valid_package(package)
        || !matches!(
            tag,
            "restored" | "backup_local" | "backup_stream" | "backup_remote"
        )
        || !identity
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid resume receipt identity",
        ));
    }
    let live_identity;
    let identity = if let ("restored", Some(user)) = (tag, identity.strip_prefix("user:")) {
        live_identity = app_identity(user, package)?;
        live_identity.as_str()
    } else {
        identity
    };
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid resume receipt directory",
        ));
    }
    let destination = dir.join(format!("{package}.{tag}"));
    match fs::symlink_metadata(&destination) {
        Ok(existing) if existing.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "resume receipt path occupied",
            ))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // Open the metadata without following a symlink or waiting on a special file.
    let mut source = read_regular(metadata)?;
    let metadata = source.metadata()?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid resume metadata",
        ));
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let stage = dir.join(format!(".record.{}.{nonce}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let publication = (|| -> io::Result<()> {
        let open = |name| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(stage.join(name))
        };
        let mut app = open("app_details.json")?;
        io::copy(&mut source, &mut app)?;
        app.sync_all()?;
        let mut keys = open("payloads")?;
        keys.write_all(payloads.as_bytes())?;
        keys.sync_all()?;
        let mut marker = open("record.json")?;
        marker.write_all(receipt_json(package, tag, identity).as_bytes())?;
        marker.sync_all()?;
        fs::File::open(&stage)?.sync_all()?;
        // The operation owns the scope and invalidates any stale receipt before changing payloads.
        fs::rename(&stage, &destination)?;
        fs::File::open(dir)?.sync_all()
    })();
    if publication.is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    publication
}

// Use the same codec preference as the old remote receipt path. Validate all
// entries before returning any result so a partial match cannot be published.
pub(super) fn resume_payloads(
    expected: &Path,
    remote: &HashSet<String>,
) -> io::Result<Option<String>> {
    let mut keys = String::new();
    read_regular(expected)?
        .take(65537)
        .read_to_string(&mut keys)?;
    if keys.is_empty() || keys.len() > 65536 {
        return Ok(None);
    }
    let mut matches = Vec::new();
    // Receipts use LF and may end without LF. Reject other control characters
    // as unsafe through the same relative-path validation as payload-presence.
    for key in keys.split('\n').filter(|key| !key.is_empty()) {
        if !safe(key) {
            return Ok(None);
        }
        let compressed = format!("{key}.tar.zst");
        let plain = format!("{key}.tar");
        if remote.contains(&compressed) {
            matches.push(compressed);
        } else if remote.contains(&plain) {
            matches.push(plain);
        } else {
            return Ok(None);
        }
    }
    Ok((!matches.is_empty()).then(|| matches.join("\n")))
}

type FileVersion = (u64, u64, u64, i64, i64, i64, i64);

fn file_version(meta: &fs::Metadata) -> FileVersion {
    (
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}

#[derive(Default)]
pub(super) struct ResumeIndex {
    cached: Option<(String, FileVersion, HashSet<String>)>,
}

impl ResumeIndex {
    pub(super) fn select(&mut self, listing: &str, receipt: &Path) -> io::Result<Option<String>> {
        let mut file = read_regular(Path::new(listing))?;
        let version = file_version(&file.metadata()?);
        if !self
            .cached
            .as_ref()
            .is_some_and(|(name, previous, _)| name == listing && *previous == version)
        {
            let mut raw = String::new();
            Read::by_ref(&mut file)
                .take(32 * 1024 * 1024 + 1)
                .read_to_string(&mut raw)?;
            if raw.len() > 32 * 1024 * 1024 || file_version(&file.metadata()?) != version {
                return Ok(None);
            }
            self.cached = Some((
                listing.to_owned(),
                version,
                raw.lines()
                    .filter(|line| !line.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ));
        }
        let result = resume_payloads(
            receipt,
            &self.cached.as_ref().ok_or(io::ErrorKind::InvalidData)?.2,
        )?;
        if file_version(&fs::symlink_metadata(listing)?) != version {
            return Ok(None);
        }
        Ok(result)
    }
}

// The order and fixed progress positions are part of the Android UI contract.
// A tail flag is only a candidate: live session and IME checks still gate it.
const STREAM_ENTRIES: [(&str, u8); 7] = [
    ("user", 55),
    ("data", 63),
    ("obb", 71),
    ("media", 60),
    ("user_de", 79),
    ("thanox", 84),
    ("hma", 88),
];
fn stream_schedule(mask: &str, overlap: &str) -> io::Result<String> {
    let bad = || io::Error::other("invalid stream mask");
    if !matches!(overlap, "0" | "1") {
        return Err(bad());
    }
    if mask.is_empty() || mask == "||" {
        return Ok("-".into());
    }
    let body = mask
        .strip_prefix('|')
        .and_then(|s| s.strip_suffix('|'))
        .ok_or_else(bad)?;
    let mut selected = HashSet::new();
    for item in body.split('|') {
        if !STREAM_ENTRIES.iter().any(|(entry, _)| *entry == item) || !selected.insert(item) {
            return Err(bad());
        }
    }
    let tail = if overlap == "1" && selected.contains("user_de") && !selected.contains("media") {
        if selected.contains("obb") {
            "obb"
        } else {
            "data"
        }
    } else {
        ""
    };
    let mut steps = Vec::new();
    for (entry, pct) in STREAM_ENTRIES {
        if selected.contains(entry) {
            steps.push(format!("{entry}:{pct}:{}", u8::from(entry == tail)));
        }
    }
    Ok(steps.join(","))
}

// Reopen the authoritative listing on each dispatch. A missing or unreadable
// index means "try the preferred codec", never "skip the remote payload".
fn stream_source(root: &Path, protocol: &str, codec: &str, base: &str) -> io::Result<String> {
    if !safe(base) || !matches!(protocol, "webdav" | "smb") {
        return Err(io::Error::other("invalid stream path"));
    }
    let (first, second) = match codec {
        "tar" => ("tar", "tar.zst"),
        "zstd" => ("tar.zst", "tar"),
        _ => return Err(io::Error::other("invalid stream codec")),
    };
    let Some(list) = live_listing(root) else {
        return Ok(first.into());
    };
    let a = format!("{base}.{first}");
    let b = format!("{base}.{second}");
    let mut alternate = false;
    for row in list.lines() {
        if row == a {
            return Ok(first.into());
        }
        if row == b {
            alternate = true;
        }
    }
    if alternate {
        return Ok(second.into());
    }
    if !absence_reliable(protocol, base) {
        return Ok(first.into());
    }
    Ok("missing".into())
}

fn absence_reliable(protocol: &str, rel: &str) -> bool {
    protocol == "webdav" || (protocol == "smb" && rel.bytes().all(|b| (32..=126).contains(&b)))
}
fn live_listing(root: &Path) -> Option<String> {
    if !root.join(".remote_filelist_ok").is_file() {
        return None;
    }
    read_regular(&root.join(".remote_files"))
        .and_then(io::read_to_string)
        .ok()
}
// Recheck the exact selected path before destructive extraction. A newly
// available alternate is not proof that the queued source still exists.
fn check_source(root: &Path, protocol: &str, rel: &str) -> io::Result<String> {
    if !safe(rel) || !matches!(protocol, "smb" | "webdav") {
        return Err(io::Error::other("invalid restore source"));
    }
    let Some(list) = live_listing(root) else {
        return Ok("unknown".into());
    };
    Ok(if list.lines().any(|row| row == rel) {
        "present"
    } else if absence_reliable(protocol, rel) {
        "missing"
    } else {
        "unknown"
    }
    .into())
}

pub(super) fn stream_query(root: &Path, fields: &[&str]) -> io::Result<String> {
    match fields {
        ["PLAN", mask, overlap] => stream_schedule(mask, overlap),
        ["SOURCE", protocol, codec, base] => stream_source(root, protocol, codec, base),
        ["CHECK", protocol, rel] => check_source(root, protocol, rel),
        _ => Err(io::Error::other("invalid restore stream request")),
    }
}

#[test]
fn stream_order_progress_and_exclusive_tail() {
    for bits in 0..128 {
        let names = STREAM_ENTRIES
            .iter()
            .enumerate()
            .filter_map(|(i, (n, _))| (bits & (1 << i) != 0).then_some(*n))
            .collect::<Vec<_>>();
        let mask = format!("|{}|", names.join("|"));
        for flag in ["0", "1"] {
            let plan = stream_schedule(&mask, flag).unwrap();
            let rows = plan.split(',').filter(|s| *s != "-").collect::<Vec<_>>();
            assert_eq!(
                rows.iter()
                    .map(|r| r.split(':').next().unwrap())
                    .collect::<Vec<_>>(),
                names
            );
            let tails = rows
                .iter()
                .filter(|s| s.ends_with(":1"))
                .collect::<Vec<_>>();
            let allowed = flag == "1" && bits & 16 != 0 && bits & 8 == 0 && bits & 6 != 0;
            assert_eq!(tails.len(), usize::from(allowed));
            if allowed {
                assert_eq!(
                    *tails[0],
                    if bits & 4 != 0 {
                        "obb:71:1"
                    } else {
                        "data:63:1"
                    }
                );
            }
        }
    }
    assert!(stream_schedule("|user|user|", "1").is_err());
    assert!(stream_schedule("|user|other|", "1").is_err());
    assert_eq!(
        stream_schedule("|hma|user|media|thanox|user_de|", "1").unwrap(),
        "user:55:0,media:60:0,user_de:79:0,thanox:84:0,hma:88:0"
    );
}
#[test]
fn stream_source_tracks_listing_replacements() {
    let root = std::env::temp_dir().join(format!("sb-stream-query-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let list = root.join(".remote_files");
    let source = |p, c, b| stream_source(&root, p, c, b).unwrap();
    fs::write(&list, "測試/user.tar\n").unwrap();
    assert_eq!(source("webdav", "zstd", "測試/user"), "tar.zst");
    fs::write(root.join(".remote_filelist_ok"), []).unwrap();
    assert_eq!(source("webdav", "zstd", "測試/user"), "tar");
    fs::write(root.join("next"), "測試/user.tar\n測試/user.tar.zst\n").unwrap();
    fs::rename(root.join("next"), &list).unwrap();
    assert_eq!(source("smb", "zstd", "測試/user"), "tar.zst");
    assert_eq!(source("smb", "tar", "測試/user"), "tar");
    assert_eq!(source("smb", "tar", "測試/data"), "tar");
    assert_eq!(source("webdav", "tar", "測試/data"), "missing");
    assert_eq!(source("smb", "zstd", "A/data"), "missing");
    assert_eq!(
        check_source(&root, "smb", "測試/data.tar").unwrap(),
        "unknown"
    );
    assert_eq!(
        check_source(&root, "webdav", "測試/data.tar").unwrap(),
        "missing"
    );
    assert_eq!(
        check_source(&root, "webdav", "測試/user.tar").unwrap(),
        "present"
    );
    fs::write(&list, "A/apk.tar\r\nA/apk.tar.zst\r\n").unwrap();
    assert_eq!(source("smb", "tar", "A/apk"), "tar");
    assert_eq!(source("webdav", "zstd", "A/apk"), "tar.zst");
    fs::write(&list, "A/apk.tar").unwrap();
    assert_eq!(source("webdav", "zstd", "A/apk"), "tar");
    assert_eq!(
        check_source(&root, "webdav", "A/apk.tar.zst").unwrap(),
        "missing"
    );
    assert_eq!(
        check_source(&root, "webdav", "A/apk.tar").unwrap(),
        "present"
    );
    fs::write(&list, b"\xff").unwrap();
    assert_eq!(
        check_source(&root, "webdav", "A/apk.tar").unwrap(),
        "unknown"
    );
    fs::remove_file(&list).unwrap();
    assert_eq!(source("webdav", "tar", "A/data"), "tar");
    fs::remove_dir_all(root).unwrap();
}

// Prefetch is optional. Any ambiguous local source, missing byte estimate or
// failed capacity check must return control to the ordinary install path.
pub(super) fn local_apk(folder: &Path) -> io::Result<String> {
    let bad = || io::Error::other("ambiguous APK source");
    if !fs::symlink_metadata(folder)?.is_dir() {
        return Err(bad());
    }
    let mut candidate = None;
    for item in fs::read_dir(folder)? {
        let item = item?;
        let file = item.file_name();
        use std::os::unix::ffi::OsStrExt;
        if file == "nmsl.apk" {
            return Err(bad());
        }
        if !file.as_bytes().starts_with(b"apk.") {
            continue;
        }
        if candidate.is_some() || !matches!(file.as_bytes(), b"apk.tar" | b"apk.tar.zst") {
            return Err(bad());
        }
        let meta = fs::symlink_metadata(item.path())?;
        if !meta.is_file() {
            return Err(bad());
        }
        candidate = Some(format!(
            "{} {}",
            file.to_str().ok_or_else(bad)?,
            super::upload_ledger::stamp(&meta)
        ));
    }
    candidate.ok_or_else(bad)
}
fn apk_capacity(available: u128, need: u64) -> bool {
    need > 0 && available / 1024 > u128::from(need) / 1024 + 65536
}
pub(super) fn prefetch_plan(folder: &Path, stage: &Path, mode: &str) -> io::Result<String> {
    if !matches!(mode, "0" | "1")
        || !fs::symlink_metadata(folder)?.is_dir()
        || !fs::symlink_metadata(stage)?.is_dir()
    {
        return Err(io::Error::other("invalid prefetch request"));
    }
    let capacity = || super::restore_summary::available(stage);
    let estimate = || -> io::Result<u64> {
        let body = io::read_to_string(read_regular(&folder.join("app_details.json"))?)?;
        super::profile::apk_input_bytes(&body).ok_or_else(|| io::Error::other("missing APK size"))
    };
    let enough = std::thread::scope(|scope| -> io::Result<bool> {
        let worker = std::thread::Builder::new().spawn_scoped(scope, capacity);
        let need = estimate()?;
        let bytes = match worker {
            Ok(j) => j.join().map_err(|_| io::Error::other("capacity query"))??,
            Err(_) => capacity()?,
        };
        Ok(apk_capacity(bytes, need))
    })?;
    if !enough {
        return Err(io::Error::other("insufficient prefetch space"));
    }
    if mode == "1" {
        Ok("stream".into())
    } else {
        local_apk(folder)
    }
}
#[test]
fn apk_prefetch_space_and_identity() {
    let boundary = 65537u128 * 1024;
    assert!(!apk_capacity(boundary, 1024));
    assert!(!apk_capacity(boundary + 1023, 1024));
    assert!(apk_capacity(boundary + 1024, 1024));
    assert!(!apk_capacity(boundary + 1024, 0));
    assert!(!apk_capacity(boundary, u64::MAX));
    assert_eq!(
        super::profile::apk_input_bytes(
            r#"{"app":{"PackageName":"app.one","apk_size":101,"archive_input_bytes":"222"}}"#
        ),
        Some(222)
    );
    assert_eq!(
        super::profile::apk_input_bytes(r#"{"app":{"PackageName":"app.one","Size":0}}"#),
        None
    );
    let root = std::env::temp_dir().join(format!("sb-prefetch-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let file = root.join("apk.tar");
    fs::write(&file, b"abc").unwrap();
    let opened = read_regular(&file).unwrap();
    let original = local_apk(&root).unwrap();
    assert_eq!(
        original,
        format!(
            "apk.tar {}",
            super::upload_ledger::stamp(&opened.metadata().unwrap())
        )
    );
    fs::write(root.join("apk.tar.zst"), b"abc").unwrap();
    assert!(local_apk(&root).is_err());
    fs::rename(root.join("apk.tar.zst"), &file).unwrap();
    assert_ne!(original, local_apk(&root).unwrap());
    std::os::unix::fs::symlink("absent", root.join("nmsl.apk")).unwrap();
    assert!(local_apk(&root).is_err());
    fs::remove_dir_all(root).unwrap();
}

fn wave_conflict(keys: &str, wave: &str) -> bool {
    let used: HashSet<_> = wave.split_ascii_whitespace().collect();
    keys.split_ascii_whitespace().any(|k| used.contains(k))
}

// Both admission and dispatch inspect the current directory. Never reuse
// admission's earlier scan after waiting for other workers or APK installation.
pub(crate) fn restore_archives(root: &Path, parallel: bool) -> io::Result<Vec<String>> {
    if !fs::symlink_metadata(root)?.is_dir() {
        return Err(io::Error::other("invalid stage"));
    }
    let mut files = Vec::new();
    for item in fs::read_dir(root)? {
        let item = item?;
        let kind = item.file_type()?;
        if kind.is_dir() {
            continue;
        }
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| io::Error::other("unknown archive"))?;
        let payload = name.contains(".tar") || name.contains(".zst");
        if !payload && !(parallel && name.ends_with(".incomplete")) {
            continue;
        }
        if name.contains(['\r', '\n', '\t']) {
            return Err(io::Error::other("ambiguous archive name"));
        }
        let stem = name
            .strip_suffix(".tar.zst")
            .or_else(|| name.strip_suffix(".tar"));
        let debug = stem.is_some_and(|n| n.starts_with("speed_debug_"));
        if parallel
            && (!kind.is_file()
                || !(debug
                    || matches!(
                        stem,
                        Some("apk" | "user" | "user_de" | "data" | "obb" | "media")
                    )))
        {
            return Err(io::Error::other("shared or incomplete payload"));
        }
        if kind.is_file() && !debug && !name.starts_with("apk.") {
            files.push(name);
        }
    }
    files.sort_unstable();
    Ok(files)
}

#[test]
fn dispatch_rescans_before_first_destination_change() {
    let root = std::env::temp_dir().join(format!("sb-dispatch-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    for name in [
        "user_de.tar.zst",
        "data.tar",
        "speed_debug_1.tar.zst",
        "apk.tar",
        "app_details.json",
    ] {
        fs::write(root.join(name), []).unwrap();
    }
    let expected = ["data.tar", "user_de.tar.zst"];
    assert_eq!(restore_archives(&root, true).unwrap(), expected);
    for late in [
        "thanox.tar",
        "hma.tar.zst",
        "user.tar.incomplete",
        "a.incomplete",
        "other.zst",
    ] {
        fs::write(root.join(late), []).unwrap();
        assert!(restore_archives(&root, true).is_err());
        if late == "thanox.tar" {
            assert_eq!(
                restore_archives(&root, false).unwrap(),
                ["data.tar", "thanox.tar", "user_de.tar.zst"]
            );
        }
        fs::remove_file(root.join(late)).unwrap();
    }
    std::os::unix::fs::symlink(root.join("data.tar"), root.join("user.tar")).unwrap();
    assert!(restore_archives(&root, true).is_err());
    assert_eq!(restore_archives(&root, false).unwrap(), expected);
    fs::remove_dir_all(root).unwrap();
}

pub(super) fn restore_row(args: &[String]) -> Result<String, &'static str> {
    let [pkg, uid, root, packages, state, wave, ce, de, external] = args else {
        return Err("invalid_arguments");
    };
    if !valid_package(pkg) || matches!(pkg.as_str(), "bin.mt.plus" | "com.google.android.apps.maps")
    {
        return Err("special_or_missing_input");
    }
    let uid = uid
        .parse::<u32>()
        .ok()
        .filter(|n| *n != 0)
        .ok_or("unknown_uid")?;
    for path in [root, ce, de, external] {
        if !Path::new(path).is_absolute() || path.contains(['\n', '\r', '\t']) {
            return Err("destination_identity_unconfirmed");
        }
    }
    let root = Path::new(root);
    let identity = |m: &fs::Metadata| format!("d{}:{}", m.dev(), m.ino());
    let mut keys = format!("u{uid} p{pkg}");
    let mut paths = String::new();
    let dest_err = "destination_identity_unconfirmed";
    std::thread::scope(|scope| -> Result<(), &'static str> {
        let scan = std::thread::Builder::new()
            .spawn_scoped(scope, || restore_archives(root, true).map(|_| ()))
            .map_err(|_| "scan_unavailable")?;
        let source = fs::symlink_metadata(root).map_err(|_| dest_err)?;
        keys.push(' ');
        keys.push_str(&identity(&source));
        for (i, base) in [
            Path::new(ce).to_owned(),
            Path::new(de).to_owned(),
            Path::new(external).join("data"),
            Path::new(external).join("obb"),
            Path::new(external).join("media"),
        ]
        .into_iter()
        .enumerate()
        {
            let target = base.join(pkg);
            let m = match fs::symlink_metadata(&target) {
                Ok(m) if m.is_dir() => m,
                Err(e) if i > 0 && e.kind() == io::ErrorKind::NotFound => continue,
                _ => return Err(dest_err),
            };
            if i == 0 && m.uid() != uid {
                return Err("destination_owner_unconfirmed");
            }
            keys.push(' ');
            keys.push_str(&identity(&m));
            paths.push('\n');
            paths.push_str(target.to_str().ok_or(dest_err)?);
        }
        scan.join()
            .ok()
            .and_then(Result::ok)
            .ok_or("global_or_unfinished_payload")
    })?;
    // Require both batch membership and a live token after all metadata probes.
    let token = "session_token_missing";
    let load = |p: &str| {
        read_regular(Path::new(p))
            .and_then(io::read_to_string)
            .map_err(|_| token)
    };
    if !load(packages)?
        .lines()
        .any(|s| s.split('\t').next() == Some(pkg.as_str()))
        || !load(state)?.lines().any(|s| {
            s.split_once('\t').is_some_and(|(id, tail)| {
                !id.is_empty() && tail.split('\t').next() == Some(pkg.as_str())
            })
        })
    {
        return Err(token);
    }
    let action = if wave_conflict(&keys, wave) {
        "flush"
    } else {
        "admit"
    };
    Ok(format!("{action} {keys}{paths}"))
}

#[test]
fn restore_row_requires_owner_session_and_independent_archive() {
    use std::os::unix::fs::symlink;
    let row = "u123 pcom.test.a d33:456";
    assert!(!wave_conflict(row, "u1234 pcom.test.ab d33:4567"));
    for key in row.split_whitespace() {
        assert!(wave_conflict(row, &format!("u1234 {key} d99:12")));
    }
    let dir = std::env::temp_dir().join(format!("sb-restore-admit-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let stage = dir.join("stage");
    let pkg = "org.fixture";
    let ce = dir.join("ce");
    fs::create_dir_all(ce.join(pkg)).unwrap();
    fs::create_dir(&stage).unwrap();
    fs::write(stage.join("user_de.tar.zst"), b"fixture").unwrap();
    fs::write(dir.join("packages"), "org.fixture\tlabel\n").unwrap();
    fs::write(dir.join("state"), "token\torg.fixture\tok\n").unwrap();
    let uid = fs::metadata(&ce).unwrap().uid();
    let path = |p: &Path| p.to_str().unwrap().to_owned();
    let mut args = [
        pkg.to_owned(),
        uid.to_string(),
        path(&stage),
        path(&dir.join("packages")),
        path(&dir.join("state")),
        String::new(),
        path(&ce),
        path(&dir.join("de")),
        path(&dir.join("external")),
    ];
    if uid != 0 {
        let reply = restore_row(&args).unwrap();
        assert!(reply.starts_with("admit ") && reply.ends_with("/ce/org.fixture"));
        args[5] = format!("u{uid}");
        assert!(restore_row(&args).unwrap().starts_with("flush "));
        fs::write(dir.join("state"), "token\torg.fixture.other\n").unwrap();
        assert_eq!(restore_row(&args).unwrap_err(), "session_token_missing");
        fs::write(stage.join("data.tar.incomplete"), []).unwrap();
        assert_eq!(
            restore_row(&args).unwrap_err(),
            "global_or_unfinished_payload"
        );
        symlink(&ce, dir.join("de")).unwrap();
        fs::remove_file(stage.join("data.tar.incomplete")).unwrap();
        symlink(ce.join(pkg), stage.join("data.tar")).unwrap();
        assert!(restore_archives(&stage, true).is_err());
    }
    args[1] = (uid + 1).to_string();
    assert_eq!(
        restore_row(&args).unwrap_err(),
        "destination_owner_unconfirmed"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[path = "../storage/resume_scope.rs"]
mod resume_scope;
pub(super) use resume_scope::{
    backup_receipt, download_checkpoint, invalidate_backup, invalidate_restore, open_selection,
    restored,
};
pub fn run(args: &[String]) -> i32 {
    let result = (|| -> io::Result<i32> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid workflow arguments");
        match args.get(1).map(String::as_str) {
            Some("resume-scope") => resume_scope::run(&args[2..]),
            Some("apk-prefetch") => match &args[2..] {
                [op, folder, stage, mode] if op == "plan" => {
                    let Ok(plan) = prefetch_plan(Path::new(folder), Path::new(stage), mode) else {
                        return Ok(1);
                    };
                    println!("{plan}");
                    Ok(0)
                }
                [op, folder, name, stamp] if op == "recheck" => Ok(
                    if local_apk(Path::new(folder))
                        .is_ok_and(|current| current == format!("{name} {stamp}"))
                    {
                        0
                    } else {
                        1
                    },
                ),
                [op, stamp] if op == "fd" => {
                    use std::os::fd::AsFd;
                    let input = fs::File::from(io::stdin().as_fd().try_clone_to_owned()?);
                    let m = input.metadata()?;
                    Ok(
                        if m.is_file() && super::upload_ledger::stamp(&m) == *stamp {
                            0
                        } else {
                            1
                        },
                    )
                }
                _ => Err(invalid()),
            },
            Some("restore-stream-query") if args.len() >= 4 => {
                let fields = args[3..].iter().map(String::as_str).collect::<Vec<_>>();
                println!("{}", stream_query(Path::new(&args[2]), &fields)?);
                Ok(0)
            }
            Some("restore-dispatch") if args.len() == 4 => {
                let parallel = match args[3].as_str() {
                    "serial" => false,
                    "parallel" => true,
                    _ => return Err(invalid()),
                };
                let files = restore_archives(Path::new(&args[2]), parallel)?;
                let mut output = io::stdout().lock();
                writeln!(output, "SBPAYLOAD1 {}", files.len())?;
                for file in files {
                    writeln!(output, "{file}")?;
                }
                output.flush()?;
                Ok(0)
            }
            Some("restore-admit") => {
                match restore_row(&args[2..]) {
                    Ok(plan) => println!("{plan}"),
                    Err(reason) => println!("serial {reason}"),
                }
                Ok(0)
            }
            Some("resume-receipt") if args.len() == 8 => {
                let [dir, package, metadata, tag, identity, payloads] = &args[2..] else {
                    return Err(invalid());
                };
                save_resume_receipt(
                    Path::new(dir),
                    package,
                    Path::new(metadata),
                    tag,
                    identity,
                    payloads,
                )?;
                Ok(0)
            }
            Some("resume-match") if args.len() == 6 => {
                let matched = restore_receipt_matches(
                    Path::new(&args[2]),
                    &args[3],
                    Path::new(&args[4]),
                    &args[5],
                )?;
                Ok(if matched { 0 } else { 1 })
            }
            Some("resume-payloads") if args.len() == 4 => {
                if let Some(matches) =
                    ResumeIndex::default().select(&args[2], Path::new(&args[3]))?
                {
                    println!("{matches}");
                    Ok(0)
                } else {
                    Ok(1)
                }
            }
            Some("frame-stream") if args.len() == 2 => {
                frame(io::stdin().lock(), io::stdout().lock())?;
                Ok(0)
            }
            Some("payload-presence") if args.len() == 7 && args[2] == "any" => {
                // This operation is valid for streamed backup OR streamed restore.
                if args[3] != "1" && args[4] != "1" {
                    return Ok(1);
                }
                let targets: Vec<_> = args[6].split('\n').collect();
                if targets.iter().any(|rel| !safe(rel)) {
                    return Err(invalid());
                }
                // A one-off lookup needs no index allocation. Batch verification below
                // still builds one shared set for all expected payloads.
                let remote = fs::read_to_string(&args[5])?;
                let found = remote.lines().any(|rel| targets.contains(&rel));
                Ok(if found { 0 } else { 1 })
            }
            Some("payload-presence") if args.len() == 9 => {
                let mode = args[2].as_str();
                if !matches!(mode, "local" | "remote" | "restore")
                    || !matches!(args[8].as_str(), ".tar" | ".tar.zst")
                {
                    return Err(invalid());
                }
                let expected = fs::read_to_string(&args[3])?;
                let remote = lines(&args[4])?;
                let receipts = lines(&args[5])?;
                let root = Path::new(&args[6]);
                if args[7] != "v1" {
                    return Err(invalid());
                }
                let mut missing = String::new();
                for rel in expected.lines().filter(|s| !s.is_empty()) {
                    if !safe(rel) {
                        return Err(invalid());
                    }
                    let a = format!("{rel}.tar.zst");
                    let b = format!("{rel}.tar");
                    if !present(mode, &a, &remote, &receipts, root)
                        && !present(mode, &b, &remote, &receipts, root)
                    {
                        missing.push_str(&format!("{rel}{}", args[8]));
                        missing.push('\n');
                    }
                }
                // No partial plan is published on malformed input or I/O failure.
                io::stdout().lock().write_all(missing.as_bytes())?;
                Ok(0)
            }
            _ => Err(invalid()),
        }
    })();
    match result {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("WORKFLOW_ERROR {}", e.kind());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absent_app_does_not_match_a_restore_receipt() {
        let missing = Path::new("/nonexistent");
        assert!(!restore_receipt_matches(
            missing,
            "local.speedbackup.missing",
            missing,
            "4294967295"
        )
        .unwrap());
        assert_eq!(
            restore_receipt_matches(missing, "local.speedbackup.missing", missing, "invalid")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn receipt_requires_remote_confirmation() {
        let r = HashSet::from(["A/user.tar".to_owned()]);
        let empty = HashSet::new();
        assert!(!present(
            "local",
            "A/user.tar",
            &r,
            &empty,
            Path::new("/nonexistent")
        ));
        assert!(!present(
            "local",
            "A/user.tar",
            &empty,
            &r,
            Path::new("/nonexistent")
        ));
        assert!(present(
            "local",
            "A/user.tar",
            &r,
            &r,
            Path::new("/nonexistent")
        ));
        assert!(present(
            "restore",
            "A/user.tar",
            &r,
            &empty,
            Path::new("/nonexistent")
        ));
    }
    #[test]
    fn rejects_escaping_paths() {
        for p in ["/a", "../a", "a//b", "a/./b", "a\nb", ""] {
            assert!(!safe(p));
        }
        assert!(safe("中文 App/user"));
    }
    #[test]
    fn framing_is_bounded_and_preserves_bytes() {
        let data = vec![37u8; 131073];
        let mut encoded = vec![];
        frame(&data[..], &mut encoded).unwrap();
        let mut stream = &encoded[..];
        let mut decoded = vec![];
        loop {
            let mut len = [0; 4];
            stream.read_exact(&mut len).unwrap();
            let n = u32::from_be_bytes(len) as usize;
            if n == 0 {
                break;
            }
            assert!(n <= 65536);
            let mut part = vec![0; n];
            stream.read_exact(&mut part).unwrap();
            decoded.extend(part);
        }
        assert!(stream.is_empty());
        assert_eq!(decoded, data);
    }
    #[test]
    fn framing_propagates_read_failure() {
        struct Fail;
        impl Read for Fail {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("test"))
            }
        }
        let mut output = vec![];
        assert!(frame(Fail, &mut output).is_err());
        assert!(output.is_empty());
    }
}

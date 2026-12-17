//! Dedicated WebDAV / SMB / remote orchestration helpers for SpeedBackup.
//! Separated from `shell_helpers.rs` to keep transport/remote planning logic cleanly modularized.

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;

pub(crate) fn handles(cmd: &str) -> bool {
    matches!(
        cmd,
        "remote-entry"
            | "webdav-getbatch-prep"
            | "webdav-getbatch-eval"
            | "remote-list-bundle-pick"
            | "webdav-dir-precreate-eval"
            | "smb-dirs-normalize"
            | "smb-dirs-deepest-first"
    )
}

pub(crate) fn run(args: &[String]) -> i32 {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("remote_helpers: missing subcommand");
        return 2;
    };
    match cmd.as_str() {
        "remote-entry" if rest.len() == 3 && matches!(rest[0].as_str(), "has" | "note") => {
            match remote_entry(Path::new(&rest[1]), &rest[2], rest[0] == "note") {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(_) => 2,
            }
        }
        "webdav-getbatch-prep" if rest.len() == 4 => {
            match webdav_getbatch_prep(
                Path::new(&rest[0]),
                Path::new(&rest[1]),
                &rest[2],
                rest[3] == "1",
            ) {
                Ok(n) => {
                    println!("{n}");
                    0
                }
                Err(_) => 1,
            }
        }
        "webdav-getbatch-eval" if rest.len() == 3 => {
            let Ok(expected) = rest[1].parse::<u64>() else {
                return 2;
            };
            let Ok(bg_rc) = rest[2].parse::<i32>() else {
                return 2;
            };
            match webdav_getbatch_eval(Path::new(&rest[0]), expected, bg_rc) {
                Ok((rc, ok, fail)) => {
                    println!("{rc}\t{ok}\t{fail}");
                    0
                }
                Err(_) => 1,
            }
        }
        "remote-list-bundle-pick" if rest.len() == 3 => {
            match remote_list_bundle_pick(Path::new(&rest[0]), &rest[1], &rest[2]) {
                Ok(Some(rel)) => {
                    println!("{rel}");
                    0
                }
                Ok(None) => 0,
                Err(_) => 1,
            }
        }
        "webdav-dir-precreate-eval" if rest.len() == 4 => {
            match webdav_dir_precreate_eval(
                Path::new(&rest[0]),
                Path::new(&rest[1]),
                rest[2].parse::<i32>().unwrap_or(1),
                rest[3].parse::<u64>().unwrap_or(0),
            ) {
                Ok(line) => {
                    println!("{line}");
                    0
                }
                Err(_) => 1,
            }
        }
        "smb-dirs-normalize" if rest.len() == 2 => {
            match smb_dirs_normalize(Path::new(&rest[0]), Path::new(&rest[1])) {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        "smb-dirs-deepest-first" if rest.len() == 1 => {
            match smb_dirs_deepest_first(Path::new(&rest[0])) {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        _ => {
            eprintln!("remote_helpers: invalid arguments for {cmd}");
            2
        }
    }
}

/// Filter a WebDAV download manifest (`rel\tlpath`), excluding `backup.sh`/`recover.sh`/`upload.sh`
/// under `dest_item_prefix` when `!is_media`. Returns the number of written rows.
pub(crate) fn webdav_getbatch_prep(
    list_path: &Path,
    out_manifest: &Path,
    dest_item_prefix: &str,
    is_media: bool,
) -> io::Result<u64> {
    let raw = fs::read_to_string(list_path)?;
    let prefix = if dest_item_prefix.ends_with('/') {
        dest_item_prefix.to_owned()
    } else {
        format!("{dest_item_prefix}/")
    };
    let mut w = BufWriter::new(File::create(out_manifest)?);
    let mut count = 0u64;
    for line in raw.lines() {
        let mut cols = line.split('\t');
        let rel = cols.next().unwrap_or("");
        let lpath = cols.next().unwrap_or("");
        if rel.is_empty() {
            continue;
        }
        if !is_media {
            if let Some(tail) = lpath.strip_prefix(&prefix) {
                if matches!(tail, "backup.sh" | "recover.sh" | "upload.sh") {
                    continue;
                }
            }
        }
        writeln!(w, "{rel}\t{lpath}")?;
        count += 1;
    }
    w.flush()?;
    Ok(count)
}

/// Evaluate a `getbatchrel` receipt TSV, returning `(rc, ok_count, fail_count)`.
pub(crate) fn webdav_getbatch_eval(
    out_path: &Path,
    expected: u64,
    bg_rc: i32,
) -> io::Result<(i32, u64, u64)> {
    let raw = fs::read_to_string(out_path)?;
    let mut ok = 0u64;
    let mut fail = 0u64;
    let mut has_summary = false;
    for line in raw.lines() {
        match line.split('\t').next().unwrap_or("") {
            "SUMMARY" => has_summary = true,
            "OK" => ok += 1,
            "FAIL" => fail += 1,
            _ => {}
        }
    }
    let rc = if bg_rc == 0 && has_summary && fail == 0 && ok == expected {
        0
    } else {
        1
    };
    Ok((rc, ok, fail))
}

/// Find the first `N <rel>` line in `sub_listing` matching `bundle_rel` or `legacy_rel`.
pub(crate) fn remote_list_bundle_pick(
    sub_listing: &Path,
    bundle_rel: &str,
    legacy_rel: &str,
) -> io::Result<Option<String>> {
    let raw = fs::read_to_string(sub_listing)?;
    for line in raw.lines() {
        let mut it = line.split_whitespace();
        if it.next() == Some("N") {
            if let Some(rel) = it.next() {
                if rel == bundle_rel || rel == legacy_rel {
                    return Ok(Some(rel.to_owned()));
                }
            }
        }
    }
    Ok(None)
}

fn parse_u64_col(cols: &[&str], idx: usize, default: u64) -> u64 {
    cols.get(idx)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(default)
}

/// Parse `_done` and `_reduce_meta` TSV files for `_webdav_stream_prepare_app_dirs_from_txt`
/// and compute sanitized metrics + overhead values in one call.
/// Returns 17-field TSV:
/// `rc\thttp\tworker_ms\tensure_ms\trelay_ms\tstatus_ms\tdebug_ms\texisting\tcreated\tok\tfailed\tworkers\tdex_ms\tcache_rows\troot_list\troot_parse\tcreate_ms\ttiming_scope\twrapper_ovh\trelay_ovh`
pub(crate) fn webdav_dir_precreate_eval(
    done_path: &Path,
    reduce_meta_path: &Path,
    wait_rc: i32,
    fallback_http: u64,
) -> io::Result<String> {
    let done_line = fs::read_to_string(done_path).unwrap_or_default();
    let done_first = done_line.lines().next().unwrap_or("");
    let dcols: Vec<&str> = if done_first.is_empty() {
        Vec::new()
    } else {
        done_first.split('\t').collect()
    };

    let rc: i32 = if dcols.is_empty() {
        wait_rc
    } else {
        dcols
            .first()
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(1)
    };
    let http = if dcols.is_empty() {
        fallback_http
    } else {
        parse_u64_col(&dcols, 1, 0)
    };
    let worker_ms = parse_u64_col(&dcols, 2, 0);
    let ensure_ms = parse_u64_col(&dcols, 3, 0);
    let relay_ms = parse_u64_col(&dcols, 4, 0);
    let status_ms = parse_u64_col(&dcols, 5, 0);
    let debug_ms = parse_u64_col(&dcols, 6, 0);

    let meta_line = fs::read_to_string(reduce_meta_path).unwrap_or_default();
    let meta_first = meta_line.lines().next().unwrap_or("");
    let mcols: Vec<&str> = if meta_first.is_empty() {
        Vec::new()
    } else {
        meta_first.split('\t').collect()
    };

    let existing = parse_u64_col(&mcols, 0, 0);
    let created = parse_u64_col(&mcols, 1, 0);
    let ok = parse_u64_col(&mcols, 2, 0);
    let failed = parse_u64_col(&mcols, 3, 0);
    let workers = parse_u64_col(&mcols, 4, 0);
    let dex_ms = parse_u64_col(&mcols, 5, 0);
    let cache_rows = parse_u64_col(&mcols, 6, 0);
    let root_list = parse_u64_col(&mcols, 7, 0);
    let root_parse = parse_u64_col(&mcols, 8, 0);
    let create_ms = parse_u64_col(&mcols, 9, 0);
    let timing_scope = mcols
        .get(10)
        .filter(|s| !s.is_empty())
        .copied()
        .unwrap_or("legacy-create-only");

    let wrapper_ovh = worker_ms.saturating_sub(dex_ms);
    let relay_ovh = relay_ms.saturating_sub(dex_ms).saturating_sub(status_ms);

    Ok(format!(
        "{rc}\t{http}\t{worker_ms}\t{ensure_ms}\t{relay_ms}\t{status_ms}\t{debug_ms}\t{existing}\t{created}\t{ok}\t{failed}\t{workers}\t{dex_ms}\t{cache_rows}\t{root_list}\t{root_parse}\t{create_ms}\t{timing_scope}\t{wrapper_ovh}\t{relay_ovh}"
    ))
}

/// Replaces `_smb_stream_prepare_dirs_batch` `awk 'NF{gsub(/^\/+/,""); gsub(/\/+$/,""); if($0!="") print}' | sort -u`.
fn smb_dirs_normalize(in_path: &Path, out_path: &Path) -> io::Result<()> {
    let raw = fs::read_to_string(in_path)?;
    let mut set = std::collections::BTreeSet::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let cleaned = line.trim_matches('/');
        if !cleaned.is_empty() {
            set.insert(cleaned.to_string());
        }
    }
    let mut w = BufWriter::new(File::create(out_path)?);
    for d in set {
        writeln!(w, "{d}")?;
    }
    w.flush()
}

/// Replaces `_remote_orphan_smb_delete_dir` `awk '!seen[$0]++ {print length($0) "\t" $0}' | sort -rn | cut -f2-`.
fn smb_dirs_deepest_first(in_path: &Path) -> io::Result<()> {
    let raw = fs::read_to_string(in_path)?;
    let mut seen = std::collections::HashSet::new();
    let mut dirs: Vec<String> = Vec::new();
    for line in raw.lines() {
        if seen.insert(line.to_string()) {
            dirs.push(line.to_string());
        }
    }
    dirs.sort_by(|a, b| b.len().cmp(&a.len()));
    let stdout = io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    for d in dirs {
        writeln!(w, "{d}")?;
    }
    w.flush()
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
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn webdav_getbatch_and_bundle_pick_work() {
        let dir = tmp_dir("sb_remote_helpers");
        let list = dir.join("list.tsv");
        let out = dir.join("manifest.tsv");
        fs::write(
            &list,
            "a/backup.sh\t/d/item/backup.sh\na/data.tar.zst\t/d/item/data.tar.zst\n",
        )
        .expect("write");
        assert_eq!(
            webdav_getbatch_prep(&list, &out, "/d/item", false).expect("ok"),
            1
        );
        assert_eq!(
            fs::read_to_string(&out).expect("read"),
            "a/data.tar.zst\t/d/item/data.tar.zst\n"
        );

        let receipt = dir.join("rcpt.tsv");
        fs::write(
            &receipt,
            "OK\ta/data.tar.zst\t/d/item/data.tar.zst\nSUMMARY\t1\n",
        )
        .expect("write");
        assert_eq!(webdav_getbatch_eval(&receipt, 1, 0).expect("ok"), (0, 1, 0));

        let sub = dir.join("sub.txt");
        fs::write(&sub, "D Media\nN app_details_bundle.tar.zst\n").expect("write");
        assert_eq!(
            remote_list_bundle_pick(&sub, "app_details_bundle.tar.zst", "app_details_bundle.tar")
                .expect("ok"),
            Some("app_details_bundle.tar.zst".to_owned())
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

// A local run's in-memory view may lag another upload worker. Re-open its
// shared index for every operation and serialize the check + append pair.
pub(crate) fn remote_entry(path: &Path, relative: &str, note: bool) -> io::Result<bool> {
    use std::{
        io::{BufRead, BufReader},
        os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    };
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    if relative.is_empty()
        || relative.starts_with('/')
        || relative.contains(['\r', '\n', '\0'])
        || relative.split('/').any(|p| p == "..")
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .append(note)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE | 0o4000)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // The descriptor owns the lock. Drop releases it on every return path.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while unsafe { flock(file.as_raw_fd(), if note { 6 } else { 5 }) } != 0 {
        let err = io::Error::last_os_error();
        if !matches!(
            err.kind(),
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
        ) || std::time::Instant::now() >= until
        {
            return Err(err);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let mut input = BufReader::new(&file);
    let mut row = Vec::new();
    let mut separator = "";
    loop {
        row.clear();
        if input.read_until(b'\n', &mut row)? == 0 {
            break;
        }
        separator = if row.last() == Some(&b'\n') {
            row.pop();
            ""
        } else {
            "\n"
        };
        if row == relative.as_bytes() {
            return Ok(true);
        }
    }
    if note {
        file.write_all(format!("{separator}{relative}\n").as_bytes())?
    }
    Ok(note)
}

#[test]
fn shared_remote_index() -> io::Result<()> {
    let path = std::env::temp_dir().join(format!("remote-notes-{}", std::process::id()));
    File::create_new(&path)?.write_all(b"a/b")?;
    assert!(remote_entry(&path, "a/b", false)?);
    assert!(!remote_entry(&path, "b", false)?);
    assert!(remote_entry(&path, "../b", true).is_err());
    assert!(remote_entry(&path, "a\nb", true).is_err());
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| assert!(matches!(remote_entry(&path, "b", true), Ok(true))));
        }
    });
    assert_eq!(fs::read(&path)?, b"a/b\nb\n");
    fs::remove_file(path)
}

pub(crate) fn webdav_receipt(tmp: &Path, relative: &str) -> io::Result<std::path::PathBuf> {
    let key = super::sha256_reader_hex(relative.as_bytes())?;
    Ok(tmp.join(format!(".webdav_stream_{key}.result")))
}

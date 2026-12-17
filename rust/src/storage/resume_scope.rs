//! Durable selection and download witnesses. v1 is shared with older launches.
use super::{
    fs, io, read_regular, receipt_json, valid_package, DirBuilderExt, MetadataExt, Path, Read,
    Write,
};
use crate::speedscan::{publish_file, sha256_reader_hex};
use std::{io::Result, os::unix::ffi::OsStrExt, path::PathBuf};

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn check(ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn bytes(path: &Path) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    read_regular(path)?.read_to_end(&mut buf)?;
    Ok(buf)
}
fn private(path: &Path) -> Result<()> {
    let m = path.symlink_metadata()?;
    check(m.is_dir() && m.uid() == 0 && m.mode() & 0o7777 == 0o700)
}
fn create(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => fs::File::open(path.parent().ok_or_else(bad)?)?.sync_all()?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    private(path)
}
fn scope(root: &Path, dir: &Path) -> Result<()> {
    check(
        root.is_absolute() && root.ends_with(".speedbackup/resume") && dir.parent() == Some(root),
    )?;
    let name = dir.file_name().and_then(|v| v.to_str()).ok_or_else(bad)?;
    let (kind, id) = name.split_once('-').ok_or_else(bad)?;
    check(
        matches!(kind, "restore" | "backup")
            && id.len() == 64
            && id.bytes().all(|b| b.is_ascii_hexdigit()),
    )?;
    private(root)?;
    private(dir)
}
fn publish(path: &Path, buf: &[u8]) -> Result<()> {
    publish_file::publish_bytes_guarded(buf, path, Some(0o600), false, &mut || Ok(()))?;
    read_regular(path)?.sync_all()?;
    fs::File::open(path.parent().ok_or_else(bad)?)?.sync_all()
}
pub(crate) fn open_selection(
    root: &Path,
    conf: &Path,
    kind: &str,
    source: &str,
    mode: &str,
    body: &[u8],
    url: &str,
    extras: &[String],
) -> Result<PathBuf> {
    check(
        root.is_absolute()
            && root.ends_with(".speedbackup/resume")
            && matches!(kind, "backup" | "restore")
            && extras.len() == 5,
    )?;
    let mut data = Vec::new();
    for field in [
        "resume-v1",
        kind,
        source,
        mode,
        &extras[0],
        &extras[1],
        url,
        &extras[2],
        &extras[3],
        &extras[4],
    ] {
        data.extend_from_slice(field.as_bytes());
        data.push(0)
    }
    writeln!(data, "{}  -", sha256_reader_hex(read_regular(conf)?)?)?;
    check(!body.is_empty())?;
    let hash = sha256_reader_hex(data.as_slice().chain(body))?;
    create(root)?;
    let dir = root.join(format!("{kind}-{hash}"));
    create(&dir)?;
    let list = dir.join("selection");
    match list.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => publish(&list, body)?,
        Ok(m) if m.is_file() => check(bytes(&list)? == body)?,
        _ => return Err(bad()),
    }
    Ok(dir)
}
fn absent(p: &Path) -> Result<bool> {
    match p.symlink_metadata() {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}
fn identity(root: &Path) -> Result<Vec<u8>> {
    let txn = root.join(".sb_download_txn");
    check(root.is_absolute() && root.symlink_metadata()?.is_dir() && absent(&txn)?)?;
    let mut dirs = vec![root.to_owned()];
    let mut rows = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let m = entry.path().symlink_metadata()?;
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_dir() && dir == root {
                dirs.push(entry.path());
                continue;
            }
            if !m.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name = name.as_bytes();
            if !name.ends_with(b".tar")
                && !name.ends_with(b".tar.zst")
                && ![b"app_details.json".as_slice(), b"wifi.json", b"comms.json"].contains(&name)
            {
                continue;
            }
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .map_err(|_| bad())?
                .as_os_str()
                .as_bytes();
            check(!rel.contains(&b'\n') && !rel.contains(&b'\r'))?;
            let mut row = format!(
                "{}:{}:{}:{}:{} ./",
                m.dev(),
                m.ino(),
                m.size(),
                m.mtime(),
                m.ctime()
            )
            .into_bytes();
            row.extend_from_slice(rel);
            row.push(b'\n');
            rows.push(row);
        }
    }
    check(!rows.is_empty() && absent(&txn)?)?;
    rows.sort_unstable();
    Ok(rows.concat())
}
fn receipt(dir: &Path, package: &str, tag: &str) -> Result<PathBuf> {
    check(
        valid_package(package)
            && matches!(
                tag,
                "backup_local" | "backup_stream" | "backup_remote" | "restored"
            ),
    )?;
    Ok(dir.join(format!("{package}.{tag}")))
}
fn verified(
    dir: &Path,
    pkg: &str,
    tag: &str,
    id: &str,
    metadata: Option<&Path>,
) -> Result<PathBuf> {
    let path = receipt(dir, pkg, tag)?;
    private(&path)?;
    check(bytes(&path.join("record.json"))? == receipt_json(pkg, tag, id).as_bytes())?;
    let data = bytes(&path.join("app_details.json"))?;
    check(!data.is_empty() && (metadata.is_none() || bytes(metadata.ok_or_else(bad)?)? == data))?;
    Ok(path)
}
pub(crate) fn backup_receipt(
    root: &Path,
    dir: &Path,
    pkg: &str,
    tag: &str,
    meta: Option<&Path>,
) -> Result<PathBuf> {
    scope(root, dir)?;
    check(
        dir.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("backup-")),
    )?;
    check(matches!(
        tag,
        "backup_local" | "backup_remote" | "backup_stream"
    ))?;
    verified(dir, pkg, tag, "", meta)
}
pub(crate) fn invalidate_backup(root: &Path, dir: &Path, pkg: &str) -> Result<()> {
    scope(root, dir)?;
    check(
        dir.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("backup-")),
    )?;
    for tag in ["backup_local", "backup_stream", "backup_remote"] {
        invalidate(dir, pkg, tag)?
    }
    Ok(())
}
pub(crate) fn restored(
    root: &Path,
    dir: &Path,
    pkg: &str,
    meta: &Path,
    user: &str,
) -> Result<bool> {
    scope(root, dir)?;
    check(
        dir.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("restore-")),
    )?;
    let path = receipt(dir, pkg, "restored")?;
    if absent(&path)? {
        return Ok(false);
    }
    private(&path)?;
    super::restore_receipt_matches(dir, pkg, meta, user)
}
pub(crate) fn invalidate_restore(root: &Path, dir: &Path, pkg: &str) -> Result<()> {
    scope(root, dir)?;
    check(
        dir.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("restore-")),
    )?;
    invalidate(dir, pkg, "restored")
}
fn invalidate(dir: &Path, package: &str, tag: &str) -> Result<()> {
    let path = receipt(dir, package, tag)?;
    if absent(&path)? {
        return Ok(());
    }
    private(&path)?;
    let handle = fs::File::open(&path)?;
    for name in ["record.json", "app_details.json", "payloads"] {
        let p = path.join(name);
        if !absent(&p)? {
            fs::remove_file(p)?
        }
        if name == "record.json" {
            handle.sync_all()?
        }
    }
    fs::remove_dir(path)?;
    fs::File::open(dir)?.sync_all()
}
pub(crate) fn download_checkpoint(
    root: &Path,
    dir: &Path,
    dest: &Path,
    selection: &[u8],
    commit: bool,
) -> Result<bool> {
    scope(root, dir)?;
    check(
        dir.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("restore-")),
    )?;
    check(!selection.is_empty() && bytes(&dir.join("selection"))? == selection)?;
    let witness = dir.join("archive-identity");
    if commit {
        publish(&witness, &identity(dest)?)?;
        return Ok(true);
    }
    if absent(&witness)? {
        return Ok(false);
    }
    if let (Ok(saved), Ok(actual)) = (bytes(&witness), identity(dest)) {
        if saved == actual {
            return Ok(true);
        }
    }
    fs::remove_file(witness)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(false)
}
pub(super) fn run(args: &[String]) -> Result<i32> {
    let [action, root, rest @ ..] = args else {
        return Err(bad());
    };
    let root = Path::new(root);
    if let ("open", [conf, kind, source, mode, selection, extras @ ..]) = (action.as_str(), rest) {
        let body = match mode.as_str() {
            "file" => bytes(Path::new(selection))?,
            "text" => {
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf)?;
                buf
            }
            _ => return Err(bad()),
        };
        let url = std::env::var("SB_RESUME_URL").map_err(|_| bad())?;
        let path = open_selection(
            root,
            Path::new(conf),
            kind,
            source,
            mode,
            &body,
            &url,
            extras,
        )?;
        println!("{}", path.display());
        return Ok(0);
    }
    let [dir, params @ ..] = rest else {
        return Err(bad());
    };
    let dir = Path::new(dir);
    if action == "finish" && absent(dir)? {
        return Ok(0);
    }
    scope(root, dir)?;
    let witness = dir.join("archive-identity");
    match (action.as_str(), params) {
        ("snapshot", [dest]) => publish(&witness, &identity(Path::new(dest))?)?,
        ("reuse", [dest]) => check(bytes(&witness)? == identity(Path::new(dest))?)?,
        ("discard", []) => {
            if !absent(&witness)? {
                fs::remove_file(witness)?;
                fs::File::open(dir)?.sync_all()?
            }
        }
        ("finish", []) => {
            fs::remove_dir_all(dir)?;
            fs::File::open(root)?.sync_all()?
        }
        ("invalidate", [pkg, tag]) => invalidate(dir, pkg, tag)?,
        ("get", [pkg, metadata, tag, id]) => {
            let path = verified(
                dir,
                pkg,
                tag,
                id,
                if metadata.is_empty() {
                    None
                } else {
                    Some(Path::new(metadata))
                },
            )?;
            println!("{}", path.display())
        }
        _ => return Err(bad()),
    }
    Ok(0)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn download_identity() -> Result<()> {
        let root = std::env::temp_dir().join(format!("witness-{}", std::process::id()));
        fs::create_dir(&root)?;
        let result = (|| -> Result<()> {
            assert!(identity(&root).is_err());
            let app = root.join("App");
            fs::create_dir(&app)?;
            fs::write(app.join("user.tar.zst"), "content")?;
            let saved = identity(&root)?;
            let records = root.join(".speedbackup/resume");
            fs::create_dir(root.join(".speedbackup"))?;
            create(&records)?;
            let dir = records.join(format!("restore-{}", "0".repeat(64)));
            create(&dir)?;
            let resume = |commit| download_checkpoint(&records, &dir, &root, b"App", commit);
            assert_eq!(
                resume(false).err().map(|e| e.kind()),
                Some(io::ErrorKind::NotFound)
            );
            fs::write(dir.join("selection"), "App")?;
            assert!(!resume(false)?);
            assert!(resume(true)?);
            assert!(resume(false)?);
            assert!(download_checkpoint(&records, &dir, &root, b"Other", false).is_err());
            std::os::unix::fs::symlink("App", root.join("Alias"))?;
            assert_eq!(identity(&root)?, saved);
            fs::write(root.join("appList.txt"), "ignored")?;
            assert_eq!(identity(&root)?, saved);
            fs::write(app.join("user.tar.zst"), "changed size")?;
            assert_ne!(identity(&root)?, saved);
            assert!(!resume(false)?);
            assert!(!dir.join("archive-identity").exists());
            std::os::unix::fs::symlink("missing", root.join(".sb_download_txn"))?;
            assert!(identity(&root).is_err());
            Ok(())
        })();
        fs::remove_dir_all(root)?;
        result
    }
}

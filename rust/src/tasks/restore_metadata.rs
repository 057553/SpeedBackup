//! One immutable parsed document for the current app. Workers have independent sessions.
use super::*;
use crate::speedscan::{profile::BackupMetadata, workflow};
use std::{cell::RefCell, os::unix::fs::MetadataExt, rc::Rc};

#[derive(PartialEq)]
struct Identity(u64, u64, u64, i64, i64, i64, i64);
fn identity(f: &fs::File) -> Result<Identity> {
    let m = f.metadata()?;
    Ok(Identity(
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}
struct Cached {
    identity: Identity,
    // Keep the inode alive until the cache is replaced.
    _file: fs::File,
    doc: Rc<BackupMetadata>,
}
#[derive(Default)]
pub(super) struct Cache(RefCell<Option<Cached>>);
impl Cache {
    pub(super) fn read(&self, dir: &Path) -> Result<Option<Rc<BackupMetadata>>> {
        let path = dir.join("app_details.json");
        let file = match workflow::read_regular(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let id = identity(&file)?;
        if let Some(old) = self
            .0
            .try_borrow()
            .map_err(|_| invalid())?
            .as_ref()
            .filter(|c| c.identity == id)
        {
            return Ok(Some(old.doc.clone()));
        }
        let body = std::io::read_to_string(&file)?;
        if identity(&file)? != id {
            return Err(error("restore metadata changed during read"));
        }
        let doc = Rc::new(BackupMetadata::from_text(&body, false).ok_or_else(invalid)?);
        *self.0.try_borrow_mut().map_err(|_| invalid())? = Some(Cached {
            identity: id,
            _file: file,
            doc: doc.clone(),
        });
        Ok(Some(doc))
    }
}
pub(super) fn unavailable(dir: &Path, label: &str) -> Result {
    let file = dir.join("app_details.json");
    let (reason, detail) = match file.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (
            "missing",
            " 的 備份索引 缺少對應 app_details.json，跳過此應用；請補回該應用 metadata 或重新備份",
        ),
        Ok(m) if m.len() == 0 => ("empty", " 的 app_details.json 為空檔，跳過此應用"),
        _ => (
            "invalid",
            " 的 app_details.json 格式或應用識別資料無效，跳過此應用",
        ),
    };
    ui_raw("0", &format!("{label}{}", tr(detail)))?;
    log(&format!(
        "RESTORE_METADATA_UNAVAILABLE app={label} reason={reason} file={} action=skip-unchanged",
        file.display()
    ))
}
pub(super) fn restore_identity(
    cache: &Cache,
    dir: &Path,
    stream: bool,
    package: &str,
) -> Result<(String, String)> {
    let doc = cache.read(dir)?;
    let (pkg, version) = doc
        .as_ref()
        .map(|d| d.restore_identity())
        .transpose()?
        .unwrap_or_default();
    if stream && pkg.is_empty() {
        return Err(invalid());
    }
    Ok((if stream { pkg } else { package.into() }, version))
}
pub(super) fn install_facts(cache: &Cache, dir: &Path, stream: bool) -> Result<(bool, String)> {
    let doc = cache.read(dir)?;
    let bytes = doc
        .as_ref()
        .and_then(|d| d.apk_size())
        .map(|v| v.to_string())
        .unwrap_or_default();
    let internal = if stream {
        let (exact, mask) = doc.ok_or_else(invalid)?.restore_mask()?;
        exact && mask.split('|').any(|s| matches!(s, "user" | "user_de"))
    } else {
        ["user.tar", "user.tar.zst", "user_de.tar", "user_de.tar.zst"]
            .iter()
            .any(|s| present(&dir.join(s)))
    };
    Ok((internal, bytes))
}
#[test]
fn replacement_invalidates_cached_restore_details() -> Result {
    let scope = Scope::child(&std::env::temp_dir(), "restore-cache")?;
    let root = &scope.0;
    let file = root.join("app_details.json");
    let cache = Cache::default();
    assert!(restore_identity(&cache, root, true, "").is_err());
    fs::write(
        &file,
        r#"{"App":{"PackageName":"com.fixture","apk_version":"1","keystore":"true"},"user":{"Size":"4","archive_input_bytes":"8"}}"#,
    )?;
    assert_eq!(
        restore_identity(&cache, root, true, "")?,
        ("com.fixture".into(), "1".into())
    );
    assert!(install_facts(&cache, root, true)?.0);
    let first = cache.read(root)?.ok_or_else(invalid)?;
    assert!(Rc::ptr_eq(&first, &cache.read(root)?.ok_or_else(invalid)?));
    assert_eq!(first.restore_payload("user")?, ["4", "true", "", "8"]);
    let new = root.join("new");
    fs::write(
        &new,
        r#"{"App":{"PackageName":"com.second","apk_version":"2"}}"#,
    )?;
    fs::rename(new, &file)?;
    assert_eq!(restore_identity(&cache, root, true, "")?.0, "com.second");
    assert!(!install_facts(&cache, root, true)?.0);
    fs::write(&file, "[]")?;
    assert!(restore_identity(&cache, root, true, "").is_err());
    Ok(())
}

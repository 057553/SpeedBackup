//! Upload selection and metadata staging. Keep only app names in RAM.
//! Other paths pass directly to the payload writer, even across block boundaries.
use super::publish_file;
use speedbackup_native_rs::O_NOFOLLOW_NATIVE;
use std::{
    collections::HashSet,
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid non-streaming metadata path",
    )
}
fn reserved(name: &[u8]) -> bool {
    matches!(
        name,
        b"Media" | b"tools" | b"log" | b"wifi" | b"communications"
    )
}
fn check_name(name: &[u8]) -> io::Result<()> {
    if name.is_empty()
        || matches!(name, b"." | b"..")
        || name.iter().any(|b| b"/\t\n\r\";!\x60|<>\0".contains(b))
    {
        return Err(invalid());
    }
    Ok(())
}
#[derive(Debug, PartialEq)]
enum Route<'a> {
    Keep,
    Skip,
    Stage(&'a [u8]),
}
fn classify(rel: &[u8]) -> io::Result<Route<'_>> {
    if rel.is_empty() || rel[0] == b'/' {
        return Err(invalid());
    }
    if matches!(
        rel,
        b"app_details_bundle.tar.zst"
            | b"app_details_bundle.tar"
            | b"start.sh"
            | b"appList.txt"
            | b"appList.json"
            | b"mediaList.txt"
            | b"mediaList.json"
    ) {
        return Ok(Route::Skip);
    }
    let mut components = rel.split(|&b| b == b'/').peekable();
    while let Some(c) = components.next() {
        if matches!(c, b"" | b"." | b"..") {
            return Err(invalid());
        }
        if components.peek().is_some()
            && (c.starts_with(b".apk_pending_") || c.starts_with(b".data_pending_"))
        {
            return Ok(Route::Skip);
        }
    }
    if rel.starts_with(b"tools/") {
        return Ok(Route::Skip);
    }
    if let Some(dir) = rel.strip_suffix(b"/app_details.json") {
        if dir == b"Media" {
            return Ok(Route::Keep);
        }
        if reserved(dir) || dir.contains(&b'/') {
            return Ok(Route::Skip);
        }
        check_name(dir)?;
        return Ok(Route::Stage(dir));
    }
    if [b"/backup.sh".as_slice(), b"/recover.sh", b"/upload.sh"]
        .iter()
        .any(|s| rel.ends_with(s))
    {
        return Ok(Route::Skip);
    }
    Ok(Route::Keep)
}
fn private_dir(path: &Path) -> io::Result<()> {
    if let Err(e) = fs::create_dir(path) {
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
    }
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(invalid());
    }
    Ok(())
}
fn read_document(path: &Path) -> io::Result<String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_NATIVE | 0x800)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(invalid());
    }
    let mut text = String::new();
    f.read_to_string(&mut text)?;
    Ok(text)
}
pub(super) struct Selection<'a, W> {
    base: &'a Path,
    output: W,
    tail: Vec<u8>,
    names: Vec<Vec<u8>>,
    seen: HashSet<Vec<u8>>,
    kept: usize,
    skipped: usize,
}
impl<'a, W: Write> Selection<'a, W> {
    pub(super) fn new(base: &'a Path, output: W) -> Self {
        Self {
            base,
            output,
            tail: Vec::new(),
            names: Vec::new(),
            seen: HashSet::new(),
            kept: 0,
            skipped: 0,
        }
    }
    fn row(&mut self, bytes: &[u8]) -> io::Result<()> {
        let path = Path::new(OsStr::from_bytes(bytes));
        let rel = path
            .strip_prefix(self.base)
            .map_err(|_| invalid())?
            .as_os_str()
            .as_bytes();
        match classify(rel)? {
            Route::Keep => {
                self.output.write_all(bytes)?;
                self.output.write_all(b"\n")?;
                self.kept += 1;
            }
            Route::Skip => self.skipped += 1,
            Route::Stage(name) => {
                self.skipped += 1;
                if self.seen.insert(name.to_vec()) {
                    self.names.push(name.to_vec())
                }
            }
        }
        Ok(())
    }
    pub(super) fn finish(
        mut self,
        tmp: &Path,
        save: bool,
        exact: &str,
        cache: &Path,
    ) -> io::Result<()> {
        if !self.tail.is_empty() {
            return Err(invalid());
        }
        self.output.flush()?;
        if self.skipped != 0 {
            eprintln!("REMOTE_LOCAL_REBUILD_SIDECAR_SUMMARY skipped={} kept={} mode=local-rebuild-on-download",self.skipped,self.kept)
        }
        if self.names.is_empty() {
            return Ok(());
        }
        if !tmp.is_absolute() || !fs::symlink_metadata(tmp)?.is_dir() {
            return Err(invalid());
        }
        let saved = tmp.join(".nonstream_metadata_saved");
        if save {
            private_dir(&saved)?;
        }
        let mut receipt = Vec::new();
        for name in self.names {
            let dir = OsStr::from_bytes(&name);
            let relative = Path::new(dir).join("app_details.json");
            if save {
                if !fs::symlink_metadata(self.base.join(dir))?.is_dir() {
                    return Err(invalid());
                }
                private_dir(&saved.join(dir))?;
                let src = self.base.join(&relative);
                let dst = saved.join(&relative);
                let prior = cache.join(&relative);
                let merge = if name == exact.as_bytes() {
                    match fs::symlink_metadata(&prior) {
                        Ok(m) if m.is_file() => m.len() != 0,
                        Ok(_) => return Err(invalid()),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
                        Err(e) => return Err(e),
                    }
                } else {
                    false
                };
                if merge {
                    if !fs::symlink_metadata(cache)?.is_dir()
                        || !fs::symlink_metadata(cache.join(dir))?.is_dir()
                    {
                        return Err(invalid());
                    }
                    let merged = super::profile::merge_upload_metadata(
                        &read_document(&prior)?,
                        &read_document(&src)?,
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    publish_file::publish_bytes_guarded(
                        merged.as_bytes(),
                        &dst,
                        Some(0o600),
                        false,
                        &mut || Ok(()),
                    )?;
                } else {
                    publish_file::publish(&src, &dst, Some(0o600), false, None)?;
                }
            }
            receipt.extend_from_slice(relative.as_os_str().as_bytes());
            receipt.push(b'\n');
        }
        // No new receipt is visible before every requested snapshot succeeds.
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW_NATIVE | 0x800)
            .open(tmp.join(".nonstream_metadata_uploaded"))?;
        if !file.metadata()?.is_file() {
            return Err(invalid());
        }
        file.write_all(&receipt)
    }
}
impl<W: Write> Write for Selection<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for block in buf.split_inclusive(|&b| b == b'\n') {
            if let Some(row) = block.strip_suffix(b"\n") {
                if self.tail.is_empty() {
                    self.row(row)?
                } else {
                    let mut combined = std::mem::take(&mut self.tail);
                    combined.extend_from_slice(row);
                    self.row(&combined)?;
                    combined.clear();
                    self.tail = combined;
                }
            } else {
                self.tail.extend_from_slice(block)
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn make() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sb-nonstream-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn preserves_payload_and_splits_only_top_level_apps() {
        let temp = Scratch::make();
        let tmp = &temp.0;
        let root = tmp.join("source");
        fs::create_dir_all(root.join("App A")).unwrap();
        let rel = "App A/app_details.json";
        fs::write(root.join(rel), b"{\"ok\":true}\n").unwrap();
        let entries = [
            rel,
            "Media/app_details.json",
            "App A/data.tar",
            "App A/backup.sh",
            "tools/bin",
            "appList.json",
            "app_details_bundle.tar.zst",
            "App A/x/app_details.json",
            "App A/.data_pending_2/file",
            "wifi/app_details.json",
            rel,
            ".apk_pending_9/a.apk",
            "App A/appList.json",
        ];
        let stream = entries
            .iter()
            .map(|r| format!("{}/{r}\n", root.display()))
            .collect::<String>();
        for save in [false, true] {
            let mut out = Vec::new();
            let mut s = Selection::new(&root, &mut out);
            for bytes in stream.as_bytes().chunks(7) {
                s.write_all(bytes).unwrap();
            }
            s.finish(tmp, save, "", tmp).unwrap();
            let expected = [1, 2, 12]
                .into_iter()
                .map(|i| format!("{}/{}\n", root.display(), entries[i]))
                .collect::<String>();
            assert_eq!(out, expected.as_bytes());
            let receipt = tmp.join(".nonstream_metadata_uploaded");
            assert_eq!(fs::read_to_string(&receipt).unwrap(), format!("{rel}\n"));
            fs::remove_file(receipt).unwrap();
            let saved = tmp.join(".nonstream_metadata_saved").join(rel);
            assert_eq!(saved.exists(), save);
            if save {
                assert_eq!(fs::read(saved).unwrap(), fs::read(root.join(rel)).unwrap());
            }
        }
    }
    #[test]
    fn exact_merge_only_and_error_before_receipt() {
        let temp = Scratch::make();
        let tmp = &temp.0;
        let root = tmp.join("source");
        let cache = tmp.join("cache");
        let mut input = String::new();
        for app in ["A", "B"] {
            let rel = format!("{app}/app_details.json");
            for p in [&root, &cache] {
                fs::create_dir_all(p.join(app)).unwrap();
            }
            fs::write(root.join(&rel), br#"{"new":1,"nested":{"b":3}}"#).unwrap();
            fs::write(cache.join(&rel), br#"{"old":2,"nested":{"a":4}}"#).unwrap();
            input.push_str(&format!("{}/{}\n", root.display(), rel));
        }
        let save = || {
            let mut s = Selection::new(&root, io::sink());
            s.write_all(input.as_bytes())?;
            s.finish(tmp, true, "A", &cache)
        };
        let receipt = tmp.join(".nonstream_metadata_uploaded");
        fs::write(cache.join("A/app_details.json"), b"{").unwrap();
        assert!(save().is_err());
        assert!(!receipt.exists());
        fs::write(
            cache.join("A/app_details.json"),
            br#"{"old":2,"nested":{"a":4}}"#,
        )
        .unwrap();
        save().unwrap();
        let saved = tmp.join(".nonstream_metadata_saved");
        let a: serde_json::Value =
            serde_json::from_slice(&fs::read(saved.join("A/app_details.json")).unwrap()).unwrap();
        assert_eq!(
            a,
            serde_json::json!({"old":2,"new":1,"nested":{"a":4,"b":3}})
        );
        assert_eq!(
            fs::read(saved.join("B/app_details.json")).unwrap(),
            fs::read(root.join("B/app_details.json")).unwrap()
        );
        let before = fs::read(&receipt).unwrap();
        fs::remove_file(root.join("B/app_details.json")).unwrap();
        std::os::unix::fs::symlink(
            cache.join("B/app_details.json"),
            root.join("B/app_details.json"),
        )
        .unwrap();
        assert!(save().is_err());
        assert_eq!(fs::read(receipt).unwrap(), before);
    }
    #[test]
    fn rejects_unframed_and_unsafe_names() {
        for unsafe_name in [
            b"../app_details.json".as_slice(),
            b"a\tb/app_details.json",
            b"x;rm/app_details.json",
        ] {
            assert!(classify(unsafe_name).is_err());
        }
        let mut selection = Selection::new(Path::new("/safe"), io::sink());
        assert!(selection.write_all(b"/other/file\n").is_err());
        selection.write_all(b"/safe/truncated").unwrap();
        assert!(selection
            .finish(Path::new("/"), false, "", Path::new("/"))
            .is_err());
    }
}

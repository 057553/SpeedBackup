//! Run-scoped remote listings. An empty inventory with a complete marker is a fact.
//! Never make absence decisions from a partial response or a different endpoint.
use super::{publish_file::publish_bytes_guarded, remote_maps};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
fn bad() -> io::Error {
    io::Error::other("invalid remote inventory")
}
fn clear(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    publish_bytes_guarded(bytes, path, Some(0o600), false, &mut || Ok(())).map(drop)
}
pub(super) struct Listing<'a> {
    tmp: &'a Path,
    kind: &'a str,
    base: &'a str,
    scope: String,
}
impl<'a> Listing<'a> {
    pub(super) fn new(
        tmp: &'a str,
        kind: &'a str,
        url: &str,
        root: &str,
        base: &'a str,
    ) -> io::Result<Self> {
        if !matches!(kind, "webdav" | "smb")
            || !Path::new(tmp).is_absolute()
            || root.is_empty()
            || root.contains(['\r', '\n', '\t'])
            || url.contains(['\r', '\n', '\t'])
            || !matches!(
                base,
                ".remote_webdav_classified" | ".restore_media_classified"
            )
        {
            return Err(bad());
        }
        Ok(Listing {
            tmp: Path::new(tmp),
            kind,
            base,
            scope: format!("{kind}\t{}\t{root}\n", url.strip_suffix('/').unwrap_or(url)),
        })
    }

    fn file(&self, suffix: &str) -> PathBuf {
        self.tmp.join(format!("{}.{suffix}", self.base))
    }
    fn marker(&self) -> PathBuf {
        self.tmp.join(format!(".remote_{}_last_list_ok", self.kind))
    }
    fn matches(&self) -> bool {
        self.kind == "webdav"
            && self.file("ok").is_file()
            && self.file("tsv").is_file()
            && fs::read_to_string(self.file("context")).is_ok_and(|s| s == self.scope)
    }
    pub(super) fn store(&self, source: &Path) -> io::Result<()> {
        if self.kind != "webdav" {
            return Err(bad());
        }
        let marker = self.file("ok");
        clear(&marker)?;
        let data = fs::read(source)?;
        let text = std::str::from_utf8(&data).map_err(|_| bad())?;
        if text.lines().filter(|s| !s.is_empty()).any(|line| {
            let mut fields = line.split('\t');
            let _kind = fields.next();
            fields
                .next()
                .is_none_or(|name| name.is_empty() || name.contains('\0'))
        }) {
            return Err(bad());
        }
        publish(&self.file("tsv"), &data)?;
        publish(&self.file("context"), self.scope.as_bytes())?;
        publish(&marker, b"")
    }
    pub(super) fn begin(&self) -> io::Result<()> {
        clear(&self.tmp.join(".remote_filelist_ok"))?;
        clear(&self.tmp.join(".remote_filelist.context"))?;
        clear(&self.marker())?;
        publish(&self.tmp.join(".remote_files"), b"")
    }
    fn reuse(&self) -> io::Result<()> {
        self.reuse_bound(None)
    }
    pub(super) fn reuse_bound(&self, key: Option<&[u8]>) -> io::Result<()> {
        let path = self.tmp.join(".remote_files");
        if self.kind == "smb" {
            remote_maps::reuse_snapshot(
                &self.tmp.join(".remote_smb_prescan").display().to_string(),
                &path,
                key,
            )?;
        } else {
            if !self.matches() {
                return Err(bad());
            }
            self.filter("rels", &path)?;
        }
        publish(&self.marker(), b"")
    }
    fn filter(&self, mode: &str, path: &Path) -> io::Result<()> {
        let rc = super::restore_helpers::cmd_webdav_classified_filter(&[
            mode.into(),
            self.file("tsv").display().to_string(),
            path.display().to_string(),
        ]);
        if rc != 0 {
            return Err(bad());
        }
        Ok(())
    }
    pub(super) fn finish(&self, ok: bool, http: &str) -> io::Result<(u16, bool, usize)> {
        let complete = ok && self.marker().is_file();
        let code = if self.kind == "webdav" {
            if complete {
                207
            } else {
                http.parse().unwrap_or(0)
            }
        } else {
            0
        };
        let inventory = self.tmp.join(".remote_files");
        let rows = if complete {
            let n = fs::read_to_string(&inventory)?
                .lines()
                .filter(|v| !v.is_empty())
                .count();
            publish(
                &self.tmp.join(".remote_filelist.context"),
                self.scope.as_bytes(),
            )?;
            publish(&self.tmp.join(".remote_filelist_ok"), b"")?;
            n
        } else {
            // Drop partial records even for readers that only check the list length.
            clear(&self.tmp.join(".remote_filelist_ok"))?;
            publish(&inventory, b"")?;
            0
        };
        Ok((code, code == 404, rows))
    }
}
pub(super) fn dispatch(args: &[String]) -> io::Result<()> {
    let [op, tmp, kind, url, root, base, extra @ ..] = args else {
        return Err(bad());
    };
    let l = Listing::new(tmp, kind, url, root, base)?;
    let context = l.tmp.join(".remote_filelist.context");
    let result = match (op.as_str(), extra) {
        ("store", [path]) => return l.store(Path::new(path)),
        ("context", []) if fs::read_to_string(&context)? == l.scope => return Ok(()),
        ("smb-match", [])
            if kind == "smb"
                && l.tmp.join(".remote_smb_prescan.tsv").is_file()
                && fs::read(l.tmp.join(".remote_smb_prescan.context"))?
                    == remote_maps::context()? =>
        {
            return Ok(())
        }
        ("bind", []) => return publish(&context, l.scope.as_bytes()),
        ("sizes", [out]) if l.matches() => return l.filter("sizes", Path::new(out)),
        ("reset", []) => return l.begin(),
        ("reuse", []) => {
            l.reuse()?;
            l.finish(true, "0")?
        }
        ("finish", [rc, http]) => l.finish(rc == "0", http)?,
        _ => return Err(bad()),
    };
    println!("{}\t{}\t{}", result.0, u8::from(result.1), result.2);
    Ok(())
}
pub(super) fn run(args: &[String]) -> i32 {
    i32::from(dispatch(args).is_err())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bound_smb_snapshot_is_one_shot_and_scope_checked() -> io::Result<()> {
        let tmp = std::env::temp_dir().join(format!("bound-snapshot-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        let path = tmp.join(".remote_smb_prescan");
        let scope = remote_maps::snapshot_key(b"smb\nshare\nuser\npass\nbase\n")?;
        let listing = Listing::new(
            tmp.to_str().ok_or_else(bad)?,
            "smb",
            "share",
            "base",
            ".remote_webdav_classified",
        )?;
        for (attempt, expected) in [(b"wrong".as_slice(), false), (scope.as_slice(), true)] {
            listing.begin()?;
            remote_maps::store_bound_snapshot(
                path.to_str().ok_or_else(bad)?,
                "App/data.tar.zst\t42\n",
                Some(&scope),
            )?;
            let success = listing.reuse_bound(Some(attempt)).is_ok();
            assert_eq!(success, expected);
            assert_eq!(listing.finish(success, "0")?.2, usize::from(expected));
            assert!(listing.reuse_bound(Some(&scope)).is_err());
        }
        fs::remove_dir_all(tmp)
    }
    #[test]
    fn scoped_empty_and_incomplete() -> io::Result<()> {
        let tmp = std::env::temp_dir().join(format!("remote-listing-{}", std::process::id()));
        fs::create_dir(&tmp)?;
        let listing = Listing {
            tmp: &tmp,
            base: ".remote_webdav_classified",
            kind: "webdav",
            scope: "webdav\thttp://example\tBackup\n".into(),
        };
        let input = tmp.join("source");
        fs::write(&input, b"")?;
        listing.begin()?;
        listing.store(&input)?;
        assert!(listing.matches());
        assert!(!Listing {
            scope: "other".into(),
            ..listing
        }
        .matches());
        listing.reuse()?;
        assert_eq!(listing.finish(true, "0")?, (207, false, 0));
        assert!(tmp.join(".remote_filelist_ok").exists());
        listing.begin()?;
        fs::write(tmp.join(".remote_files"), b"incomplete\n")?;
        assert_eq!(listing.finish(false, "404")?, (404, true, 0));
        assert_eq!(fs::metadata(tmp.join(".remote_files"))?.len(), 0);
        assert!(!tmp.join(".remote_filelist_ok").exists());
        fs::remove_dir_all(tmp)
    }
}

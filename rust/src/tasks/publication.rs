//! Publication follows archive validation and the metadata edit. A pending
//! event must not append the manifest twice when publication resumes.
use std::io::{self, Write};
use std::path::Path;

/// Probe at each receipt boundary. Never cache a clean result across a tar read.
/// An unreadable or substituted marker also prevents warning softening.
pub(crate) fn tainted(root: &Path, failed: bool) -> bool {
    failed || !root.is_absolute() || !root.is_dir() ||
    [".cgroup_freezer_tainted",".cgroup_attempt_failed",".cgroup_freezer_warning"].iter()
        .any(|leaf|!matches!(root.join(leaf).symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound))
}

#[derive(PartialEq, Debug)]
enum Step {
    Manifest,
    Marker,
    Record,
    Done,
}
pub(super) struct Receipt {
    pub(super) key: String,
    pub(super) input: String,
    pub(super) stored: String,
    step: Step,
}
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
impl Receipt {
    pub(super) fn new(
        key: String,
        input: String,
        stored: String,
        stream: bool,
    ) -> io::Result<Self> {
        let (folder, entry) = key.split_once('/').ok_or_else(invalid)?;
        if [folder, entry]
            .iter()
            .any(|s| matches!(*s, "" | "." | "..") || s.contains(['\0', '\n', '\r', '\t', '/']))
            || !stored.bytes().all(|b| b.is_ascii_digit())
            || stored.parse::<u64>().map_err(|_| invalid())? == 0
        {
            return Err(invalid());
        }
        Ok(Self {
            key,
            input,
            stored,
            step: if stream { Step::Record } else { Step::Manifest },
        })
    }
    pub(super) fn publish(
        &mut self,
        base: &Path,
        manifest: &mut impl FnMut(&str) -> io::Result<()>,
        record: impl FnOnce(&Self) -> io::Result<()>,
    ) -> io::Result<()> {
        let entry = base
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        let folder = base
            .parent()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str())
            .ok_or_else(invalid)?;
        let (owner, item) = self.key.split_once('/').ok_or_else(invalid)?;
        if item != entry || folder != owner {
            return Err(invalid());
        }
        if self.step == Step::Manifest {
            manifest(&self.key)?;
            self.step = Step::Marker;
        }
        if self.step == Step::Marker {
            let marker = base.with_file_name(format!("{entry}.tar.incomplete"));
            if let Err(e) = std::fs::remove_file(marker) {
                if e.kind() != io::ErrorKind::NotFound {
                    return Err(e);
                }
            }
            self.step = Step::Record;
        }
        if self.step == Step::Record {
            record(self)?;
            self.step = Step::Done;
        }
        Ok(())
    }
}

pub(super) fn append(mut file: std::fs::File, key: &str) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    file.write_all(format!("{key}\n").as_bytes())?;
    file.sync_data()
}

#[cfg(test)]
mod tests {
    #[test]
    fn guard_taint_is_rechecked_before_publication() -> std::io::Result<()> {
        use std::fs;
        let root = std::env::temp_dir().join(format!("sb-taint-{}", std::process::id()));
        fs::create_dir(&root)?;
        assert!(!super::tainted(&root, false));
        assert!(super::tainted(&root, true));
        for flag in [
            ".cgroup_freezer_tainted",
            ".cgroup_attempt_failed",
            ".cgroup_freezer_warning",
        ] {
            let path = root.join(flag);
            fs::write(&path, "")?;
            assert!(super::tainted(&root, false));
            fs::remove_file(&path)?;
            assert!(!super::tainted(&root, false));
        }
        fs::remove_dir(&root)?;
        assert!(super::tainted(&root, false));
        Ok(())
    }
    use super::*;
    #[test]
    fn stream_only_records_validated_bytes() -> io::Result<()> {
        let mut receipt = Receipt::new("App/user".into(), "12".into(), "8".into(), true)?;
        let mut recorded = String::new();
        receipt.publish(Path::new("App/user"), &mut |_| Err(invalid()), |r| {
            recorded = format!("{} {} {}", r.key, r.input, r.stored);
            Ok(())
        })?;
        assert_eq!(recorded, "App/user 12 8");
        let mut wrong = Receipt::new("Other/user".into(), "12".into(), "8".into(), true)?;
        assert!(wrong
            .publish(Path::new("App/user"), &mut |_| Ok(()), |_| Ok(()))
            .is_err());
        assert!(Receipt::new("App/user".into(), "12".into(), "0".into(), true).is_err());
        Ok(())
    }
    #[test]
    fn resumes_only_unfinished_steps() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("sb-receipt-{}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let base = dir.join("user");
        let key = format!(
            "{}/user",
            dir.file_name().ok_or_else(invalid)?.to_string_lossy()
        );
        let marker = dir.join("user.tar.incomplete");
        std::fs::write(&marker, b"pending")?;
        let mut r = Receipt::new(key.clone(), "200".into(), "170".into(), false)?;
        assert!(r
            .publish(&base, &mut |_| Err(invalid()), |_| Ok(()))
            .is_err());
        assert!(marker.is_file());
        let manifest = dir.join("manifest");
        assert!(r
            .publish(
                &base,
                &mut |key| append(std::fs::File::create(&manifest)?, key),
                |_| Err(invalid())
            )
            .is_err());
        assert!(!marker.exists());
        let mut events = 0;
        for _ in 0..2 {
            r.publish(&base, &mut |_| Err(invalid()), |_| {
                events += 1;
                Ok(())
            })?;
        }
        assert_eq!(std::fs::read_to_string(&manifest)?, format!("{key}\n"));
        assert_eq!(events, 1);
        std::fs::remove_file(manifest)?;
        std::fs::remove_dir(dir)
    }
    #[test]
    fn rejects_mismatched_receipts() -> io::Result<()> {
        for bad in ["App/../user", "../user", "App/", "App/.\n", "App/a\tb"] {
            assert!(Receipt::new(bad.into(), "1".into(), "1".into(), false).is_err());
        }
        for bad in ["App/apk", "Else/user"] {
            let mut r = Receipt::new(bad.into(), "1".into(), "1".into(), false)?;
            assert!(r
                .publish(Path::new("App/user"), &mut |_| Ok(()), |_| Ok(()))
                .is_err());
            assert_eq!(r.step, Step::Manifest);
        }
        Ok(())
    }
}

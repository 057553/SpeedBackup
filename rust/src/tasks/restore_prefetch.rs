//! One speculative APK tree. The owner joins the reader before releasing its directory.
use super::*;
use crate::speedscan::workflow;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::thread::JoinHandle;

pub(super) struct Plan {
    pub label: String,
    pub pkg: String,
    pub root: PathBuf,
    pub dir: PathBuf,
    pub archive: String,
    pub remote: bool,
    pub progress: bool,
}
pub(super) struct Slot {
    plan: Plan,
    scope: Scope,
    worker: Option<JoinHandle<Result>>,
    ready: bool,
}
impl Plan {
    fn source(&self) -> Result<String> {
        if self.remote {
            return Ok(self.archive.clone());
        }
        let (name, _) = self.archive.split_once(' ').ok_or_else(invalid)?;
        if !matches!(name, "apk.tar" | "apk.tar.zst") {
            return Err(invalid());
        }
        Ok(text(&self.dir.join(name))?.into())
    }
    pub(super) fn start(self, job: &Session) -> Result<Slot> {
        let meta = self.root.symlink_metadata()?;
        if !meta.is_dir()
            || meta.uid() != 0
            || meta.mode() & 0o777 != 0o700
            || self.root.parent() != Some(Path::new("/data/local/tmp"))
            || !self
                .root
                .file_name()
                .and_then(|x| x.to_str())
                .and_then(|x| x.strip_prefix(".speedbackup_apk_"))
                .is_some_and(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            return Err(invalid());
        }
        let source = self.source()?;
        let stamp = if self.remote {
            None
        } else {
            Some(
                self.archive
                    .split_once(' ')
                    .ok_or_else(invalid)?
                    .1
                    .to_owned(),
            )
        };
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = self.root.join(format!(
            "next.{:08x}",
            serial.wrapping_add(std::process::id())
        ));
        let mkdir = |p: &Path| fs::DirBuilder::new().mode(0o700).create(p);
        mkdir(&path)?;
        let scope = Scope(path.clone());
        mkdir(&path.join("tree"))?;
        let (tmp, work, debug, protocol, dir) = (
            job.tmp.to_owned(),
            job.work.to_owned(),
            job.debug.to_owned(),
            job.protocol.clone(),
            job.dir.clone(),
        );
        let progress = self.progress;
        let worker = std::thread::Builder::new().spawn(move || {
            let private = Scope::child(&path, "reader")?;
            let reader = Session {
                tmp: &tmp,
                work: &work,
                debug: &debug,
                root: &private.0,
                protocol,
                dir,
                accounting: Default::default(),
                sizes: Default::default(),
                dav_delete: Default::default(),
                resume: Default::default(),
                roots: Default::default(),
                restore_docs: Default::default(),
            };
            let tree = path.join("tree");
            let target = text(&tree)?;
            let prefix = path.join("source");
            let prefix = text(&prefix)?;
            extract::prepare(&reader, &source, target, prefix, stamp.as_deref(), progress)?;
            let mut found = false;
            for entry in fs::read_dir(&tree)? {
                let entry = entry?;
                if entry.path().extension().is_some_and(|v| v == "apk") {
                    if !entry.file_type()?.is_file() {
                        return Err(invalid());
                    }
                    found = true;
                }
            }
            if !found {
                return Err(invalid());
            }
            let state = crate::speedscan::restore_report::verify(&[
                target,
                prefix,
                "ignore",
                "ignore",
                "ignore",
                "0",
                text(&path)?,
                &std::process::id().to_string(),
                "0",
            ]);
            if matches!(state, "ok" | "limited") {
                Ok(())
            } else {
                Err(invalid())
            }
        })?;
        Ok(Slot {
            plan: self,
            scope,
            worker: Some(worker),
            ready: false,
        })
    }
}
impl Slot {
    pub(super) fn join(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.ready = matches!(worker.join(), Ok(Ok(())))
        }
    }
    pub(super) fn take(
        &mut self,
        label: &str,
        pkg: &str,
        dir: &Path,
        stream: bool,
        src: &str,
    ) -> Result<Option<PathBuf>> {
        self.join();
        let plan = &self.plan;
        if plan.label != label || plan.pkg != pkg || plan.dir != dir || plan.remote != stream {
            return Ok(None);
        }
        if stream {
            if src != plan.archive {
                return Ok(None);
            }
            if !self.ready {
                return Err(invalid());
            }
        } else if !self.ready || workflow::local_apk(dir).ok().as_ref() != Some(&plan.archive) {
            return Ok(None);
        }
        self.ready = false;
        Ok(Some(self.scope.0.join("tree")))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.join()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_matching_stream_is_terminal_and_stale_local_misses() -> Result {
        let base = Scope::child(&std::env::temp_dir(), "slot-test")?;
        let dir = base.0.clone();
        let plan = Plan {
            label: "A".into(),
            pkg: "a.b".into(),
            root: dir.clone(),
            dir: dir.clone(),
            archive: "A/apk.tar".into(),
            remote: true,
            progress: false,
        };
        let mut slot = Slot {
            plan,
            scope: base,
            worker: None,
            ready: false,
        };
        assert!(slot
            .take("A", "a.b", &dir, true, "A/apk.tar.zst")?
            .is_none());
        assert!(slot.take("A", "a.b", &dir, true, "A/apk.tar").is_err());
        slot.plan.remote = false;
        fs::write(dir.join("apk.tar"), b"a")?;
        slot.plan.archive = workflow::local_apk(&dir)?;
        slot.ready = true;
        fs::write(dir.join("apk.tar"), b"bc")?;
        assert!(slot.take("A", "a.b", &dir, false, "")?.is_none());
        slot.plan.archive = workflow::local_apk(&dir)?;
        assert!(slot.take("A", "a.b", &dir, false, "")?.is_some());
        assert!(slot.take("A", "a.b", &dir, false, "")?.is_none());
        Ok(())
    }
}

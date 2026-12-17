//! Resume only when the receipt, selected app and a fresh payload inventory agree.
use super::*;
use crate::speedscan::workflow::{self as journal, ResumeIndex};
use std::io::Read;

#[derive(Default)]
pub(super) struct Receipts {
    index: ResumeIndex,
    remote_listing: Option<Option<PathBuf>>,
}
struct Candidate {
    mode: &'static str,
    metadata: PathBuf,
    keys: Vec<String>,
    matches: String,
}
fn keys(raw: &str, app: &str) -> Result<Vec<String>> {
    if raw.len() > 65536 {
        return Err(invalid());
    }
    let mut keys = Vec::new();
    for key in raw.split('\n').filter(|s| !s.is_empty()) {
        let (label, entry) = key.split_once('/').ok_or_else(invalid)?;
        if label != app || entry.contains('/') || !journal::safe(key) || key.contains('\t') {
            return Err(invalid());
        }
        keys.push(key.into());
    }
    if keys.is_empty() {
        return Err(invalid());
    }
    Ok(keys)
}
fn local_files(root: &Path, keys: &[String]) -> bool {
    keys.iter().all(|key| {
        [".tar.zst", ".tar"].iter().any(|ext| {
            root.join(format!("{key}{ext}"))
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() > 0)
        })
    })
}
fn append(path: &Path, line: &str) -> Result {
    use std::os::unix::fs::OpenOptionsExt;
    let mut out = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(speedbackup_native_rs::O_NOFOLLOW_NATIVE)
        .open(path)?;
    out.write_all(format!("{line}\n").as_bytes())
}
fn scope(resume: &str) -> (PathBuf, PathBuf) {
    let env = crate::native_ui::env;
    (
        Path::new(&env("SPEEDBACKUP_FILES")).join(".speedbackup/resume"),
        PathBuf::from(resume),
    )
}
impl Receipts {
    fn candidate(
        &mut self,
        j: &Session,
        resume: &str,
        backup: &Path,
        pkg: &str,
        name: &str,
        mode: &'static str,
    ) -> Result<Candidate> {
        let (root, dir) = scope(resume);
        let local = backup.join(name).join("app_details.json");
        let receipt = journal::backup_receipt(
            &root,
            &dir,
            pkg,
            mode,
            (mode == "backup_local").then_some(local.as_path()),
        )?;
        let payloads = receipt.join("payloads");
        let mut raw = String::new();
        journal::read_regular(&payloads)?
            .take(65537)
            .read_to_string(&mut raw)?;
        let keys = keys(&raw, name)?;
        let matches = if mode == "backup_local" {
            if !local_files(backup, &keys) {
                return Err(invalid());
            }
            String::new()
        } else {
            let listing = if mode == "backup_stream" {
                j.tmp.join(".remote_files")
            } else {
                if !transfer::safe(name) {
                    return Err(invalid());
                }
                if self.remote_listing.is_none() {
                    let file = j.root.join("resume-inventory");
                    let base = backup_directory()?;
                    self.remote_listing = Some(j.list(&base, &file).ok().map(|_| file));
                }
                self.remote_listing
                    .as_ref()
                    .and_then(|v| v.clone())
                    .ok_or_else(invalid)?
            };
            let confirmed = self
                .index
                .select(text(&listing)?, &payloads)?
                .ok_or_else(invalid)?;
            let mut again = String::new();
            journal::read_regular(&payloads)?
                .take(65537)
                .read_to_string(&mut again)?;
            if again != raw {
                return Err(invalid());
            }
            confirmed
        };
        Ok(Candidate {
            mode,
            metadata: receipt.join("app_details.json"),
            keys,
            matches,
        })
    }
    pub(super) fn apply(
        &mut self,
        j: &Session,
        resume: &str,
        backup: &Path,
        pkg: &str,
        name: &str,
        stream: bool,
        per_app: bool,
    ) -> Result<bool> {
        let modes: &[&str] = if stream {
            &["backup_stream"]
        } else if j.protocol.is_empty() {
            &["backup_local"]
        } else {
            &["backup_remote", "backup_local"]
        };
        let candidate = modes
            .iter()
            .find_map(|mode| self.candidate(j, resume, backup, pkg, name, mode).ok());
        let Some(c) = candidate else {
            let (root, dir) = scope(resume);
            journal::invalidate_backup(&root, &dir, pkg)?;
            return Ok(false);
        };
        // Commit side effects only after the last presence check. Any later
        // error must stop the batch rather than replay an acknowledged upload.
        let changed = c.mode == "backup_remote"
            || (c.mode == "backup_local" && !j.protocol.is_empty() && !per_app);
        if changed {
            j.accounting.mark(j.tmp, None)?;
        }
        match c.mode {
            "backup_stream" => metadata_index::stage_one(j, name, pkg, &c.metadata)?,
            "backup_remote" => {
                let target = j.tmp.join(".nonstream_metadata_saved");
                real_dir(&target)?;
                real_dir(&target.join(name))?;
                let rel = format!("{name}/app_details.json");
                publish_file::publish(&c.metadata, &target.join(&rel), Some(0o600), false, None)?;
                append(&j.tmp.join(".nonstream_metadata_uploaded"), &rel)?;
                append(&j.tmp.join(".nonstream_uploaded_files"), &c.matches)?;
            }
            _ if !j.protocol.is_empty() && per_app => {
                transfer::upload_app(j, backup, name, Some((pkg, Path::new(resume))))?
            }
            _ if changed => append(&j.tmp.join(".changed_apps"), name)?,
            _ => {}
        }
        append(&j.tmp.join(".backup_manifest"), &c.keys.join("\n"))?;
        append(&j.tmp.join(".backup_done"), &format!("{name} {pkg}"))?;
        account(j, name, "skipped", "0", "resumed_committed_payloads")?;
        log(&format!(
            "OPERATION_RESUME_APP package={pkg} kind=backup action=skip-committed-payloads mode={}",
            c.mode
        ))?;
        ui_raw(
            "2",
            &format!("{name} {}", tr("已完成備份資料，繼續剩餘項目")),
        )?;
        Ok(true)
    }
}
pub(super) fn account(j: &Session, name: &str, state: &str, rc: &str, reason: &str) -> Result {
    let events = j.tmp.join(".backup_run.events");
    let plan = j.tmp.join(".backup_run.plan");
    if !present(&plan) || !events.is_file() {
        return Ok(());
    }
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis();
    crate::speedscan::backup_helpers::unstarted(
        &events,
        &plan,
        name,
        state,
        rc,
        reason,
        &ms.to_string(),
    )?;
    Ok(())
}
// A local archive is not complete until its metadata commit emits a
// success row. Pin the existing durable ledger across this app's writes.
pub(super) struct Window(Option<fs::File>);
impl Window {
    pub(super) fn begin(j: &Session, enabled: bool) -> Result<Self> {
        use std::io::{Seek, SeekFrom};
        if !enabled {
            return Ok(Self(None));
        }
        let mut file = match journal::read_regular(&j.tmp.join(".backup_run.events")) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self(None)),
            Err(e) => return Err(e),
        };
        file.seek(SeekFrom::End(0))?;
        Ok(Self(Some(file)))
    }
    pub(super) fn finish(self, name: &str) -> Result<Option<String>> {
        let Some(file) = self.0 else { return Ok(None) };
        let mut body = String::new();
        file.take(4 * 1024 * 1024 + 1).read_to_string(&mut body)?;
        committed(&body, name)
    }
}
fn committed(body: &str, name: &str) -> Result<Option<String>> {
    if body.len() > 4 * 1024 * 1024 || (!body.is_empty() && !body.ends_with('\n')) {
        return Err(invalid());
    }
    let mut confirmed = Vec::new();
    let mut pending = std::collections::BTreeSet::new();
    for row in body.lines() {
        let [key,app,kind,_attempt,state,_input,_output,_codec,_target,_at,rc,validation]:[&str;12]=row
            .split('\t').collect::<Vec<_>>().try_into().map_err(|_|error("invalid backup event layout"))?;
        if app != name {
            continue;
        }
        if key.strip_prefix(name).and_then(|k| k.strip_prefix('/')) != Some(kind) {
            return Err(invalid());
        }
        match state {
            "failed" | "blocked" => return Ok(None),
            "consider" | "begin" => {
                pending.insert(key);
            }
            "skipped" => {
                pending.remove(key);
            }
            "success" => {
                if rc != "0" || validation != "validated" {
                    return Ok(None);
                }
                pending.remove(key);
                confirmed.push(key);
            }
            _ => return Ok(None),
        }
    }
    if confirmed.is_empty() || !pending.is_empty() {
        return Ok(None);
    }
    let payloads = keys(&confirmed.join("\n"), name)?;
    Ok(Some(format!("{}\n", payloads.join("\n"))))
}
pub(super) fn save(
    j: &Session,
    resume: &str,
    pkg: &str,
    name: &str,
    stream: bool,
    folder: &Path,
    keys: &str,
) -> Result {
    let file = if stream {
        j.work.join(".stream_appdetails_bundle").join(name)
    } else {
        folder.to_owned()
    };
    let (_, dir) = scope(resume);
    journal::save_resume_receipt(
        &dir,
        pkg,
        &file.join("app_details.json"),
        if stream {
            "backup_stream"
        } else {
            "backup_local"
        },
        "",
        keys,
    )
}
#[test]
fn resume_requires_terminal_receipts_from_this_app() -> Result {
    let done = "App/user\tApp\tuser\t1\tsuccess\t4\t2\tzstd\tlocal\t123\t0\tvalidated\n";
    let wait = "App/apk\tApp\tapk\t2\tbegin\t-\t-\tzstd\tlocal\t122\t-\tpacking\n";
    assert_eq!(committed(done, "App")?.as_deref(), Some("App/user\n"));
    assert!(committed(&format!("{done}{wait}"), "App")?.is_none());
    assert!(committed(
        &format!("{done}{}", wait.replace("begin", "blocked")),
        "App"
    )?
    .is_none());
    assert_eq!(
        committed(&format!("{done}{}", wait.replace("App", "Other")), "App")?.as_deref(),
        Some("App/user\n")
    );
    assert!(committed(done.trim_end(), "App").is_err());
    assert!(committed(
        &done.replace("\t0\tvalidated", "\textra\t0\tvalidated"),
        "App"
    )
    .is_err());
    assert!(committed(&done.replace("validated", "pending"), "App")?.is_none());
    Ok(())
}
#[test]
fn exact_receipt_requirements() -> Result {
    assert!(keys("Other/user", "App").is_err());
    assert!(keys("App/../user", "App").is_err());
    assert!(keys("App/user\r\n", "App").is_err());
    let keys = keys("App/user\nApp/apk\n", "App")?;
    let tmp = Scope::child(&std::env::temp_dir(), "receipt-local")?;
    let app = tmp.0.join("App");
    fs::create_dir(&app)?;
    fs::write(app.join("user.tar"), "data")?;
    fs::write(app.join("apk.tar.zst"), "")?;
    assert!(!local_files(&tmp.0, &keys));
    fs::write(app.join("apk.tar.zst"), "payload")?;
    assert!(local_files(&tmp.0, &keys));
    Ok(())
}

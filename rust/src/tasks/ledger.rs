//! Run ledger for one serial controller or one pool worker. The worker owns
//! its scratch directory. Pool reconciliation merges the individual ledgers.
use super::*;
use crate::native_ui::env;
use std::{
    cell::Cell,
    os::unix::fs::OpenOptionsExt,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Selected,
    Running,
    Finished,
}
pub(in super::super) struct Journal<'a> {
    accounting: &'a Accounting,
    tmp: &'a Path,
    app: &'a str,
    pkg: &'a str,
    key: &'a str,
    source: &'a str,
    hint: &'a str,
    overlay: String,
    codec: String,
    attempt: Cell<u64>,
    state: Cell<State>,
    skip: Cell<&'static str>,
    failure: std::cell::RefCell<String>,
}
impl<'a> Journal<'a> {
    pub(super) fn new(
        j: &'a Session,
        app: &'a str,
        pkg: &'a str,
        key: &'a str,
        hint: &'a str,
        overlay: String,
        stream: bool,
    ) -> Result<Self> {
        if [app, key]
            .iter()
            .any(|s| matches!(*s, "" | "." | "..") || !clean(s) || s.contains(['\t', '/']))
        {
            return Err(invalid());
        }
        let codec = env("Compression_method");
        let source = if stream { j.protocol.as_str() } else { "local" };
        let codec = if app == "Media" && pkg.is_empty() {
            "tar".into()
        } else if codec.is_empty() {
            "zstd".into()
        } else {
            codec
        };
        if !clean(&codec) || codec.contains('\t') || !matches!(source, "local" | "smb" | "webdav") {
            return Err(invalid());
        }
        Ok(Self {
            accounting: &j.accounting,
            tmp: j.tmp,
            app,
            pkg,
            key,
            hint,
            overlay,
            codec,
            source,
            attempt: Cell::new(0),
            state: Cell::new(State::Selected),
            skip: Cell::new("not_repacked"),
            failure: std::cell::RefCell::new(
                if !pkg.is_empty() && matches!(key, "hma" | "thanox") {
                    "config_scan_failed".into()
                } else {
                    "entry_failed".into()
                },
            ),
        })
    }
    fn write(&self, event: &str, input: &str, stored: &str, rc: &str, reason: &str) -> Result {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .custom_flags(
                speedbackup_native_rs::O_NOFOLLOW_NATIVE | speedbackup_native_rs::O_NONBLOCK,
            )
            .open(self.tmp.join(".backup_run.events"))?;
        if !file.metadata()?.is_file() {
            return Err(invalid());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis();
        let (app, key, pkg, attempt) = (self.app, self.key, self.pkg, self.attempt.get());
        let numeric = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let input = if numeric(input) { input } else { "-" };
        let stored = if numeric(stored) { stored } else { "-" };
        let row=format!("{app}/{key}\t{app}\t{key}\t{attempt}\t{event}\t{input}\t{stored}\t{}\t{}\t{now}\t{rc}\t{reason}\n",self.codec,self.source);
        file.write_all(row.as_bytes())?;
        if event != "consider"
            && numeric(self.hint)
            && !self.overlay.is_empty()
            && self
                .overlay
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'.')
            && !pkg.is_empty()
            && pkg.len() <= 255
            && key.len() <= 64
            && crate::speedscan::process_helpers::is_valid_android_pkg(pkg)
        {
            if let Ok(raw) = fs::read_to_string("/proc/uptime") {
                if let Some(time) = raw.split_ascii_whitespace().next() {
                    crate::native_ui::archive_event(&format!("WEBUI_EVENT ARCHIVE_ENTRY\t{}\t{time}\t{pkg}/{key}\t{event}\t{}\t{attempt}\n",self.overlay,self.hint));
                }
            }
        }
        Ok(())
    }
    pub(in super::super) fn changed(&self) -> Result {
        self.accounting.mark(self.tmp, Some(self.app))
    }
    pub(in super::super) fn hint(&self) -> &str {
        self.hint
    }
    pub(in super::super) fn app(&self) -> &str {
        self.app
    }
    pub(in super::super) fn package(&self) -> &str {
        self.pkg
    }
    pub(in super::super) fn identity(&self) -> String {
        format!("{}/{}", self.app, self.key)
    }
    pub(in super::super) fn codec(&self) -> &str {
        &self.codec
    }
    pub(in super::super) fn matches(&self, identity: &str) -> bool {
        identity.split_once('/') == Some((self.app, self.key))
    }
    pub(super) fn consider(&self) -> Result {
        self.write("consider", "-", "-", "-", "selected")
    }
    pub(super) fn missing(&self) {
        self.skip.set("source_missing");
    }
    pub(super) fn ready(&self) {
        self.reason("entry_failed");
    }
    pub(in super::super) fn reason(&self, reason: &str) {
        if !reason.is_empty()
            && reason
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            self.failure.replace(reason.into());
        }
    }
    pub(in super::super) fn begin(&self) -> Result {
        if self.state.get() != State::Selected {
            return Err(invalid());
        }
        self.attempt.set(NEXT.fetch_add(1, Ordering::Relaxed));
        self.write("begin", "-", "-", "-", "packing")?;
        self.state.set(State::Running);
        Ok(())
    }
    pub(in super::super) fn retry(&self) -> Result {
        self.retry_reason("retry_changed_as_read")
    }
    pub(in super::super) fn retry_reason(&self, reason: &str) -> Result {
        if self.state.get() != State::Running {
            return Err(invalid());
        }
        self.write("failed", "-", "-", "1", reason)?;
        self.state.set(State::Selected);
        self.begin()
    }
    pub(in super::super) fn skipped(&self, reason: &'static str) -> Result {
        if self.state.get() != State::Selected {
            return Err(invalid());
        }
        self.write("skipped", "-", "-", "0", reason)?;
        self.state.set(State::Finished);
        Ok(())
    }
    pub(in super::super) fn success(&self, input: &str, stored: &str) -> Result {
        if self.state.get() != State::Running {
            return Err(invalid());
        }
        self.write("success", input, stored, "0", "validated")?;
        self.state.set(State::Finished);
        Ok(())
    }
    pub(super) fn close(&self, code: u8) -> Result<Option<String>> {
        match self.state.get() {
            State::Finished => return Ok(None),
            State::Selected if code == 0 => {
                self.skipped(self.skip.get())?;
                return Ok(None);
            }
            State::Selected => self.begin()?,
            State::Running => (),
        }
        let reason = if code == 0 {
            "validation_or_record_missing".into()
        } else {
            self.failure.borrow().clone()
        };
        self.write("failed", "-", "-", &code.max(1).to_string(), &reason)?;
        self.state.set(State::Finished);
        Ok(Some(reason))
    }
}

#[test]
fn retry_and_skip_reconcile() -> Result {
    let dir = Scope::child(&std::env::temp_dir(), "ledger")?;
    let tmp = &dir.0;
    let j = Session {
        tmp,
        root: tmp,
        work: tmp,
        debug: tmp,
        protocol: "webdav".into(),
        dir: String::new(),
        accounting: Default::default(),
        sizes: Default::default(),
        resume: Default::default(),
        dav_delete: Default::default(),
        roots: Default::default(),
        restore_docs: Default::default(),
    };
    let path = tmp.join(".backup_run.events");
    fs::write(&path, "")?;
    let user = Journal::new(&j, "App", "org.test", "user", "100", String::new(), false)?;
    user.consider()?;
    user.begin()?;
    assert!(user.skipped("bad").is_err());
    user.retry()?;
    user.success("100", "50")?;
    assert!(user.success("100", "50").is_err());
    assert_eq!(user.close(0)?, None);
    let timeline = Journal::new(&j, "App", "org.test", "timeline", "", String::new(), true)?;
    timeline.consider()?;
    timeline.skipped("no_timeline_history")?;
    let entries = crate::speedscan::backup_run::reduce(
        "DIR\tApp\tpkg\tuser\t100\n",
        &fs::read_to_string(path)?,
        "",
    )?;
    let entry = &entries["App/user"];
    assert_eq!((entry.failed_attempts, entry.output_bytes), (1, Some(50)));
    assert_eq!(entries["App/timeline"].state, "skipped");
    Ok(())
}

/// The first three columns are additive. The remaining columns are flags
/// or the worst status across workers, matching backup_pool::collect.
#[derive(Default)]
pub(in super::super) struct Accounting(
    Cell<[u64; 6]>,
    std::cell::OnceCell<String>,
    std::cell::RefCell<String>,
);
impl Accounting {
    pub(in super::super) fn add_audio(&self, rows: &str) -> Result {
        self.2
            .try_borrow_mut()
            .map_err(io::Error::other)?
            .push_str(rows);
        Ok(())
    }
    pub(in super::super) fn audio_summary(&self) -> Result {
        let rows = self.2.try_borrow().map_err(io::Error::other)?;
        if !rows.is_empty() {
            ui("2", "音訊播放中，已跳過的應用：")?;
            for row in rows.lines() {
                ui_raw("2", row)?;
            }
            log(&format!("AUDIO_PLAYBACK_SKIP_SUMMARY apps={rows}"))?;
        }
        Ok(())
    }
    pub(in super::super) fn plan(&self, id: String) -> Result {
        self.1.set(id).map_err(|_| error("duplicate archive plan"))
    }
    pub(super) fn overlay(&self) -> String {
        self.1
            .get()
            .cloned()
            .unwrap_or_else(|| env("SB_WORKER_PLAN"))
    }

    pub(in super::super) fn merge(&self, row: [u64; 6]) -> Result {
        let mut current = self.0.get();
        for (i, v) in row.into_iter().enumerate() {
            current[i] = if i < 3 {
                current[i].checked_add(v).ok_or_else(invalid)?
            } else {
                current[i].max(v)
            };
        }
        self.0.set(current);
        Ok(())
    }
    pub(in super::super) fn mark(&self, tmp: &Path, app: Option<&str>) -> Result {
        if let Some(label) = app {
            if label.is_empty() || !clean(label) || label.contains(['\t', '/']) {
                return Err(invalid());
            }
            metadata_index::merge_changes(&tmp.join(".changed_apps"), vec![label.into()])?;
        }
        self.merge([0, 0, 0, 1, 0, 0])
    }
    pub(super) fn count(&self, kind: &str) -> Result {
        self.merge(match kind {
            "add" => [0, 0, 1, 0, 0, 0],
            "update" => [1, 0, 0, 0, 0, 0],
            "same" => [0, 1, 0, 0, 0, 0],
            _ => return Err(invalid()),
        })
    }
    pub(super) fn changed(&self) -> bool {
        self.0.get()[3] != 0
    }
    pub(super) fn valid(&self) -> bool {
        let row = self.0.get();
        row[4] == 0 && row[5] == 0
    }
    pub(super) fn totals(&self) -> [String; 3] {
        let [a, b, c, ..] = self.0.get();
        [a, b, c].map(|v| v.to_string())
    }
    pub(super) fn commit_worker(&self, tmp: &Path) -> Result {
        let rows = self.2.try_borrow().map_err(io::Error::other)?;
        if !rows.is_empty() {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(tmp.join("audio-skips"))?;
            f.write_all(rows.as_bytes())?;
            f.sync_all()?;
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp.join("backup-counts"))?;
        let tail = FP_STATS.get().map(|s| s.encode()).unwrap_or_default();
        writeln!(
            f,
            "{}{tail}",
            self.0.get().map(|v| v.to_string()).join("\t")
        )?;
        f.sync_all()
    }
}
#[test]
fn pool_flags_and_totals_are_distinct() -> Result {
    let run = Accounting::default();
    run.merge([2, 3, 4, 1, 0, 2])?;
    run.merge([1, 1, 1, 1, 0, 1])?;
    assert_eq!(run.0.get(), [3, 4, 5, 1, 0, 2]);
    assert!(!run.valid());
    assert!(run.merge([u64::MAX, 0, 0, 0, 0, 0]).is_err());
    assert_eq!(run.0.get(), [3, 4, 5, 1, 0, 2]);
    Ok(())
}

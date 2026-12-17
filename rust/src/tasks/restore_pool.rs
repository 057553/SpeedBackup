//! Parallel local restore. Each child owns its process group and job directory.
//! The controller waits for every watcher before applying AppState in input order.
use super::*;
use crate::{
    eventwait::local_worker::{self, Worker},
    native_ui::{archive_event, env},
    speedscan::workflow,
};
use std::os::unix::process::CommandExt;

pub(super) fn progress(
    index: usize,
    pkg: &str,
    label: &str,
    key: &str,
    stage: &str,
    counts: &str,
) -> Result {
    if label.contains(['\r', '\n', '\t']) || key.contains(['\r', '\n', '\t']) {
        return Err(invalid());
    }
    let user = startup::user()?;
    archive_event(&format!("WEBUI_EVENT LOCAL_WORKER\trestore\t{index}\t{pkg}\t{label}\t{key}\t{stage}\t{counts}\t{user}\n"));
    Ok(())
}
pub(super) fn work(job: &Session, args: &[String]) -> Result {
    let [slot, dir, pkg, label, uid] = args else {
        return Err(invalid());
    };
    let index = slot.parse::<usize>().map_err(io::Error::other)?;
    if index == 0
        || index.to_string() != *slot
        || !workflow::valid_package(pkg)
        || !safe_label(label)
        || !uid.parse::<u32>().is_ok_and(|v| v > 0)
        || env("LOCAL_WORKER_PKG") != *pkg
        || Path::new(&env("SPEEDBACKUP_RUN_TMPDIR"))
            .join("local-restore")
            .join(slot)
            != job.tmp
        || env("LOCAL_POOL_JOB_DIR") != text(job.tmp)?
    {
        return Err(invalid());
    }
    let root = Path::new(dir);
    if !root.is_absolute()
        || !root.symlink_metadata()?.is_dir()
        || root.file_name().is_some_and(|v| v == "Media")
    {
        return Err(invalid());
    }
    let publish = |name: &str, body: String| {
        crate::speedscan::publish_file::publish_bytes_guarded(
            body.as_bytes(),
            &job.tmp.join(name),
            Some(0o600),
            false,
            &mut || Ok(()),
        )
    };
    publish(".pkg_uid", format!("{pkg}\t{uid}\n"))?;
    if !guard::restore_pool_allowed(job, pkg)? {
        return Err(invalid());
    }
    let mut items = Payloads::new(root, pkg, label);
    local_items(job, &mut items, Some(index))?;
    publish("payload.result", format!("{}\n", items.failures)).map(drop)
}

struct Row {
    worker: Worker,
    dir: PathBuf,
    label: String,
    trimmed: bool,
    started: Instant,
}
pub(super) struct Keys {
    uid: String,
    keys: String,
}
pub(super) struct Pool {
    path: PathBuf,
    limit: usize,
    total: usize,
    reported: Option<usize>,
    birth: String,
    rows: Vec<Row>,
    wave: String,
}
fn wait(worker: &mut Worker) -> Result<bool> {
    use std::time::Duration;
    let exit = crate::speedscan::command_lifecycle::ExitWait::new(worker.watcher_pid()?);
    let run = env("SPEEDBACKUP_RUN_TMPDIR");
    let marker = Path::new(&run).join(".restore-stream-cancel");
    // Arm before checking cancellation. Creation, rename and deletion of the
    // run directory all require the same admission check as before.
    let mut watch =
        speedbackup_native_rs::event_condition::PathWake::new(&[&marker, Path::new(&run)]);
    loop {
        if let Some(ok) = worker.poll()? {
            return Ok(ok);
        }
        if extract::cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let left = if exit.fd().is_some() {
            Duration::from_secs(30)
        } else {
            Duration::from_millis(20)
        };
        watch.wait(exit.fd(), left, false)?;
    }
}
impl Pool {
    pub(super) fn new(job: &Session, total: usize, limit: Option<&str>) -> Result<Self> {
        let mut p = Self {
            path: job.tmp.join("local-restore"),
            limit: 0,
            total,
            reported: None,
            birth: String::new(),
            rows: Vec::new(),
            wave: String::new(),
        };
        let Some(n) = limit.filter(|_| matches!(job.protocol.as_str(), "" | "none" | "local"))
        else {
            return Ok(p);
        };
        if !matches!(n, "2" | "3")
            || env("SPEEDBACKUP_RUN_TMPDIR_OWN") != "1"
            || job.tmp != Path::new(&env("SPEEDBACKUP_RUN_TMPDIR"))
        {
            return Ok(p);
        }
        let probe = (|| -> Result {
            p.birth = local_worker::init_backup(&p.path, n)?;
            let mut worker = p.launch(0, "", "", job.tmp, "", "")?;
            if !wait(&mut worker)? {
                return Err(invalid());
            }
            Ok(())
        })();
        if let Err(e) = probe {
            log(&format!(
                "RESTORE_LOCAL_SERIAL reason=worker_lease error={e}"
            ))?;
            return Ok(p);
        }
        p.limit = n.parse().map_err(io::Error::other)?;
        p.report(0);
        Ok(p)
    }
    fn launch(
        &self,
        index: usize,
        pkg: &str,
        label: &str,
        dir: &Path,
        uid: &str,
        key: &str,
    ) -> Result<Worker> {
        let slot = index.to_string();
        let home = self.path.join(&slot);
        let mut cmd = std::process::Command::new("/proc/self/exe");
        cmd.arg0("speedscan")
            .args([
                "remote-ops",
                "session",
                "restore-task",
                text(&home)?,
                text(&home)?,
                &env("SPEED_DEBUG_RUN_DIR"),
                "",
                "local-worker",
                &slot,
                text(dir)?,
                pkg,
                label,
                uid,
            ])
            .env("LOCAL_WORKER_PKG", pkg)
            .env("LOCAL_WORKER_UI_NAME", label.replace('\\', "\\\\"))
            .env("_RESTORE_STREAM", "0")
            .env("LOCAL_POOL_ACTIVE", "0")
            .env_remove("SPEEDBACKUP_TAR_WORKER");
        Worker::start(cmd, &self.path, index, pkg.into(), key.into(), &self.birth)
    }
    pub(super) fn active(&self) -> bool {
        self.limit > 0
    }
    pub(super) fn empty(&self) -> bool {
        self.rows.is_empty()
    }
    pub(super) fn before(&mut self, job: &Session, index: usize) -> Result {
        if self.active() {
            self.report(index.saturating_sub(1 + self.rows.len()));
            if self.rows.len() >= self.limit {
                self.flush(job)?
            }
        }
        Ok(())
    }
    fn report(&mut self, done: usize) {
        if self.reported.is_some_and(|n| n >= done) {
            return;
        }
        self.reported = Some(done);
        let total = self.total;
        archive_event(&format!(
            "WEBUI_EVENT LOCAL_RESTORE_COUNT\t{done}\t{total}\n"
        ));
        crate::native_ui::session_notify(
            "progress",
            &total.to_string(),
            &done.to_string(),
            &tr(&format!("恢復進度 {done}/{total}")),
        );
    }
    pub(super) fn admit(
        &mut self,
        job: &Session,
        dir: &Path,
        pkg: &str,
        uid: &str,
    ) -> Result<Option<Keys>> {
        if !self.active() {
            return Ok(None);
        }
        let plan = if !uid.is_empty() && guard::restore_pool_allowed(job, pkg).unwrap_or(false) {
            workflow::restore_row(&[
                pkg.into(),
                uid.into(),
                text(dir)?.into(),
                text(&job.tmp.join(".speedbackup_process_observer_batch_pkgs"))?.into(),
                text(&job.tmp.join(".speedbackup_process_observer_batch_tokens"))?.into(),
                self.wave.clone(),
                env("path2"),
                env("path3"),
                env("path"),
            ])
            .ok()
        } else {
            None
        };
        let parsed = plan
            .as_deref()
            .and_then(|v| v.lines().next())
            .and_then(|s| s.split_once(' '));
        if !matches!(parsed, Some(("admit", _))) {
            self.flush(job)?;
        }
        Ok(match parsed {
            Some(("admit" | "flush", keys)) if !keys.is_empty() => Some(Keys {
                uid: uid.into(),
                keys: keys.into(),
            }),
            _ => None,
        })
    }
    pub(super) fn submit(
        &mut self,
        index: usize,
        pkg: &str,
        label: &str,
        dir: &Path,
        plan: Keys,
        trimmed: bool,
        started: Instant,
    ) -> Result {
        if self.rows.len() >= self.limit
            || self.rows.last().is_some_and(|r| r.worker.index >= index)
        {
            return Err(invalid());
        }
        let worker = self.launch(index, pkg, label, dir, &plan.uid, &plan.keys)?;
        self.wave.push(' ');
        self.wave.push_str(&plan.keys);
        self.rows.push(Row {
            worker,
            dir: dir.into(),
            label: label.into(),
            trimmed,
            started,
        });
        progress(index, pkg, label, "-", "start", "-\t-\t-")
    }
    pub(super) fn flush(&mut self, job: &Session) -> Result {
        let mut results = Vec::new();
        let mut incomplete = false;
        for row in &mut self.rows {
            let success = match wait(&mut row.worker) {
                Ok(ok) => ok,
                Err(e) => {
                    incomplete = true;
                    eprintln!("restore wait {}: {e}", row.worker.package);
                    row.worker.cancel_and_wait();
                    results.push(1);
                    continue;
                }
            };
            let dir = self.path.join(row.worker.index.to_string());
            results.push(match finish::failures(&dir, u8::from(!success)) {
                Ok(v) => v,
                Err(_) => {
                    incomplete = true;
                    1
                }
            });
        }
        self.wave.clear();
        for (row, failures) in std::mem::take(&mut self.rows).into_iter().zip(results) {
            let pkg = &row.worker.package;
            let index = row.worker.index;
            let counted = job.restore_docs.failures.borrow().apps;
            let finalized = (|| -> Result<bool> {
                let lease = guard::RestoreGuard::pooled(job, pkg, &row.label, row.trimmed)?;
                let mut items = Payloads::new(&row.dir, pkg, &row.label);
                items.failures = failures;
                finish::complete(job, &lease, &items, None, &mut None, true)
            })();
            let ok = match finalized {
                Ok(ok) => ok,
                Err(e) => {
                    incomplete = true;
                    eprintln!("restore finalize {pkg}: {e}");
                    if job.restore_docs.failures.borrow().apps == counted {
                        let _ = job
                            .restore_docs
                            .failed(&row.label, 1, "finalize_failed", false);
                    }
                    false
                }
            };
            self.report(index);
            // Presentation errors must never discard later workers or charge an
            // already finalized app a second time.
            let display = (|| -> Result {
                progress(
                    index,
                    pkg,
                    &row.label,
                    "-",
                    if ok { "done" } else { "failed" },
                    "-\t-\t-",
                )?;
                let elapsed = row.started.elapsed().as_secs();
                ui_raw(
                    "2",
                    &backup::display::elapsed(
                        &format!(
                            "{}{}",
                            row.label,
                            if ok {
                                tr("恢復")
                            } else {
                                tr("恢復未完成")
                            }
                        ),
                        elapsed,
                    ),
                )?;
                ui(
                    "3",
                    &progress_line(
                        &index.to_string(),
                        &self.total.to_string(),
                        !env("SPEEDBACKUP_CONSOLE_DIR").is_empty(),
                    )?,
                )?;
                ui(
                    "1",
                    &format!(
                        "_________________{}___________________",
                        backup::display::total_time("已經")
                    ),
                )
            })();
            incomplete |= display.is_err();
        }
        if incomplete {
            Err(error("restore worker incomplete"))
        } else {
            Ok(())
        }
    }
    pub(super) fn end(&mut self, ok: bool) -> Result {
        if self.active() {
            if ok {
                self.report(self.total)
            }
            archive_event("WEBUI_EVENT LOCAL_WORKERS_END\trestore\n");
        }
        Ok(())
    }
}

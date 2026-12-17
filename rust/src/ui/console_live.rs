// One consumer per console. The same condition variable wakes output clients
// and the live publisher; binder calls and pipe writes never hold Output.
use super::*;

#[derive(Default)]
pub(super) struct Live {
    pub guardian_ready: bool,
    pub mode: String,
    pub generation: u64,
}
impl Live {
    pub fn begin(&mut self, kind: Option<&&str>) {
        self.generation = self.generation.wrapping_add(1);
        self.mode = kind.copied().unwrap_or("").to_owned();
    }
}

struct Publisher(std::process::Child);
impl Publisher {
    fn start() -> io::Result<Self> {
        let dex = std::env::current_exe()?.with_file_name("classes.dex");
        let child = Command::new("/system/bin/app_process")
            .current_dir("/")
            .env("CLASSPATH", dex)
            .args(["/system/bin", "com.xayah.dex.RootLiveUpdates"])
            .arg(speedbackup_native_rs::host_user().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        Ok(Self(child))
    }
    fn send(&mut self, frame: &str) -> io::Result<()> {
        let pipe = self.0.stdin.as_mut().ok_or_else(|| err("live pipe"))?;
        pipe.write_all(frame.as_bytes())?;
        pipe.write_all(b"\n")
    }
}
impl Drop for Publisher {
    fn drop(&mut self) {
        // Closing stdin also cleans up the notification if the supervisor dies.
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}

fn key(o: &Output) -> (u64, u64, Option<i32>) {
    (o.end, o.revision, o.rc)
}

pub(super) fn run(state: Arc<Shared>) {
    let mut seen = None;
    let mut generation = 0;
    let mut publisher: Option<Publisher> = None;
    let mut previous = String::new();
    let mut last: Option<Instant> = None;
    let mut icon = None;
    loop {
        let mut o = state
            .output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while seen == Some(key(&o)) && o.rc.is_none() {
            o = state
                .wake
                .wait(o)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let end = o.rc.is_some();
        if generation != o.live.generation || end || !o.operation_outcome.is_empty() {
            generation = o.live.generation;
            let inactive = o.live.mode.is_empty() || !o.operation_outcome.is_empty();
            if inactive {
                seen = Some(key(&o));
            }
            drop(o);
            publisher = None;
            previous.clear();
            last = None;
            icon = None;
            if end {
                return;
            }
            if inactive {
                continue;
            }
            seen = None;
            continue;
        }
        if !o.live.guardian_ready || o.live.mode.is_empty() {
            seen = Some(key(&o));
            continue;
        }
        // Leading edge is immediate. Coalesce a burst into its latest value,
        // waking early for completion and for a change of job.
        if let Some(t) = last {
            let remaining = Duration::from_millis(350).saturating_sub(t.elapsed());
            if !remaining.is_zero() {
                drop(
                    state
                        .wake
                        .wait_timeout_while(o, remaining, |x| {
                            x.rc.is_none()
                                && x.operation_outcome.is_empty()
                                && x.live.generation == generation
                        })
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                continue;
            }
        }
        seen = Some(key(&o));
        let current_icon = o.tracker.icon_revision;
        let telemetry = o.tracker.snapshot_json(
            console_progress::proc_uptime_secs(),
            icon != Some(current_icon),
        );
        let frame = format!(
            r#"{{"mode":{},"stopping":{},"data":{telemetry}}}"#,
            json(&o.live.mode),
            o.stop_status == "stopping"
        );
        drop(o);
        if previous == frame {
            continue;
        }
        last = Some(Instant::now());
        let result = (|| -> io::Result<()> {
            if publisher.is_none() {
                publisher = Some(Publisher::start()?);
            }
            publisher
                .as_mut()
                .ok_or(std::io::ErrorKind::InvalidData)?
                .send(&frame)
        })();
        match result {
            Ok(()) => {
                previous = frame;
                icon = Some(current_icon);
            }
            Err(e) => {
                console_diagnostic(format_args!("LIVE_UPDATE_WRITE {e}"));
                publisher = None;
                icon = None;
                previous.clear();
            }
        }
    }
}

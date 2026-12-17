//! Terminal speed test. Keep exclusive directory ownership even across interrupted transfers.
use super::{SmbBench, TargetCfg};
use crate::speedscan::{
    applist_web::session_text as tr,
    command_lifecycle::{self as life, OwnedChild, SignalWake},
    remote_probe::Scratch,
    shell_helpers, stream_bench,
};
use std::{
    env,
    fs::File,
    io::{self, Read, Result},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const SIZE: u64 = 5 * 1024 * 1024 * 1024;
fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
#[derive(Clone, Copy, PartialEq)]
enum Step {
    Create,
    Upload,
    Download,
    Delete,
    Remove,
}
struct Run<'a> {
    smb: Option<SmbBench>,
    args: &'a [String],
    connection: &'a TargetCfg,
    classpath: Option<&'a str>,
    warn: &'a dyn Fn(String),
    dir: String,
    owned: bool,
    wake: SignalWake,
}
impl Run<'_> {
    fn command(&self, step: Step) -> Result<Command> {
        let dir = &self.dir;
        if let Some(smb) = &self.smb {
            let action = match step {
                Step::Create => format!("mkdir \"{dir}\""),
                Step::Upload => format!("put - \"{dir}\\payload.bin\""),
                Step::Download => format!("get \"{dir}\\payload.bin\" -"),
                Step::Delete => format!("del \"{dir}\\payload.bin\""),
                Step::Remove => format!("rmdir \"{dir}\""),
            };
            return Ok(smb.command(&action, "60"));
        }
        // Managed streaming owns stdin, stdout and fd 4; cancellation must
        // reap the relay without replacing the caller's descriptors.
        let mut c = Command::new(env::current_exe()?);
        c.args(["unixsock", "webdav-managed", "request"])
            .args(self.args);
        c.env("SB_DAV_USER", &self.connection.user)
            .env("SB_DAV_PASSWORD", &self.connection.pass)
            .env("SB_DAV_BASE", &self.connection.url);
        if let Some(cp) = self.classpath {
            c.env("CLASSPATH", cp);
        }
        let rel = format!("{dir}/payload.bin");
        match step {
            Step::Create => c.args(["mkdirrel", dir]),
            Step::Upload => c.args(["putstdinmanagedrel", &rel, "direct", "skipParentMkdir"]),
            Step::Download => c.args(["getstdoutrel", &rel]),
            Step::Remove => c.args(["deleterel", dir]),
            Step::Delete => c.args(["deleterel", &rel]),
        };
        // The isolated relay writes its one status frame on fd 4.
        unsafe {
            c.pre_exec(|| {
                unsafe extern "C" {
                    fn dup2(old: i32, new: i32) -> i32;
                }
                if dup2(2, 4) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(c)
    }
    fn perform(&self, step: Step, size: u64) -> Result<u128> {
        let streaming = matches!(step, Step::Upload | Step::Download);
        let cleaning = matches!(step, Step::Delete | Step::Remove);
        if !cleaning {
            self.wake.check()?
        }
        let mut c = self.command(step)?;
        if self.smb.is_some() {
            c.env_remove("SB_DAV_USER")
                .env_remove("SB_DAV_PASSWORD")
                .env_remove("SB_DAV_BASE");
        }
        c.stdin(if step == Step::Upload {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(if step == Step::Download || self.smb.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
        life::parent_guard(&mut c);
        let start = Instant::now();
        let mut child = OwnedChild::spawn(&mut c)?;
        drop(c);
        let diagnostics = drain(child.stderr.take().ok_or_else(bad)?)?;
        let mut other = None;
        let meter = match step {
            Step::Upload => {
                let pipe = child.stdin.take().ok_or_else(bad)?;
                Some(thread::Builder::new().spawn(move || {
                    stream_bench::transfer(File::open("/dev/urandom")?, pipe, size, true)
                })?)
            }
            Step::Download => {
                let pipe = child.stdout.take().ok_or_else(bad)?;
                Some(
                    thread::Builder::new()
                        .spawn(move || stream_bench::transfer(pipe, io::sink(), size, false))?,
                )
            }
            _ => None,
        };
        if let Some(stdout) = child.stdout.take() {
            other = Some(drain(stdout)?)
        }
        let timeout = Duration::from_secs(if streaming { 86400 } else { 75 });
        let wait = if cleaning {
            life::wait_checked(&mut child, timeout, || Ok(()))
        } else {
            life::wait_events(&mut child, timeout, &[self.wake.fd()], || self.wake.check())
        };
        if wait.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let elapsed = start.elapsed().as_millis();
        let measured = meter.map(|m| m.join().map_err(|_| bad()).and_then(|r| r));
        let status = wait?;
        if let Some(result) = measured {
            if result? != size {
                return Err(bad());
            }
        }
        let mut log = diagnostics.join().map_err(|_| bad())??;
        if let Some(other) = other {
            log.extend(other.join().map_err(|_| bad())??)
        }
        if !status.success() || !verified(&log, self.smb.is_some(), step) {
            return Err(bad());
        }
        Ok(elapsed)
    }
    fn cleanup(&mut self) -> Result<()> {
        if !self.owned {
            return Ok(());
        }
        self.owned = false;
        let _ = self.perform(Step::Delete, 0);
        if self.perform(Step::Remove, 0).is_err() {
            (self.warn)(format!(
                "{}{}",
                tr("測速暫存清理失敗，請在目前設定的遠端目錄刪除："),
                self.dir
            ));
            return Err(bad());
        }
        Ok(())
    }
    fn measure(&mut self, size: u64) -> Result<String> {
        self.perform(Step::Create, 0).inspect_err(|_| {
            (self.warn)(format!(
                "{}{}",
                tr("無法確認遠端測速目錄建立成功，請檢查路徑與寫入權限；可能殘留："),
                self.dir
            ))
        })?;
        self.owned = true;
        let up = self.perform(Step::Upload, size)?;
        let down = self.perform(Step::Download, size)?;
        if up == 0 || down == 0 {
            return Err(bad());
        }
        self.cleanup()?;
        Ok(tr(&shell_helpers::remote_bench_report(
            size as f64,
            up as f64,
            down as f64,
        )))
    }
}
impl Drop for Run<'_> {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}
fn drain(mut pipe: impl Read + Send + 'static) -> Result<thread::JoinHandle<Result<Vec<u8>>>> {
    thread::Builder::new().spawn(move || {
        let mut out = Vec::new();
        pipe.by_ref().take(262145).read_to_end(&mut out)?;
        io::copy(&mut pipe, &mut io::sink())?;
        if out.len() > 262144 {
            return Err(bad());
        }
        Ok(out)
    })
}
fn verified(log: &[u8], smb: bool, step: Step) -> bool {
    let text = String::from_utf8_lossy(log);
    if smb {
        return !crate::smb_publisher::failed(log)
            && !["already exists", "file exists"]
                .iter()
                .any(|s| text.to_ascii_lowercase().contains(s));
    }
    let mut codes = text
        .lines()
        .filter_map(|l| l.split_once('|')?.0.parse::<u16>().ok());
    matches!(codes.next(),Some(code) if if step==Step::Create{code==201}else{(200..300).contains(&code)})
        && codes.next().is_none()
}
pub(crate) fn benchmark(
    protocol: &str,
    params: &[String],
    access: [&str; 3],
    classpath: Option<&str>,
    warn: &dyn Fn(String),
) -> Result<String> {
    let [url, user, pass] = access;
    let cfg = TargetCfg {
        protocol: protocol.into(),
        url: url.into(),
        user: user.into(),
        pass: pass.into(),
        ready: true,
        reason: String::new(),
    };
    let scratch = Scratch::new()?;
    let smb = match protocol {
        "smb" => {
            let exe = env::current_exe()?;
            Some(SmbBench::prepare(
                exe.parent().ok_or_else(bad)?,
                &scratch,
                &cfg,
            )?)
        }
        "webdav" if params.len() == 4 => None,
        _ => return Err(bad()),
    };
    let dir = format!(".speedbackup_speedtest_{}", super::random_hex()?);
    let mut run = Run {
        smb,
        args: params,
        connection: &cfg,
        classpath,
        warn,
        dir,
        owned: false,
        wake: SignalWake::install()?,
    };
    run.measure(SIZE)
}
pub(crate) fn terminal(args: &[String]) -> i32 {
    let result = (|| {
        let [protocol, params @ ..] = args else {
            return Err(bad());
        };
        let value = |k| env::var(k).map_err(|_| bad());
        benchmark(
            protocol,
            params,
            [
                &value("SB_DAV_BASE")?,
                &value("SB_DAV_USER")?,
                &value("SB_DAV_PASSWORD")?,
            ],
            None,
            &|line| println!("{line}"),
        )
    })();
    let sig = SignalWake::received();
    if sig != 0 {
        return 128 + sig;
    }
    match result {
        Ok(report) => {
            println!("{report}");
            0
        }
        Err(e) => {
            eprintln!("REMOTE_BENCH_FAILED {e}");
            1
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn create_requires_ownership() {
        assert!(!verified(
            b"NT_STATUS_OBJECT_NAME_COLLISION",
            true,
            Step::Create
        ));
        assert!(!verified(b"already exists", true, Step::Create));
        assert!(!verified(b"200|0|0|0|0|0|\n", false, Step::Create));
        assert!(verified(b"201|0|0|0|0|0|\n", false, Step::Create));
        assert!(!verified(b"201|0\n204|0\n", false, Step::Create));
    }
}

//! A single approved storage mapping is pinned across prepare, extraction,
//! repair and verification. A worker never asks Android to select a new mount.
use super::*;
use crate::unixsock::root_daemon_client::Client;

#[derive(Clone)]
pub(super) struct Mapping {
    user: String,
    pkg: String,
    kind: String,
    source: String,
    target: String,
    backing: String,
    backend: String,
    uid: String,
}
impl Mapping {
    fn parse(user: &str, pkg: &str, kind: &str, source: &str, raw: &str) -> Result<Self> {
        let p = external_plan(raw, user, pkg, kind)?;
        if !Path::new(source).is_absolute() || !clean(source) || source.contains('\t') {
            return Err(invalid());
        }
        Ok(Self {
            user: user.into(),
            pkg: pkg.into(),
            kind: kind.into(),
            source: source.into(),
            target: p.target.into(),
            backing: p.backing.into(),
            backend: p.backend.into(),
            uid: p.uid.into(),
        })
    }
    pub(super) fn plan(source: &str, user: &str, pkg: &str, kind: &str) -> Result<Self> {
        let reply = request(&[
            "plan".into(),
            user.into(),
            pkg.into(),
            kind.into(),
            source.into(),
        ])?;
        let raw = reply_text(reply, "plan", pkg, kind)?;
        let map = Self::parse(user, pkg, kind, source, &raw)?;
        log(&format!(
            "RESTORE_EXTERNAL_POLICY op=plan backend={} transport=dex",
            map.backend
        ))?;
        Ok(map)
    }
    pub(super) fn root(&self) -> Result<&Path> {
        Path::new(&self.target).parent().ok_or_else(invalid)
    }
    pub(super) fn wire(&self) -> String {
        [
            &self.user,
            &self.pkg,
            &self.kind,
            &self.source,
            &self.target,
            &self.backing,
            &self.backend,
            &self.uid,
        ]
        .map(String::as_str)
        .join("\t")
    }
    pub(super) fn decode(wire: &str) -> Result<Self> {
        let fields: Vec<_> = wire.split('\t').collect();
        let [user, pkg, kind, source, target, backing, backend, uid] = fields.as_slice() else {
            return Err(invalid());
        };
        Self::parse(
            user,
            pkg,
            kind,
            source,
            &format!("{target}\t{backing}\t{backend}\t{uid}\n"),
        )
    }
    fn check(&self, raw: &str) -> Result {
        let p = external_plan(raw, &self.user, &self.pkg, &self.kind)?;
        if (p.target, p.backing, p.backend, p.uid)
            != (&self.target, &self.backing, &self.backend, &self.uid)
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn mutate(&self, action: &str) -> Result {
        let response = request(&[
            format!("{action}-rpc"),
            self.user.clone(),
            self.pkg.clone(),
            self.kind.clone(),
            self.source.clone(),
            self.target.clone(),
            self.backing.clone(),
            self.uid.clone(),
        ])?;
        self.check(&reply_text(response, action, &self.pkg, &self.kind)?)
    }
    pub(super) fn prepare(&self, user: &str, pkg: &str, kind: &str, dest: &str) -> Result {
        if self.user != user
            || self.pkg != pkg
            || self.kind != kind
            || self.root()? != Path::new(dest)
        {
            return Err(invalid());
        }
        self.mutate("prepare")
    }
    pub(super) fn repair(&self) -> Result {
        self.mutate("repair")
    }
}
fn request(args: &[String]) -> Result<crate::unixsock::root_daemon_client::Reply> {
    let socket = crate::native_ui::env("SB_ROOT_SOCKET");
    Client { socket: &socket }
        .args("hiddenapi", "externalRestorePolicy", args)
        .map_err(|_| error("external storage policy transport failed"))
}
fn reply_text(
    reply: crate::unixsock::root_daemon_client::Reply,
    action: &str,
    pkg: &str,
    kind: &str,
) -> Result<String> {
    if reply.code != 0 {
        let code = if reply.body.starts_with(b"EXTERNAL_POLICY_PATH_TOO_LONG") {
            "path_too_long"
        } else {
            "rejected"
        };
        return Err(error(&format!("{code} {action} {pkg}/{kind}")));
    }
    String::from_utf8(reply.body).map_err(|_| invalid())
}

pub(super) fn failure(e: &io::Error) -> Result {
    let detail = e.to_string();
    let msg = if detail.starts_with("path_too_long ") {
        "外部資料路徑過長，為避免系統儲存服務卡死已停止此項恢復"
    } else {
        "外部資料安全檢查或權限處理失敗，請查看本輪錯誤紀錄"
    };
    ui_raw("0", &format!("{} ({detail})", tr(msg)))
}

// Never send console requests from the repair thread. The main writer owns
// the session pipe until the join. Drop joins on every early return.
struct Completed {
    key: String,
    repair: Result,
    verification: &'static str,
    elapsed: u128,
}
#[derive(Default)]
pub(super) struct Tail(Option<std::thread::JoinHandle<Completed>>);
impl Drop for Tail {
    fn drop(&mut self) {
        if let Some(thread) = self.0.take() {
            let _ = thread.join();
        }
    }
}
impl Tail {
    pub(super) fn launch(&mut self, map: Mapping, prefix: &str, keep: bool) -> Result {
        if self.0.is_some() {
            map.repair()?;
            return Err(invalid());
        }
        let fallback = map.clone();
        let prefix = prefix.to_owned();
        let worker = std::thread::Builder::new()
            .name("restore-repair".into())
            .spawn(move || {
                let started = Instant::now();
                let repair = map.repair();
                let verification = if repair.is_ok() {
                    verify(&map, &prefix, keep).unwrap_or("failed")
                } else {
                    "failed"
                };
                Completed {
                    key: map.kind,
                    repair,
                    verification,
                    elapsed: started.elapsed().as_millis(),
                }
            });
        match worker {
            Ok(handle) => {
                self.0 = Some(handle);
                Ok(())
            }
            Err(_) => {
                fallback.repair()?;
                Err(invalid())
            }
        }
    }
    pub(super) fn join(&mut self) -> Result<Option<String>> {
        let Some(handle) = self.0.take() else {
            return Ok(None);
        };
        let result = handle
            .join()
            .map_err(|_| error("external repair worker failed"))?;
        let ok = result.repair.is_ok() && matches!(result.verification, "ok" | "limited");
        log(&format!(
            "RESTORE_STREAM_TAIL_JOIN payload={} rc={} elapsedMs={} state={}",
            result.key,
            u8::from(!ok),
            result.elapsed,
            result.verification
        ))?;
        if let Err(e) = result.repair {
            failure(&e)?;
        } else if result.verification != "ok" {
            let _ = super::verification_status(result.verification);
        }
        Ok((!ok).then(|| format!("{}:external_finish", result.key)))
    }
}
fn verify(map: &Mapping, prefix: &str, keep: bool) -> Result<&'static str> {
    let base = Path::new(prefix).parent().ok_or_else(invalid)?;
    let pid = Path::new(prefix)
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix("restore_source_"))
        .and_then(|s| s.split_once('_'))
        .map_or("", |v| v.0);
    Ok(crate::speedscan::restore_report::verify(&[
        text(map.root()?)?,
        prefix,
        "ignore",
        "ignore",
        "ignore",
        "0",
        text(base)?,
        pid,
        if keep { "1" } else { "0" },
    ]))
}
#[test]
fn bind_mount_and_user_through_worker() -> Result {
    let target = "/data/media/0/Android/data/com.test";
    let row = format!("{target}\t{target}\tvold\t10321\n");
    let map = Mapping::parse("0", "com.test", "data", "/backup/App/data.tar", &row)?;
    let worker = Mapping::decode(&map.wire())?;
    worker.check(&row)?;
    assert!(worker.check(&row.replace("10321", "10322")).is_err());
    assert!(worker.check(&row.replace("vold", "derived")).is_err());
    assert!(worker
        .prepare("1", "com.test", "data", "/data/media/0/Android/data")
        .is_err());
    assert!(Mapping::decode(&(map.wire() + "\tmore")).is_err());
    Ok(())
}

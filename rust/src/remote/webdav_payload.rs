//! Stream plan and postconditions for a single managed WebDAV request.
//! Only upload responses are retained. GET bytes flow directly to stdout.
use super::{env, failure, Runtime};
use crate::speedscan::{
    publish_file::publish_bytes_guarded,
    remote_helpers::remote_entry,
    shell_helpers::{tcp_counters, tcp_delta},
};
use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

fn append(path: &Path, line: &str) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(f, "{line}")
}
use crate::speedscan::remote_helpers::webdav_receipt as receipt_path;
fn cache_key(base: &str, rel: &str) -> Option<String> {
    Some(format!("{base}\t{}", rel.rsplit_once('/')?.0))
}
fn put_mode(tmp: &Path, base: &str, sub: &str, rel: &str, staged: bool) -> &'static str {
    if staged {
        return "staged";
    }
    if ["messages", "calls"]
        .iter()
        .any(|v| rel.ends_with(&format!("/communications/{v}.current")))
    {
        return "atomic";
    }
    let list = tmp.join(".remote_files");
    let context = format!("webdav\t{base}\t{sub}");
    if !sub.is_empty()
        && tmp.join(".remote_filelist_ok").is_file()
        && list.metadata().is_ok_and(|m| m.len() > 0)
        && fs::read_to_string(tmp.join(".remote_filelist.context"))
            .is_ok_and(|v| v.lines().next() == Some(&context))
        && rel
            .strip_prefix(sub)
            .and_then(|s| s.strip_prefix('/'))
            .is_some_and(|inner| matches!(remote_entry(&list, inner, false), Ok(false)))
    {
        return "known-missing";
    }
    "auto"
}
fn counters() -> Option<String> {
    tcp_counters(Path::new("/proc/net/snmp"), Path::new("/proc/net/netstat"))
        .ok()
        .map(|v| v.join("\n"))
}
#[derive(Default)]
pub(super) struct Receipt(Vec<u8>);
impl Write for Receipt {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.len() > 1024 * 1024 - self.0.len() {
            return Err(failure("oversize WebDAV receipt"));
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
pub(super) struct Payload {
    pub(super) params: Vec<OsString>,
    rel: String,
    sub: String,
    upload: bool,
    id: String,
    mode: String,
    cache: PathBuf,
    key: Option<String>,
    ticket: String,
    retry: String,
    before: Option<String>,
    started: u64,
    pub(super) receipt: Option<Receipt>,
}
impl Payload {
    pub(super) fn plan(runtime: &Runtime<'_>, action: &str, args: &[OsString]) -> io::Result<Self> {
        let [rel, id, sub, ticket, retry, cache, selection] = args else {
            return Err(failure("invalid stream arguments"));
        };
        let string = |s: &OsString| {
            s.clone()
                .into_string()
                .map_err(|_| failure("invalid stream text"))
        };
        let rel = string(rel)?;
        let sub = string(sub)?;
        let id = string(id)?;
        let ticket = string(ticket)?;
        let retry = string(retry)?;
        if rel.is_empty()
            || rel.contains(['\t', '\r', '\n'])
            || rel.starts_with('/')
            || rel.split('/').any(|v| matches!(v, "." | ".."))
        {
            return Err(failure("unsafe stream path"));
        }
        let upload = action == "upload";
        let base = env("SB_DAV_BASE", "");
        let cache = PathBuf::from(cache);
        let key = cache_key(&base, &rel);
        let mut mode = String::new();
        let mut params = Vec::<OsString>::new();
        if upload {
            mode = put_mode(runtime.dir, &base, &sub, &rel, !ticket.is_empty()).into();
            let skip = key.as_ref().is_some_and(|k| {
                fs::read_to_string(&cache).is_ok_and(|v| v.lines().any(|l| l == k))
            });
            let parent = if skip {
                "skipParentMkdir"
            } else {
                "ensureParentMkdir"
            };
            params.extend(["putstdinmanagedrel", &rel, &mode, parent, &id].map(OsString::from));
            if !ticket.is_empty() {
                match fs::remove_file(&ticket) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
            let result = receipt_path(runtime.dir, &rel)?;
            match fs::remove_file(result) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        } else {
            params.extend(["getstdoutrel", &rel].map(OsString::from));
            if !selection.is_empty() || !id.is_empty() {
                params.extend([selection.clone(), id.clone().into()])
            }
        }
        let before = if id.is_empty() { None } else { counters() };
        Ok(Self {
            params,
            rel,
            sub,
            upload,
            id,
            mode,
            cache,
            key,
            ticket,
            retry,
            before,
            started: super::now(),
            receipt: upload.then(Receipt::default),
        })
    }
    pub(super) fn finish(
        &self,
        runtime: &Runtime<'_>,
        status: &str,
        length: &str,
        rc: i32,
    ) -> io::Result<i32> {
        let tmp = runtime.dir;
        if let Some(before) = &self.before {
            let delta =
                counters().map_or_else(|| "counters=unavailable".into(), |v| tcp_delta(before, &v));
            let direction = if self.upload { "upload" } else { "download" };
            let bytes = if self.upload { "unknown" } else { length };
            let _=append(Path::new(&env("SB_DAV_TCP_LOG","")),&format!("id={} direction={direction} protocol=webdav endpoint={} port={} startMs={} endMs={} transportRc={rc} http={status} expectedBodyBytes={bytes} scope=android_netns {delta}",self.id,env("REMOTE_HOST","unknown"),env("REMOTE_PORT","unknown"),self.started,super::now()));
        }
        if let Some(Receipt(data)) = &self.receipt {
            let publish = |path: &Path| {
                publish_bytes_guarded(data, path, Some(0o600), false, &mut || Ok(())).map(drop)
            };
            if !self.ticket.is_empty() {
                publish(Path::new(&self.ticket))?
            }
            publish(&receipt_path(tmp, &self.rel)?)?;
            if rc == 0 {
                if self.ticket.is_empty() {
                    let list = tmp.join(".remote_files");
                    let inner = self
                        .rel
                        .strip_prefix(&self.sub)
                        .and_then(|v| v.strip_prefix('/'))
                        .unwrap_or(&self.rel);
                    if list.is_file() {
                        let _ = remote_entry(&list, inner, true);
                    }
                }
                if let Some(key) = &self.key {
                    let _ = append(&self.cache, key);
                }
            } else if self.mode == "staged"
                && !self.retry.is_empty()
                && data
                    .split(|b| *b == b'\n')
                    .any(|v| v == b"SBRETRY_PREPUBLISH")
            {
                fs::write(&self.retry, b"")?;
            }
        } else {
            if rc != 0 && status == "404" {
                let _ = append(&tmp.join(".stream_download_remote_missing"), &self.rel);
            }
            if rc == 0
                && length == "0"
                && (self.rel.ends_with(".tar") || self.rel.ends_with(".tar.zst"))
            {
                return Ok(98);
            }
        }
        Ok(rc)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staging_overrides_discovery() {
        let tmp = Path::new("/nonexistent/sb");
        let rel = "backup/communications/calls.current";
        assert_eq!(put_mode(tmp, "b", "backup", rel, true), "staged");
        assert_eq!(put_mode(tmp, "b", "backup", rel, false), "atomic");
        assert_eq!(
            put_mode(tmp, "b", "backup", "backup/data.tar", false),
            "auto"
        );
        let long = "x".repeat(181);
        assert_ne!(
            receipt_path(tmp, &format!("{long}A")).ok(),
            receipt_path(tmp, &format!("{long}B")).ok()
        );
        assert_ne!(
            receipt_path(tmp, "a/備份.tar").ok(),
            receipt_path(tmp, "a/__.tar").ok()
        );
    }
}

//! Only the parent may publish a staged object, after the archive producer succeeded.
use super::{control, env, failure, reason, Request, Runtime, Started};
use crate::speedscan::{
    publish_file::publish_bytes_guarded, remote_helpers::webdav_receipt, sha256_reader_hex,
};
use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::Path,
    time::{Duration, Instant},
};
#[derive(Debug)]
struct Ticket<'a> {
    part: &'a str,
    name: &'a str,
    bytes: &'a str,
    digest: &'a str,
    validator: &'a str,
    id: &'a str,
}
fn ticket(text: &str) -> io::Result<Ticket<'_>> {
    let bad = || failure("invalid staged receipt");
    let mut rows = text.lines().filter(|l| l.starts_with("SBSTAGED\t"));
    let row = rows.next().ok_or_else(bad)?;
    let fields = row.split('\t').collect::<Vec<_>>();
    let ["SBSTAGED", "2", part, name, bytes, digest] = fields.as_slice() else {
        return Err(bad());
    };
    let id = part
        .strip_prefix(*name)
        .and_then(|v| v.strip_prefix(".part."))
        .ok_or_else(bad)?;
    if rows.next().is_some()
        || name.is_empty()
        || name.starts_with('/')
        || name.contains(['\r', '\0'])
        || name.split('/').any(|v| matches!(v, "." | ".."))
        || !crate::smb_publisher::valid_owned_part(&format!(".speedbackup_{id}.part"))
        || !bytes.bytes().all(|v| v.is_ascii_digit())
        || bytes.parse::<u64>().is_err()
        || digest.len() != 64
        || !digest.bytes().all(|v| v.is_ascii_hexdigit())
    {
        return Err(bad());
    }
    let mut validators = text
        .lines()
        .filter_map(|line| line.strip_prefix("SBVALIDATOR\t1\t"));
    let validator = validators.next().unwrap_or("-");
    if validators.next().is_some()
        || (validator != "-"
            && (validator.len() != 64 || !validator.bytes().all(|c| c.is_ascii_hexdigit())))
    {
        return Err(bad());
    }
    Ok(Ticket {
        part,
        name,
        bytes,
        digest,
        validator,
        id,
    })
}
fn save(path: &Path, data: &str) -> io::Result<()> {
    publish_bytes_guarded(data.as_bytes(), path, Some(0o600), false, &mut || Ok(())).map(drop)
}
struct Client<'a, 'b> {
    runtime: &'a Runtime<'b>,
    auth: [OsString; 3],
    started: Started,
    status: String,
    detached: bool,
    readback_available: bool,
    pending: bool,
    move_uncertain: bool,
    preflight_failed: bool,
}
fn cancel_path(dir: &Path) -> std::path::PathBuf {
    let run = env("SPEEDBACKUP_RUN_TMPDIR", "");
    if run.is_empty() { dir } else { Path::new(&run) }.join(".restore-stream-cancel")
}
fn cancelled(dir: &Path) -> bool {
    !dir.is_dir()
        || !matches!(cancel_path(dir).symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound)
}
fn backoff(dir: &Path, delay: Duration, blocked: impl Fn() -> bool) -> io::Result<()> {
    let deadline = Instant::now() + delay;
    let cancel = cancel_path(dir);
    let fatal = dir.join(".remote_stream_fatal");
    let net = std::path::PathBuf::from(env("REMOTE_NETWATCH_FLAG", ""));
    let mut paths = vec![cancel.as_path(), fatal.as_path()];
    if net.is_absolute() {
        paths.push(net.as_path());
    }
    let mut watch = speedbackup_native_rs::event_condition::PathWake::new(&paths);
    loop {
        if cancelled(dir) || blocked() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        watch.wait(None, left, false)?;
    }
}
impl Client<'_, '_> {
    fn marker(&self, t: &Ticket<'_>) -> io::Result<()> {
        let base = self.auth[2].to_string_lossy();
        let user = self.auth[0].to_string_lossy();
        let scope = format!("{base}\0{user}\0");
        let key = sha256_reader_hex(format!("{scope}{}", t.name).as_bytes())?;
        let scope = sha256_reader_hex(scope.as_bytes())?;
        let root = Path::new(&env("SPEEDBACKUP_FILES", "")).join(".speedbackup/upload-cleanup/dav");
        fs::create_dir_all(&root)?;
        let path = root.join(format!("{scope}.{key}.{}", t.id));
        if path.try_exists()? {
            return Ok(());
        }
        let lan = fs::read_to_string(self.runtime.dir.join(".owned-part-lan")).unwrap_or_default();
        let suffix = lan
            .lines()
            .next()
            .filter(|v| !v.is_empty())
            .map(|v| format!("\t{v}"))
            .unwrap_or_default();
        // Keep the job/LAN header intact for the cleanup scheduler. Paths
        // cannot contain newlines. Older readers fail the path hash safely.
        let pending = if !self.pending {
            ""
        } else if large_object(t.bytes) {
            "\nMOVE_PENDING_LARGE"
        } else {
            "\nMOVE_PENDING"
        };
        save(
            &path,
            &format!(
                "{}{suffix}\n{}{pending}",
                self.runtime.dir.display(),
                t.name
            ),
        )
    }
    fn send(&mut self, op: &str, fields: &[&str]) -> bool {
        self.status = "0".into();
        self.move_uncertain = false;
        self.preflight_failed = false;
        if op != "cleanownedpartrel" && cancelled(self.runtime.dir) {
            self.detached = true;
            return false;
        }
        if self.runtime.blocked() {
            return false;
        }
        let Some(req) = Request::authenticated(
            op,
            &self.auth,
            &fields.iter().map(OsString::from).collect::<Vec<_>>(),
        ) else {
            return false;
        };
        let Ok(started) = self.runtime.ensure(None) else {
            return false;
        };
        if started.pid != 0 {
            self.started.pid = started.pid
        }
        if started.watch != 0 {
            self.started.watch = started.watch
        }
        if self.runtime.blocked() {
            return false;
        }
        let Ok(_lease) = self.runtime.transfer_lease() else {
            return false;
        };
        let mut reply = Vec::new();
        let recovery = op == "recoverownedpartrel";
        let Ok((code, _)) = req.exchange(self.runtime.ep.socket, Some(&mut reply)) else {
            // A lost daemon reply may hide both a GET and an outstanding MOVE.
            self.readback_available &= !recovery;
            self.move_uncertain = op != "cleanownedpartrel";
            self.pending |= self.move_uncertain;
            return false;
        };
        let stat_only = recovery && reply == b"SB_STAT_FAILED";
        let not_sent = stat_only || reply == b"SB_NOT_SENT" || reply == b"SB_NOT_SENT_GET_USED";
        // reconcileStage switches to the destination only when the source
        // is gone. Missing at both URLs can be transient during an async MOVE,
        // but must not grant a fresh pre-connect retry window after a lock.
        let missing = stat_only && matches!(code.as_str(), "404" | "410");
        if missing {
            eprintln!("WEBDAV_PUBLISH_BOTH_MISSING http={code}");
        }
        self.preflight_failed = not_sent && !missing;
        if recovery {
            self.readback_available &=
                stat_only || reply == b"SB_NO_GET" || reply == b"SB_NOT_SENT";
        }
        self.move_uncertain =
            !not_sent && matches!(code.as_str(), "0" | "000" | "202" | "408" | "502" | "504");
        self.status = if recovery && code == "424" && reply == b"SB_FINAL_UNVERIFIED" {
            "604".into() // local control status, never an HTTP response
        } else {
            code
        };
        if op == "cleanownedpartrel" {
            return self
                .status
                .parse::<u16>()
                .is_ok_and(|v| (200..300).contains(&v));
        }
        self.pending |= pending_move(&self.status);
        move_confirmed(&self.status)
    }
    fn reconnect(&mut self) -> io::Result<()> {
        let binding = env("_TRANSFER_BINDING", "");
        if binding.is_empty() {
            return Ok(());
        }
        let url = crate::speedscan::remote_health::await_transfer(
            Path::new(&env("conf_path", "")),
            Path::new(&env("SPEEDBACKUP_REMOTE_HEALTH_DIR", "")),
            &binding,
        )?;
        let (host, _) = crate::speedscan::remote_control::endpoint("webdav", &url)?;
        let base = url.strip_suffix('/').unwrap_or(&url);
        // Auto discovery pins the selected server identity in await_transfer.
        // Manual destinations additionally require the same interface and peer.
        if env("remote_address_mode", "manual") != "auto" {
            if self.auth[2] != base {
                return Err(failure("destination changed"));
            }
            let Some((iface, _, peer)) = crate::speedscan::remote_link::observe(&host, false)
            else {
                return Err(failure("route unavailable"));
            };
            if peer.is_empty()
                || peer != env("_TRANSFER_INITIAL_PEER", "")
                || iface != env("_TRANSFER_INITIAL_IFACE", "")
            {
                return Err(failure("LAN changed"));
            }
        }
        self.auth[2] = base.into();
        Ok(())
    }
    fn publish(&mut self, t: &Ticket<'_>) -> bool {
        let begin = Instant::now();
        if self.send("publishownedpartrel", &[t.part, t.name, t.bytes]) {
            return true;
        }
        let large = large_object(t.bytes);
        let mut observe = false;
        let mut unavailable_since = None;
        for index in 0usize.. {
            // A large asynchronous MOVE (or a lost response) may still be
            // copying on the server. Observing must never replay the mutation.
            observe |= large && self.move_uncertain;
            // A count of four exhausted the observation window after only
            // 27 seconds during a proxy outage. Budget consecutive downtime.
            if (observe || (large && self.preflight_failed)) && self.status != "202" {
                let since = unavailable_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_secs(300) {
                    eprintln!(
                        "WEBDAV_PUBLISH_UNCONFIRMED reason=probe_unavailable http={}",
                        self.status
                    );
                    break;
                }
            } else {
                unavailable_since = None;
            }
            let Some(delay) = next_delay(
                index,
                &self.status,
                large,
                observe,
                self.preflight_failed,
                begin.elapsed(),
            ) else {
                break;
            };
            eprintln!(
                "WEBDAV_PUBLISH_PENDING bytes={} http={} elapsedMs={} attempts={}",
                t.bytes,
                self.status,
                begin.elapsed().as_millis(),
                index + 1
            );
            if self.detached || cancelled(self.runtime.dir) || self.runtime.blocked() {
                break;
            }
            let left = publish_budget(large, observe).saturating_sub(begin.elapsed());
            let wait = backoff(
                self.runtime.dir,
                Duration::from_secs(delay).min(left),
                || self.runtime.blocked(),
            );
            if let Err(e) = wait {
                let reason = if e.kind() == io::ErrorKind::Interrupted {
                    "cancelled_or_blocked"
                } else {
                    "wait_failed"
                };
                eprintln!(
                    "WEBDAV_PUBLISH_UNCONFIRMED reason={reason} kind={:?} http={}",
                    e.kind(),
                    self.status
                );
                self.detached = true;
                break;
            }
            if self.reconnect().is_err() {
                eprintln!(
                    "WEBDAV_PUBLISH_UNCONFIRMED reason=route_unconfirmed http={}",
                    self.status
                );
                self.detached = true;
                break;
            }
            // At the deadline allow a final read-only probe, never another MOVE.
            if begin.elapsed() >= publish_budget(large, observe) && !observe {
                break;
            }
            let fields = [
                t.part,
                t.name,
                t.bytes,
                t.digest,
                t.validator,
                if self.readback_available { "1" } else { "0" },
                "observe",
            ];
            let final_probe = observe && begin.elapsed() >= publish_budget(large, true);
            if self.send(
                "recoverownedpartrel",
                &fields[..if observe { 7 } else { 6 }],
            ) {
                return true;
            }
            if final_probe {
                break;
            }
        }
        false
    }
}
fn large_object(bytes: &str) -> bool {
    bytes.parse::<u64>().is_ok_and(|size| size >= 1 << 30)
}
fn publish_budget(large: bool, observe: bool) -> Duration {
    Duration::from_secs(if observe {
        3600
    } else if large {
        600
    } else {
        180
    })
}
fn next_delay(
    index: usize,
    status: &str,
    large: bool,
    observe: bool,
    preflight_failed: bool,
    elapsed: Duration,
) -> Option<u64> {
    if !(retry_publish(status) || observe && matches!(status, "202" | "410")) {
        return None;
    }
    // Even a socket timeout at the deadline deserves one final status check.
    if elapsed >= publish_budget(large, observe) {
        return observe.then_some(0);
    }
    match [1, 3, 8, 15].get(index) {
        Some(delay) => Some(*delay),
        // A failed probe after multiple lock responses has not issued a
        // MOVE. Keep the lock window without switching to observation mode.
        None if observe || (large && (status == "423" || preflight_failed)) => Some(30),
        None => None,
    }
}
#[test]
fn late_preflight_failure_keeps_retry_window_without_extending_deadline() {
    let elapsed = Duration::from_secs(27);
    for status in ["404", "410"] {
        assert_eq!(next_delay(4, status, true, false, false, elapsed), None);
        assert_eq!(next_delay(4, status, true, true, false, elapsed), Some(30));
    }
    assert_eq!(next_delay(4, "0", true, false, true, elapsed), Some(30));
    assert_eq!(next_delay(4, "502", true, false, true, elapsed), Some(30));
    assert_eq!(next_delay(4, "403", true, false, true, elapsed), None);
    assert_eq!(next_delay(4, "0", false, false, true, elapsed), None);
    assert_eq!(
        next_delay(4, "0", true, false, true, Duration::from_secs(600)),
        None
    );
}
#[test]
fn large_move_observation_outlives_three_minutes_without_unbounded_retries() {
    let after = Duration::from_secs(240);
    assert!(large_object("6394749437"));
    assert!(!large_object("1073741823"));
    assert_eq!(next_delay(10, "202", true, true, false, after), Some(30));
    assert_eq!(next_delay(10, "423", true, false, false, after), Some(30));
    assert_eq!(next_delay(10, "423", false, false, false, after), None);
    assert_eq!(next_delay(1, "412", true, true, false, after), None);
    assert_eq!(
        next_delay(8, "202", true, true, false, Duration::from_secs(3600)),
        Some(0)
    );
    assert_eq!(
        next_delay(0, "0", true, true, false, Duration::from_secs(3601)),
        Some(0)
    );
}
fn pending_move(status: &str) -> bool {
    matches!(
        status.parse::<u16>(),
        Ok(0 | 202 | 408 | 423 | 425 | 429 | 500..=599 | 604)
    )
}

#[test]
fn backoff_wakes_on_cancel() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("sb-retry-cancel-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let marker = dir.join(".restore-stream-cancel");
    let start = Instant::now();
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            fs::write(&marker, b"").unwrap();
        });
        backoff(&dir, Duration::from_secs(4), || false)
    });
    fs::remove_file(marker)?;
    fs::remove_dir(dir)?;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert!(start.elapsed() < Duration::from_secs(2));
    Ok(())
}
#[test]
fn uncertain_move_defers_cleanup() {
    for s in [
        "0", "000", "202", "408", "423", "500", "502", "504", "507", "604",
    ] {
        assert!(pending_move(s));
    }
    for s in ["201", "204", "401", "403", "409", "412"] {
        assert!(!pending_move(s));
    }
}

fn move_confirmed(status: &str) -> bool {
    matches!(status, "200" | "201" | "204")
}

#[test]
fn move_requires_terminal_status() {
    for status in ["200", "201", "204"] {
        assert!(move_confirmed(status));
    }
    for status in ["0", "202", "207", "303", "412", "423", "507"] {
        assert!(!move_confirmed(status));
    }
}

fn retry_publish(status: &str) -> bool {
    matches!(
        status,
        "0" | "000" | "404" | "408" | "423" | "425" | "429" | "500" | "502" | "503" | "504" | "509"
    )
}
pub(super) fn run(runtime: &Runtime<'_>, args: &[OsString]) -> io::Result<i32> {
    let mut ctl = control().ok_or_else(|| failure("missing control fd"))?;
    let mut replied = false;
    let result = (|| -> io::Result<i32> {
        let [receipt, rc] = args else {
            return Err(failure("missing staged receipt"));
        };
        let code = rc
            .to_str()
            .and_then(|v| v.parse::<u8>().ok())
            .ok_or_else(|| failure("invalid producer result"))?;
        let text = fs::read_to_string(receipt)?;
        let t = ticket(&text)?;
        let mut auth = [OsString::new(), OsString::new(), OsString::new()];
        for (i, k) in ["SB_DAV_USER", "SB_DAV_PASSWORD", "SB_DAV_BASE"]
            .iter()
            .enumerate()
        {
            auth[i] = std::env::var_os(k).ok_or_else(|| failure("missing WebDAV context"))?;
            std::env::remove_var(k);
        }
        let mut c = Client {
            runtime,
            auth,
            status: "0".into(),
            detached: false,
            readback_available: true,
            pending: false,
            move_uncertain: false,
            preflight_failed: false,
            started: Started::default(),
        };
        let result = match webdav_receipt(runtime.dir, t.name) {
            Ok(path) => path,
            Err(e) => {
                if !c.send("cleanownedpartrel", &[t.name, t.part]) {
                    if let Err(error) = c.marker(&t) {
                        eprintln!("WEBDAV_MARKER_FAILED error={error}");
                    }
                }
                let _ = fs::remove_file(receipt);
                return Err(e);
            }
        };
        let published = code == 0 && c.publish(&t);
        let status = c.status.clone();
        let rc = if published {
            if let Err(e) = save(
                &result,
                &format!(
                    "SBRESULT\t1\twebdav-stream\tok\t{status}\t{}\t{}\n",
                    t.bytes, t.name
                ),
            ) {
                eprintln!("WEBDAV_COMMITTED_RECEIPT_FAILED error={e}");
            }
            if let Err(e) = writeln!(
                io::stdout(),
                "{}\t{}\t{}",
                t.bytes,
                t.name,
                c.auth[2].to_string_lossy()
            ) {
                eprintln!("WEBDAV_COMMITTED_OUTPUT_FAILED error={e}");
            }
            0
        } else {
            if c.detached || c.pending || !c.send("cleanownedpartrel", &[t.name, t.part]) {
                if let Err(error) = c.marker(&t) {
                    eprintln!("WEBDAV_MARKER_FAILED error={error}");
                }
            }
            let _ = fs::remove_file(result);
            i32::from(code.max(1))
        };
        let _ = fs::remove_file(receipt);
        replied = true;
        writeln!(
            ctl,
            "{status}|{}|0|0|{}|{}|{}",
            t.bytes,
            c.started.pid,
            c.started.watch,
            match status.as_str() {
                "604" => "正式檔已存在，內容尚未驗證".to_owned(),
                "207" => "MOVE 回傳多項狀態，發布未確認".to_owned(),
                "202" => "伺服器已接受 MOVE，發布尚未確認".to_owned(),
                _ => reason(&status),
            }
        )
        .unwrap_or_else(|e| eprintln!("WEBDAV_CONTROL_FAILED published={published} error={e}"));
        Ok(rc)
    })();
    if !replied {
        writeln!(ctl, "0|0|0|0|0|0|publish_error")?;
    }
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn publication_retries_are_limited_to_ambiguous_or_transient_errors() {
        for code in ["0", "404", "423", "502", "503"] {
            assert!(retry_publish(code));
        }
        for code in [
            "400", "401", "403", "409", "412", "413", "424", "501", "507",
        ] {
            assert!(!retry_publish(code));
        }
    }
    #[test]
    fn only_validated_owner_may_publish() {
        let id = "6c436018-dbb9-4b8e-9a9b-079a056d5f0e";
        let row = format!(
            "SBSTAGED\t2\tbackup/user.part.{id}\tbackup/user\t23\t{}\n",
            "a".repeat(64)
        );
        assert_eq!(ticket(&row).unwrap().validator, "-");
        let tag = format!("SBVALIDATOR\t1\t{}\n", "a".repeat(64));
        assert_eq!(
            ticket(&format!("{row}{tag}")).unwrap().validator,
            "a".repeat(64)
        );
        assert!(ticket(&format!("{row}{tag}{tag}")).is_err());
        assert!(ticket(&format!("{row}SBVALIDATOR\t1\tbad")).is_err());
        for bad in [
            row.replace(id, "x"),
            row.replace("backup", ".."),
            row.replace("\t23\t", "\t-1\t"),
            row.repeat(2),
            row.replace("user.part", "other.part"),
        ] {
            assert!(ticket(&bad).is_err())
        }
    }
}

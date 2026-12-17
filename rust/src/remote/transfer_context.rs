//! Runtime paths are fixed for a launch. Authentication and link identity are
//! sampled together after an address change, never from process arguments.
use super::*;
use crate::native_ui::env;

// No Debug or Display. Keep credential comparisons and hashing independent
// of the transport's frame separators.
#[derive(PartialEq, Eq)]
pub(super) struct Identity(pub String, pub String, pub String);
#[derive(Clone)]
pub(super) struct Endpoint {
    pub protocol: String,
    pub user: String,
    pub password: String,
    pub raw: String,
    pub pin: String,
    pub health: PathBuf,
    pub iface: String,
    pub peer: String,
    pub automatic: bool,
    pub stream: bool,
    pub flag: PathBuf,
    pub restoring: bool,
    pub media_index: String,
    pub cached: bool,
    pub denied: String,
    pub display: String,
    pub url: String,
    pub share: String,
    pub keep: bool,
    pub media_ready: bool,
}

// A controller has one foreground operation. Its validation and transfer threads
// share one coherent endpoint. Never hold this lock over I/O or a callback.
static ACTIVE: std::sync::Mutex<Option<Endpoint>> = std::sync::Mutex::new(None);
pub(super) struct Binding;
impl Drop for Binding {
    fn drop(&mut self) {
        if let Ok(mut state) = ACTIVE.lock() {
            *state = None
        }
    }
}
fn initial(input: impl Read, protocol: &str) -> Result<Endpoint> {
    let mut line = String::new();
    io::BufReader::new(input.take(1024 * 1024)).read_line(&mut line)?;
    let row = line.strip_suffix('\n').ok_or_else(invalid)?;
    let link = Endpoint::parse(row)?;
    if link.protocol != protocol {
        return Err(invalid());
    }
    Ok(link)
}
pub(super) fn bind(protocol: &str, local_worker: bool) -> Result<Binding> {
    let link = if local_worker {
        if !protocol.is_empty() {
            return Err(invalid());
        }
        Endpoint::parse(&"\x1d".repeat(16))?
    } else {
        initial(io::stdin().lock(), protocol)?
    };
    let mut state = ACTIVE.lock().map_err(|_| invalid())?;
    if state.is_some() {
        return Err(invalid());
    }
    *state = Some(link);
    Ok(Binding)
}
pub(super) fn update(change: impl FnOnce(&mut Endpoint)) -> Result {
    let mut state = ACTIVE.lock().map_err(|_| invalid())?;
    change(state.as_mut().ok_or_else(invalid)?);
    Ok(())
}
pub(super) fn writer_start(mut sink: impl Write) -> Result {
    let link = Endpoint::load()?;
    writeln!(sink, "{}", link.writer_row()?)?;
    sink.flush()
}
impl Endpoint {
    fn writer_row(&self) -> Result<String> {
        // The isolated extractor may use the authenticated route but cannot
        // inherit a cached discovery approval for subsequent operations.
        let fields = [
            self.protocol.as_str(),
            &self.user,
            &self.raw,
            &self.password,
            &self.pin,
            text(&self.health)?,
            &self.iface,
            &self.peer,
            if self.automatic { "auto" } else { "manual" },
            if self.stream { "1" } else { "0" },
            text(&self.flag)?,
            if self.restoring { "1" } else { "0" },
            &self.media_index,
            "",
            "",
            &self.denied,
            &self.display,
        ];
        if fields.iter().any(|v| !clean(v) || v.contains('\x1d')) {
            return Err(invalid());
        }
        Ok(fields.join("\x1d"))
    }
    fn load() -> Result<Self> {
        ACTIVE
            .lock()
            .map_err(|_| invalid())?
            .clone()
            .ok_or_else(invalid)
    }
    fn apply_config(&mut self, fields: &std::collections::BTreeMap<String, String>) -> Result {
        let get = |key: &str| fields.get(key).map(String::as_str).unwrap_or_default();
        if !matches!(self.protocol.as_str(), "smb" | "webdav")
            || get("remote_type") != self.protocol
            || get("backup_location") == "local"
        {
            return Err(invalid());
        }
        let protocol = &self.protocol;
        let url = get(&format!("{protocol}_url"));
        let user = get(&format!("{protocol}_remote_user"));
        let password = get(&format!("{protocol}_remote_pass"));
        let identity = get(&format!("remote_{protocol}_identity"));
        let mode = get("remote_address_mode");
        if [url, user, password, identity, mode]
            .iter()
            .any(|s| !clean(s) || s.contains('\x1d'))
        {
            return Err(invalid());
        }
        crate::speedscan::remote_control::endpoint(protocol, url)?;
        self.address(url);
        self.user = user.into();
        self.password = password.into();
        self.share.clear();
        self.automatic = mode == "auto";
        self.cached = !identity.is_empty();
        Ok(())
    }
    fn refreshed(
        &self,
        fields: &std::collections::BTreeMap<String, String>,
        shared: bool,
    ) -> Result<Self> {
        let mut next = self.clone();
        next.apply_config(fields)?;
        // Nested workers inherit the launcher's credentials. Do not split a
        // single job across accounts when settings change during discovery.
        if shared
            && (self.user != next.user
                || self.password != next.password
                || self.automatic != next.automatic)
        {
            return Err(error(
                "remote account or address mode changed during operation",
            ));
        }
        Ok(next)
    }
    pub fn reload(protocol: &str) -> Result<String> {
        let current = Self::load()?;
        if protocol != current.protocol {
            return Err(invalid());
        }
        let path = PathBuf::from(env("conf_path"));
        if !path.is_absolute() || matches!(env("SPEEDBACKUP_ENTRY_MODE").as_str(), "2" | "3") {
            return Err(invalid());
        }
        let fields = crate::speedscan::remote_control::settings(&path)?;
        let link = current.refreshed(&fields, !startup::direct())?;
        let loaded = link.url.clone();
        update(|state| *state = link)?;
        Ok(loaded)
    }
    pub fn address(&mut self, raw: &str) {
        if self.url != raw.strip_suffix('/').unwrap_or(raw) {
            self.cached = false;
        }
        self.raw = raw.into();
        self.url = raw.strip_suffix('/').unwrap_or(raw).into();
    }

    fn parse(raw: &str) -> Result<Self> {
        if !clean(raw) {
            return Err(invalid());
        }
        let parts: Vec<_> = raw.split('\x1d').collect();
        let [protocol, user, url, password, pin, health, iface, peer, mode, stream, flag, restoring, media_index, identity, resolved, denied, display] =
            parts.as_slice()
        else {
            return Err(invalid());
        };
        if !pin.is_empty() && !digest(pin) {
            return Err(invalid());
        }
        let cached = !identity.is_empty() && **resolved == format!("{protocol}|{identity}|{url}");
        Ok(Self {
            protocol: (*protocol).into(),
            user: (*user).into(),
            password: (*password).into(),
            raw: (*url).into(),
            url: url.strip_suffix('/').unwrap_or(url).into(),
            pin: (*pin).into(),
            health: PathBuf::from(health),
            iface: (*iface).into(),
            peer: (*peer).into(),
            automatic: *mode == "auto",
            stream: *stream == "1",
            flag: PathBuf::from(flag),
            restoring: *restoring == "1",
            media_index: (*media_index).into(),
            cached,
            share: env("_SMB_VALIDATED_URL"),
            keep: true,
            media_ready: false,
            denied: (*denied).into(),
            display: (*display).into(),
        })
    }
    pub fn current() -> Result<Self> {
        let mut link = Self::load()?;
        link.password = String::new();
        Ok(link)
    }
    pub fn authenticated(protocol: &str) -> Result<Self> {
        let link = Self::load()?;
        if protocol != link.protocol || link.url.is_empty() {
            return Err(invalid());
        }
        Ok(link)
    }
    pub fn snapshot() -> Result<Identity> {
        let link = Self::load()?;
        Ok(Identity(link.raw, link.user, link.password))
    }
    pub fn resolved_address(&self, protocol: &str, url: &str, host: &str, port: u16) -> Result {
        if self.protocol != protocol {
            return Err(invalid());
        }
        let bare = url.trim_end_matches('/');
        let raw = if self.url == bare { &self.raw } else { bare };
        if !startup::direct() {
            need(
                "tx-resolved",
                &[
                    raw,
                    host,
                    &port.to_string(),
                    if protocol == "smb" { bare } else { "" },
                ],
            )?;
        }
        update(|link| {
            link.address(raw);
            link.share = if protocol == "smb" {
                bare.to_owned()
            } else {
                String::new()
            };
        })
    }
    pub fn deny(&self) -> Result {
        if self.url.is_empty() {
            return Err(invalid());
        }
        let key = sha256_reader_hex(self.url.as_bytes())?;
        if !self.denied.split_ascii_whitespace().any(|s| s == key) {
            if startup::direct() {
                // An unsafe server must stay blocked in later operations of this run.
                let mut out = io::stdout().lock();
                writeln!(out, "{key}")?;
                out.flush()?;
            } else {
                return Err(invalid());
            }
            update(|link| {
                if !link.denied.is_empty() {
                    link.denied.push(' ');
                }
                link.denied.push_str(&key);
            })?;
        }
        Ok(())
    }
    pub fn known(&self, protocol: &str) -> bool {
        self.protocol == protocol && self.cached
    }
    pub fn bound_download(&self) -> bool {
        self.restoring && !self.pin.is_empty()
    }
}
pub(super) fn base_url() -> Result<String> {
    Ok(Endpoint::current()?.url)
}
pub(super) fn backup_directory() -> Result<String> {
    leaf(true)
}
pub(super) fn leaf(bound: bool) -> Result<String> {
    let cached = if bound {
        startup::leaf()?
    } else {
        String::new()
    };
    let value = if cached.is_empty() {
        crate::speedscan::backup_storage::leaf(
            &env("Compression_method"),
            &startup::user()?,
            &env("Backup_suffix"),
            &env("SPEEDBACKUP_NAME_TIMESTAMP"),
        )
    } else {
        cached
    };
    if !clean(&value) || value.contains('/') || matches!(value.as_str(), "" | "." | "..") {
        return Err(invalid());
    }
    Ok(value)
}

pub(super) fn health_failure(dir: &Path, reason: &str) {
    if dir.is_absolute() {
        let message = if reason.is_empty() {
            "failure".to_owned()
        } else {
            format!("failure {reason}")
        };
        let _ = crate::speedscan::remote_health::event(dir, &message);
    }
}
pub(super) fn shutdown(tmp: &Path) -> Result {
    let link = Endpoint::current()?;
    stop_transport(tmp, &link.protocol, &link.health)
}
pub(super) fn stop_transport(tmp: &Path, protocol: &str, health: &Path) -> Result {
    health_failure(health, "");
    match protocol {
        "webdav" => {
            let root = PathBuf::from(env("SPEEDBACKUP_RUN_TMPDIR"));
            if root.is_absolute() && root.is_dir() {
                for name in [
                    ".health-service-webdav_daemon",
                    ".health-service-webdav_watchdog",
                ] {
                    let _ = fs::remove_file(root.join(name));
                }
            }
            let dav = Dav::load(tmp)?;
            let _ = crate::unixsock::dav_managed(&[
                "stop".into(),
                tmp.into(),
                dav.socket.into(),
                dav.owner.into(),
                dav.pid_file.into(),
            ]);
        }
        "smb" => {
            let path = env("SMBCLIENT_PIDS_DIR");
            if Path::new(&path).is_absolute() {
                let _ = crate::eventwait::stream_state::run(&["stop".into(), path]);
            }
        }
        _ => {}
    }
    Ok(())
}
pub(super) struct Dav {
    pub socket: String,
    pub owner: String,
    pub pid_file: String,
    pub classpath: String,
}
impl Dav {
    pub fn load(tmp: &Path) -> Result<Self> {
        let dex = tool("classes.dex")?;
        let socket = env("_WEBDAV_DAEMON_SOCKET");
        let owner = env("SPEEDBACKUP_MAIN_PID");
        let path = env("_WEBDAV_DAEMON_PID_FILE");
        let pid_file = if path.is_empty() {
            text(&tmp.join(".webdav_daemon.pid"))?.to_owned()
        } else {
            path
        };
        if socket.is_empty()
            || !Path::new(&pid_file).is_absolute()
            || !owner.parse::<u32>().is_ok_and(|p| p > 1)
        {
            return Err(invalid());
        }
        Ok(Self {
            socket,
            owner,
            pid_file,
            classpath: dex,
        })
    }
}
pub(super) fn tool(name: &str) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let path = Path::new(&env("filepath")).join(name);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let meta = path.symlink_metadata()?;
    if !meta.is_file() || name == "smbclient" && meta.mode() & 0o111 == 0 {
        return Err(invalid());
    }
    Ok(text(&path)?.into())
}
#[test]
fn connection_scope_changes_with_identity_or_url() -> Result {
    let pin = "f".repeat(64);
    let row = [
        "smb",
        "u",
        "smb://server/share/",
        "pw",
        &pin,
        "/data/health",
        "eth0",
        "peer",
        "auto",
        "1",
        "/tmp/flag",
        "1",
        "/data/list",
        "key",
        "smb|key|smb://server/share/",
        "",
        "",
    ]
    .join("\x1d");
    let link = Endpoint::parse(&row)?;
    let framed = format!(
        "{}
",
        link.writer_row()?
    );
    assert!(initial(framed.as_bytes(), "webdav").is_err());
    assert!(initial(framed.trim_end().as_bytes(), "smb").is_err());
    let mut worker = initial(framed.as_bytes(), "smb")?;
    assert!(!worker.cached && worker.bound_download());
    assert_eq!(worker.password, "pw");
    worker.address("smb://changed/root/");
    assert!(!worker.cached && worker.automatic && worker.stream);
    assert_eq!(worker.url, "smb://changed/root");
    worker.address("smb://again/root");
    assert!(!worker.cached);
    worker.user = "bad
user"
        .into();
    assert!(worker.writer_row().is_err());
    assert_eq!(link.url, "smb://server/share");
    assert!(link.bound_download() && link.known("smb") && !link.known("webdav"));
    assert!(!Endpoint::parse(&row.replacen("server", "other", 1))?.known("smb"));
    assert!(Endpoint::parse(&row.replace(&pin, "bad")).is_err());
    assert!(Endpoint::parse(&(row + "\x1d")).is_err());
    Ok(())
}

#[test]
fn direct_refresh_preserves_session_scope_and_refuses_protocol_switch() -> Result {
    let row = [
        "webdav",
        "old",
        "https://old/path",
        "old",
        "",
        "",
        "",
        "",
        "manual",
        "1",
        "",
        "0",
        "",
        "",
        "",
        "",
        "",
    ]
    .join("\x1d");
    let mut endpoint = Endpoint::parse(&row)?;
    let mut fields = std::collections::BTreeMap::from([
        ("remote_type".into(), "webdav".into()),
        ("webdav_url".into(), "https://server/backup/".into()),
        ("webdav_remote_user".into(), "new".into()),
        ("webdav_remote_pass".into(), "p$\\a".into()),
        ("remote_address_mode".into(), "auto".into()),
        ("remote_webdav_identity".into(), "verified".into()),
    ]);
    assert!(endpoint.refreshed(&fields, true).is_err());
    assert_eq!(endpoint.user, "old");
    endpoint = endpoint.refreshed(&fields, false)?;
    assert!(endpoint.refreshed(&fields, true).is_ok());
    for key in [
        "webdav_remote_user",
        "webdav_remote_pass",
        "remote_address_mode",
    ] {
        let mut modified = fields.clone();
        modified.insert(key.into(), "changed".into());
        assert!(endpoint.refreshed(&modified, true).is_err());
    }
    assert!(endpoint.stream && endpoint.known("webdav") && endpoint.automatic);
    endpoint.address("https://server/backup");
    assert!(endpoint.known("webdav"));
    assert_eq!(endpoint.url, "https://server/backup");
    assert_eq!(endpoint.user, "new");
    assert_eq!(endpoint.password, "p$\\a");
    for (k, v) in [
        ("remote_type", "smb"),
        ("backup_location", "local"),
        ("webdav_remote_pass", "bad\nsecret"),
        ("webdav_url", ""),
    ] {
        let previous = fields.insert(k.into(), v.into());
        assert!(endpoint.apply_config(&fields).is_err());
        assert_eq!(endpoint.url, "https://server/backup");
        if let Some(old) = previous {
            fields.insert(k.into(), old);
        } else {
            fields.remove(k);
        }
    }
    Ok(())
}

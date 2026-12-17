//! LAN identity, transient route loss and transfer diagnostics.
use super::{
    command_lifecycle::{parent_guard, wait_checked, OwnedChild, SignalWake},
    publish_file::publish_bytes_guarded,
    remote_health::numeric_route_key,
};
use std::{
    fs,
    io::{self, Read},
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn valid_iface(s: &str) -> bool {
    !s.is_empty()
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
pub(crate) fn lan(name: &str) -> bool {
    if !valid_iface(name)
        || name == "lo"
        || [
            "rmnet",
            "r_rmnet",
            "ccmni",
            "pdp",
            "wwan",
            "cell",
            "tun",
            "tap",
            "wg",
            "wireguard",
            "tailscale",
            "zt",
            "clat",
            "v4-",
            "dummy",
            "ifb",
            "ip6tnl",
            "sit",
            "gre",
            "wifi-aware",
            "aware",
            "p2p",
        ]
        .iter()
        .any(|p| name.starts_with(p))
    {
        return false;
    }
    [
        "wlan", "wifi", "mlan", "eth", "en", "ap", "swlan", "softap", "rndis", "usb", "bnep",
        "bt-pan", "br", "bond",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || Path::new("/sys/class/net")
            .join(name)
            .join("wireless")
            .is_dir()
}
pub(crate) fn private(host: &str) -> bool {
    host.parse::<Ipv4Addr>().is_ok_and(|v| v.is_private())
}
pub(crate) fn mac(v: &str) -> bool {
    v.len() == 17
        && !matches!(v, "00:00:00:00:00:00" | "ff:ff:ff:ff:ff:ff")
        && v.bytes().enumerate().all(|(i, c)| {
            if i % 3 == 2 {
                c == b':'
            } else {
                c.is_ascii_hexdigit() && !c.is_ascii_uppercase()
            }
        })
}
pub(super) fn capture(bin: &str, args: &[&str], millis: u64, errors: bool) -> Option<String> {
    let mut c = Command::new(bin);
    c.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if errors {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = OwnedChild::spawn(&mut c).ok()?;
    let drain = |stream: Box<dyn Read + Send>| {
        std::thread::Builder::new()
            .spawn(move || {
                let mut data = Vec::new();
                stream.take(2097153).read_to_end(&mut data).ok()?;
                (data.len() <= 2097152).then(|| String::from_utf8_lossy(&data).into_owned())
            })
            .ok()
    };
    let out = drain(Box::new(child.stdout.take()?))?;
    let err = if errors {
        Some(drain(Box::new(child.stderr.take()?))?)
    } else {
        None
    };
    let result = wait_checked(&mut child, Duration::from_millis(millis), || Ok(()));
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let mut text = out.join().ok()??;
    if let Some(handle) = err {
        text.push_str(&handle.join().ok()??)
    }
    (result.ok()?.success() || errors).then_some(text)
}
pub(super) fn key(host: &str) -> Option<(String, String, String)> {
    let route = numeric_route_key(host)?;
    let value = |k: &str| {
        route
            .split('|')
            .filter_map(|s| s.split_once('='))
            .find(|v| v.0 == k)
            .map(|v| v.1)
    };
    let iface = value("dev")?;
    let src = value("src")?;
    let hop = value("via").unwrap_or(host);
    valid_iface(iface).then(|| (iface.into(), format!("{iface}|{src}"), hop.into()))
}
pub(crate) fn gateway_mac(host: &str) -> Option<String> {
    let (iface, _, hop) = key(host)?;
    if hop != host || !lan(&iface) {
        return None;
    }
    let routes = capture(
        "/system/bin/ip",
        &["-4", "route", "show", "table", "all", "dev", &iface],
        500,
        false,
    )?;
    let mut gateways = routes.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("default") && words.next() == Some("via"))
            .then(|| words.next())
            .flatten()
    });
    let gateway = gateways.next()?;
    if gateway == host || !private(gateway) || gateways.any(|g| g != gateway) {
        return None;
    }
    let mac = peer(gateway, &iface);
    (!mac.is_empty()).then_some(mac)
}
fn peer(hop: &str, iface: &str) -> String {
    if !lan(iface) || hop.parse::<Ipv4Addr>().is_err() {
        return String::new();
    }
    let data = capture(
        "/system/bin/ip",
        &["neigh", "show", "to", hop, "dev", iface],
        500,
        false,
    )
    .unwrap_or_default();
    let mut fields = data.split_whitespace();
    let _ = fields.find(|v| *v == "lladdr");
    fields
        .next()
        .filter(|v| mac(v))
        .unwrap_or_default()
        .to_owned()
}
pub(crate) fn observe(host: &str, warm: bool) -> Option<(String, String, String)> {
    if !private(host) {
        return None;
    }
    let (iface, route, hop) = key(host)?;
    if !lan(&iface) {
        return None;
    }
    let mut address = peer(&hop, &iface);
    if address.is_empty() && warm {
        let _ = capture(
            "/system/bin/ping",
            &["-I", &iface, "-c", "1", "-W", "1", host],
            1600,
            false,
        );
        let (after, new_key, next) = key(host)?;
        if route != new_key || after != iface || next != hop {
            return None;
        }
        address = peer(&hop, &iface);
    }
    Some((iface, route, address))
}
fn write(path: &str, value: &str) -> io::Result<()> {
    publish_bytes_guarded(
        value.as_bytes(),
        Path::new(path),
        Some(0o600),
        false,
        &mut || Ok(()),
    )
    .map(drop)
}
#[derive(Default)]
struct Monitor {
    key: String,
    peer: String,
    lost: Option<Instant>,
    epoch: u64,
    down: bool,
}
#[derive(Debug, PartialEq)]
enum Action {
    None,
    Pending,
    Resume,
    Fatal,
}
const GRACE: Duration = Duration::from_secs(15);
impl Monitor {
    fn update(&mut self, now: Instant, new_key: &str, peer: &str) -> Action {
        let same = !self.down
            && !new_key.is_empty()
            && ((!self.peer.is_empty() && peer == self.peer)
                || (new_key == self.key
                    && (self.peer.is_empty() || (peer.is_empty() && self.lost.is_none()))));
        if same {
            if self.peer.is_empty() {
                self.peer = peer.into()
            }
            self.key = new_key.into();
            if self.lost.take().is_some() {
                return Action::Resume;
            }
        } else if let Some(start) = self.lost {
            if now.saturating_duration_since(start) >= GRACE {
                return Action::Fatal;
            }
        } else {
            self.lost = Some(now);
            self.epoch += 1;
            return Action::Pending;
        }
        Action::None
    }
}
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
extern "C" {
    fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
}
pub(super) fn initial(host: &str, tmp: &str) -> io::Result<Option<(String, String, String)>> {
    let marker = format!("{tmp}/.owned-part-lan");
    match fs::remove_file(&marker) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let Some((iface, k, p)) = observe(host, true) else {
        return Ok(None);
    };
    if mac(&p) {
        write(&marker, &format!("{host}\t{p}\n"))?
    }
    Ok(Some((iface, k, p)))
}
pub(super) fn bind_transfer(
    conf: &str,
    dir: &str,
    owner: &str,
    mode: &str,
    host: &str,
    iface: &str,
    peer: &str,
) -> io::Result<String> {
    super::remote_health::private(Path::new(dir))?;
    let (binding, _) = super::remote_health::transfer_target(Path::new(conf))?;
    let marker = format!("{dir}/transfer-peer");
    if mode == "auto" {
        match fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    } else {
        let pid = owner
            .parse::<u32>()
            .ok()
            .filter(|p| *p > 1)
            .ok_or(io::ErrorKind::InvalidInput)?;
        if !mac(peer) || !lan(iface) || host.is_empty() || host.chars().any(char::is_whitespace) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let birth =
            speedbackup_native_rs::proc_stat::starttime(&stat).ok_or(io::ErrorKind::InvalidData)?;
        write(&marker, &format!("{pid} {birth} {host} {iface} {peer}\n"))?;
    }
    write(&format!("{dir}/transfer-active"), "")?;
    Ok(binding)
}
fn monitor(host: &str, initial: &str, address: &str, flag: &str, health: &str) -> io::Result<i32> {
    let cancel = SignalWake::install()?;
    crate::dex_client::protect();
    observe_until(host, initial, address, flag, health, &|| {
        cancel.check().is_err()
    })
}
pub(super) fn observe_until(
    host: &str,
    initial: &str,
    address: &str,
    flag: &str,
    health: &str,
    cancel: &dyn Fn() -> bool,
) -> io::Result<i32> {
    let mut cmd = Command::new(std::env::current_exe()?);
    if health.is_empty() {
        cmd.arg("netwatch");
    } else {
        cmd.args(["speedscan", "remote-health", "network-events", health]);
    }
    parent_guard(&mut cmd);
    let mut worker = OwnedChild::spawn(cmd.stdin(Stdio::null()).stdout(Stdio::piped()))?;
    let stream = worker.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
    let result = watch(host, initial, address, flag, stream, Some(cancel));
    let _ = worker.kill();
    worker.wait()?;
    result
}
fn watch(
    host: &str,
    initial: &str,
    address: &str,
    flag: &str,
    mut stdin: impl Read + std::os::fd::AsRawFd,
    cancel: Option<&dyn Fn() -> bool>,
) -> io::Result<i32> {
    let mut state = Monitor {
        key: initial.into(),
        peer: address.into(),
        ..Monitor::default()
    };
    let stop = format!("{flag}.stop");
    let mut eof = false;
    let mut pending = Vec::new();
    unsafe extern "C" {
        fn getppid() -> i32;
    }
    let parent = unsafe { getppid() };
    loop {
        let event = loop {
            if let Some(signal) = cancel {
                if signal()
                    || Path::new(&stop).exists()
                    || parent <= 1
                    || unsafe { getppid() } != parent
                {
                    return Ok(0);
                }
            }
            if let Some(n) = pending.iter().position(|v| *v == b'\n') {
                let line = pending.drain(..=n).collect::<Vec<_>>();
                break String::from_utf8_lossy(&line).trim().to_string();
            }
            let remaining = state.lost.map(|t| GRACE.saturating_sub(t.elapsed()));
            if eof {
                if let Some(d) = remaining {
                    if Path::new(&stop).exists() {
                        return Ok(0);
                    }
                    std::thread::sleep(d.min(Duration::from_millis(100)));
                    if d > Duration::from_millis(100) {
                        continue;
                    }
                    break "RECHECK".into();
                }
                return Ok(0);
            }
            let mut fd = PollFd {
                fd: stdin.as_raw_fd(),
                events: 1,
                revents: 0,
            };
            let timeout = remaining.map_or(i32::MAX, |d| d.as_millis() as i32);
            let slice = if cancel.is_some() {
                timeout.min(150)
            } else {
                timeout
            };
            let result = unsafe { poll(&mut fd, 1, slice) };
            if result < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if result == 0 && slice < timeout {
                continue;
            }
            if result == 0 {
                break "RECHECK".into();
            }
            let mut buf = [0; 4096];
            let n = stdin.read(&mut buf)?;
            if n == 0 {
                if cancel.is_some() {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                eof = true;
                break "NETLINK_EOF".into();
            }
            pending.extend_from_slice(&buf[..n]);
            if pending.len() > 65536 {
                return Err(io::Error::other("invalid network event"));
            }
        };
        if Path::new(&stop).exists() {
            return Ok(0);
        }
        if event.starts_with("LAN_UPDATE") || event == "NETLINK_EOF" {
            match event.as_str() {
                "LAN_UPDATE down" => state.down = true,
                "LAN_UPDATE up" => state.down = false,
                _ => {}
            }
        } else if ![
            "LINK_NEW",
            "LINK_DEL",
            "ADDR_NEW",
            "ADDR_DEL",
            "NETLINK_OVERRUN",
            "RECHECK",
        ]
        .iter()
        .any(|p| event.starts_with(p))
        {
            continue;
        }
        let (_, route, peer) = observe(host, false).unwrap_or_default();
        if Path::new(&stop).exists() {
            return Ok(0);
        }
        let action = state.update(Instant::now(), &route, &peer);
        let wake = format!("{flag}.resume.{}", state.epoch);
        let loss = format!("{flag}.pending");
        match action {
            Action::None => {}
            Action::Pending => write(&loss, &format!("{}\n", state.epoch))?,
            Action::Resume => {
                let _ = fs::remove_file(loss);
                write(&wake, "")?;
            }
            Action::Fatal => {
                write(
                    flag,
                    &format!(
                        "host={host}\nbefore={}\nafter={route}\nevent={event}\n",
                        state.key
                    ),
                )?;
                let _ = write(&wake, "");
                return Ok(126);
            }
        }
    }
}
pub(super) fn diagnose(args: &[String], mut output: impl std::io::Write) -> io::Result<i32> {
    let [protocol, tag, first, changed, host, bound, iface, peer, start] = args else {
        return Ok(2);
    };
    let first = match first.as_str() {
        "rx_rst" | "rx_fin" | "tx_rst" | "local_close" => first.as_str(),
        _ => "unknown",
    };
    let prefix = format!("LINK_FAILURE type={protocol} tag={tag} first={first}");
    if !private(host) || host != bound || !valid_iface(iface) {
        writeln!(output, "{prefix} verdict=unknown reason=no_lan_binding")?;
        return Ok(0);
    }
    let route =
        capture("/system/bin/ip", &["-4", "route", "get", host], 250, false).unwrap_or_default();
    let parts = route
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .collect::<Vec<_>>();
    let direct = if parts.is_empty() {
        "lost"
    } else if !parts.windows(2).any(|p| p == ["dev", iface]) {
        "changed"
    } else if parts.contains(&"via") {
        "no"
    } else {
        "yes"
    };
    let peer = if mac(peer) && matches!(direct, "yes" | "lost") {
        peer.as_str()
    } else {
        ""
    };
    let path = Path::new("/sys/class/net").join(iface);
    let link = fs::read_to_string(path.join("operstate")).unwrap_or_else(|_| {
        if path.is_dir() {
            "unknown".into()
        } else {
            "missing".into()
        }
    });
    let link = link.trim();
    let entry = capture(
        "/system/bin/ip",
        &["-4", "neigh", "show", "to", host, "dev", iface],
        250,
        false,
    )
    .unwrap_or_default();
    let neigh = entry
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().last())
        .filter(|v| {
            matches!(
                *v,
                "REACHABLE"
                    | "STALE"
                    | "DELAY"
                    | "PROBE"
                    | "INCOMPLETE"
                    | "FAILED"
                    | "PERMANENT"
                    | "NOARP"
            )
        })
        .unwrap_or("unknown");
    let info = capture("/system/bin/iw", &["dev", iface, "info"], 250, false).unwrap_or_default();
    let mode = match info.lines().find_map(|l| l.trim().strip_prefix("type ")) {
        Some("AP") => "ap",
        Some("managed") => "station",
        _ if capture("/system/bin/dumpsys", &["tethering"], 400, false).is_some_and(|v| {
            v.lines().any(|l| {
                l.split_whitespace().next() == Some(iface)
                    && (l.contains("TetheredState") || l.contains("LocalHotspotState"))
            })
        }) =>
        {
            "tethered"
        }
        _ => "unknown",
    };
    let mut station = "unknown";
    let mut age = None;
    if mode == "ap" && direct == "yes" && !peer.is_empty() {
        let data = capture(
            "/system/bin/iw",
            &["dev", iface, "station", "get", peer],
            250,
            true,
        )
        .unwrap_or_default();
        if data.contains(&format!("Station {peer} ")) {
            station = "associated";
            age = data.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("connected time:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            });
        } else if data.contains("No such file or directory (-2)") {
            station = "absent"
        }
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let since = start
        .parse::<u64>()
        .ok()
        .filter(|n| *n <= now && now - *n <= 15)
        .unwrap_or(now.saturating_sub(15));
    let events = capture(
        "/system/bin/logcat",
        &[
            "-b",
            "all",
            "-d",
            "-v",
            "epoch",
            "-T",
            &format!("{since}.000"),
            "-s",
            "hostapd",
            "SoftApManager",
            "WifiSoftApManager",
            "WifiNative",
            "wificond",
            "Tethering",
        ],
        400,
        false,
    )
    .and_then(|v| {
        super::shell_helpers::transfer_link_events(
            iface,
            peer,
            since as f64,
            now as f64,
            &format!("{v}\n__complete__\n"),
        )
    })
    .unwrap_or_default();
    let mut fields = events.split_whitespace();
    let ap = fields.next().unwrap_or("unknown");
    let mut client = fields.next().unwrap_or("unknown");
    let driver = fields.next().unwrap_or("unknown");
    if client == "none_seen" && age.is_some_and(|s| s.saturating_add(1) < now - since) {
        client = "recent_association"
    }
    let verdict = if driver == "fault" || matches!(ap, "down" | "restarted") {
        "interface_event"
    } else if matches!(client, "left" | "rejoined" | "recent_association") || station == "absent" {
        "client_link_event"
    } else if changed == "1"
        || matches!(link, "down" | "missing")
        || matches!(direct, "changed" | "lost")
    {
        "network_changed"
    } else if mode == "ap"
        && station == "associated"
        && link == "up"
        && !matches!(neigh, "FAILED" | "INCOMPLETE")
        && [ap, client, driver] == ["none_seen"; 3]
    {
        match first {
            "rx_rst" | "rx_fin" => "peer_or_path_close",
            "tx_rst" | "local_close" => "local_close",
            _ => "unknown",
        }
    } else {
        "unknown"
    };
    let age = age.map_or_else(|| "unknown".into(), |v| v.to_string());
    writeln!(output,"{prefix} iface={iface} mode={mode} link={link} direct={direct} neigh={neigh} station={station} associationSeconds={age} netChanged={changed} apEvent={ap} clientEvent={client} driverEvent={driver} since={since} until={now} verdict={verdict}")?;
    Ok(0)
}
fn command(args: &[String]) -> io::Result<i32> {
    match args {
        [op, host, tmp] if op == "initial" => {
            let Some((iface, k, p)) = initial(host, tmp)? else {
                return Ok(1);
            };
            println!("{iface}\t{k}\t{p}");
        }
        [op, host] if op == "key" => {
            let Some((_, route, _)) = key(host) else {
                return Ok(1);
            };
            println!("{route}")
        }
        [op, host, iface] if op == "peer" => {
            let Some((name, _, hop)) = key(host) else {
                return Ok(1);
            };
            if &name != iface {
                return Ok(1);
            }
            println!("{}", peer(&hop, iface))
        }
        [op, host, iface, address] if op == "match" => {
            return Ok(i32::from(
                !mac(address)
                    || !observe(host, true)
                        .is_some_and(|(name, _, p)| name == *iface && p == *address),
            ))
        }
        [op, host, k, p, flag] if op == "watch" => {
            use std::os::fd::AsFd;
            return watch(
                host,
                k,
                p,
                flag,
                fs::File::from(io::stdin().as_fd().try_clone_to_owned()?),
                None,
            );
        }
        [op, host, k, p, flag, health] if op == "monitor" => {
            return match monitor(host, k, p, flag, health) {
                Ok(code) => Ok(code),
                Err(_) if Path::new(&format!("{flag}.stop")).exists() => Ok(0),
                Err(e) => {
                    write(
                        flag,
                        &format!("host={host}\nbefore={k}\nevent=WATCH_FAILED error={e}\n"),
                    )?;
                    Ok(126)
                }
            }
        }
        [op, conf, dir, owner, mode, host, iface, peer] if op == "bind" => println!(
            "{}",
            bind_transfer(conf, dir, owner, mode, host, iface, peer)?
        ),
        [op, rest @ ..] if op == "failure" => return diagnose(rest, io::stdout().lock()),
        [op, iface] if op == "iface" => return Ok(i32::from(!lan(iface))),
        _ => return Ok(2),
    }
    Ok(0)
}
#[path = "tcp_trace.rs"]
pub(super) mod tcp_trace;
pub fn run(args: &[String]) -> i32 {
    if args.first().is_some_and(|k| k == "trace") {
        return tcp_trace::run(&args[1..]);
    }
    command(args).unwrap_or_else(|e| {
        eprintln!("REMOTE_LINK_FAILED {e}");
        1
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bound_peer_may_roam_but_another_lan_times_out() {
        let mut s = Monitor {
            key: "wlan0|10.1.1.2".into(),
            peer: "aa:bb:cc:dd:ee:ff".into(),
            ..Monitor::default()
        };
        let t = Instant::now();
        assert_eq!(s.update(t, "", ""), Action::Pending);
        assert_eq!(
            s.update(
                t + Duration::from_secs(14),
                "wlan1|10.1.1.3",
                "aa:bb:cc:dd:ee:ff"
            ),
            Action::Resume
        );
        assert_eq!(
            s.update(t + GRACE, "wlan1|10.1.1.3", "ab:cd:ef:aa:bb:cc"),
            Action::Pending
        );
        assert_eq!(s.update(t + GRACE * 2, "wlan1|10.1.1.3", ""), Action::Fatal);
        assert_eq!(s.epoch, 2);
    }
    #[test]
    fn trusted_networks() {
        assert!(lan("wlan1") && lan("eth0") && !lan("rmnet0") && !lan("../wlan0"));
        assert!(private("172.31.255.1") && !private("172.32.1.1") && !private("10.bad"));
        assert!(mac("12:34:56:78:9a:bc") && !mac("00:00:00:00:00:00"));
    }
}

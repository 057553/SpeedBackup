//! Read-only resolution of a user-selected discovery result. Credentials are never
//! broadcast to discovered hosts; only this selected endpoint receives them.
use serde_json::{json, Value};
use std::io;

use super::super::super::command_lifecycle::CancelEvent;
use super::super::super::remote_probe::{execute, smb_command, smb_failed, webdav_code, Scratch};
fn shares(text: &str) -> Vec<String> {
    let mut rows = std::collections::BTreeSet::new();
    for line in text.lines() {
        let mut fields = line.split('|');
        if fields.next() != Some("Disk") {
            continue;
        }
        if let Some(name) = fields.next().filter(|s| {
            !s.is_empty()
                && s.len() <= 255
                && !s.ends_with('$')
                && !s.chars().any(|c| {
                    c.is_control()
                        || matches!(
                            c,
                            '#' | '?' | '/' | '\\' | '%' | '"' | '\'' | ';' | '!' | '`' | '|'
                        )
                })
        }) {
            rows.insert(name.to_owned());
        }
    }
    rows.into_iter().take(128).collect()
}
pub fn resolve(body: &str, cancel: Option<&CancelEvent>) -> io::Result<Value> {
    if body.len() > 16384 {
        return Err(io::Error::other("地址資料過長"));
    }
    let request: Value =
        serde_json::from_str(body).map_err(|_| io::Error::other("地址資料無效"))?;
    let get = |key: &str| request[key].as_str().unwrap_or("");
    let protocol = get("protocol");
    let url = get("url");
    let user = get("user");
    let pass = get("password");
    let (host, port) = super::super::super::remote_control::endpoint(protocol, url)?;
    let ip: std::net::IpAddr = host
        .parse()
        .map_err(|_| io::Error::other("搜尋地址必須是 IP"))?;
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || url.contains(['?', '#', '\\'])
    {
        return Err(io::Error::other("搜尋地址無效"));
    }
    if [user, pass]
        .iter()
        .any(|s| s.len() > 4096 || s.chars().any(char::is_control))
    {
        return Err(io::Error::other("帳密含不支援的控制字元"));
    }
    if let Some(interface) = request["interface"].as_str().filter(|s| !s.is_empty()) {
        let started = std::time::Instant::now();
        let route = super::super::super::remote_health::numeric_route_key(&host);
        let first = route_problem(interface, route.as_deref());
        let mut problem = first;
        let mut detail = String::new();
        if first.is_some() && protocol == "webdav" {
            // Never pass credentials to a different interface. Recheck a transient
            // route change once, independently of the discovery cache.
            let evidence = route_evidence(interface, ip, port);
            if cancel.is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "搜尋已取消"));
            }
            let again = super::super::super::remote_health::numeric_route_key(&host);
            let second = route_problem(interface, again.as_deref());
            detail = format!(
                " first={} retry={} retryDev={} {}",
                first.map_or("matched", |x| x.0),
                second.map_or("matched", |x| x.0),
                route_label(again.as_deref()),
                evidence.detail
            );
            if second.is_none() && evidence.confirmed {
                problem = None;
            } else if let Some(retry_error) = second {
                problem = Some(retry_error);
            }
        }
        let _ = crate::speedscan::session_log(&format!(
            "DISCOVERY_ROUTE protocol={} result={} elapsedMs={} discovered={} routeDev={}{}",
            if protocol == "webdav" {
                "webdav"
            } else {
                "smb"
            },
            problem.map_or("matched", |x| x.0),
            started.elapsed().as_millis(),
            interface_label(interface),
            route_label(route.as_deref()),
            detail
        ));
        if let Some((reason, error)) = problem {
            let help = if protocol == "webdav" && reason == "route_changed" {
                "搜尋與連線使用不同的網路，尚未送出帳密。請確認手機和伺服器在同一個 Wi-Fi，檢查 VPN 或雙網路加速設定後重新搜尋。"
            } else {
                error
            };
            return Ok(json!({"verified":false,"reason":reason,"error":help}));
        }
    }
    let scratch = Scratch::new()?;
    let exe = std::env::current_exe()?;
    let tools = exe
        .parent()
        .ok_or_else(|| io::Error::other("工具位置無效"))?;
    if protocol == "webdav" {
        return match webdav_code(tools, &scratch, body, cancel)? {
            207 => Ok(json!({"verified":true,"urls":[url]})),
            401 => Ok(
                json!({"verified":false,"reason":"auth_failed","error":if user.is_empty(){"WebDAV 未設定帳號或需要認證"}else{"WebDAV 帳號或密碼錯誤"}}),
            ),
            403 => Err(io::Error::other("WebDAV 拒絕存取，請檢查權限")),
            404 => Err(io::Error::other(
                "WebDAV 公告路徑不存在，請手動設定完整路徑",
            )),
            405 | 501 => Err(io::Error::other("此地址不支援 WebDAV 目錄存取")),
            _ => Err(io::Error::other(
                "WebDAV 無法確認目錄，請檢查網路、憑證與服務路徑",
            )),
        };
    }
    let (_, _, path) = super::authority(url)?;
    let path = path.trim_end_matches('/');
    // Samba receives a UNC argument, never a command constructed from a URL.
    // Discovery offers share roots only; an existing nested path stays editable.
    if path.contains('/')
        || path.contains('%')
        || path
            .chars()
            .any(|c| matches!(c, '"' | '\'' | ';' | '!' | '`' | '|'))
    {
        return Err(io::Error::other(
            "請選擇共用根目錄；子目錄可於設定頁保留或修改",
        ));
    }
    let cmd = smb_command(tools, &scratch, &host, port, user, pass, path)?;
    let (ok, output) = execute(cmd, &scratch, None, cancel)?;
    if smb_failed(ok, &output) {
        let class = super::super::super::remote_control::smb_class(&output);
        if class.0 == "1" {
            return Ok(json!({"verified":false,"reason":"auth_failed","error":class.1}));
        }
        return Err(io::Error::other(class.1));
    }
    if !path.is_empty() {
        return Ok(json!({"verified":true,"urls":[url]}));
    }
    let urls = shares(&output)
        .into_iter()
        .map(|name| {
            format!(
                "{}{name}",
                if url.ends_with('/') {
                    url.to_owned()
                } else {
                    format!("{url}/")
                }
            )
        })
        .collect::<Vec<_>>();
    if urls.is_empty() {
        return Err(io::Error::other(
            "SMB 未提供可列出的共用資料夾；請確認分享及帳號權限，或手動填寫共用名稱",
        ));
    }
    Ok(json!({"verified":false,"urls":urls}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn share_rows_only() {
        assert_eq!(shares("Disk|Backup|x\nIPC|IPC$|x\nDisk|C$|x\nDisk|Backup|duplicate\nDisk|bad#name|x\nDisk|bad?name|x\nDisk|bad/name|x\nDisk|照片 備份|x"),vec!["Backup","照片 備份"]);
    }
}

fn route_problem(interface: &str, route: Option<&str>) -> Option<(&'static str, &'static str)> {
    match route
        .and_then(|r| r.split('|').find_map(|v| v.strip_prefix("dev=")))
        .filter(|d| !d.is_empty())
    {
        Some(dev) if dev == interface => None,
        Some(_) => Some((
            "route_changed",
            "網路介面已變更，請確認 Wi-Fi 或 VPN 連線後重新搜尋。",
        )),
        None => Some((
            "route_unconfirmed",
            "無法確認到設備的網路路徑，請檢查區域網路連線後重新搜尋。",
        )),
    }
}
#[test]
fn discovery_requires_current_interface() {
    assert_eq!(route_problem("wlan0", Some("dev=wlan0|table=local")), None);
    assert_eq!(
        route_problem("wlan0", Some("dev=tun0|table=wlan0")).map(|x| x.0),
        Some("route_changed")
    );
    for r in [None, Some("dev="), Some("table=wlan0")] {
        assert_eq!(
            route_problem("wlan0", r).map(|x| x.0),
            Some("route_unconfirmed")
        );
    }
}

#[test]
fn stale_discovery_interface_never_reaches_authentication() -> io::Result<()> {
    let body = json!({"protocol":"webdav","url":"http://192.0.2.1:8765/","interface":"invalid-interface-for-test","user":"test","password":"test"});
    let response = resolve(&body.to_string(), None)?;
    assert_eq!(response["verified"], false);
    assert!(matches!(
        response["reason"].as_str(),
        Some("route_changed" | "route_unconfirmed")
    ));
    assert!(response["error"]
        .as_str()
        .is_some_and(|s| s.contains("重新搜尋")));
    Ok(())
}

// Keep interface names from arbitrary requests and IP addresses out of exported logs.
fn interface_label(name: &str) -> &str {
    for prefix in [
        "wlan",
        "wifi",
        "eth",
        "swlan",
        "ap",
        "p2p",
        "rmnet_data",
        "rmnet",
        "ccmni",
        "usb",
        "tun",
        "tap",
        "wg",
        "lo",
    ] {
        if let Some(rest) = name.strip_prefix(prefix) {
            if rest.len() <= 3 && rest.bytes().all(|b| b.is_ascii_digit()) {
                return name;
            }
        }
    }
    "other"
}
fn route_label(route: Option<&str>) -> &str {
    route
        .and_then(|r| r.split('|').find_map(|v| v.strip_prefix("dev=")))
        .map(interface_label)
        .unwrap_or("none")
}
struct RouteEvidence {
    confirmed: bool,
    detail: String,
}
fn route_evidence(expected: &str, ip: std::net::IpAddr, port: u16) -> RouteEvidence {
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    // UDP connect selects the local address without sending a packet.
    let local =
        UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).and_then(|socket| {
            socket.connect(SocketAddr::new(ip, port))?;
            socket.local_addr().map(|addr| addr.ip())
        });
    let errno = local
        .as_ref()
        .err()
        .and_then(|e| e.raw_os_error())
        .unwrap_or(0);
    let interfaces = if_addrs::get_if_addrs();
    let mut source = std::collections::BTreeSet::new();
    let mut same_link = std::collections::BTreeSet::new();
    let mut present = false;
    for i in interfaces
        .iter()
        .flatten()
        .filter(|i| i.is_oper_up() && !i.is_loopback())
    {
        if i.name == expected {
            present = true
        }
        if local.as_ref().ok() == Some(&i.ip()) {
            source.insert(i.name.as_str());
        }
        if !super::super::super::remote_health::usable_lan(&i.name, true, false, i.is_p2p) {
            continue;
        }
        let matches = match (&i.addr, ip) {
            (if_addrs::IfAddr::V4(v), IpAddr::V4(peer)) => {
                !v.netmask.is_unspecified()
                    && (u32::from(v.ip) ^ u32::from(peer)) & u32::from(v.netmask) == 0
            }
            (if_addrs::IfAddr::V6(v), IpAddr::V6(peer)) => {
                !v.netmask.is_unspecified()
                    && (u128::from(v.ip) ^ u128::from(peer)) & u128::from(v.netmask) == 0
            }
            _ => false,
        };
        if matches {
            same_link.insert(i.name.as_str());
        }
    }
    let confirmed = source.len() == 1 && source.contains(expected) && same_link.contains(expected);
    RouteEvidence{confirmed,detail:format!("ifListOk={} discoveredUp={present} onLink={} lanMatches={} udpDev={} udpMatches={} udpErrno={errno} sourceConfirmed={confirmed}",interfaces.is_ok(),same_link.contains(expected),same_link.len(),source.first().map_or("none",|s|interface_label(s)),source.len())}
}
#[test]
fn diagnostic_device_names_are_allowlisted() {
    assert_eq!(route_label(Some("dev=wlan1|src=private")), "wlan1");
    assert_eq!(route_label(Some("dev=tun0")), "tun0");
    assert_eq!(interface_label("wlan0 secret"), "other");
    assert_eq!(interface_label("10.1.1.1"), "other");
    assert_eq!(route_label(None), "none");
}

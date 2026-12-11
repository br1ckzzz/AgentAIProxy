use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::net_inspect;

const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(200);
const PROBE_IO_TIMEOUT: Duration = Duration::from_millis(250);

/// Local external VPN/proxy client port discovered on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredExternalProxy {
    pub client_id: String,
    pub display_name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub process_name: Option<String>,
    pub source: String,
}

/// Classifies known Windows VPN/proxy client executables into `(client_id, display_label)`.
pub fn classify_vpn_client_exe(exe_lower: &str) -> Option<(&'static str, &'static str)> {
    let base = exe_lower.trim().to_ascii_lowercase();
    if base.is_empty() || base.starts_with("agentai") || base.starts_with("agent-ai") {
        return None;
    }
    match base.as_str() {
        "happ.exe" | "happ-desktop.exe" => Some(("happ", "Happ")),
        "v2rayn.exe" => Some(("v2rayn", "v2rayN")),
        "hiddify.exe" | "hiddifycli.exe" | "hiddifynext.exe" | "hiddify-cli.exe" => {
            Some(("hiddify", "Hiddify"))
        }
        "mihomo.exe" | "clash.exe" | "clash-verge.exe" | "clash-meta.exe"
        | "clash-nyanpasu.exe" | "flclash.exe" | "verge-mihomo.exe" => {
            Some(("clash", "Mihomo / Clash"))
        }
        "sing-box.exe" => Some(("sing-box", "sing-box")),
        "xray.exe" | "v2ray.exe" => Some(("xray", "Xray / V2Ray")),
        "amneziavpn.exe" | "amnezia.exe" => Some(("amnezia", "AmneziaVPN")),
        "amneziawg.exe" => Some(("amneziawg", "AmneziaWG")),
        _ => None,
    }
}

fn is_control_or_dns_port(port: u16) -> bool {
    port < 1024 || matches!(port, 53 | 5353 | 9090 | 9097)
}

/// Probes `127.0.0.1:<port>` to determine whether it speaks SOCKS5 (or mixed SOCKS5+HTTP) or HTTP proxy.
///
/// SOCKS5 is tested first because clients running mixed-port mode accept SOCKS5 (`socks5h`),
/// ensuring domain names resolve remotely through the external client.
pub fn probe_local_proxy_protocol(port: u16) -> Option<&'static str> {
    if is_control_or_dns_port(port) {
        return None;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));

    if let Ok(mut sock) = TcpStream::connect_timeout(&addr, PROBE_CONNECT_TIMEOUT) {
        let _ = sock.set_read_timeout(Some(PROBE_IO_TIMEOUT));
        let _ = sock.set_write_timeout(Some(PROBE_IO_TIMEOUT));
        if sock.write_all(&[0x05, 0x01, 0x00]).is_ok() {
            let mut reply = [0u8; 2];
            if sock.read_exact(&mut reply).is_ok() && reply[0] == 0x05 && reply[1] == 0x00 {
                return Some("socks5");
            }
        }
    }

    if let Ok(mut sock) = TcpStream::connect_timeout(&addr, PROBE_CONNECT_TIMEOUT) {
        let _ = sock.set_read_timeout(Some(PROBE_IO_TIMEOUT));
        let _ = sock.set_write_timeout(Some(PROBE_IO_TIMEOUT));
        let req =
            b"HEAD http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n";
        if sock.write_all(req).is_ok() {
            let mut buf = [0u8; 16];
            if let Ok(n) = sock.read(&mut buf)
                && n >= 7
                && (buf[..n].starts_with(b"HTTP/1.") || buf[..n].starts_with(b"HTTP/2"))
            {
                return Some("http");
            }
        }
    }

    None
}

fn format_external_display_name(label: &str, protocol: &str, port: u16) -> String {
    let proto_label = if protocol == "socks5" {
        "SOCKS5"
    } else {
        "HTTP"
    };
    format!("{label} ({proto_label} 127.0.0.1:{port})")
}

/// Processes raw `(port, pid, exe_lower)` loopback listeners into verified external proxy entries.
pub fn discover_from_listeners(
    listeners: &[(u16, u32, String)],
    excluded_ports: &[u16],
    excluded_pids: &[u32],
    protocol_probe: impl Fn(u16) -> Option<&'static str>,
) -> Vec<DiscoveredExternalProxy> {
    let excluded_port_set: HashSet<u16> = excluded_ports.iter().copied().collect();
    let excluded_pid_set: HashSet<u32> = excluded_pids.iter().copied().collect();
    let mut by_port: BTreeMap<u16, DiscoveredExternalProxy> = BTreeMap::new();

    for &(port, pid, ref exe_lower) in listeners {
        if excluded_port_set.contains(&port)
            || excluded_pid_set.contains(&pid)
            || is_control_or_dns_port(port)
        {
            continue;
        }
        let Some((client_id, client_label)) = classify_vpn_client_exe(exe_lower) else {
            continue;
        };
        let Some(proto) = protocol_probe(port) else {
            continue;
        };

        let entry = DiscoveredExternalProxy {
            client_id: client_id.to_string(),
            display_name: format_external_display_name(client_label, proto, port),
            protocol: proto.to_string(),
            host: "127.0.0.1".to_string(),
            port,
            process_name: Some(exe_lower.clone()),
            source: "running_process".to_string(),
        };

        match by_port.get(&port) {
            Some(prev) if prev.protocol == "socks5" && entry.protocol != "socks5" => {}
            _ => {
                by_port.insert(port, entry);
            }
        }
    }

    by_port.into_values().collect()
}

/// Default Windows config directories scanned for external VPN/proxy client ports.
pub fn default_external_vpn_config_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        roots.push(home.join(".config").join("clash"));
        roots.push(home.join(".config").join("mihomo"));
    }
    if let Some(appdata) = std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        roots.push(appdata.join("io.github.clash-verge-rev.clash-verge-rev"));
        roots.push(appdata.join("Hiddify"));
        roots.push(appdata.join("sing-box"));
        roots.push(appdata.join("v2rayN"));
        roots.push(appdata.join("Happ"));
        roots.push(appdata.join("AmneziaVPN.ORG"));
    }
    if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        roots.push(local_appdata.join("v2rayN"));
        roots.push(local_appdata.join("Happ"));
    }
    roots
}

fn parse_yaml_port_line(line: &str, key: &str) -> Option<u16> {
    let trimmed = line.split('#').next().unwrap_or("").trim();
    let rest = trimmed.strip_prefix(key)?.trim();
    let val = rest.trim_matches('"').trim_matches('\'').trim();
    val.parse::<u16>().ok().filter(|&p| p >= 1024)
}

fn parse_clash_yaml_ports(path: &Path, out: &mut Vec<(String, String, u16, String)>) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines() {
        if let Some(p) = parse_yaml_port_line(line, "mixed-port:") {
            out.push((
                "clash".to_string(),
                "Mihomo / Clash".to_string(),
                p,
                "socks5".to_string(),
            ));
        } else if let Some(p) = parse_yaml_port_line(line, "socks-port:") {
            out.push((
                "clash".to_string(),
                "Mihomo / Clash".to_string(),
                p,
                "socks5".to_string(),
            ));
        } else if let Some(p) = parse_yaml_port_line(line, "port:") {
            out.push((
                "clash".to_string(),
                "Mihomo / Clash".to_string(),
                p,
                "http".to_string(),
            ));
        }
    }
}

fn json_u16(val: &serde_json::Value) -> Option<u16> {
    val.as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
        .filter(|&p| p >= 1024)
}

fn infer_client_from_root(root: &Path, default_id: &str) -> (&'static str, &'static str) {
    let lower = root.to_string_lossy().to_ascii_lowercase();
    if lower.contains("hiddify") {
        ("hiddify", "Hiddify")
    } else if lower.contains("happ") {
        ("happ", "Happ")
    } else if lower.contains("v2rayn") {
        ("v2rayn", "v2rayN")
    } else if lower.contains("clash") || lower.contains("mihomo") {
        ("clash", "Mihomo / Clash")
    } else {
        match default_id {
            "hiddify" => ("hiddify", "Hiddify"),
            "happ" => ("happ", "Happ"),
            "v2rayn" => ("v2rayn", "v2rayN"),
            _ => ("sing-box", "sing-box"),
        }
    }
}

fn parse_json_inbounds_value(
    val: &serde_json::Value,
    client_id: &str,
    client_label: &str,
    out: &mut Vec<(String, String, u16, String)>,
) {
    if let Some(arr) = val.get("inbounds").and_then(|v| v.as_array()) {
        for item in arr {
            let kind = item
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let proto = match kind.as_str() {
                "mixed" | "socks" | "socks5" => "socks5",
                "http" => "http",
                _ => continue,
            };
            if let Some(p) = item
                .get("listen_port")
                .or_else(|| item.get("port"))
                .and_then(json_u16)
            {
                out.push((
                    client_id.to_string(),
                    client_label.to_string(),
                    p,
                    proto.to_string(),
                ));
            }
        }
    }

    if let Some(arr) = val.get("inbound").and_then(|v| v.as_array()) {
        for item in arr {
            let kind = item
                .get("protocol")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let proto = match kind.as_str() {
                "socks" | "socks5" | "mixed" => "socks5",
                "http" => "http",
                _ => continue,
            };
            if let Some(p) = item.get("localPort").and_then(json_u16) {
                out.push((
                    client_id.to_string(),
                    client_label.to_string(),
                    p,
                    proto.to_string(),
                ));
            }
        }
    }

    for (key, proto) in [
        ("mixedPort", "socks5"),
        ("socksPort", "socks5"),
        ("httpPort", "http"),
    ] {
        if let Some(p) = val.get(key).and_then(json_u16) {
            out.push((
                client_id.to_string(),
                client_label.to_string(),
                p,
                proto.to_string(),
            ));
        }
    }
}

/// Extracts candidate `(client_id, label, port, hint_protocol)` tuples from standard client config files.
pub fn parse_external_client_configs_in(roots: &[PathBuf]) -> Vec<(String, String, u16, String)> {
    let mut out = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        for yaml_name in ["config.yaml", "config.yml", "clash-verge.yaml"] {
            let p = root.join(yaml_name);
            if p.is_file() {
                parse_clash_yaml_ports(&p, &mut out);
            }
        }

        let (cid_v2, lbl_v2) = infer_client_from_root(root, "v2rayn");
        let gui_cfg = root.join("guiNConfig.json");
        if gui_cfg.is_file()
            && let Ok(raw) = std::fs::read_to_string(&gui_cfg)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            parse_json_inbounds_value(&val, cid_v2, lbl_v2, &mut out);
        }

        let (cid_sb, lbl_sb) = infer_client_from_root(root, "sing-box");
        for json_name in ["config.json", "current-config.json", "settings.json"] {
            let p = root.join(json_name);
            if p.is_file()
                && let Ok(raw) = std::fs::read_to_string(&p)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            {
                parse_json_inbounds_value(&val, cid_sb, lbl_sb, &mut out);
            }
        }
    }
    out
}

/// Discovers running local Windows VPN/proxy clients (`Happ`, `v2rayN`, `Hiddify`, `Mihomo / Clash`,
/// `sing-box`, `Xray / V2Ray`) via live TCP listeners and client configs, excluding `AgentAIProxy`'s
/// own ports and PIDs.
pub fn discover_external_proxies(
    excluded_ports: &[u16],
    excluded_pids: &[u32],
) -> Vec<DiscoveredExternalProxy> {
    let excluded_port_set: HashSet<u16> = excluded_ports.iter().copied().collect();
    let listeners = net_inspect::list_loopback_tcp_listeners();
    let from_listeners = discover_from_listeners(
        &listeners,
        excluded_ports,
        excluded_pids,
        probe_local_proxy_protocol,
    );

    let mut by_port: BTreeMap<u16, DiscoveredExternalProxy> = BTreeMap::new();
    for item in from_listeners {
        by_port.insert(item.port, item);
    }

    let roots = default_external_vpn_config_roots();
    for (client_id, label, port, _hint) in parse_external_client_configs_in(&roots) {
        if excluded_port_set.contains(&port)
            || is_control_or_dns_port(port)
            || by_port.contains_key(&port)
        {
            continue;
        }
        let Some(proto) = probe_local_proxy_protocol(port) else {
            continue;
        };
        by_port.insert(
            port,
            DiscoveredExternalProxy {
                client_id,
                display_name: format_external_display_name(&label, proto, port),
                protocol: proto.to_string(),
                host: "127.0.0.1".to_string(),
                port,
                process_name: None,
                source: "config_file".to_string(),
            },
        );
    }

    by_port.into_values().collect()
}

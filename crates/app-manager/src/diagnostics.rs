use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_ai_proxy_core::{AiService, redact_secrets};
use agent_ai_proxy_dns_engine::nrpt_native::{
    ForeignNrptRule, list_foreign_nrpt_rules, nrpt_namespace_overlaps_domain,
};
use agent_ai_proxy_net_engine::probe::{ServiceProbeResult, verify_service_via_proxy};
use serde::{Deserialize, Serialize};

use crate::configurator::run_powershell_with_env;
use crate::net_inspect;
use crate::windows_pac;
use crate::{AppEntry, VerifyReport, verify_and_repair_app};

const SERVICE_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const LOCAL_PORT_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const FOREIGN_NRPT_UDP_TIMEOUT: Duration = Duration::from_millis(650);
const CORE_AI_NRPT_CHECK_DOMAINS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "api.openai.com",
    "api.anthropic.com",
    "gemini.google.com",
    "aistudio.google.com",
];
const MAX_LOCAL_STATE_BYTES: u64 = 16 * 1024 * 1024;
const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

const VPN_ADAPTER_KEYWORDS: &[&str] = &[
    "wireguard",
    "wintun",
    "tap-windows",
    "tap-proton",
    "clash",
    "mihomo",
    "sing-box",
    "nekoray",
    "nekobox",
    "outline",
    "radmin",
    "v2ray",
    "openvpn",
    "nordlynx",
    "mullvad",
    "tailscale",
    "zerotier",
    "cloudflare warp",
    "amnezia",
    "tun2socks",
    "hiddify",
];

/// Read-only inspection result for Windows `System32\drivers\etc\hosts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostsStatus {
    Clean,
    ExtraEntries(usize),
    Unreadable(String),
}

/// Inspects a `hosts` file read-only, counting non-comment entries other than standard
/// `127.0.0.1 localhost` / `::1 localhost` (including `localhost.localdomain`).
pub fn inspect_hosts_file(path: &Path) -> HostsStatus {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return HostsStatus::Clean,
        Err(err) => return HostsStatus::Unreadable(err.to_string()),
    };
    let mut extra = 0usize;
    for raw in text.lines() {
        let stripped = raw.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut tokens = stripped.split_whitespace();
        let Some(ip) = tokens.next() else {
            continue;
        };
        let hosts: Vec<&str> = tokens.collect();
        let is_loopback = ip == "127.0.0.1" || ip == "::1";
        let is_only_localhost = !hosts.is_empty()
            && hosts.iter().all(|h| {
                h.eq_ignore_ascii_case("localhost")
                    || h.eq_ignore_ascii_case("localhost.localdomain")
            });
        if is_loopback && is_only_localhost {
            continue;
        }
        extra += 1;
    }
    if extra == 0 {
        HostsStatus::Clean
    } else {
        HostsStatus::ExtraEntries(extra)
    }
}

fn default_system_hosts_path() -> PathBuf {
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Host-level network, adapter, DNS, proxy, and browser conflict diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemConflictReport {
    pub port_53_in_use_by: Option<String>,
    pub active_vpn_adapters: Vec<String>,
    pub has_fake_ip_dns: bool,
    pub proxy_loop_detected: bool,
    pub browser_doh_notes: Vec<String>,
    pub summary: String,
    #[serde(default)]
    pub scan_warnings: Vec<String>,
    #[serde(default)]
    pub dead_loopback_proxies: Vec<String>,
    #[serde(default)]
    pub fake_ip_adapters: Vec<String>,
}

/// Verification result for a single discovered or configured client application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientAuditItem {
    pub app_id: String,
    pub display_name: String,
    pub report: VerifyReport,
}

/// Aggregated diagnostics snapshot covering service reachability, client audits, and host conflicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub service: AiService,
    pub service_probe: ServiceProbeResult,
    pub client_audits: Vec<ClientAuditItem>,
    pub system_conflicts: SystemConflictReport,
    pub formatted_text: String,
}

/// Probes `service` endpoints and exit country through `127.0.0.1:<bridge_port>`.
pub async fn run_service_diagnostics(
    bridge_port: u16,
    service: AiService,
    blocked_countries: &[String],
) -> ServiceProbeResult {
    verify_service_via_proxy(
        bridge_port,
        service,
        blocked_countries,
        SERVICE_PROBE_TIMEOUT,
    )
    .await
}

/// Runs service probe, read-only client config/shortcut audit, and system conflict scan,
/// returning a complete `DiagnosticsReport` with redacted `formatted_text`.
pub async fn run_full_diagnostics(
    bridge_port: u16,
    service: AiService,
    blocked_countries: &[String],
    apps: &[AppEntry],
    shim_exe: &Path,
    backup_dir: &Path,
) -> DiagnosticsReport {
    let apps_owned = apps.to_vec();
    let shim_owned = shim_exe.to_path_buf();
    let backup_owned = backup_dir.to_path_buf();

    let probe_fut = run_service_diagnostics(bridge_port, service, blocked_countries);
    let audit_fut = tokio::task::spawn_blocking(move || {
        run_client_audit(&apps_owned, &shim_owned, bridge_port, &backup_owned)
    });
    let conflict_fut = tokio::task::spawn_blocking(move || run_system_conflict_scan(bridge_port));

    let (service_probe, audit_res, conflict_res) = tokio::join!(probe_fut, audit_fut, conflict_fut);

    let client_audits = audit_res.unwrap_or_default();
    let system_conflicts = conflict_res.unwrap_or_else(|_| SystemConflictReport {
        port_53_in_use_by: None,
        active_vpn_adapters: Vec::new(),
        has_fake_ip_dns: false,
        proxy_loop_detected: false,
        browser_doh_notes: Vec::new(),
        summary: "System conflict scan failed".to_string(),
        scan_warnings: vec!["System conflict background task panicked".to_string()],
        dead_loopback_proxies: Vec::new(),
        fake_ip_adapters: Vec::new(),
    });

    let mut report = DiagnosticsReport {
        service,
        service_probe,
        client_audits,
        system_conflicts,
        formatted_text: String::new(),
    };
    report.formatted_text = format_copyable_report(&report);
    report
}

/// Performs a read-only (`repair = false`) configuration, shim, and shortcut drift audit for each app.
pub fn run_client_audit(
    apps: &[AppEntry],
    shim_exe: &Path,
    bridge_port: u16,
    backup_dir: &Path,
) -> Vec<ClientAuditItem> {
    apps.iter()
        .map(|app| {
            let report = match verify_and_repair_app(app, shim_exe, bridge_port, backup_dir, false)
            {
                Ok(rep) => rep,
                Err(err) => VerifyReport {
                    app_id: app.id.clone(),
                    ok: false,
                    drifted_items: vec![format!("audit error: {err}")],
                    repaired: false,
                },
            };
            ClientAuditItem {
                app_id: app.id.clone(),
                display_name: app.display_name.clone(),
                report,
            }
        })
        .collect()
}

/// Returns display names of installed desktop apps whose executable is currently running
/// (these apps ignore new `--proxy-server` / env changes until restarted).
pub fn find_running_desktop_apps(apps: &[AppEntry]) -> Vec<String> {
    let running = net_inspect::running_process_exe_names();
    let mut seen_exes = std::collections::HashSet::new();
    let mut found = Vec::new();
    for app in apps {
        if !app.installed || app.is_cli {
            continue;
        }
        if let Some(exe) = &app.exe_path
            && let Some(file_name) = exe.file_name().and_then(|n| n.to_str())
        {
            let key = file_name.to_ascii_lowercase();
            if running.contains(&key) && seen_exes.insert(key) {
                found.push(format!("{} ({file_name})", app.display_name));
            }
        }
    }
    found
}

/// Scans Windows port 53 listeners, active VPN adapters, Fake-IP DNS servers, WinINET proxy
/// loops, and Chromium browser DoH settings without modifying system or browser files.
pub fn run_system_conflict_scan(bridge_port: u16) -> SystemConflictReport {
    let port_53_in_use_by = net_inspect::find_port_53_listener();
    let (active_vpn_adapters, fake_ip_adapters, mut scan_warnings) = inspect_adapters_and_dns();
    let has_fake_ip_dns = !fake_ip_adapters.is_empty();

    let mut dead_loopback_proxies = Vec::new();
    #[cfg(windows)]
    let proxy_loop_detected = {
        let proxy_enable = windows_pac::reg_read_dword(INTERNET_SETTINGS_SUBKEY, "ProxyEnable")
            .ok()
            .flatten();
        let proxy_server = windows_pac::reg_read_sz(INTERNET_SETTINGS_SUBKEY, "ProxyServer")
            .ok()
            .flatten();
        let auto_config_url = windows_pac::reg_read_sz(INTERNET_SETTINGS_SUBKEY, "AutoConfigURL")
            .ok()
            .flatten();

        let detected = detect_wininet_proxy_loop_detailed(
            proxy_enable,
            proxy_server.as_deref(),
            auto_config_url.as_deref(),
            bridge_port,
            is_loopback_port_alive,
            &mut dead_loopback_proxies,
        );

        if let Ok(Some(env_proxy)) = windows_pac::reg_read_sz("Environment", "HTTPS_PROXY") {
            for port in extract_loopback_ports(&env_proxy) {
                if port != bridge_port && !is_loopback_port_alive(port) {
                    let note =
                        format!("HKCU\\Environment HTTPS_PROXY -> 127.0.0.1:{port} (unreachable)");
                    if !dead_loopback_proxies.contains(&note) {
                        dead_loopback_proxies.push(note);
                    }
                }
            }
        }
        detected
    };
    #[cfg(not(windows))]
    let proxy_loop_detected = {
        let mut detected = false;
        for var in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            if let Ok(val) = std::env::var(var) {
                for port in extract_loopback_ports(&val) {
                    if port != bridge_port && !is_loopback_port_alive(port) {
                        let note = format!("ENV {var} -> 127.0.0.1:{port} (unreachable)");
                        if !dead_loopback_proxies.contains(&note) {
                            dead_loopback_proxies.push(note);
                        }
                        detected = true;
                    }
                }
            }
        }
        detected
    };

    let browser_doh_notes = scan_browser_doh_notes();
    #[cfg(windows)]
    {
        let foreign_nrpt_warnings =
            assess_foreign_nrpt_rules(&list_foreign_nrpt_rules(), probe_udp_dns_server_alive);
        scan_warnings.extend(foreign_nrpt_warnings);
    }

    match inspect_hosts_file(&default_system_hosts_path()) {
        HostsStatus::Clean => {}
        HostsStatus::ExtraEntries(n) => {
            scan_warnings.push(format!(
                "В файле hosts найдено {n} сторонних записей (могут перехватывать ИИ-домены мимо AgentAIProxy)"
            ));
        }
        HostsStatus::Unreadable(_) => {
            scan_warnings.push(
                "Файл hosts заблокирован на чтение (возможно, сторонним анлокером или антивирусом)"
                    .to_string(),
            );
        }
    }
    let summary = build_conflict_summary(
        port_53_in_use_by.as_deref(),
        &active_vpn_adapters,
        has_fake_ip_dns,
        proxy_loop_detected,
        &browser_doh_notes,
        &scan_warnings,
    );
    scan_warnings.sort();
    scan_warnings.dedup();

    SystemConflictReport {
        port_53_in_use_by,
        active_vpn_adapters,
        has_fake_ip_dns,
        proxy_loop_detected,
        browser_doh_notes,
        summary,
        scan_warnings,
        dead_loopback_proxies,
        fake_ip_adapters,
    }
}

/// Formats a human-readable diagnostics report and scrubs all secrets via `redact_secrets()`.
pub fn format_copyable_report(report: &DiagnosticsReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "=== AgentAIProxy Diagnostics Report ===");
    let _ = writeln!(out, "Service: {:?}", report.service);
    let _ = writeln!(
        out,
        "Status: {} (avg latency {} ms)",
        if report.service_probe.ok {
            "OK"
        } else {
            "FAILED"
        },
        report.service_probe.latency_ms
    );
    if let Some(ip) = &report.service_probe.exit_ip {
        let _ = writeln!(out, "Exit IP: {ip}");
    }
    if let Some(country) = &report.service_probe.exit_country {
        let _ = writeln!(out, "Exit Country: {country}");
    }
    if let Some(failure) = &report.service_probe.failure {
        let _ = writeln!(out, "Failure: {failure}");
    }

    if !report.service_probe.details.is_empty() {
        let _ = writeln!(out, "\n--- Endpoint Probes ---");
        for d in &report.service_probe.details {
            let state = if d.ok { "OK" } else { "FAIL" };
            let status = d
                .status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".to_string());
            let _ = writeln!(
                out,
                "- [{state}] {} (HTTP {status}, {} ms): {}",
                d.host, d.latency_ms, d.detail
            );
        }
    }

    if !report.client_audits.is_empty() {
        let _ = writeln!(out, "\n--- Client Audits ---");
        for item in &report.client_audits {
            let state = if item.report.ok { "OK" } else { "DRIFT" };
            let _ = writeln!(out, "- [{state}] {} ({})", item.display_name, item.app_id);
            for drift in &item.report.drifted_items {
                let _ = writeln!(out, "    * {drift}");
            }
        }
    }

    let c = &report.system_conflicts;
    let _ = writeln!(out, "\n--- System Conflicts ---");
    let _ = writeln!(
        out,
        "Port 53 listener: {}",
        c.port_53_in_use_by.as_deref().unwrap_or("none detected")
    );
    let _ = writeln!(
        out,
        "Active VPN adapters: {}",
        if c.active_vpn_adapters.is_empty() {
            "none".to_string()
        } else {
            c.active_vpn_adapters.join(", ")
        }
    );
    let _ = writeln!(out, "Fake-IP DNS (198.18.0.0/15): {}", c.has_fake_ip_dns);
    let _ = writeln!(
        out,
        "WinINET proxy loop / dead port: {}",
        c.proxy_loop_detected
    );
    if !c.browser_doh_notes.is_empty() {
        let _ = writeln!(out, "Browser DoH notes:");
        for note in &c.browser_doh_notes {
            let _ = writeln!(out, "  * {note}");
        }
    }
    if !c.summary.is_empty() {
        let _ = writeln!(out, "Summary: {}", c.summary);
    }

    redact_secrets(&out)
}

/// Returns `true` if `addr` falls inside the RFC 2544 / Fake-IP DNS block `198.18.0.0/15`.
pub fn is_fake_ip_dns(addr: &str) -> bool {
    let Ok(ip) = addr.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, ..] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

/// Returns `true` if `name` or `description` matches a known third-party VPN/TUN adapter.
pub fn is_vpn_adapter_name(name: &str, description: &str) -> bool {
    let combined = format!("{name} {description}").to_ascii_lowercase();
    if combined.contains("agentaiproxy") {
        return false;
    }
    VPN_ADAPTER_KEYWORDS.iter().any(|kw| combined.contains(kw))
}

/// Checks WinINET `ProxyServer` (when `ProxyEnable == 1`) and `AutoConfigURL` for loopback
/// proxy loops or dead local proxy ports.
pub fn detect_wininet_proxy_loop(
    proxy_enable: Option<u32>,
    proxy_server: Option<&str>,
    auto_config_url: Option<&str>,
    bridge_port: u16,
    probe_port_alive: impl Fn(u16) -> bool,
) -> bool {
    let mut dead = Vec::new();
    detect_wininet_proxy_loop_detailed(
        proxy_enable,
        proxy_server,
        auto_config_url,
        bridge_port,
        probe_port_alive,
        &mut dead,
    )
}

fn detect_wininet_proxy_loop_detailed(
    proxy_enable: Option<u32>,
    proxy_server: Option<&str>,
    auto_config_url: Option<&str>,
    bridge_port: u16,
    probe_port_alive: impl Fn(u16) -> bool,
    dead_out: &mut Vec<String>,
) -> bool {
    let mut hit = false;
    if proxy_enable == Some(1)
        && let Some(server) = proxy_server
    {
        for port in extract_loopback_ports(server) {
            if port == bridge_port {
                hit = true;
            } else if !probe_port_alive(port) {
                dead_out.push(format!(
                    "WinINET ProxyServer 127.0.0.1:{port} (unreachable)"
                ));
                hit = true;
            }
        }
    }

    if let Some(pac_url) = auto_config_url {
        for port in extract_loopback_ports(pac_url) {
            if !probe_port_alive(port) {
                dead_out.push(format!(
                    "WinINET AutoConfigURL 127.0.0.1:{port} (unreachable)"
                ));
                hit = true;
            }
        }
    }

    hit
}

/// Parses a Chromium `Local State` JSON payload and returns a diagnostic note if DoH is enabled.
pub fn inspect_browser_local_state_json(browser_name: &str, raw_json: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let doh = parsed.get("dns_over_https")?;
    let mode = doh.get("mode").and_then(|v| v.as_str())?.trim();
    if mode.is_empty() || mode.eq_ignore_ascii_case("off") {
        return None;
    }
    let templates = doh
        .get("templates")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let note = match templates {
        Some(tpl) => format!(
            "{browser_name}: DoH mode is '{mode}' (templates: {tpl}; may bypass local DNS/NRPT)"
        ),
        None => format!("{browser_name}: DoH mode is '{mode}' (may bypass local DNS/NRPT)"),
    };
    Some(redact_secrets(&note))
}

fn extract_loopback_ports(raw: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for segment in raw.split([';', ',', ' ']) {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let target = if let Some((lhs, rhs)) = trimmed.split_once('=')
            && !lhs.contains("://")
            && !lhs.contains('/')
            && !lhs.contains('?')
        {
            rhs
        } else {
            trimmed
        };
        let without_scheme = target.split_once("://").map_or(target, |(_, rhs)| rhs);
        let host_port = without_scheme
            .split(['/', '?'])
            .next()
            .unwrap_or(without_scheme);
        if let Some((host, port_str)) = host_port.rsplit_once(':') {
            let h = host.trim().trim_matches(|c| c == '[' || c == ']');
            if (h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost") || h == "::1")
                && let Ok(port) = port_str.trim().parse::<u16>()
                && port > 0
            {
                ports.push(port);
            }
        }
    }
    ports
}

fn is_loopback_port_alive(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, LOCAL_PORT_PROBE_TIMEOUT).is_ok()
}

fn scan_browser_doh_notes() -> Vec<String> {
    let Ok(local_app_data) = std::env::var("LOCALAPPDATA") else {
        return Vec::new();
    };
    if local_app_data.trim().is_empty() {
        return Vec::new();
    }
    let base = PathBuf::from(local_app_data);
    let browsers = [
        ("Chrome", base.join(r"Google\Chrome\User Data\Local State")),
        ("Edge", base.join(r"Microsoft\Edge\User Data\Local State")),
        (
            "Brave",
            base.join(r"BraveSoftware\Brave-Browser\User Data\Local State"),
        ),
    ];

    let mut notes = Vec::new();
    for (name, path) in browsers {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_LOCAL_STATE_BYTES {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Some(note) = inspect_browser_local_state_json(name, &raw)
        {
            notes.push(note);
        }
    }
    notes
}

#[derive(Deserialize)]
struct PsAdapterSnapshot {
    #[serde(default)]
    adapters: Vec<PsAdapterItem>,
    #[serde(default)]
    dns_servers: Vec<PsAdapterDnsItem>,
}

#[derive(Deserialize)]
struct PsAdapterItem {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct PsAdapterDnsItem {
    #[serde(default)]
    adapter: String,
    #[serde(default)]
    servers: Vec<String>,
}

#[cfg(windows)]
fn inspect_adapters_and_dns() -> (Vec<String>, Vec<String>, Vec<String>) {
    let script = r#"
$ErrorActionPreference = 'Stop'
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
    [PSCustomObject]@{
        name = [string]$_.Name
        description = [string]$_.InterfaceDescription
    }
})
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
        adapter = [string]$_.InterfaceAlias
        servers = @($_.ServerAddresses | Where-Object { $_ })
    }
})
[PSCustomObject]@{
    adapters = $adapters
    dns_servers = $dns
} | ConvertTo-Json -Depth 4 -Compress
"#;

    let mut warnings = Vec::new();
    let stdout = match run_powershell_with_env(script, &[]) {
        Ok(s) => s,
        Err(err) => {
            warnings.push(format!("Adapter/DNS inspection unavailable: {err}"));
            return (Vec::new(), Vec::new(), warnings);
        }
    };
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return (Vec::new(), Vec::new(), warnings);
    }
    let snapshot = match serde_json::from_str::<PsAdapterSnapshot>(trimmed) {
        Ok(s) => s,
        Err(err) => {
            warnings.push(format!(
                "Failed to parse adapter/DNS inspection JSON: {err}"
            ));
            return (Vec::new(), Vec::new(), warnings);
        }
    };

    let mut vpns = Vec::new();
    for adapter in snapshot.adapters {
        if is_vpn_adapter_name(&adapter.name, &adapter.description) {
            let label = if adapter.description.trim().is_empty() {
                adapter.name
            } else {
                format!("{} ({})", adapter.name, adapter.description)
            };
            vpns.push(label);
        }
    }

    let mut fake_ip_adapters = Vec::new();
    for item in snapshot.dns_servers {
        let lower = item.adapter.to_ascii_lowercase();
        if lower.contains("agentaiproxy") {
            continue;
        }
        if item.servers.iter().any(|ip| is_fake_ip_dns(ip)) {
            fake_ip_adapters.push(item.adapter);
        }
    }
    fake_ip_adapters.sort();
    fake_ip_adapters.dedup();
    (vpns, fake_ip_adapters, warnings)
}

#[cfg(not(windows))]
fn inspect_adapters_and_dns() -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut vpns = Vec::new();
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "lo" || name.eq_ignore_ascii_case("agentaiproxy0") {
                continue;
            }
            let oper = std::fs::read_to_string(entry.path().join("operstate"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if (oper == "up" || oper == "unknown") && is_vpn_adapter_name(&name, "") {
                vpns.push(name);
            }
        }
    }
    vpns.sort();
    vpns.dedup();
    (vpns, Vec::new(), Vec::new())
}

fn build_conflict_summary(
    port_53: Option<&str>,
    vpns: &[String],
    fake_ip: bool,
    proxy_loop: bool,
    doh_notes: &[String],
    scan_warnings: &[String],
) -> String {
    let mut issues = Vec::new();
    if let Some(proc_name) = port_53 {
        issues.push(format!("port 53 in use by {proc_name}"));
    }
    if !vpns.is_empty() {
        issues.push(format!("active VPN adapter(s): {}", vpns.join(", ")));
    }
    if fake_ip {
        issues.push("Fake-IP DNS (198.18.0.0/15) detected".to_string());
    }
    if proxy_loop {
        issues.push("WinINET proxy loop or dead loopback proxy detected".to_string());
    }
    if !doh_notes.is_empty() {
        issues.push(format!(
            "{} browser DoH configuration note(s)",
            doh_notes.len()
        ));
    }
    if !scan_warnings.is_empty() {
        issues.push(format!("{} scan warning(s)", scan_warnings.len()));
    }

    if issues.is_empty() {
        "No host conflicts detected".to_string()
    } else {
        issues.join("; ")
    }
}

/// Evaluates third-party Windows NRPT rules against core AI domains and probes whether their
/// configured DNS servers respond over UDP/53 (detecting stale/dead VPN NRPT rules).
pub fn assess_foreign_nrpt_rules<F>(rules: &[ForeignNrptRule], probe_dns: F) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    let mut warnings = Vec::new();
    for rule in rules {
        let mut overlapped: Vec<&str> = CORE_AI_NRPT_CHECK_DOMAINS
            .iter()
            .copied()
            .filter(|dom| {
                rule.namespaces
                    .iter()
                    .any(|ns| nrpt_namespace_overlaps_domain(ns, dom))
            })
            .collect();
        if overlapped.is_empty() {
            continue;
        }
        overlapped.truncate(3);
        let dom_preview = overlapped.join(", ");
        let label = rule
            .comment
            .as_deref()
            .filter(|c| !c.is_empty())
            .unwrap_or(&rule.key_name);

        if rule.is_group_policy {
            warnings.push(format!(
                "Корпоративное правило DNS (Group Policy NRPT) «{label}» перекрывает ИИ-домены ({dom_preview}) — оно имеет приоритет над локальными правилами"
            ));
            continue;
        }

        if rule.dns_servers.is_empty() {
            continue;
        }

        let any_alive = rule.dns_servers.iter().any(|srv| probe_dns(srv));
        let servers = rule.dns_servers.join(", ");
        if !any_alive {
            warnings.push(format!(
                "Стороннее правило DNS (NRPT) «{label}» перекрывает ИИ-домены ({dom_preview}), но его DNS-серверы ({servers}) не отвечают — это может блокировать ИИ"
            ));
        } else {
            warnings.push(format!(
                "Стороннее правило DNS (NRPT) «{label}» перенаправляет ИИ-домены ({dom_preview}) на {servers}"
            ));
        }
    }
    warnings
}

fn probe_udp_dns_server_alive(server: &str) -> bool {
    let trimmed = server.trim().trim_matches(['[', ']']);
    let addr: SocketAddr = if let Ok(sa) = server.trim().parse::<SocketAddr>() {
        sa
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        SocketAddr::new(ip, 53)
    } else {
        return false;
    };

    let bind_addr: SocketAddr = match addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(FOREIGN_NRPT_UDP_TIMEOUT));
    let _ = sock.set_write_timeout(Some(FOREIGN_NRPT_UDP_TIMEOUT));

    // Minimal DNS A query for `google.com` (standard header + QNAME + QTYPE=A + QCLASS=IN)
    const QUERY: &[u8] = &[
        0x42, 0x24, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, b'g', b'o',
        b'o', b'g', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    if sock.send_to(QUERY, addr).is_err() {
        return false;
    }
    let mut resp = [0u8; 512];
    match sock.recv_from(&mut resp) {
        Ok((n, _)) => n >= 12 && resp[0] == 0x42 && resp[1] == 0x24,
        Err(_) => false,
    }
}

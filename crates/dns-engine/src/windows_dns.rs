use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::time::timeout;

use crate::{DnsError, Result};

const PS_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const PS_UTF8_PRELUDE: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::InputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8;";
const NRPT_COMMENT_OWNER: &str = "AgentAIProxy";
#[cfg(windows)]
const NRPT_REG_KEY: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDnsBackup {
    pub interface_alias: String,
    #[serde(default)]
    pub interface_index: u32,
    pub ipv4_servers: Vec<String>,
    pub ipv6_servers: Vec<String>,
}

/// Persisted snapshot of adapter DNS servers and Windows NRPT policy state prior to modification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NrptSnapshot {
    pub id: String,
    pub created_at_unix_ms: u64,
    pub reg_backup_path: Option<PathBuf>,
    pub adapters: Vec<AdapterDnsBackup>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub interface_index: u32,
    pub status: String,
    pub ipv4_dns: Vec<String>,
    pub ipv6_dns: Vec<String>,
}

/// Validates that manual adapter DNS servers contain at least one IP and never point to
/// loopback (`127.0.0.1` / `::1`), unspecified (`0.0.0.0` / `::`), or multicast addresses.
pub fn validate_manual_adapter_ips(v4: &[Ipv4Addr], v6: &[Ipv6Addr]) -> Result<()> {
    if v4.is_empty() && v6.is_empty() {
        return Err(DnsError::InvalidInput(
            "at least one IPv4 or IPv6 DNS server address is required".to_string(),
        ));
    }
    for &ip in v4 {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return Err(DnsError::InvalidInput(format!(
                "invalid manual adapter IPv4 DNS address `{ip}`: loopback/unspecified/multicast is disallowed"
            )));
        }
    }
    for &ip in v6 {
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
            return Err(DnsError::InvalidInput(format!(
                "invalid manual adapter IPv6 DNS address `{ip}`: loopback/unspecified/multicast is disallowed"
            )));
        }
    }
    Ok(())
}

/// Validates a Windows network adapter alias before passing it to PowerShell.
pub fn validate_adapter_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 128 {
        return Err(DnsError::InvalidInput(
            "adapter name must be 1..=128 characters".to_string(),
        ));
    }
    let valid = trimmed.chars().all(|c| {
        !c.is_control()
            && (c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '(' | ')' | '/' | '#'))
    });
    if !valid {
        return Err(DnsError::InvalidInput(format!(
            "adapter name `{trimmed}` contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validates a DNS domain / NRPT namespace label (`[a-zA-Z0-9.-]`).
pub fn validate_domain_label(domain: &str) -> Result<()> {
    let trimmed = domain.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(DnsError::InvalidInput(
            "domain label must be 1..=253 characters".to_string(),
        ));
    }
    let body = trimmed.strip_prefix('.').unwrap_or(trimmed);
    if body.is_empty() || body.ends_with('.') || body.contains("..") {
        return Err(DnsError::InvalidInput(format!(
            "malformed domain label `{trimmed}`"
        )));
    }
    let valid = body
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if !valid {
        return Err(DnsError::InvalidInput(format!(
            "domain label `{trimmed}` contains disallowed characters"
        )));
    }
    Ok(())
}

/// Lists network adapters along with their configured IPv4/IPv6 DNS server addresses.
#[cfg(windows)]
pub async fn list_network_adapters() -> Result<Vec<NetworkAdapterInfo>> {
    let script = r#"
$ErrorActionPreference = 'Stop'
$adapters = Get-NetAdapter | Select-Object Name, InterfaceIndex, Status
$result = @()
foreach ($a in $adapters) {
    $v4 = (Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
    $v6 = (Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses
    $result += [PSCustomObject]@{
        name = [string]$a.Name
        interface_index = [uint32]$a.InterfaceIndex
        status = [string]$a.Status
        ipv4_dns = @($v4 | Where-Object { $_ })
        ipv6_dns = @($v6 | Where-Object { $_ })
    }
}
$result | ConvertTo-Json -Depth 4 -Compress
"#;
    let out = run_powershell(script).await?;
    let trimmed = out.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<NetworkAdapterInfo>>(trimmed)
            .map_err(|e| DnsError::WindowsDns(format!("failed to parse adapter JSON: {e}")))
    } else {
        let single: NetworkAdapterInfo = serde_json::from_str(trimmed)
            .map_err(|e| DnsError::WindowsDns(format!("failed to parse adapter JSON: {e}")))?;
        Ok(vec![single])
    }
}

/// Lists Linux network adapters from `/sys/class/net` and parses DNS servers from
/// `resolvectl` or `/etc/resolv.conf`.
#[cfg(not(windows))]
pub async fn list_network_adapters() -> Result<Vec<NetworkAdapterInfo>> {
    let mut adapters = Vec::new();
    let entries = match std::fs::read_dir("/sys/class/net") {
        Ok(e) => e,
        Err(_) => return Ok(adapters),
    };
    let (global_v4, global_v6) = read_resolv_conf_nameservers();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        let base = entry.path();
        let ifindex = std::fs::read_to_string(base.join("ifindex"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let operstate = std::fs::read_to_string(base.join("operstate"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let status = if operstate == "up" {
            "Up".to_string()
        } else {
            operstate
        };
        let (v4, v6) = match run_resolvectl_dns_for_link(&name).await {
            Some(pair) if !pair.0.is_empty() || !pair.1.is_empty() => pair,
            _ => (global_v4.clone(), global_v6.clone()),
        };
        adapters.push(NetworkAdapterInfo {
            name,
            interface_index: ifindex,
            status,
            ipv4_dns: v4,
            ipv6_dns: v6,
        });
    }
    adapters.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(adapters)
}

/// Captures current per-adapter DNS servers and NRPT registry state into `backup_dir`.
pub async fn create_snapshot(backup_dir: &Path) -> Result<NrptSnapshot> {
    std::fs::create_dir_all(backup_dir)?;

    let ts = unix_millis_u64();
    let id = format!("{ts}-{}", std::process::id());
    let reg_path = backup_dir.join(format!("nrpt-{id}.reg"));

    let reg_exported = export_nrpt_registry(&reg_path).await.unwrap_or(false);
    let adapters_info = list_network_adapters().await?;

    let adapters = adapters_info
        .into_iter()
        .map(|a| AdapterDnsBackup {
            interface_alias: a.name,
            interface_index: a.interface_index,
            ipv4_servers: a.ipv4_dns,
            ipv6_servers: a.ipv6_dns,
        })
        .collect();

    let snapshot = NrptSnapshot {
        id: id.clone(),
        created_at_unix_ms: ts,
        reg_backup_path: reg_exported.then_some(reg_path),
        adapters,
    };

    let json_path = backup_dir.join(format!("snapshot-{id}.json"));
    let json = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| DnsError::WindowsDns(format!("snapshot JSON encode error: {e}")))?;
    std::fs::write(&json_path, json)?;

    Ok(snapshot)
}

/// Loads the newest `snapshot-*.json` from `backup_dir`, if present and valid.
pub fn load_latest_snapshot(backup_dir: &Path) -> Option<NrptSnapshot> {
    let entries = std::fs::read_dir(backup_dir).ok()?;
    let mut snapshots: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("snapshot-") && name.ends_with(".json") {
                Some((name, e.path()))
            } else {
                None
            }
        })
        .collect();
    snapshots.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in snapshots {
        if let Ok(raw) = std::fs::read(&path)
            && let Ok(snap) = serde_json::from_slice::<NrptSnapshot>(&raw)
        {
            return Some(snap);
        }
    }
    None
}

/// Applies session-scoped Windows NRPT rules (`Comment = "AgentAIProxy"`) for `domains`.
///
/// Note: Windows NRPT `NameServers` targets port 53 on `127.0.0.1`; `local_dns_port` must be `53`
/// for NRPT resolution to hit `LocalDnsServer` directly.
#[cfg(windows)]
pub async fn apply_session_nrpt(domains: &[String], local_dns_port: u16) -> Result<()> {
    if local_dns_port == 0 {
        return Err(DnsError::InvalidInput(
            "local_dns_port must be non-zero".to_string(),
        ));
    }
    if local_dns_port != 53 {
        return Err(DnsError::InvalidInput(format!(
            "Windows NRPT requires local_dns_port == 53, got {local_dns_port}"
        )));
    }

    let mut namespaces = Vec::with_capacity(domains.len());
    for raw in domains {
        validate_domain_label(raw)?;
        let ns = if raw.starts_with('.') {
            raw.trim().to_ascii_lowercase()
        } else {
            format!(".{}", raw.trim().to_ascii_lowercase())
        };
        if !namespaces.contains(&ns) {
            namespaces.push(ns);
        }
    }

    if namespaces.is_empty() {
        return Ok(());
    }

    remove_owned_nrpt().await?;

    let quoted_ns: Vec<String> = namespaces.iter().map(|d| format!("'{d}'")).collect();
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $nsList = @({})\n\
         foreach ($ns in $nsList) {{\n\
             Add-DnsClientNrptRule -Namespace $ns -NameServers '127.0.0.1' -Comment '{NRPT_COMMENT_OWNER}' | Out-Null\n\
         }}\n\
         ipconfig /flushdns | Out-Null",
        quoted_ns.join(", ")
    );
    run_powershell(&script).await?;
    Ok(())
}

#[cfg(not(windows))]
pub async fn apply_session_nrpt(domains: &[String], local_dns_port: u16) -> Result<()> {
    if local_dns_port == 0 {
        return Err(DnsError::InvalidInput(
            "local_dns_port must be non-zero".to_string(),
        ));
    }
    if local_dns_port != 53 {
        return Err(DnsError::InvalidInput(format!(
            "Split-DNS on Linux requires local_dns_port == 53, got {local_dns_port}"
        )));
    }
    let mut clean_domains = Vec::with_capacity(domains.len());
    for raw in domains {
        validate_domain_label(raw)?;
        let d = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        let entry = format!("~{d}");
        if !clean_domains.contains(&entry) {
            clean_domains.push(entry);
        }
    }
    if clean_domains.is_empty() {
        return Ok(());
    }

    // 1. Prefer `systemd-resolved` (`resolvectl`) bound ONLY to our TUN link (`agentaiproxy0`)
    //    with `default-route false`, so the primary physical adapter (`eth0`/`wlan0`) and `~.` are
    //    never disturbed.
    if is_systemd_resolved_active() {
        if Path::new("/sys/class/net").join(LINUX_TUN_IFACE).exists() {
            let dns_ok = run_resolvectl_async(&["dns", LINUX_TUN_IFACE, "127.0.0.1"]).await;
            if dns_ok {
                let mut dom_args: Vec<String> = vec!["domain".into(), LINUX_TUN_IFACE.into()];
                for d in &clean_domains {
                    let trimmed = d.trim().trim_start_matches('.').trim_start_matches('~');
                    if !trimmed.is_empty() {
                        dom_args.push(format!("~{trimmed}"));
                    }
                }
                let dom_refs: Vec<&str> = dom_args.iter().map(String::as_str).collect();
                if run_resolvectl_async(&dom_refs).await {
                    let _ =
                        run_resolvectl_async(&["default-route", LINUX_TUN_IFACE, "false"]).await;
                    let _ = run_resolvectl_async(&["flush-caches"]).await;
                    save_linux_dns_state(&LinuxDnsState {
                        mode: LinuxDnsMode::ResolvedTun,
                        iface: Some(LINUX_TUN_IFACE.to_string()),
                        prev_dns: Vec::new(),
                        prev_domains: Vec::new(),
                        resolv_written_sha256: None,
                    });
                    return Ok(());
                }
            }
        } else if let Some(iface) = detect_linux_default_link().await {
            // SmartDNS without TUN: preserve previous DNS/domains and keep `~.` default route.
            let prev_dns = run_resolvectl_dns_for_link(&iface)
                .await
                .map(|(mut v4, v6)| {
                    v4.extend(v6);
                    v4
                })
                .unwrap_or_default();
            let prev_domains = run_resolvectl_domains_for_link(&iface)
                .await
                .unwrap_or_default();

            if run_resolvectl_async(&["dns", &iface, "127.0.0.1"]).await {
                let mut dom_args: Vec<String> = vec!["domain".into(), iface.clone(), "~.".into()];
                for d in &clean_domains {
                    let trimmed = d.trim().trim_start_matches('.').trim_start_matches('~');
                    if !trimmed.is_empty() {
                        dom_args.push(format!("~{trimmed}"));
                    }
                }
                let dom_refs: Vec<&str> = dom_args.iter().map(String::as_str).collect();
                if run_resolvectl_async(&dom_refs).await {
                    let _ = run_resolvectl_async(&["flush-caches"]).await;
                    save_linux_dns_state(&LinuxDnsState {
                        mode: LinuxDnsMode::ResolvedLink,
                        iface: Some(iface),
                        prev_dns,
                        prev_domains,
                        resolv_written_sha256: None,
                    });
                    return Ok(());
                }
            }
        }
    }

    // 2. Fallback: `/etc/resolv.conf` — never silently clobber a symlink owned by an external manager.
    const RESOLV_CONF: &str = "/etc/resolv.conf";
    const BACKUP_CONF: &str = "/etc/resolv.conf.agentaiproxy.bak";
    const MARKER: &str = "# AgentAIProxy managed";
    if let Ok(meta) = std::fs::symlink_metadata(RESOLV_CONF)
        && meta.file_type().is_symlink()
    {
        return Err(DnsError::WindowsDns(
            "/etc/resolv.conf is a symlink managed by an external DNS service (systemd-resolved / NetworkManager / openresolv); enable systemd-resolved or start Split-TUN so resolvectl can bind to agentaiproxy0".to_string(),
        ));
    }
    let current = std::fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    if !current.contains(MARKER) && Path::new(RESOLV_CONF).is_file() {
        let _ = std::fs::copy(RESOLV_CONF, BACKUP_CONF);
    }
    let base_body = if current.contains(MARKER) {
        std::fs::read_to_string(BACKUP_CONF).unwrap_or_default()
    } else {
        current
    };
    let updated = format!("{MARKER}\nnameserver 127.0.0.1\n{base_body}");
    std::fs::write(RESOLV_CONF, &updated)?;
    save_linux_dns_state(&LinuxDnsState {
        mode: LinuxDnsMode::ResolvConf,
        iface: None,
        prev_dns: Vec::new(),
        prev_domains: Vec::new(),
        resolv_written_sha256: Some(simple_sha256_hex(updated.as_bytes())),
    });
    Ok(())
}

/// Builds the PowerShell script that removes only `AgentAIProxy`-owned NRPT rules.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_remove_owned_nrpt_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{NRPT_COMMENT_OWNER}' }})\n\
         foreach ($rule in $rules) {{\n\
             Remove-DnsClientNrptRule -Name $rule.Name -Force\n\
         }}"
    )
}

/// Health evaluation of Windows NRPT effective Fake-IP routing (`198.18.0.0/15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NrptHealthEvaluation {
    pub rules_present: bool,
    pub effective: bool,
    pub test_domain: String,
    pub resolved_ips: Vec<String>,
    pub summary_ru: String,
    pub technical_detail: String,
}

/// Returns `true` if `ip` parses as an IPv4 address inside the Fake-IP range `198.18.0.0/15`.
pub fn is_fake_ip_v4(ip: &str) -> bool {
    ip.trim()
        .parse::<Ipv4Addr>()
        .is_ok_and(|v4| matches!(v4.octets(), [198, 18 | 19, _, _]))
}

/// Resolves `domain` through the system OS resolver (with a 3-second timeout).
pub async fn resolve_system_ips(domain: &str) -> Vec<String> {
    let target = domain.trim();
    if target.is_empty() {
        return Vec::new();
    }
    let res = timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((target, 443)),
    )
    .await;
    let Ok(Ok(addrs)) = res else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for addr in addrs {
        let ip_str = addr.ip().to_string();
        if !ips.contains(&ip_str) {
            ips.push(ip_str);
        }
    }
    ips
}

/// Evaluates whether Windows NRPT rules are actively redirecting `test_domain` into Fake-IP.
pub fn evaluate_nrpt_health(
    rules_present: bool,
    test_domain: &str,
    resolved_ips: &[String],
) -> NrptHealthEvaluation {
    evaluate_nrpt_health_with_policies(rules_present, 0, test_domain, resolved_ips)
}

/// Evaluates Windows NRPT health including any third-party policy rules found under
/// `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`.
pub fn evaluate_nrpt_health_with_policies(
    rules_present: bool,
    policy_rules_count: usize,
    test_domain: &str,
    resolved_ips: &[String],
) -> NrptHealthEvaluation {
    let ips_joined = if resolved_ips.is_empty() {
        "none".to_string()
    } else {
        resolved_ips.join(", ")
    };
    let policy_note_ru = if policy_rules_count > 0 {
        format!(
            " Обнаружено сторонних правил NRPT в групповых политиках (Policies\\...\\DnsPolicyConfig): {policy_rules_count} — они могут перекрывать DNS/Split-TUN."
        )
    } else {
        String::new()
    };
    let policy_detail = if policy_rules_count > 0 {
        format!(", policy_rules_count={policy_rules_count}")
    } else {
        String::new()
    };

    if !rules_present {
        let base_summary = if policy_rules_count > 0 {
            "Правила AgentAIProxy NRPT не установлены.".to_string()
        } else {
            "Правила Windows NRPT не установлены (нормально, если Split-TUN выключен).".to_string()
        };
        return NrptHealthEvaluation {
            rules_present: false,
            effective: false,
            test_domain: test_domain.to_string(),
            resolved_ips: resolved_ips.to_vec(),
            summary_ru: format!("{base_summary}{policy_note_ru}"),
            technical_detail: format!(
                "rules_present=false, test_domain={test_domain}, resolved_ips=[{ips_joined}]{policy_detail}"
            ),
        };
    }

    let has_fake_ip = resolved_ips.iter().any(|ip| is_fake_ip_v4(ip));
    if has_fake_ip {
        return NrptHealthEvaluation {
            rules_present: true,
            effective: true,
            test_domain: test_domain.to_string(),
            resolved_ips: resolved_ips.to_vec(),
            summary_ru: format!(
                "Windows NRPT работает: {test_domain} направляется в Split-TUN (198.18.0.0/15).{policy_note_ru}"
            ),
            technical_detail: format!(
                "rules_present=true, effective=true, test_domain={test_domain}, resolved_ips=[{ips_joined}]{policy_detail}"
            ),
        };
    }

    let summary_ru = if resolved_ips.is_empty() {
        format!(
            "Правила NRPT записаны, но системный DNS не вернул адрес для {test_domain}. Возможен конфликт Windows 11 26H2 Dnscache / DoH или стороннего локального DNS (например, AdGuard). Рекомендуется проверить, не занят ли 127.0.0.1:53, и временно использовать PAC / Proxy ENV / расширение браузера.{policy_note_ru}"
        )
    } else {
        format!(
            "Правила NRPT записаны в реестр, но система вернула реальные IP вместо 198.18.0.0/15 ({}). На Windows 11 26H2 это часто связано с игнорированием NRPT службой Dnscache, активным DoH или сторонним локальным DNS (например, AdGuard / ag_dns.exe). Рекомендуется отключить конфликтующий DoH/локальный DNS или полагаться на PAC / Proxy ENV / расширение браузера.{policy_note_ru}",
            resolved_ips.join(", ")
        )
    };

    NrptHealthEvaluation {
        rules_present: true,
        effective: false,
        test_domain: test_domain.to_string(),
        resolved_ips: resolved_ips.to_vec(),
        summary_ru,
        technical_detail: format!(
            "rules_present=true, effective=false, test_domain={test_domain}, resolved_ips=[{ips_joined}]{policy_detail}"
        ),
    }
}

/// Checks (read-only, no Administrator privileges required) whether any `AgentAIProxy`-owned
/// NRPT rules exist in Windows `DnsPolicyConfig`.
pub fn has_owned_nrpt_rules() -> Result<bool> {
    crate::nrpt_native::has_owned_nrpt_rules()
}

/// Counts (read-only, no Administrator privileges required) NRPT rule subkeys under
/// `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`.
pub fn count_policy_nrpt_rules() -> usize {
    crate::nrpt_native::count_policy_nrpt_rules()
}

/// Instantly removes `AgentAIProxy`-owned NRPT rules directly via Win32 Registry APIs
/// (safe to call synchronously during OS shutdown) and optionally flushes DNS cache.
pub fn remove_owned_nrpt_native(flush_cache: bool) -> Result<usize> {
    crate::nrpt_native::remove_owned_nrpt_native(flush_cache)
}

/// Removes only NRPT rules owned by `AgentAIProxy` (`Comment -eq 'AgentAIProxy'`).
/// Uses instant native Win32 Registry deletion first, falling back to PowerShell if needed.
#[cfg(windows)]
pub async fn remove_owned_nrpt() -> Result<()> {
    let native_ok =
        tokio::task::spawn_blocking(|| crate::nrpt_native::remove_owned_nrpt_native(false))
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .is_some();
    if native_ok {
        return Ok(());
    }
    let script = build_remove_owned_nrpt_script();
    run_powershell(&script).await?;
    Ok(())
}

#[cfg(not(windows))]
pub async fn remove_owned_nrpt() -> Result<()> {
    let _ = tokio::task::spawn_blocking(|| remove_owned_linux_split_dns_sync(true)).await;
    Ok(())
}

/// Removes `AgentAIProxy`-owned NRPT rules and flushes the Windows DNS cache in one call.
/// Uses instant native Win32 Registry deletion + `DnsFlushResolverCache` first, falling back to
/// PowerShell if native registry removal fails.
#[cfg(windows)]
pub async fn remove_owned_nrpt_and_flush() -> Result<()> {
    let native_ok =
        tokio::task::spawn_blocking(|| crate::nrpt_native::remove_owned_nrpt_native(true))
            .await
            .ok()
            .and_then(std::result::Result::ok)
            .is_some();
    if native_ok {
        return Ok(());
    }
    let script = format!(
        "{}\nipconfig /flushdns | Out-Null",
        build_remove_owned_nrpt_script()
    );
    run_powershell(&script).await?;
    Ok(())
}

#[cfg(not(windows))]
pub async fn remove_owned_nrpt_and_flush() -> Result<()> {
    remove_owned_nrpt().await?;
    let mut cmd = Command::new("resolvectl");
    cmd.arg("flush-caches")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let _ = timeout(PS_TIMEOUT, cmd.output()).await;
    Ok(())
}

/// Builds a single PowerShell script with pre-flight adapter/family validation, batched DNS
/// assignment, cache flush, and post-flight readback verification across all `adapters`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_manual_adapter_dns_batch_script(
    adapters: &[String],
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Result<String> {
    if adapters.is_empty() {
        return Err(DnsError::InvalidInput(
            "at least one network adapter name is required".to_string(),
        ));
    }
    validate_manual_adapter_ips(v4, v6)?;

    let mut alias_literals = Vec::with_capacity(adapters.len());
    for a in adapters {
        validate_adapter_name(a)?;
        alias_literals.push(format!("'{}'", escape_ps_single_quoted(a.trim())));
    }

    let v4_literals: Vec<String> = v4.iter().map(|ip| format!("'{ip}'")).collect();
    let v6_literals: Vec<String> = v6.iter().map(|ip| format!("'{ip}'")).collect();

    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n\
         $aliases = @({})\n\
         $v4List = @({})\n\
         $v6List = @({})\n\
         $resolved = @()\n\
         foreach ($alias in $aliases) {{\n\
             $a = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -ne 'Not Present' }} | Select-Object -First 1\n\
             if ($null -eq $a) {{\n\
                 throw ('Pre-flight: adapter not found or not present: ' + $alias)\n\
             }}\n\
             if ($v4List.Count -gt 0) {{\n\
                 $if4 = Get-NetIPInterface -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue\n\
                 if ($null -eq $if4) {{\n\
                     throw ('Pre-flight: IPv4 interface disabled on adapter: ' + $alias)\n\
                 }}\n\
             }}\n\
             if ($v6List.Count -gt 0) {{\n\
                 $if6 = Get-NetIPInterface -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue\n\
                 if ($null -eq $if6) {{\n\
                     throw ('Pre-flight: IPv6 interface disabled on adapter: ' + $alias)\n\
                 }}\n\
             }}\n\
             $resolved += $a\n\
         }}\n\
         $allAddrs = @($v4List + $v6List)\n\
         foreach ($a in $resolved) {{\n\
             Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -ServerAddresses $allAddrs -ErrorAction Stop\n\
         }}\n\
         ipconfig /flushdns | Out-Null\n\
         foreach ($a in $resolved) {{\n\
             if ($v4List.Count -gt 0) {{\n\
                 $actual4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses)\n\
                 foreach ($expected in $v4List) {{\n\
                     if ($actual4 -notcontains $expected) {{\n\
                         throw ('Post-flight verification failed on ' + $a.Name + ' IPv4: missing ' + $expected)\n\
                     }}\n\
                 }}\n\
             }}\n\
             if ($v6List.Count -gt 0) {{\n\
                 $actual6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6 -ErrorAction Stop).ServerAddresses)\n\
                 foreach ($expected in $v6List) {{\n\
                     if ($actual6 -notcontains $expected) {{\n\
                         throw ('Post-flight verification failed on ' + $a.Name + ' IPv6: missing ' + $expected)\n\
                     }}\n\
                 }}\n\
             }}\n\
         }}",
        alias_literals.join(", "),
        v4_literals.join(", "),
        v6_literals.join(", "),
    ))
}

/// Applies static IPv4/IPv6 DNS servers to multiple validated adapters in a single verified batch.
#[cfg(windows)]
pub async fn apply_manual_adapter_dns_batch(
    adapters: &[String],
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Result<()> {
    let script = build_manual_adapter_dns_batch_script(adapters, v4, v6)?;
    run_powershell(&script).await?;
    Ok(())
}

#[cfg(not(windows))]
pub async fn apply_manual_adapter_dns_batch(
    adapters: &[String],
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Result<()> {
    if adapters.is_empty() {
        return Err(DnsError::InvalidInput(
            "at least one network adapter name is required".to_string(),
        ));
    }
    validate_manual_adapter_ips(v4, v6)?;
    let ips: Vec<String> = v4
        .iter()
        .map(ToString::to_string)
        .chain(v6.iter().map(ToString::to_string))
        .collect();
    for adapter in adapters {
        validate_adapter_name(adapter)?;
        let mut cmd = Command::new("resolvectl");
        cmd.arg("dns").arg(adapter.trim());
        for ip in &ips {
            cmd.arg(ip);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let out = timeout(PS_TIMEOUT, cmd.output())
            .await
            .map_err(|_| DnsError::Timeout)?
            .map_err(DnsError::Io)?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(DnsError::WindowsDns(format!(
                "resolvectl dns {} failed: {}",
                adapter.trim(),
                stderr.trim()
            )));
        }
    }
    Ok(())
}

/// Applies static IPv4/IPv6 DNS servers to a single validated network adapter.
pub async fn apply_manual_adapter_dns(
    adapter_name: &str,
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Result<()> {
    apply_manual_adapter_dns_batch(&[adapter_name.to_string()], v4, v6).await
}

/// Builds the PowerShell script that resets adapter DNS settings to DHCP across IP-enabled adapters.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_full_reset_dns_script() -> String {
    r#"$ErrorActionPreference = 'Stop'
$errs = @()
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -ne 'Not Present' })
foreach ($adapter in $adapters) {
    $hasIp = Get-NetIPInterface -InterfaceIndex $adapter.InterfaceIndex -ErrorAction SilentlyContinue
    if ($null -eq $hasIp) { continue }
    try {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.InterfaceIndex -ResetServerAddresses -ErrorAction Stop
    } catch {
        $errs += "$($adapter.Name): $($_.Exception.Message)"
    }
}
ipconfig /flushdns | Out-Null
if ($errs.Count -gt 0) {
    throw ("DNS reset failed on adapter(s): " + ($errs -join '; '))
}"#
    .to_string()
}

/// Builds a single PowerShell script that removes owned NRPT rules, restores adapter DNS from
/// `snapshot`, flushes the DNS cache once, and fails loudly if any adapter restore fails.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_restore_from_snapshot_script(snapshot: &NrptSnapshot) -> String {
    let mut script = String::from(
        "$ErrorActionPreference = 'Stop'\n\
         $errs = @()\n",
    );
    script.push_str(&format!(
        "$rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{NRPT_COMMENT_OWNER}' }})\n\
         foreach ($rule in $rules) {{\n\
             Remove-DnsClientNrptRule -Name $rule.Name -Force\n\
         }}\n"
    ));

    for adapter in &snapshot.adapters {
        let mut valid_ips = Vec::new();
        for s in adapter
            .ipv4_servers
            .iter()
            .chain(adapter.ipv6_servers.iter())
        {
            if let Ok(ip) = s.trim().parse::<IpAddr>() {
                valid_ips.push(format!("'{ip}'"));
            }
        }

        let (exists_check, target_arg) = if adapter.interface_index > 0 {
            (
                format!("Get-NetAdapter -InterfaceIndex {}", adapter.interface_index),
                format!("-InterfaceIndex {}", adapter.interface_index),
            )
        } else {
            if validate_adapter_name(&adapter.interface_alias).is_err() {
                continue;
            }
            let escaped_name = escape_ps_single_quoted(&adapter.interface_alias);
            (
                format!("Get-NetAdapter -Name '{escaped_name}'"),
                format!("-InterfaceAlias '{escaped_name}'"),
            )
        };

        let set_stmt = if valid_ips.is_empty() {
            format!("Set-DnsClientServerAddress {target_arg} -ResetServerAddresses")
        } else {
            format!(
                "Set-DnsClientServerAddress {target_arg} -ServerAddresses @({})",
                valid_ips.join(", ")
            )
        };
        let label = escape_ps_single_quoted(&adapter.interface_alias);
        script.push_str(&format!(
            "try {{\n\
                 $adapter = {exists_check} -ErrorAction SilentlyContinue\n\
                 if ($null -ne $adapter) {{\n\
                     {set_stmt}\n\
                 }}\n\
             }} catch {{\n\
                 $errs += '{label}: ' + $_.Exception.Message\n\
             }}\n"
        ));
    }

    script.push_str(
        "ipconfig /flushdns | Out-Null\n\
         if ($errs.Count -gt 0) {\n\
             throw ('DNS snapshot restore reported errors: ' + ($errs -join '; '))\n\
         }",
    );
    script
}

/// Restores adapter DNS settings and removes AgentAIProxy NRPT rules from a saved snapshot in one pass.
#[cfg(windows)]
pub async fn restore_from_snapshot(snapshot: &NrptSnapshot) -> Result<()> {
    let script = build_restore_from_snapshot_script(snapshot);
    run_powershell(&script).await?;
    Ok(())
}

#[cfg(not(windows))]
pub async fn restore_from_snapshot(snapshot: &NrptSnapshot) -> Result<()> {
    let _ = remove_owned_nrpt().await;
    for adapter in &snapshot.adapters {
        if validate_adapter_name(&adapter.interface_alias).is_err() {
            continue;
        }
        let mut cmd = Command::new("resolvectl");
        cmd.arg("revert")
            .arg(adapter.interface_alias.trim())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let _ = timeout(PS_TIMEOUT, cmd.output()).await;
    }
    restore_linux_resolv_conf_backup();
    Ok(())
}

/// Removes all AgentAIProxy NRPT rules, resets all active network adapters to DHCP DNS, and flushes cache.
#[cfg(windows)]
pub async fn full_reset_dns_and_nrpt() -> Result<()> {
    let script = format!(
        "{}\n{}",
        build_remove_owned_nrpt_script(),
        build_full_reset_dns_script()
    );
    run_powershell(&script).await?;
    Ok(())
}

#[cfg(not(windows))]
pub async fn full_reset_dns_and_nrpt() -> Result<()> {
    remove_owned_nrpt_and_flush().await?;
    if let Ok(adapters) = list_network_adapters().await {
        for adapter in adapters {
            if validate_adapter_name(&adapter.name).is_ok() {
                let mut cmd = Command::new("resolvectl");
                cmd.args(["revert", adapter.name.trim()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                let _ = timeout(PS_TIMEOUT, cmd.output()).await;
            }
        }
    }
    restore_linux_resolv_conf_backup();
    Ok(())
}

#[cfg(windows)]
fn system32_exe(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(name)
}

#[cfg(windows)]
fn system32_powershell() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(windows)]
async fn export_nrpt_registry(dest: &Path) -> Result<bool> {
    let dest_str = dest.to_string_lossy().to_string();
    let mut cmd = Command::new(system32_exe("reg.exe"));
    cmd.args(["export", NRPT_REG_KEY, &dest_str, "/y"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true);

    let output = timeout(PS_TIMEOUT, cmd.output())
        .await
        .map_err(|_| DnsError::Timeout)?
        .map_err(DnsError::Io)?;

    Ok(output.status.success())
}

#[cfg(not(windows))]
async fn export_nrpt_registry(_dest: &Path) -> Result<bool> {
    Ok(false)
}

#[cfg(windows)]
async fn run_powershell(script: &str) -> Result<String> {
    let full_script = format!("{PS_UTF8_PRELUDE}\n{script}");
    let mut cmd = Command::new(system32_powershell());
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        &full_script,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .creation_flags(CREATE_NO_WINDOW)
    .kill_on_drop(true);

    let output = timeout(PS_TIMEOUT, cmd.output())
        .await
        .map_err(|_| DnsError::Timeout)?
        .map_err(DnsError::Io)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DnsError::WindowsDns(format!(
            "PowerShell exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(not(windows))]
fn read_resolv_conf_nameservers() -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in content.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let ip_str = rest.trim();
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(_) => v4.push(ip_str.to_string()),
                        IpAddr::V6(_) => v6.push(ip_str.to_string()),
                    }
                }
            }
        }
    }
    (v4, v6)
}

#[cfg(not(windows))]
async fn run_resolvectl_dns_for_link(iface: &str) -> Option<(Vec<String>, Vec<String>)> {
    let mut cmd = Command::new("resolvectl");
    cmd.args(["dns", iface])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let out = timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (_, rhs) = text.split_once(':')?;
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for tok in rhs.split_whitespace() {
        if let Ok(ip) = tok.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(_) => v4.push(tok.to_string()),
                IpAddr::V6(_) => v6.push(tok.to_string()),
            }
        }
    }
    Some((v4, v6))
}

#[cfg(not(windows))]
const LINUX_TUN_IFACE: &str = "agentaiproxy0";

#[cfg(not(windows))]
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
enum LinuxDnsMode {
    #[default]
    None,
    ResolvedTun,
    ResolvedLink,
    ResolvConf,
}

#[cfg(not(windows))]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LinuxDnsState {
    mode: LinuxDnsMode,
    iface: Option<String>,
    prev_dns: Vec<String>,
    prev_domains: Vec<String>,
    resolv_written_sha256: Option<String>,
}

#[cfg(not(windows))]
fn linux_dns_state_paths() -> [PathBuf; 2] {
    [
        PathBuf::from("/var/lib/AgentAIProxy/linux-dns-state.json"),
        PathBuf::from("/tmp/agentaiproxy-linux-dns-state.json"),
    ]
}

#[cfg(not(windows))]
fn load_linux_dns_state() -> Option<LinuxDnsState> {
    for p in linux_dns_state_paths() {
        if let Ok(raw) = std::fs::read_to_string(&p)
            && let Ok(st) = serde_json::from_str::<LinuxDnsState>(&raw)
            && st.mode != LinuxDnsMode::None
        {
            return Some(st);
        }
    }
    None
}

#[cfg(not(windows))]
fn save_linux_dns_state(state: &LinuxDnsState) {
    let Ok(bytes) = serde_json::to_vec_pretty(state) else {
        return;
    };
    for p in linux_dns_state_paths() {
        if let Some(parent) = p.parent()
            && std::fs::create_dir_all(parent).is_ok()
            && std::fs::write(&p, &bytes).is_ok()
        {
            return;
        }
    }
}

#[cfg(not(windows))]
fn clear_linux_dns_state() {
    for p in linux_dns_state_paths() {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(not(windows))]
fn simple_sha256_hex(data: &[u8]) -> String {
    // Lightweight FNV-1a 128-bit fingerprint (avoids pulling sha2 into dns-engine) formatted as hex.
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for &b in data {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= u64::from(b);
    }
    format!("{h1:016x}{h2:016x}")
}

#[cfg(not(windows))]
fn is_systemd_resolved_active() -> bool {
    std::process::Command::new("resolvectl")
        .arg("status")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(not(windows))]
async fn run_resolvectl_async(args: &[&str]) -> bool {
    let mut cmd = Command::new("resolvectl");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    timeout(PS_TIMEOUT, cmd.output())
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_some_and(|o| o.status.success())
}

#[cfg(not(windows))]
async fn run_resolvectl_domains_for_link(iface: &str) -> Option<Vec<String>> {
    let mut cmd = Command::new("resolvectl");
    cmd.args(["domain", iface])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let out = timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let (_, rhs) = text.split_once(':')?;
    Some(rhs.split_whitespace().map(ToString::to_string).collect())
}

#[cfg(not(windows))]
async fn detect_linux_default_link() -> Option<String> {
    let mut cmd = Command::new("ip");
    cmd.args(["-o", "route", "show", "default"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let out = timeout(Duration::from_secs(3), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split_whitespace();
    while let Some(tok) = parts.next() {
        if tok == "dev" {
            let candidate = parts.next()?;
            if candidate != LINUX_TUN_IFACE {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

#[cfg(not(windows))]
pub(crate) fn has_owned_linux_split_dns() -> bool {
    if load_linux_dns_state().is_some() {
        return true;
    }
    if Path::new("/sys/class/net").join(LINUX_TUN_IFACE).exists()
        && let Ok(out) = std::process::Command::new("resolvectl")
            .args(["status", LINUX_TUN_IFACE])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout).contains("127.0.0.1")
    {
        return true;
    }
    std::fs::read_to_string("/etc/resolv.conf").is_ok_and(|c| c.contains("# AgentAIProxy managed"))
}

#[cfg(not(windows))]
pub(crate) fn remove_owned_linux_split_dns_sync(flush_cache: bool) -> bool {
    let state = load_linux_dns_state();
    let had = state.is_some() || has_owned_linux_split_dns();
    let run_sync = |args: &[&str]| {
        let _ = std::process::Command::new("resolvectl")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };

    if let Some(st) = &state {
        match st.mode {
            LinuxDnsMode::ResolvedTun => {
                let iface = st.iface.as_deref().unwrap_or(LINUX_TUN_IFACE);
                run_sync(&["revert", iface]);
            }
            LinuxDnsMode::ResolvedLink => {
                if let Some(iface) = st.iface.as_deref() {
                    if st.prev_dns.is_empty() && st.prev_domains.is_empty() {
                        run_sync(&["revert", iface]);
                    } else {
                        if !st.prev_dns.is_empty() {
                            let mut args: Vec<&str> = vec!["dns", iface];
                            args.extend(st.prev_dns.iter().map(String::as_str));
                            run_sync(&args);
                        } else {
                            run_sync(&["dns", iface, ""]);
                        }
                        if !st.prev_domains.is_empty() {
                            let mut args: Vec<&str> = vec!["domain", iface];
                            args.extend(st.prev_domains.iter().map(String::as_str));
                            run_sync(&args);
                        } else {
                            run_sync(&["domain", iface, ""]);
                        }
                    }
                }
            }
            LinuxDnsMode::ResolvConf => {
                restore_linux_resolv_conf_backup_checked(st.resolv_written_sha256.as_deref());
            }
            LinuxDnsMode::None => {}
        }
    } else {
        if Path::new("/sys/class/net").join(LINUX_TUN_IFACE).exists() {
            run_sync(&["revert", LINUX_TUN_IFACE]);
        }
        restore_linux_resolv_conf_backup_checked(None);
    }

    clear_linux_dns_state();
    if flush_cache || had {
        run_sync(&["flush-caches"]);
    }
    had
}

#[cfg(not(windows))]
fn restore_linux_resolv_conf_backup() {
    let expected = load_linux_dns_state().and_then(|s| s.resolv_written_sha256);
    restore_linux_resolv_conf_backup_checked(expected.as_deref());
}

#[cfg(not(windows))]
fn restore_linux_resolv_conf_backup_checked(expected_hash: Option<&str>) {
    const RESOLV_CONF: &str = "/etc/resolv.conf";
    const BACKUP_CONF: &str = "/etc/resolv.conf.agentaiproxy.bak";
    const MARKER: &str = "# AgentAIProxy managed";
    if Path::new(BACKUP_CONF).is_file()
        && let Ok(current) = std::fs::read_to_string(RESOLV_CONF)
        && current.contains(MARKER)
    {
        // Refuse to overwrite if user manually modified `/etc/resolv.conf` after we wrote it.
        if let Some(hash) = expected_hash
            && simple_sha256_hex(current.as_bytes()) != hash
        {
            return;
        }
        let _ = std::fs::rename(BACKUP_CONF, RESOLV_CONF);
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn escape_ps_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
}

fn unix_millis_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{
        AdapterDnsBackup, NrptSnapshot, build_full_reset_dns_script,
        build_manual_adapter_dns_batch_script, build_remove_owned_nrpt_script,
        build_restore_from_snapshot_script,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn cleanup_scripts_fail_loudly_without_silently_continuing_mutating_cmdlets() {
        let nrpt = build_remove_owned_nrpt_script();
        assert!(nrpt.contains("$ErrorActionPreference = 'Stop'"));
        assert!(!nrpt.contains("SilentlyContinue"));

        let full = build_full_reset_dns_script();
        assert!(full.contains("$ErrorActionPreference = 'Stop'"));
        assert!(full.contains("-ErrorAction Stop"));
        assert!(full.contains("throw ("));

        let batched = build_restore_from_snapshot_script(&NrptSnapshot {
            id: "snap-1".to_string(),
            created_at_unix_ms: 0,
            reg_backup_path: None,
            adapters: vec![
                AdapterDnsBackup {
                    interface_alias: "Ethernet".to_string(),
                    interface_index: 12,
                    ipv4_servers: vec!["1.1.1.1".to_string()],
                    ipv6_servers: vec![],
                },
                AdapterDnsBackup {
                    interface_alias: "Wi-Fi".to_string(),
                    interface_index: 7,
                    ipv4_servers: vec![],
                    ipv6_servers: vec![],
                },
            ],
        });
        assert!(batched.contains("Remove-DnsClientNrptRule"));
        assert!(batched.contains(
            "Set-DnsClientServerAddress -InterfaceIndex 12 -ServerAddresses @('1.1.1.1')"
        ));
        assert!(
            batched.contains("Set-DnsClientServerAddress -InterfaceIndex 7 -ResetServerAddresses")
        );
        assert!(batched.contains("ipconfig /flushdns"));
        assert!(batched.contains("DNS snapshot restore reported errors:"));
    }

    #[test]
    fn manual_adapter_dns_batch_script_includes_preflight_and_readback_verification() {
        let script = build_manual_adapter_dns_batch_script(
            &["Ethernet".to_string(), "Wi-Fi".to_string()],
            &[Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)],
            &[Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)],
        )
        .unwrap();

        assert!(script.contains("$ErrorActionPreference = 'Stop'"));
        assert!(script.contains("Pre-flight: adapter not found or not present:"));
        assert!(script.contains("Pre-flight: IPv4 interface disabled on adapter:"));
        assert!(script.contains("Pre-flight: IPv6 interface disabled on adapter:"));
        assert!(script.contains("Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex"));
        assert!(script.contains("Post-flight verification failed on"));
        assert!(script.contains("'Ethernet'"));
        assert!(script.contains("'Wi-Fi'"));
        assert!(script.contains("'1.1.1.1'"));
        assert!(script.contains("'2606:4700:4700::1111'"));

        assert!(
            build_manual_adapter_dns_batch_script(&[], &[Ipv4Addr::new(1, 1, 1, 1)], &[]).is_err()
        );
    }

    #[test]
    fn is_fake_ip_v4_checks_198_18_slash_15_range() {
        assert!(super::is_fake_ip_v4("198.18.0.1"));
        assert!(super::is_fake_ip_v4("198.18.42.100"));
        assert!(super::is_fake_ip_v4("198.19.255.254"));
        assert!(!super::is_fake_ip_v4("198.17.255.254"));
        assert!(!super::is_fake_ip_v4("198.20.0.1"));
        assert!(!super::is_fake_ip_v4("104.18.32.7"));
        assert!(!super::is_fake_ip_v4("2001:db8::1"));
        assert!(!super::is_fake_ip_v4("not-an-ip"));
    }

    #[test]
    fn evaluate_nrpt_health_distinguishes_absent_effective_and_bypassed_rules() {
        let absent = super::evaluate_nrpt_health(false, "api.openai.com", &["104.18.32.7".into()]);
        assert!(!absent.rules_present);
        assert!(!absent.effective);

        let effective =
            super::evaluate_nrpt_health(true, "api.openai.com", &["198.18.0.42".into()]);
        assert!(effective.rules_present);
        assert!(effective.effective);
        assert!(effective.summary_ru.contains("198.18.0.0/15"));

        let bypassed = super::evaluate_nrpt_health(true, "api.openai.com", &["104.18.32.7".into()]);
        assert!(bypassed.rules_present);
        assert!(!bypassed.effective);
        assert!(bypassed.summary_ru.contains("26H2"));
        assert!(bypassed.summary_ru.contains("AdGuard"));

        let empty = super::evaluate_nrpt_health(true, "api.openai.com", &[]);
        assert!(empty.rules_present);
        assert!(!empty.effective);
        assert!(empty.summary_ru.contains("26H2"));

        let with_policies = super::evaluate_nrpt_health_with_policies(
            true,
            3,
            "api.openai.com",
            &["104.18.32.7".into()],
        );
        assert!(with_policies.rules_present);
        assert!(!with_policies.effective);
        assert!(with_policies.summary_ru.contains("3"));
        assert!(with_policies.summary_ru.contains("DnsPolicyConfig"));
        assert!(
            with_policies
                .technical_detail
                .contains("policy_rules_count=3")
        );

        let absent_with_policies = super::evaluate_nrpt_health_with_policies(
            false,
            2,
            "api.openai.com",
            &["104.18.32.7".into()],
        );
        assert!(!absent_with_policies.rules_present);
        assert!(absent_with_policies.summary_ru.contains("2"));
        assert!(
            absent_with_policies
                .technical_detail
                .contains("policy_rules_count=2")
        );
    }
}

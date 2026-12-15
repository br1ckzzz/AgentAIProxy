use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::time::timeout;

use crate::{DnsError, Result};

const PS_TIMEOUT: Duration = Duration::from_secs(15);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const PS_UTF8_PRELUDE: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::InputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8;";
const NRPT_COMMENT_OWNER: &str = "AgentAIProxy";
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

/// Lists Windows network adapters along with their configured IPv4/IPv6 DNS server addresses.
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

/// Builds the PowerShell script that removes only `AgentAIProxy`-owned NRPT rules.
pub(crate) fn build_remove_owned_nrpt_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $rules = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{NRPT_COMMENT_OWNER}' }})\n\
         foreach ($rule in $rules) {{\n\
             Remove-DnsClientNrptRule -Name $rule.Name -Force\n\
         }}"
    )
}

/// Checks (read-only, no Administrator privileges required) whether any `AgentAIProxy`-owned
/// NRPT rules exist in Windows `DnsPolicyConfig`.
pub fn has_owned_nrpt_rules() -> Result<bool> {
    crate::nrpt_native::has_owned_nrpt_rules()
}

/// Instantly removes `AgentAIProxy`-owned NRPT rules directly via Win32 Registry APIs
/// (safe to call synchronously during OS shutdown) and optionally flushes DNS cache.
pub fn remove_owned_nrpt_native(flush_cache: bool) -> Result<usize> {
    crate::nrpt_native::remove_owned_nrpt_native(flush_cache)
}

/// Removes only NRPT rules owned by `AgentAIProxy` (`Comment -eq 'AgentAIProxy'`).
/// Uses instant native Win32 Registry deletion first, falling back to PowerShell if needed.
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

/// Removes `AgentAIProxy`-owned NRPT rules and flushes the Windows DNS cache in one call.
/// Uses instant native Win32 Registry deletion + `DnsFlushResolverCache` first, falling back to
/// PowerShell if native registry removal fails.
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

/// Builds a single PowerShell script with pre-flight adapter/family validation, batched DNS
/// assignment, cache flush, and post-flight readback verification across all `adapters`.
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
pub async fn apply_manual_adapter_dns_batch(
    adapters: &[String],
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Result<()> {
    let script = build_manual_adapter_dns_batch_script(adapters, v4, v6)?;
    run_powershell(&script).await?;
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
pub async fn restore_from_snapshot(snapshot: &NrptSnapshot) -> Result<()> {
    let script = build_restore_from_snapshot_script(snapshot);
    run_powershell(&script).await?;
    Ok(())
}

/// Removes all AgentAIProxy NRPT rules, resets all active network adapters to DHCP DNS, and flushes cache.
pub async fn full_reset_dns_and_nrpt() -> Result<()> {
    let script = format!(
        "{}\n{}",
        build_remove_owned_nrpt_script(),
        build_full_reset_dns_script()
    );
    run_powershell(&script).await?;
    Ok(())
}

fn system32_exe(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(name)
}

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
}

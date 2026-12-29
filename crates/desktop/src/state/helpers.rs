use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_ai_proxy_app_manager::updater::DEFAULT_GITHUB_REPO;
use agent_ai_proxy_core::{
    AppConfig, DnsRoutingScope, DnsServerConfig, ProfileKind, ProxyProfile, RoutingConfig,
    SecretStore, SidecarKind, SocksVersion, XrayProtocol,
};
use agent_ai_proxy_dns_engine::windows_dns;
use agent_ai_proxy_elevated_helper::HelperResponse;
use agent_ai_proxy_net_engine::probe::ServiceProbeResult;
use agent_ai_proxy_net_engine::upstream::{ProxyCredentials, UpstreamTarget};
use agent_ai_proxy_net_engine::warp::{WarpHopMode, WarpStartOutcome, WarpTransportKind};

use crate::{DesktopError, Result};

use super::types::*;
use super::*;

pub(super) fn ensure_helper_ok(resp: HelperResponse) -> Result<String> {
    match resp {
        HelperResponse::Ok { message, .. } => Ok(message),
        HelperResponse::Err { message } => Err(DesktopError::InvalidInput(format!(
            "elevated helper error: {message}"
        ))),
    }
}

pub(super) fn profile_to_view(profile: &ProxyProfile, active: bool) -> ProxyProfileView {
    match &profile.kind {
        ProfileKind::Direct => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: "direct".to_string(),
            host: None,
            port: None,
            transport: None,
            security: None,
            sni: None,
            has_secret: false,
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
        ProfileKind::SmartDnsOnly => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: "smart_dns_only".to_string(),
            host: None,
            port: None,
            transport: None,
            security: None,
            sni: None,
            has_secret: false,
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
        ProfileKind::PublicPool => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: "public_pool".to_string(),
            host: None,
            port: None,
            transport: None,
            security: None,
            sni: None,
            has_secret: false,
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
        ProfileKind::BuiltInWarp => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: "built_in_warp".to_string(),
            host: None,
            port: None,
            transport: Some("udp".to_string()),
            security: Some("awg".to_string()),
            sni: None,
            has_secret: false,
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
        ProfileKind::Http {
            host,
            port,
            tls,
            secret_ref,
        } => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: if *tls { "https" } else { "http" }.to_string(),
            host: Some(host.clone()),
            port: Some(*port),
            transport: Some("tcp".to_string()),
            security: Some(if *tls { "tls" } else { "none" }.to_string()),
            sni: None,
            has_secret: secret_ref.is_some(),
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
        ProfileKind::Socks {
            version,
            host,
            port,
            secret_ref,
        } => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: socks_scheme(*version).to_string(),
            host: Some(host.clone()),
            port: Some(*port),
            transport: Some("tcp".to_string()),
            security: Some(
                if *version == SocksVersion::V5s {
                    "tls"
                } else {
                    "none"
                }
                .to_string(),
            ),
            sni: None,
            has_secret: secret_ref.is_some(),
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
        ProfileKind::Xray {
            protocol, summary, ..
        } => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: xray_protocol_label(*protocol).to_string(),
            host: Some(summary.host.clone()),
            port: Some(summary.port),
            transport: Some(summary.transport.clone()),
            security: Some(summary.security.clone()),
            sni: summary.sni.clone(),
            has_secret: true,
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
        ProfileKind::AmneziaWg { summary, .. } => ProxyProfileView {
            id: profile.id.clone(),
            name: profile.name.clone(),
            kind_label: if summary.obfuscated {
                "amneziawg".to_string()
            } else {
                "wireguard".to_string()
            },
            host: Some(summary.host.clone()),
            port: Some(summary.port),
            transport: Some("udp".to_string()),
            security: Some(if summary.obfuscated { "awg" } else { "wg" }.to_string()),
            sni: summary.address.clone(),
            has_secret: true,
            enabled: profile.enabled,
            active,
            last_latency_ms: profile.last_latency_ms,
            last_country: profile.last_country.clone(),
        },
    }
}

pub(super) fn xray_protocol_label(protocol: XrayProtocol) -> &'static str {
    match protocol {
        XrayProtocol::Vless => "vless",
        XrayProtocol::Vmess => "vmess",
        XrayProtocol::Trojan => "trojan",
        XrayProtocol::Shadowsocks => "ss",
    }
}

pub(super) fn socks_scheme(version: SocksVersion) -> &'static str {
    match version {
        SocksVersion::V4 => "socks4",
        SocksVersion::V4a => "socks4a",
        SocksVersion::V5 => "socks5",
        SocksVersion::V5h => "socks5h",
        SocksVersion::V5s => "socks5s",
    }
}

pub(super) fn build_socks_upstream(
    version: SocksVersion,
    host: &str,
    port: u16,
    auth: Option<ProxyCredentials>,
) -> (&'static str, UpstreamTarget) {
    match version {
        SocksVersion::V4 => (
            "socks4",
            UpstreamTarget::Socks4 {
                host: host.to_string(),
                port,
                user_id: auth.map(|a| a.username),
            },
        ),
        SocksVersion::V4a => (
            "socks4a",
            UpstreamTarget::Socks4a {
                host: host.to_string(),
                port,
                user_id: auth.map(|a| a.username),
            },
        ),
        SocksVersion::V5 => (
            "socks5",
            UpstreamTarget::Socks5 {
                host: host.to_string(),
                port,
                auth,
            },
        ),
        SocksVersion::V5h => (
            "socks5h",
            UpstreamTarget::Socks5h {
                host: host.to_string(),
                port,
                auth,
            },
        ),
        SocksVersion::V5s => (
            "socks5s",
            UpstreamTarget::Socks5s {
                host: host.to_string(),
                port,
                sni: None,
                auth,
                allow_insecure: false,
            },
        ),
    }
}

pub(super) fn extract_upstream_credentials(upstream: &UpstreamTarget) -> Option<ProxyCredentials> {
    match upstream {
        UpstreamTarget::Http { auth, .. }
        | UpstreamTarget::Https { auth, .. }
        | UpstreamTarget::Socks5 { auth, .. }
        | UpstreamTarget::Socks5h { auth, .. }
        | UpstreamTarget::Socks5s { auth, .. } => auth.clone(),
        UpstreamTarget::Socks4 { user_id, .. } | UpstreamTarget::Socks4a { user_id, .. } => {
            user_id.as_ref().map(|u| ProxyCredentials {
                username: u.clone(),
                password: String::new(),
            })
        }
        UpstreamTarget::Direct
        | UpstreamTarget::SmartDnsDirect { .. }
        | UpstreamTarget::Xray { .. } => None,
    }
}

pub(super) fn upstream_host_port(upstream: &UpstreamTarget) -> Option<(String, u16)> {
    match upstream {
        UpstreamTarget::Http { host, port, .. }
        | UpstreamTarget::Https { host, port, .. }
        | UpstreamTarget::Socks4 { host, port, .. }
        | UpstreamTarget::Socks4a { host, port, .. }
        | UpstreamTarget::Socks5 { host, port, .. }
        | UpstreamTarget::Socks5h { host, port, .. }
        | UpstreamTarget::Socks5s { host, port, .. } => Some((host.clone(), *port)),
        UpstreamTarget::Direct
        | UpstreamTarget::SmartDnsDirect { .. }
        | UpstreamTarget::Xray { .. } => None,
    }
}

pub(super) fn profile_secret_ref(kind: &ProfileKind) -> Option<&str> {
    match kind {
        ProfileKind::Http { secret_ref, .. } | ProfileKind::Socks { secret_ref, .. } => {
            secret_ref.as_deref()
        }
        ProfileKind::Xray {
            raw_uri_secret_ref, ..
        } => Some(raw_uri_secret_ref.as_str()),
        ProfileKind::AmneziaWg {
            raw_config_secret_ref,
            ..
        } => Some(raw_config_secret_ref.as_str()),
        ProfileKind::Direct
        | ProfileKind::PublicPool
        | ProfileKind::SmartDnsOnly
        | ProfileKind::BuiltInWarp => None,
    }
}

pub(super) fn load_secret_credentials(
    secrets: &SecretStore,
    secret_ref: Option<&str>,
) -> Result<Option<ProxyCredentials>> {
    let Some(key) = secret_ref else {
        return Ok(None);
    };
    let Some(raw) = secrets.get(key)? else {
        return Ok(None);
    };
    let (username, password) = match raw.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (String::new(), raw),
    };
    Ok(Some(ProxyCredentials { username, password }))
}

pub(super) fn collect_routing_domains(routing: &RoutingConfig) -> Vec<String> {
    let mut domains = Vec::new();
    for rule in routing
        .ai_domains
        .iter()
        .chain(routing.custom_proxy_domains.iter())
        .chain(routing.smart_dns_domains.iter())
    {
        let pat = rule
            .pattern
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !pat.is_empty()
            && windows_dns::validate_domain_label(&pat).is_ok()
            && !domains.contains(&pat)
        {
            domains.push(pat);
        }
    }
    domains
}

/// Clones `cfg.dns_servers` with the entry matching `cfg.active_dns_id` moved to index `0`.
///
/// If the selected entry has `DnsRoutingScope::FallbackOnly`, the clone's scope is promoted to
/// `DnsRoutingScope::GlobalAiDomains` so `elevated-helper`'s `DomainDnsRouter` routes AI domains
/// via the user's selected server.
pub fn ordered_dns_servers_for_helper(cfg: &AppConfig) -> Vec<DnsServerConfig> {
    let mut servers = cfg.dns_servers.clone();
    if let Some(active_id) = cfg.active_dns_id.as_deref()
        && let Some(pos) = servers.iter().position(|s| s.id == active_id)
    {
        let mut selected = servers.remove(pos);
        if selected.routing_scope == DnsRoutingScope::FallbackOnly {
            selected.routing_scope = DnsRoutingScope::GlobalAiDomains;
        }
        servers.insert(0, selected);
    }
    servers
}

pub(super) fn fallback_direct_id(cfg: &AppConfig) -> Option<String> {
    cfg.profiles
        .iter()
        .find(|p| p.id == "direct" || matches!(p.kind, ProfileKind::Direct))
        .map(|p| p.id.clone())
}

#[doc(hidden)]
pub fn is_trusted_release_url(raw_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw_url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    if parsed.port().is_some() || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let path = parsed.path();
    if host.eq_ignore_ascii_case("github.com") {
        let prefix = format!("/{DEFAULT_GITHUB_REPO}/");
        path.starts_with(&prefix)
    } else if host.eq_ignore_ascii_case("api.github.com") {
        let prefix = format!("/repos/{DEFAULT_GITHUB_REPO}/");
        path.starts_with(&prefix)
    } else {
        false
    }
}

pub(super) fn is_test_loopback_url(raw_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw_url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
    )
}

#[doc(hidden)]
pub fn derive_release_asset_name(
    asset_name: Option<&str>,
    latest_version: Option<&str>,
    asset_url: &str,
) -> String {
    if let Some(name) = asset_name
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains("..") && !s.contains('/') && !s.contains('\\'))
    {
        return name.to_string();
    }
    if let Some(seg) = asset_url
        .split('?')
        .next()
        .and_then(|u| u.rsplit('/').next())
        .filter(|s| {
            let lower = s.to_ascii_lowercase();
            (lower.ends_with(".zip")
                || lower.ends_with(".tar.gz")
                || lower.ends_with(".msi")
                || lower.ends_with(".exe"))
                && !s.contains("..")
        })
    {
        return seg.to_string();
    }
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    if let Some(ver) = latest_version.map(str::trim).filter(|s| !s.is_empty()) {
        let stripped = ver
            .strip_prefix('v')
            .or_else(|| ver.strip_prefix('V'))
            .unwrap_or(ver);
        if cfg!(windows) {
            return format!("AgentAIProxy-v{stripped}-windows-{arch}.zip");
        }
        return format!("AgentAIProxy-v{stripped}-linux-{arch}.tar.gz");
    }
    if cfg!(windows) {
        format!("AgentAIProxy-windows-{arch}.zip")
    } else {
        format!("AgentAIProxy-linux-{arch}.tar.gz")
    }
}

fn wintun_zip_entry_matches(norm: &str, is_arm64: bool) -> bool {
    let arch_suffix = if is_arm64 {
        "arm64/wintun.dll"
    } else {
        "amd64/wintun.dll"
    };
    norm.ends_with(arch_suffix) || norm == "wintun.dll"
}

#[cfg(any(unix, test))]
fn is_known_unix_executable(file_name: &str) -> bool {
    matches!(
        file_name,
        "agent-ai-proxy"
            | "AgentAIProxy"
            | "AgentAIProxy-Recovery"
            | "agent-ai-shim"
            | "agent-ai-elevated-helper"
            | "agent-ai-recovery"
            | "xray"
            | "wireproxy"
            | "usque"
    ) || file_name.ends_with(".sh")
}

pub(super) fn extract_sidecar_binary_from_zip(
    archive_path: &Path,
    kind: SidecarKind,
    target_file_name: &str,
    dest_path: &Path,
) -> Result<()> {
    let is_tar_gz = archive_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .ends_with(".tar.gz")
        || {
            let mut magic = [0u8; 2];
            std::fs::File::open(archive_path)
                .and_then(|mut f| f.read_exact(&mut magic))
                .is_ok()
                && magic == [0x1f, 0x8b]
        };

    if is_tar_gz {
        let file = std::fs::File::open(archive_path)?;
        let decoder = flate2::read::GzDecoder::new(file);
        let mut archive = tar::Archive::new(decoder);
        let entries = archive
            .entries()
            .map_err(|e| DesktopError::Archive(format!("failed to read tar.gz entries: {e}")))?;
        for entry_res in entries.take(MAX_ZIP_ENTRIES) {
            let mut entry = entry_res
                .map_err(|e| DesktopError::Archive(format!("failed to read tar entry: {e}")))?;
            if !entry.header().entry_type().is_file() {
                continue;
            }
            let Ok(path) = entry.path() else {
                continue;
            };
            let matched = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(target_file_name));
            if matched {
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dest_path)?;
                let mut total = 0u64;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = entry.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > MAX_SIDECAR_ARCHIVE_BYTES as u64 {
                        return Err(DesktopError::Archive(
                            "extracted sidecar exceeded size limit".to_string(),
                        ));
                    }
                    out.write_all(&buf[..n])?;
                }
                out.sync_all()?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o755));
                }
                return Ok(());
            }
        }
        return Err(DesktopError::Archive(format!(
            "binary `{target_file_name}` not found in tar.gz archive"
        )));
    }

    let file = std::fs::File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| DesktopError::Archive(format!("failed to open zip archive: {e}")))?;

    for idx in 0..archive.len().min(MAX_ZIP_ENTRIES) {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| DesktopError::Archive(format!("failed to read zip entry {idx}: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let Some(rel_path) = entry.enclosed_name() else {
            continue;
        };
        let norm = rel_path
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let matched = match kind {
            SidecarKind::Wintun => wintun_zip_entry_matches(&norm, cfg!(target_arch = "aarch64")),
            SidecarKind::Xray | SidecarKind::Wireproxy | SidecarKind::Usque => rel_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(target_file_name)),
        };

        if matched {
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dest_path)?;
            let mut total = 0u64;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = entry.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                total = total.saturating_add(n as u64);
                if total > MAX_SIDECAR_ARCHIVE_BYTES as u64 {
                    return Err(DesktopError::Archive(
                        "extracted sidecar exceeded size limit".to_string(),
                    ));
                }
                out.write_all(&buf[..n])?;
            }
            out.sync_all()?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o755));
            }
            return Ok(());
        }
    }

    Err(DesktopError::Archive(format!(
        "target binary `{target_file_name}` not found inside archive"
    )))
}

pub(super) fn extract_zip_safely(archive_path: &Path, dest_dir: &Path) -> Result<()> {
    let is_tar_gz = archive_path
        .to_string_lossy()
        .to_ascii_lowercase()
        .ends_with(".tar.gz")
        || {
            let mut magic = [0u8; 2];
            std::fs::File::open(archive_path)
                .and_then(|mut f| f.read_exact(&mut magic))
                .is_ok()
                && magic == [0x1f, 0x8b]
        };

    if is_tar_gz {
        return extract_tar_gz_safely(archive_path, dest_dir);
    }

    let file = std::fs::File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| DesktopError::Archive(format!("failed to open update zip: {e}")))?;

    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(DesktopError::Archive(format!(
            "update archive has too many entries ({})",
            archive.len()
        )));
    }

    std::fs::create_dir_all(dest_dir)?;
    let mut total_bytes = 0u64;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| DesktopError::Archive(format!("zip entry error: {e}")))?;
        let Some(rel_path) = entry.enclosed_name() else {
            return Err(DesktopError::Archive(
                "update archive contains unsafe path traversal entry".to_string(),
            ));
        };
        for comp in rel_path.components() {
            if !matches!(comp, Component::Normal(_)) {
                return Err(DesktopError::Archive(
                    "update archive contains disallowed path component".to_string(),
                ));
            }
        }

        let target = dest_dir.join(&rel_path);
        if entry.is_dir() {
            std::fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&target)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_EXTRACTED_UPDATE_BYTES {
                return Err(DesktopError::Archive(
                    "extracted update exceeded maximum size limit".to_string(),
                ));
            }
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if is_known_unix_executable(file_name) {
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
            } else if let Some(mode) = entry.unix_mode() {
                let perms = mode & 0o777;
                if perms != 0 {
                    let _ =
                        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(perms));
                }
            }
        }
    }
    Ok(())
}

fn extract_tar_gz_safely(tar_gz_path: &Path, dest_dir: &Path) -> Result<()> {
    let file = std::fs::File::open(tar_gz_path)?;
    let decoder = flate2::read::GzDecoder::new(file);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|e| DesktopError::Archive(format!("failed to open update tar.gz: {e}")))?;

    std::fs::create_dir_all(dest_dir)?;
    let mut total_bytes = 0u64;
    let mut count = 0usize;

    for entry_res in entries {
        count += 1;
        if count > MAX_ZIP_ENTRIES {
            return Err(DesktopError::Archive(format!(
                "update archive has too many entries (>{MAX_ZIP_ENTRIES})"
            )));
        }
        let mut entry =
            entry_res.map_err(|e| DesktopError::Archive(format!("tar.gz entry error: {e}")))?;
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() && !entry_type.is_dir() {
            continue;
        }
        let rel_path = entry
            .path()
            .map_err(|e| DesktopError::Archive(format!("invalid tar.gz entry path: {e}")))?
            .into_owned();
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(DesktopError::Archive(
                "update archive contains unsafe path traversal entry".to_string(),
            ));
        }

        let clean_rel: PathBuf = rel_path
            .components()
            .filter_map(|c| match c {
                Component::Normal(p) => Some(p),
                _ => None,
            })
            .collect();
        if clean_rel.as_os_str().is_empty() {
            continue;
        }

        let target = dest_dir.join(&clean_rel);
        if entry_type.is_dir() {
            std::fs::create_dir_all(&target)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(unix)]
        let header_mode = entry.header().mode().ok();
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&target)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > MAX_EXTRACTED_UPDATE_BYTES {
                return Err(DesktopError::Archive(
                    "extracted update exceeded maximum size limit".to_string(),
                ));
            }
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let mode = if is_known_unix_executable(file_name) {
                0o755
            } else if let Some(m) = header_mode {
                let masked = m & 0o777;
                if masked != 0 { masked } else { 0o644 }
            } else {
                0o644
            };
            let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode));
        }
    }
    Ok(())
}

pub(super) fn unwrap_single_root_dir(staging_dir: &Path) -> PathBuf {
    let Ok(entries) = std::fs::read_dir(staging_dir) else {
        return staging_dir.to_path_buf();
    };
    let items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    let gui_bin = if cfg!(windows) {
        "AgentAIProxy.exe"
    } else {
        "AgentAIProxy"
    };
    if items.len() == 1 && items[0].is_dir() && items[0].join(gui_bin).is_file() {
        items[0].clone()
    } else {
        staging_dir.to_path_buf()
    }
}

pub(super) fn validate_user_path_input(
    raw: Option<String>,
    field_name: &str,
    must_exist_file: bool,
) -> Result<Option<PathBuf>> {
    let Some(trimmed) = raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().any(|c| c.is_control() || c == '"') {
        return Err(DesktopError::InvalidInput(format!(
            "{field_name} contains disallowed control characters or quotes"
        )));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(DesktopError::InvalidInput(format!(
            "{field_name} must be an absolute file path"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(DesktopError::InvalidInput(format!(
            "{field_name} must not contain `..` parent traversal segments"
        )));
    }
    if path.is_dir() {
        return Err(DesktopError::InvalidInput(format!(
            "{field_name} points to a directory, expected a file"
        )));
    }
    if must_exist_file {
        if !path.is_file() {
            return Err(DesktopError::InvalidInput(format!(
                "{field_name} does not exist on disk: {}",
                path.display()
            )));
        }
    } else if !path.is_file() && !path.parent().is_some_and(|p| p.is_dir()) {
        return Err(DesktopError::InvalidInput(format!(
            "{field_name} parent directory does not exist: {}",
            path.display()
        )));
    }
    Ok(Some(path))
}

pub(super) fn write_atomic_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    agent_ai_proxy_core::write_atomic_bytes(target, bytes)?;
    Ok(())
}

pub(super) fn require_non_empty_host(host: Option<&str>) -> Result<String> {
    let h = host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DesktopError::InvalidInput("proxy host must not be empty".to_string()))?;
    if h.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(DesktopError::InvalidInput(
            "proxy host contains whitespace or control characters".to_string(),
        ));
    }
    Ok(h.to_string())
}

pub(super) fn require_port(port: Option<u16>) -> Result<u16> {
    port.filter(|&p| p > 0)
        .ok_or_else(|| DesktopError::InvalidInput("port must be 1..=65535".to_string()))
}

pub(super) fn generate_profile_id(prefix: &str, hint: &str) -> String {
    let slug = slugify_identifier(hint);
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = unix_millis_u64() % 100_000;
    format!("{prefix}-{slug}-{ts}{seq}")
}

pub(super) fn slugify_identifier(input: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

pub(super) fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn profile_remote_endpoint(kind: &ProfileKind) -> Option<(String, u16)> {
    match kind {
        ProfileKind::Http { host, port, .. } | ProfileKind::Socks { host, port, .. } => {
            if host.trim().is_empty() || *port == 0 {
                None
            } else {
                Some((host.clone(), *port))
            }
        }
        ProfileKind::Xray { summary, .. } => {
            if summary.host.trim().is_empty() || summary.port == 0 {
                None
            } else {
                Some((summary.host.clone(), summary.port))
            }
        }
        ProfileKind::AmneziaWg { summary, .. } => {
            if summary.host.trim().is_empty() || summary.port == 0 {
                None
            } else {
                Some((summary.host.clone(), summary.port))
            }
        }
        ProfileKind::Direct
        | ProfileKind::SmartDnsOnly
        | ProfileKind::PublicPool
        | ProfileKind::BuiltInWarp => None,
    }
}

pub(super) fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim().trim_matches(['[', ']']);
    clean.eq_ignore_ascii_case("localhost") || clean == "127.0.0.1" || clean == "::1"
}

pub(super) fn build_action_summary_message(
    target_label: &str,
    probe: &ServiceProbeResult,
    prep: Option<&LaunchPrepSummary>,
) -> String {
    if !probe.ok {
        return probe
            .failure
            .clone()
            .unwrap_or_else(|| format!("Маршрут `{target_label}` не прошёл проверку."));
    }
    let mut parts = vec![format!(
        "Маршрут `{target_label}` работает ({} мс{})",
        probe.latency_ms,
        probe
            .exit_country
            .as_deref()
            .map(|c| format!(", выход: {c}"))
            .unwrap_or_default()
    )];
    if let Some(p) = prep {
        if p.pac_enabled {
            parts.push("PAC включён".to_string());
        }
        if p.proxy_env_enabled {
            parts.push("Proxy ENV включён".to_string());
        }
        if p.extension_synced {
            parts.push("расширение обновлено".to_string());
        }
        if p.wintun_enabled {
            parts.push("Split-TUN включён".to_string());
        } else if p.wintun_note.is_some() {
            parts.push(if cfg!(windows) {
                "Split-TUN не запущен (нужен UAC)".to_string()
            } else {
                "Split-TUN не запущен (нужны права polkit/root)".to_string()
            });
        }
        if !p.configured_apps.is_empty() {
            parts.push(format!(
                "обновлены настроенные: {}",
                p.configured_apps.join(", ")
            ));
        }
        if !p.failed_apps.is_empty() {
            parts.push(format!(
                "ошибок проверки приложений: {}",
                p.failed_apps.len()
            ));
        }
        if !p.running_app_warnings.is_empty() {
            parts.push(format!(
                "перезапустите открытые: {}",
                p.running_app_warnings.join(", ")
            ));
        }
    }
    parts.join(" · ")
}

pub(super) fn unix_millis_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(super) fn parse_subscription_uris(body: &str) -> Vec<String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let has_scheme = trimmed.lines().any(|line| {
        let l = line.trim().to_ascii_lowercase();
        l.starts_with("vless://")
            || l.starts_with("vmess://")
            || l.starts_with("trojan://")
            || l.starts_with("ss://")
            || l.starts_with("socks")
            || l.starts_with("http://")
            || l.starts_with("https://")
    });
    let decoded = if has_scheme {
        None
    } else {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let unpadded = compact
            .replace('-', "+")
            .replace('_', "/")
            .trim_end_matches('=')
            .to_string();
        base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(unpadded)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
    };
    let text = decoded.as_deref().unwrap_or(trimmed);
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && line.contains("://"))
        .map(str::to_string)
        .collect()
}

pub(super) fn sidecar_transport_order(has_proxy_upstream: bool) -> &'static [bool] {
    if has_proxy_upstream {
        // When a tunnel/VLESS profile is active, prefer it first so ISP/TSPU throttling (e.g. 16 KB drop on wintun.net) is bypassed.
        &[true, false]
    } else {
        &[false]
    }
}

pub(super) fn format_warp_transport_name(transport: WarpTransportKind) -> &'static str {
    match transport {
        WarpTransportKind::MasqueHttp3 => "WARP MASQUE",
        WarpTransportKind::AmneziaWg => "WARP AWG/WG",
        WarpTransportKind::WireGuard => "WARP AWG/WG",
    }
}

pub(super) fn format_warp_transport_label(outcome: &WarpStartOutcome) -> String {
    match outcome.transport {
        WarpTransportKind::MasqueHttp3 => "WARP MASQUE (HTTP/3 PQ)".to_string(),
        WarpTransportKind::AmneziaWg => {
            let hop_tag = match outcome.hop_mode {
                WarpHopMode::OneHop => "1-hop",
                WarpHopMode::TwoHop => "2-hop",
            };
            format!("WARP AWG/WG ({hop_tag})://{}", outcome.endpoint)
        }
        WarpTransportKind::WireGuard => {
            let hop_tag = match outcome.hop_mode {
                WarpHopMode::OneHop => "1-hop",
                WarpHopMode::TwoHop => "2-hop",
            };
            format!("WARP AWG/WG ({hop_tag})://{}", outcome.endpoint)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wintun_zip_matcher_selects_matching_arch_or_flat_dll() {
        assert!(wintun_zip_entry_matches(
            "wintun/bin/amd64/wintun.dll",
            false
        ));
        assert!(!wintun_zip_entry_matches(
            "wintun/bin/arm64/wintun.dll",
            false
        ));
        assert!(wintun_zip_entry_matches("wintun.dll", false));

        assert!(wintun_zip_entry_matches(
            "wintun/bin/arm64/wintun.dll",
            true
        ));
        assert!(!wintun_zip_entry_matches(
            "wintun/bin/amd64/wintun.dll",
            true
        ));
        assert!(wintun_zip_entry_matches("wintun.dll", true));
    }

    #[test]
    fn known_unix_executables_include_usque_and_all_runtime_binaries() {
        for bin in [
            "AgentAIProxy",
            "AgentAIProxy-Recovery",
            "agent-ai-shim",
            "agent-ai-elevated-helper",
            "xray",
            "wireproxy",
            "usque",
            "restore-internet.sh",
        ] {
            assert!(
                is_known_unix_executable(bin),
                "expected `{bin}` to be marked executable on Unix"
            );
        }
        assert!(!is_known_unix_executable("README-LINUX.txt"));
        assert!(!is_known_unix_executable("config.v1.json"));
    }

    #[test]
    fn extract_sidecar_binary_handles_usque_zip_tar_gz_and_wintun_arch() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Multi-arch wintun.zip selects current target_arch entry.
        let wintun_zip = dir.path().join("wintun.zip");
        {
            let f = std::fs::File::create(&wintun_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("wintun/bin/amd64/wintun.dll", opts).unwrap();
            zw.write_all(b"AMD64_DLL").unwrap();
            zw.start_file("wintun/bin/arm64/wintun.dll", opts).unwrap();
            zw.write_all(b"ARM64_DLL").unwrap();
            zw.finish().unwrap();
        }
        let wintun_out = dir.path().join("wintun.dll");
        extract_sidecar_binary_from_zip(
            &wintun_zip,
            SidecarKind::Wintun,
            "wintun.dll",
            &wintun_out,
        )
        .unwrap();
        let expected_dll = if cfg!(target_arch = "aarch64") {
            b"ARM64_DLL".as_slice()
        } else {
            b"AMD64_DLL".as_slice()
        };
        assert_eq!(std::fs::read(&wintun_out).unwrap(), expected_dll);

        // 2. usque zip extraction.
        let usque_zip = dir.path().join("usque.zip");
        {
            let f = std::fs::File::create(&usque_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("usque", opts).unwrap();
            zw.write_all(b"USQUE_BIN_ZIP").unwrap();
            zw.finish().unwrap();
        }
        let usque_zip_out = dir.path().join("usque-from-zip");
        extract_sidecar_binary_from_zip(&usque_zip, SidecarKind::Usque, "usque", &usque_zip_out)
            .unwrap();
        assert_eq!(std::fs::read(&usque_zip_out).unwrap(), b"USQUE_BIN_ZIP");

        // 3. usque tar.gz extraction.
        let usque_tgz = dir.path().join("usque.tar.gz");
        {
            let f = std::fs::File::create(&usque_tgz).unwrap();
            let enc = flate2::write::GzEncoder::new(f, flate2::Compression::default());
            let mut tb = tar::Builder::new(enc);
            let data = b"USQUE_BIN_TGZ";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tb.append_data(&mut header, "bin/usque", &data[..]).unwrap();
            let enc = tb.into_inner().unwrap();
            enc.finish().unwrap();
        }
        let usque_tgz_out = dir.path().join("usque-from-tgz");
        extract_sidecar_binary_from_zip(&usque_tgz, SidecarKind::Usque, "usque", &usque_tgz_out)
            .unwrap();
        assert_eq!(std::fs::read(&usque_tgz_out).unwrap(), b"USQUE_BIN_TGZ");
    }
}

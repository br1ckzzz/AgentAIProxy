use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::routing::{AiServiceGroup, DomainRule, RoutingConfig};
use crate::{CoreError, Result};

/// Current configuration schema version.
pub const CONFIG_VERSION: u32 = 1;

/// Filename for the v1 JSON config inside `%APPDATA%\AgentAIProxy\`.
pub const CONFIG_FILE_NAME: &str = "config.v1.json";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// SOCKS proxy protocol variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocksVersion {
    V4,
    V4a,
    V5,
    V5h,
    V5s,
}

/// Protocols handled via the managed `xray-core` sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrayProtocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

/// Non-secret summary fields extracted from an Xray profile URI for UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct XraySummary {
    pub host: String,
    pub port: u16,
    pub transport: String,
    pub security: String,
    pub sni: Option<String>,
    pub remark: Option<String>,
}

/// Non-secret summary fields extracted from an AmneziaWG / WireGuard config for UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AmneziaWgSummary {
    pub host: String,
    pub port: u16,
    pub address: Option<String>,
    pub obfuscated: bool,
    pub remark: Option<String>,
}

/// Connection profile kind. Secrets are referenced via DPAPI `secret_ref`, never stored inline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProfileKind {
    Direct,
    Http {
        host: String,
        port: u16,
        tls: bool,
        secret_ref: Option<String>,
    },
    Socks {
        version: SocksVersion,
        host: String,
        port: u16,
        secret_ref: Option<String>,
    },
    Xray {
        protocol: XrayProtocol,
        raw_uri_secret_ref: String,
        summary: XraySummary,
    },
    AmneziaWg {
        raw_config_secret_ref: String,
        summary: AmneziaWgSummary,
    },
    BuiltInWarp,
    PublicPool,
    SmartDnsOnly,
}

/// Saved proxy/tunnel profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfile {
    pub id: String,
    pub name: String,
    pub kind: ProfileKind,
    pub enabled: bool,
    pub last_latency_ms: Option<u32>,
    pub last_country: Option<String>,
    #[serde(default)]
    pub subscription_id: Option<String>,
}

/// Persisted remote subscription feed metadata; the raw URL is encrypted in DPAPI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSubscription {
    pub id: String,
    pub name: String,
    pub url_secret_ref: String,
    pub enabled: bool,
    pub last_updated_unix: Option<u64>,
    pub last_node_count: usize,
    pub last_error: Option<String>,
}

/// Transport protocol for a DNS resolver entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProtocol {
    Doh,
    Dot,
    Doq,
    Udp,
    Tcp,
}

/// Domain scope routed through a DNS server entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", content = "domains", rename_all = "snake_case")]
pub enum DnsRoutingScope {
    GlobalAiDomains,
    SpecificDomains(Vec<String>),
    FallbackOnly,
}

/// Built-in or user-defined DNS resolver configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsServerConfig {
    pub id: String,
    pub name: String,
    pub protocol: DnsProtocol,
    pub endpoint: String,
    pub bootstrap_ips: Vec<IpAddr>,
    pub port: Option<u16>,
    pub sni_override: Option<String>,
    pub use_dpi_desync: bool,
    pub routing_scope: DnsRoutingScope,
    pub built_in: bool,
}

/// Userspace or optional external packet-level DPI bypass strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DpiStrategy {
    Off,
    TlsRecordSplit,
    TlsRecordMultiChunk {
        chunk_size: usize,
    },
    TcpMultiSplit {
        delay_ms: u64,
    },
    #[default]
    AutoCombo,
    ExternalPacketEngine {
        preset: String,
    },
}

/// Persisted logical window dimensions (in CSS/logical pixels) for a UI mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowSize {
    pub width: u32,
    pub height: u32,
}

impl WindowSize {
    /// Clamps window dimensions to safe laptop/desktop bounds (`700..=3840` × `500..=2160`).
    pub fn clamped(self) -> Self {
        Self {
            width: self.width.clamp(700, 3840),
            height: self.height.clamp(500, 2160),
        }
    }
}

/// UI layout mode (`simple` mini-bento or `extended` compact bento).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UiMode {
    #[default]
    Simple,
    Extended,
}

/// UI theme mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

/// Behavior when AgentAIProxy launches automatically at Windows login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutostartBypassMode {
    /// Start in standby with bridge paused until user activates routing.
    #[default]
    WithoutBypass,
    /// Automatically start/verify route (pinned or auto-route) and enable selective PAC.
    WithBypass,
}

fn default_true() -> bool {
    true
}

/// Quota entry for a single Antigravity model bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AntigravityModelQuota {
    pub model_id: String,
    pub display_name: String,
    pub remaining_percent: u8,
    pub reset_time: Option<String>,
}

/// Aggregated quota window group (e.g. Gemini Models 5h / Weekly, Claude & GPT Weekly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AntigravityQuotaGroup {
    pub group_name: String,
    pub window_label: String,
    pub remaining_percent: u8,
    pub reset_time: Option<String>,
}

/// Cached quota summary for an Antigravity account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AntigravityQuotaSnapshot {
    pub tier: Option<String>,
    pub models: Vec<AntigravityModelQuota>,
    pub groups: Vec<AntigravityQuotaGroup>,
    pub fetched_at_ms: u64,
    pub error: Option<String>,
    #[serde(default)]
    pub token_expired: bool,
}

/// Stored Antigravity account metadata (`config.v1.json`); OAuth tokens live strictly in DPAPI `SecretStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AntigravityAccount {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    pub project_id: Option<String>,
    pub expiry_iso: Option<String>,
    pub source: String,
    pub last_used_ms: u64,
    pub quota: Option<AntigravityQuotaSnapshot>,
}

/// Maximum number of networks retained in `AppConfig::network_route_memory` (LRU).
pub const MAX_NETWORK_ROUTE_MEMORY: usize = 12;

/// Remembered last verified route/DNS for a hashed local network fingerprint (no raw SSID stored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NetworkRouteMemoryEntry {
    pub network_id: String,
    pub last_profile_id: Option<String>,
    pub last_dns_id: Option<String>,
    pub verified_at_unix: u64,
}

/// Root persisted application configuration (`config.v1.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub version: u32,
    pub active_profile_id: Option<String>,
    pub profiles: Vec<ProxyProfile>,
    pub dns_servers: Vec<DnsServerConfig>,
    pub active_dns_id: Option<String>,
    pub routing: RoutingConfig,
    pub dpi_strategy: DpiStrategy,
    pub public_pool_enabled: bool,
    pub public_sources: Vec<String>,
    pub blocked_countries: Vec<String>,
    pub wintun_enabled: bool,
    pub wintun_allowed_exes: Option<Vec<String>>,
    #[serde(default)]
    pub kill_switch_enabled: bool,
    #[serde(default)]
    pub route_pinned: bool,
    #[serde(default)]
    pub autostart_enabled: bool,
    #[serde(default)]
    pub autostart_bypass_mode: AutostartBypassMode,
    #[serde(default = "default_true")]
    pub autostart_minimized: bool,
    pub theme: ThemeMode,
    #[serde(default)]
    pub ui_mode: UiMode,
    #[serde(default)]
    pub simple_window_size: Option<WindowSize>,
    #[serde(default)]
    pub extended_window_size: Option<WindowSize>,
    pub check_prereleases: bool,
    pub github_pat_secret_ref: Option<String>,
    pub preferred_bridge_port: Option<u16>,
    pub preferred_socks_port: Option<u16>,
    pub subscriptions: Vec<ProfileSubscription>,
    pub antigravity_accounts: Vec<AntigravityAccount>,
    pub active_antigravity_account_id: Option<String>,
    /// Per-provider independent profile overrides routed through the single local bridge port.
    #[serde(default)]
    pub service_route_overrides: BTreeMap<AiServiceGroup, String>,
    /// LRU memory of last working profile/DNS keyed by SHA-256 network fingerprint.
    #[serde(default)]
    pub network_route_memory: Vec<NetworkRouteMemoryEntry>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            active_profile_id: Some("public-pool".to_string()),
            profiles: default_profiles(),
            dns_servers: default_dns_servers(),
            active_dns_id: Some("lunemi-doh".to_string()),
            routing: RoutingConfig::default(),
            dpi_strategy: DpiStrategy::AutoCombo,
            public_pool_enabled: true,
            public_sources: default_public_proxy_sources(),
            blocked_countries: default_blocked_countries(),
            wintun_enabled: false,
            wintun_allowed_exes: None,
            kill_switch_enabled: false,
            route_pinned: false,
            autostart_enabled: false,
            autostart_bypass_mode: AutostartBypassMode::WithoutBypass,
            autostart_minimized: true,
            theme: ThemeMode::System,
            ui_mode: UiMode::Simple,
            simple_window_size: None,
            extended_window_size: None,
            check_prereleases: false,
            github_pat_secret_ref: None,
            preferred_bridge_port: None,
            preferred_socks_port: None,
            subscriptions: Vec::new(),
            antigravity_accounts: Vec::new(),
            active_antigravity_account_id: None,
            service_route_overrides: BTreeMap::new(),
            network_route_memory: Vec::new(),
        }
    }
}

impl AppConfig {
    /// Updates or inserts a network route memory entry (LRU, capped at `MAX_NETWORK_ROUTE_MEMORY`).
    pub fn remember_network_route(
        &mut self,
        network_id: &str,
        profile_id: Option<String>,
        dns_id: Option<String>,
        verified_at_unix: u64,
    ) {
        let net_id = network_id.trim();
        if net_id.is_empty() {
            return;
        }
        self.network_route_memory
            .retain(|entry| entry.network_id != net_id);
        self.network_route_memory.insert(
            0,
            NetworkRouteMemoryEntry {
                network_id: net_id.to_string(),
                last_profile_id: profile_id,
                last_dns_id: dns_id,
                verified_at_unix,
            },
        );
        self.network_route_memory.truncate(MAX_NETWORK_ROUTE_MEMORY);
    }

    /// Looks up a previously verified route entry for `network_id`.
    pub fn recall_network_route(&self, network_id: &str) -> Option<&NetworkRouteMemoryEntry> {
        let net_id = network_id.trim();
        self.network_route_memory
            .iter()
            .find(|entry| entry.network_id == net_id)
    }

    /// Reconciles cross-field invariants after loading persisted JSON.
    pub fn sanitize(&mut self) {
        if self.route_pinned {
            let valid_pin =
                self.active_profile_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|id| !id.is_empty() && *id != "public-pool")
                    .is_some_and(|id| {
                        id == "direct"
                            || self.profiles.iter().any(|p| {
                                p.id == id && p.enabled && p.kind != ProfileKind::PublicPool
                            })
                    });
            if !valid_pin {
                self.route_pinned = false;
            }
        }
    }
}

/// Loads and atomically saves `config.v1.json`, quarantining corrupt files safely.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    dir: PathBuf,
}

impl ConfigStore {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn config_path(&self) -> PathBuf {
        self.dir.join(CONFIG_FILE_NAME)
    }

    /// Loads `config.v1.json` or returns `AppConfig::default()`.
    ///
    /// If the existing file is unreadable as valid v1 JSON, it is quarantined to
    /// `config.v1.corrupt-<timestamp>.json` before returning defaults.
    pub fn load_or_default(&self) -> Result<AppConfig> {
        let path = self.config_path();
        let raw = match std::fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AppConfig::default());
            }
            Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                self.quarantine_corrupt(&path, "invalid UTF-8")?;
                return Ok(AppConfig::default());
            }
            Err(err) => return Err(CoreError::Io(err)),
        };

        match serde_json::from_str::<AppConfig>(&raw) {
            Ok(mut cfg) if cfg.version == CONFIG_VERSION => {
                migrate_routing_domains(&mut cfg.routing);
                ensure_builtin_profiles(&mut cfg.profiles);
                ensure_builtin_dns_servers(&mut cfg.dns_servers);
                cfg.sanitize();
                Ok(cfg)
            }
            Ok(cfg) => {
                self.quarantine_corrupt(
                    &path,
                    &format!("unsupported config version {}", cfg.version),
                )?;
                Ok(AppConfig::default())
            }
            Err(err) => {
                self.quarantine_corrupt(&path, &err.to_string())?;
                Ok(AppConfig::default())
            }
        }
    }

    /// Atomically writes `cfg` to `config.v1.json` via a same-directory temporary file.
    pub fn save_atomic(&self, cfg: &AppConfig) -> Result<()> {
        let mut to_save = cfg.clone();
        if to_save.version == 0 {
            to_save.version = CONFIG_VERSION;
        }
        let json = serde_json::to_vec_pretty(&to_save)?;
        write_atomic_bytes(&self.config_path(), &json)
    }

    fn quarantine_corrupt(&self, path: &Path, reason: &str) -> Result<()> {
        let ts = unix_millis();
        for attempt in 0..32u32 {
            let suffix = if attempt == 0 {
                format!("config.v1.corrupt-{ts}.json")
            } else {
                format!("config.v1.corrupt-{ts}-{attempt}.json")
            };
            let dest = self.dir.join(suffix);
            if !dest.exists() {
                std::fs::rename(path, &dest)?;
                tracing::warn!(
                    subsystem = "Config",
                    quarantined_to = %dest.display(),
                    reason = %reason,
                    "Quarantined corrupt config.v1.json and restored defaults"
                );
                return Ok(());
            }
        }
        Err(CoreError::InvalidInput(
            "Unable to allocate unique quarantine filename".to_string(),
        ))
    }
}

/// Writes `bytes` to `target` atomically via a unique temp file in the same directory.
pub fn write_atomic_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_bytes_with_mode(target, bytes, None)
}

/// Writes `bytes` to `target` atomically, applying `unix_mode` on Unix **before** renaming
/// the temp file into place so secrets (`0o600`) or executables (`0o755`) are never exposed
/// with default permissions even transiently.
pub fn write_atomic_bytes_with_mode(
    target: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        CoreError::InvalidInput(format!(
            "Path has no parent directory: {}",
            target.display()
        ))
    })?;
    std::fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.tmp");
    let pid = std::process::id();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    if let Err(err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CoreError::Io(err));
    }

    Ok(())
}

fn unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn default_profiles() -> Vec<ProxyProfile> {
    vec![
        ProxyProfile {
            id: "public-pool".to_string(),
            name: "Public Tunnel Pool (Auto)".to_string(),
            kind: ProfileKind::PublicPool,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "builtin-warp".to_string(),
            name: "Cloudflare WARP (встроенный AmneziaWG)".to_string(),
            kind: ProfileKind::BuiltInWarp,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "smart-dns-only".to_string(),
            name: "Smart DNS + DPI Desync".to_string(),
            kind: ProfileKind::SmartDnsOnly,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "direct".to_string(),
            name: "Direct + DPI Desync".to_string(),
            kind: ProfileKind::Direct,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
    ]
}

/// Ensures all built-in profiles (including `builtin-warp`) exist in persisted configs.
pub fn ensure_builtin_profiles(profiles: &mut Vec<ProxyProfile>) {
    for builtin in default_profiles() {
        let exists = profiles.iter().any(|existing| {
            existing.id == builtin.id
                || (builtin.kind == ProfileKind::BuiltInWarp
                    && existing.kind == ProfileKind::BuiltInWarp)
        });
        if !exists {
            if builtin.id == "builtin-warp" {
                if let Some(pos) = profiles.iter().position(|p| p.id == "public-pool") {
                    profiles.insert(pos + 1, builtin);
                } else {
                    profiles.push(builtin);
                }
            } else {
                profiles.push(builtin);
            }
        }
    }
}

fn default_dns_servers() -> Vec<DnsServerConfig> {
    vec![
        DnsServerConfig {
            id: "comss".to_string(),
            name: "Comss.one DNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.comss.one/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(45, 8, 146, 108)),
                IpAddr::V4(Ipv4Addr::new(91, 107, 124, 176)),
                IpAddr::V4(Ipv4Addr::new(94, 250, 253, 55)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "lunemi-doh".to_string(),
            name: "Lunemi DNS (DoH)".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://lunemi.ru/dns-query".to_string(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(2, 26, 229, 27))],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "lunemi-dot".to_string(),
            name: "Lunemi DNS (DoT)".to_string(),
            protocol: DnsProtocol::Dot,
            endpoint: "tls://lunemi.ru:853".to_string(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(2, 26, 229, 27))],
            port: Some(853),
            sni_override: Some("lunemi.ru".to_string()),
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "lunemi-doq".to_string(),
            name: "Lunemi DNS (DoQ)".to_string(),
            protocol: DnsProtocol::Doq,
            endpoint: "quic://lunemi.ru:853".to_string(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(2, 26, 229, 27))],
            port: Some(853),
            sni_override: Some("lunemi.ru".to_string()),
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "geohide".to_string(),
            name: "GeoHide DNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.geohide.ru/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(45, 131, 64, 204)),
                IpAddr::V4(Ipv4Addr::new(77, 90, 47, 167)),
                IpAddr::V4(Ipv4Addr::new(37, 221, 93, 128)),
                IpAddr::V4(Ipv4Addr::new(37, 221, 93, 141)),
                IpAddr::V4(Ipv4Addr::new(5, 83, 158, 212)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "magicdns".to_string(),
            name: "MagicDNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://api.magicinfo.art/rpc".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(217, 144, 190, 216)),
                IpAddr::V4(Ipv4Addr::new(109, 120, 187, 249)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "magicdns-alt".to_string(),
            name: "MagicDNS (резерв :8443)".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.magicdns.ru:8443/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(217, 144, 190, 216)),
                IpAddr::V4(Ipv4Addr::new(109, 120, 187, 249)),
            ],
            port: Some(8443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "pereval".to_string(),
            name: "Pereval SmartDNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://free.pereval.top/dns-query".to_string(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(153, 80, 200, 170))],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "malwlink".to_string(),
            name: "Malw.link DNS".to_string(),
            protocol: DnsProtocol::Dot,
            endpoint: "tls://dns.malw.link:853".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(164, 5, 224, 81)),
                IpAddr::V4(Ipv4Addr::new(179, 254, 166, 171)),
            ],
            port: Some(853),
            sni_override: Some("dns.malw.link".to_string()),
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "xboxdns".to_string(),
            name: "Xbox DNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.xbox-dns.ru/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(111, 88, 96, 57)),
                IpAddr::V4(Ipv4Addr::new(111, 88, 96, 56)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        },
        DnsServerConfig {
            id: "cloudflare".to_string(),
            name: "Cloudflare DNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://cloudflare-dns.com/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "google".to_string(),
            name: "Google Public DNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.google/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "quad9".to_string(),
            name: "Quad9 DNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
                IpAddr::V4(Ipv4Addr::new(149, 112, 112, 112)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "adguard".to_string(),
            name: "AdGuard DNS".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.adguard-dns.com/dns-query".to_string(),
            bootstrap_ips: vec![
                IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)),
                IpAddr::V4(Ipv4Addr::new(94, 140, 15, 15)),
            ],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
    ]
}

/// Default multi-source public HTTP/HTTPS/SOCKS4/SOCKS5 proxy feeds.
pub fn default_public_proxy_sources() -> Vec<String> {
    [
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=5000&country=all",
        "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all",
        "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt",
        "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/https/data.txt",
        "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks4/data.txt",
        "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
        "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
        "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn default_blocked_countries() -> Vec<String> {
    ["RU", "BY", "CN", "IR", "KP", "SY", "CU"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// Migrates existing `config.v1.json` installs away from overly broad legacy Google wildcards
/// (`googleapis.com`, `clients6.google.com`) that pulled YouTube/Chrome/Drive traffic into the
/// AI tunnel, and ensures targeted Google AI & Flow endpoints are present unless explicitly
/// bypassed in `direct_bypass_domains`.
fn migrate_routing_domains(routing: &mut RoutingConfig) {
    routing.ai_domains.retain(|rule| {
        let pat = rule
            .pattern
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        pat != "googleapis.com" && pat != "clients6.google.com"
    });

    const TARGETED_DOMAINS: &[&str] = &[
        "antigravity-pa.googleapis.com",
        "antigravity.googleapis.com",
        "antigravity-unleash.goog",
        "jetski-webchannel.googleapis.com",
        "generativelanguage.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.sandbox.googleapis.com",
        "autopush-cloudcode-pa.googleapis.com",
        "alkalimakersuite-pa.googleapis.com",
        "alkalimakersuiteapplets.pa.googleapis.com",
        "alkalicore-pa.clients6.google.com",
        "alkalimakersuite-pa.clients6.google.com",
        "webchannel-alkalimakersuite-pa.clients6.google.com",
        "geminiweb-pa.clients6.google.com",
        "labs-pa.clients6.google.com",
        "notebooklm-pa.clients6.google.com",
        "aicode.googleapis.com",
        "aida.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "aiplatform.googleapis.com",
        "cloudaicompanion.googleapis.com",
        "cloudaicompanion.sandbox.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "jules-pa.googleapis.com",
        "notebooklm-pa.googleapis.com",
        "oauth2.googleapis.com",
        "identitytoolkit.googleapis.com",
        "securetoken.googleapis.com",
        "www.googleapis.com",
        "people.googleapis.com",
        "ai.studio",
        "generativeai.google",
        "gemini.google",
        "labs.google",
        "flow.google",
        "flow.google.com",
        "flowmusic.app",
        "flowmusic.google",
        "notebooklm.google",
        "notebooklm.google.com",
        "jules.google",
        "jules.google.com",
        "accounts.gstatic.com",
        "signin.google.com",
        "myaccount.google.com",
        "ogs.google.com",
        "accounts.youtube.com",
        "gds.google.com",
    ];
    for &domain in TARGETED_DOMAINS {
        let already_proxied = routing.ai_domains.iter().any(|r| r.matches(domain))
            || routing
                .custom_proxy_domains
                .iter()
                .any(|r| r.matches(domain));
        let bypassed = routing
            .direct_bypass_domains
            .iter()
            .any(|r| r.matches(domain));
        if !already_proxied && !bypassed {
            routing.ai_domains.push(DomainRule::suffix(domain));
        }
    }

    for default_rule in crate::routing::default_tspu_assist_domains() {
        let domain = default_rule.pattern.as_str();
        let already_present = routing
            .tspu_assist_domains
            .iter()
            .any(|r| r.matches(domain))
            || routing.ai_domains.iter().any(|r| r.matches(domain))
            || routing
                .custom_proxy_domains
                .iter()
                .any(|r| r.matches(domain));
        let bypassed = routing
            .direct_bypass_domains
            .iter()
            .any(|r| r.matches(domain));
        if !already_present && !bypassed {
            routing.tspu_assist_domains.push(default_rule);
        }
    }
}

fn canonical_dns_endpoint(raw: &str, protocol: DnsProtocol) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    while s.ends_with('/') {
        s.pop();
    }
    match protocol {
        DnsProtocol::Doh => {
            if let Some(rest) = s.strip_prefix("https://") {
                s = rest.to_string();
            }
            if let Some((host, path)) = s.split_once('/') {
                if let Some(clean_host) = host.strip_suffix(":443") {
                    return format!("{clean_host}/{path}");
                }
            } else if let Some(clean_host) = s.strip_suffix(":443") {
                return clean_host.to_string();
            }
            s
        }
        DnsProtocol::Dot => {
            if let Some(rest) = s.strip_prefix("tls://") {
                s = rest.to_string();
            }
            s.strip_suffix(":853").unwrap_or(&s).to_string()
        }
        DnsProtocol::Doq => {
            if let Some(rest) = s.strip_prefix("quic://") {
                s = rest.to_string();
            }
            s.strip_suffix(":853").unwrap_or(&s).to_string()
        }
        DnsProtocol::Udp | DnsProtocol::Tcp => {
            if let Some(rest) = s
                .strip_prefix("udp://")
                .or_else(|| s.strip_prefix("tcp://"))
            {
                s = rest.to_string();
            }
            s.strip_suffix(":53").unwrap_or(&s).to_string()
        }
    }
}

pub fn ensure_builtin_dns_servers(servers: &mut Vec<DnsServerConfig>) {
    for builtin in default_dns_servers() {
        let builtin_canon = canonical_dns_endpoint(&builtin.endpoint, builtin.protocol);
        if let Some(existing) = servers.iter_mut().find(|existing| {
            existing.id == builtin.id
                || (existing.protocol == builtin.protocol
                    && canonical_dns_endpoint(&existing.endpoint, existing.protocol)
                        == builtin_canon)
        }) {
            if existing.built_in
                && existing.bootstrap_ips.is_empty()
                && !builtin.bootstrap_ips.is_empty()
            {
                existing.bootstrap_ips = builtin.bootstrap_ips;
            }
        } else {
            servers.push(builtin);
        }
    }
}

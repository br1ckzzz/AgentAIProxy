use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use agent_ai_proxy_app_manager::antigravity::{
    AntigravityProcessStatus, list_antigravity_process_status,
};
use agent_ai_proxy_app_manager::autostart;
use agent_ai_proxy_app_manager::updater::UpdateStatus;
use agent_ai_proxy_app_manager::windows_pac;
use agent_ai_proxy_core::{
    AiService, AiServiceGroup, AntigravityAccount, AppConfig, AppPaths, AutostartBypassMode,
    ConfigStore, DnsProtocol, DnsRoutingScope, DnsServerConfig, DpiStrategy, LogLevel,
    LogRingBuffer, ProfileKind, RoutingConfig, SecretStore, SidecarKind, ThemeMode, UiMode,
    WindowSize, redact_secrets,
};
use agent_ai_proxy_dns_engine::client::parse_a_aaaa_answers;
use agent_ai_proxy_dns_engine::{DomainDnsRouter, exchange_dns, is_bogus_answer, windows_dns};
use agent_ai_proxy_elevated_helper::{ElevatedClient, HelperError, HelperRequest, HelperResponse};
use agent_ai_proxy_net_engine::amnezia::{ImportedAmneziaPayload, parse_amnezia_or_wireguard};
use agent_ai_proxy_net_engine::bridge::{
    AsyncDnsCandidateResolver, AsyncDomainLookup, CleanDnsLookupAdapter, LocalProxyBridge,
    ServerPinnedDnsLookup,
};
use agent_ai_proxy_net_engine::finder::{TunnelCache, parse_proxy_uri_to_upstream};
use agent_ai_proxy_net_engine::probe::probe_tcp_endpoint;
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::warp::{
    WarpStartConfig, WarpStartOutcome, start_and_verify_builtin_warp_with_masque,
};
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;
use base64::Engine as _;
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::sync::{Mutex as AsyncMutex, watch};

use crate::{DesktopError, Result};

mod accounts;
mod apps;
mod deep_sweep;
mod dns_diag;
mod helpers;
mod network_memory;
mod power_monitor;
mod profiles;
mod routing;
mod service_routes;
mod stability;
mod types;
mod updater_sidecars;

use helpers::*;
pub use helpers::{
    derive_release_asset_name, is_trusted_release_url, ordered_dns_servers_for_helper,
};
pub use power_monitor::{POWER_POLL_INTERVAL, WAKE_JUMP_THRESHOLD, detect_sleep_wake_jump};
pub use stability::StabilityTracker;
pub use types::*;
pub use updater_sidecars::{
    StartupCleanupReport, cleanup_startup_artifacts, should_run_background_update_check,
};

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

const DEFAULT_BRIDGE_PORT: u16 = 18080;
const DEFAULT_SOCKS_PORT: u16 = 18081;
const MAX_SUBSCRIPTION_BYTES: usize = 2 * 1024 * 1024;
const MAX_SUBSCRIPTION_NODES: usize = 200;
const SUBSCRIPTION_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
const LOG_RING_CAPACITY: usize = 2000;
const AUTO_ROUTE_PROBE_TIMEOUT: Duration = Duration::from_secs(6);
const DPI_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const SIDECAR_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);
const MAX_SIDECAR_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_EXTRACTED_UPDATE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = 2048;
const ELEVATED_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const UPDATE_CHECK_STARTUP_DELAY: Duration = Duration::from_secs(45);
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const UPDATE_CHECK_MIN_COOLDOWN: Duration = Duration::from_secs(30 * 60);
const GITHUB_PAT_SECRET_KEY: &str = "github:pat";
const ANTIGRAVITY_OAUTH_CLIENT_ID_KEY: &str = "antigravity:oauth:client_id";
const ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY: &str = "antigravity:oauth:client_secret";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Builds a minimal RFC 1035 DNS Type-A (`QTYPE=1, QCLASS=1, RD=1`) query wire packet in pure safe Rust.
fn build_dns_a_query_wire(domain: &str) -> std::result::Result<Vec<u8>, String> {
    let clean = domain.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return Err(format!("invalid domain name `{domain}`"));
    }
    let txid = (ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
    let mut pkt = Vec::with_capacity(clean.len() + 18);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(format!("invalid DNS label `{label}` in `{domain}`"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(pkt)
}

fn builtin_clean_doh_servers() -> Vec<DnsServerConfig> {
    vec![
        DnsServerConfig {
            id: "clean-cloudflare".to_string(),
            name: "Cloudflare DoH".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://cloudflare-dns.com/dns-query".to_string(),
            bootstrap_ips: vec!["1.1.1.1".parse().unwrap(), "1.0.0.1".parse().unwrap()],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "clean-google".to_string(),
            name: "Google DoH".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.google/dns-query".to_string(),
            bootstrap_ips: vec!["8.8.8.8".parse().unwrap(), "8.8.4.4".parse().unwrap()],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "clean-quad9".to_string(),
            name: "Quad9 DoH".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.quad9.net/dns-query".to_string(),
            bootstrap_ips: vec!["9.9.9.9".parse().unwrap()],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "clean-adguard".to_string(),
            name: "AdGuard DoH".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.adguard-dns.com/dns-query".to_string(),
            bootstrap_ips: vec!["94.140.14.14".parse().unwrap()],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
    ]
}

/// Adapter connecting `dns-engine::exchange_dns` + `DomainDnsRouter` to `net-engine`'s
/// `AsyncDnsCandidateResolver` for Multi-SmartDNS Geo-Race, clean DoH+DPI resolution, and WARP bootstrap.
pub(super) struct DesktopDnsCandidateResolver {
    router: Arc<DomainDnsRouter>,
    servers: RwLock<Vec<DnsServerConfig>>,
}

impl DesktopDnsCandidateResolver {
    fn new(router: Arc<DomainDnsRouter>, servers: Vec<DnsServerConfig>) -> Self {
        Self {
            router,
            servers: RwLock::new(servers),
        }
    }

    pub(super) fn set_servers(&self, servers: Vec<DnsServerConfig>) {
        *self.servers.write().unwrap_or_else(|p| p.into_inner()) = servers;
    }

    fn clean_servers(&self) -> Vec<DnsServerConfig> {
        let mut out: Vec<DnsServerConfig> = self
            .servers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|s| s.routing_scope == DnsRoutingScope::FallbackOnly)
            .cloned()
            .collect();
        for fallback in builtin_clean_doh_servers() {
            if !out
                .iter()
                .any(|s| s.endpoint.eq_ignore_ascii_case(&fallback.endpoint))
            {
                out.push(fallback);
            }
        }
        out
    }
}

impl AsyncDnsCandidateResolver for DesktopDnsCandidateResolver {
    fn resolve_with_server<'a>(
        &'a self,
        server: &'a DnsServerConfig,
        host: &'a str,
        dpi: &'a DpiStrategy,
    ) -> Pin<Box<dyn Future<Output = agent_ai_proxy_net_engine::Result<Vec<IpAddr>>> + Send + 'a>>
    {
        Box::pin(async move {
            let trimmed = host.trim().trim_end_matches('.');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            let wire = build_dns_a_query_wire(trimmed)
                .map_err(agent_ai_proxy_net_engine::NetError::DnsFailed)?;
            let eff_dpi = if server.use_dpi_desync && matches!(dpi, DpiStrategy::Off) {
                DpiStrategy::AutoCombo
            } else {
                dpi.clone()
            };
            let resp = exchange_dns(server, &wire, &eff_dpi, Duration::from_secs(4))
                .await
                .map_err(|e| {
                    agent_ai_proxy_net_engine::NetError::DnsFailed(format!(
                        "{trimmed} via {}: {e}",
                        server.id
                    ))
                })?;
            let (ips, _) = parse_a_aaaa_answers(&resp).map_err(|e| {
                agent_ai_proxy_net_engine::NetError::DnsFailed(format!(
                    "parse DNS answer for {trimmed}: {e}"
                ))
            })?;
            let clean_ips: Vec<IpAddr> = ips
                .into_iter()
                .filter(|ip| !is_bogus_answer(trimmed, &[*ip]))
                .collect();
            if clean_ips.is_empty() {
                return Err(agent_ai_proxy_net_engine::NetError::DnsFailed(format!(
                    "no valid A records for {trimmed} from {}",
                    server.id
                )));
            }
            Ok(clean_ips)
        })
    }

    fn resolve_clean<'a>(
        &'a self,
        host: &'a str,
        dpi: &'a DpiStrategy,
    ) -> Pin<Box<dyn Future<Output = agent_ai_proxy_net_engine::Result<Vec<IpAddr>>> + Send + 'a>>
    {
        Box::pin(async move {
            let trimmed = host.trim().trim_end_matches('.');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                return Ok(vec![ip]);
            }
            let wire = build_dns_a_query_wire(trimmed)
                .map_err(agent_ai_proxy_net_engine::NetError::DnsFailed)?;
            let eff_dpi = if matches!(dpi, DpiStrategy::Off) {
                DpiStrategy::AutoCombo
            } else {
                dpi.clone()
            };
            let mut last_err = "no clean DoH servers available".to_string();
            for server in self.clean_servers() {
                match exchange_dns(&server, &wire, &eff_dpi, Duration::from_secs(3)).await {
                    Ok(resp) => {
                        if let Ok((ips, _)) = parse_a_aaaa_answers(&resp) {
                            let valid: Vec<IpAddr> = ips
                                .into_iter()
                                .filter(|ip| !is_bogus_answer(trimmed, &[*ip]))
                                .collect();
                            if !valid.is_empty() {
                                return Ok(valid);
                            }
                        }
                    }
                    Err(err) => {
                        last_err = format!("{}: {err}", server.id);
                    }
                }
            }
            Err(agent_ai_proxy_net_engine::NetError::DnsFailed(format!(
                "clean DoH resolution failed for {trimmed}: {last_err}"
            )))
        })
    }

    fn activate_server(&self, server_id: &str) {
        let servers = self
            .servers
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        self.router
            .update_servers(servers, Some(server_id.to_string()));
    }
}

/// Adapter connecting `DomainDnsRouter` to `LocalProxyBridge`'s `AsyncDomainLookup` trait.
struct RouterDomainLookup {
    router: Arc<DomainDnsRouter>,
}

impl AsyncDomainLookup for RouterDomainLookup {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = agent_ai_proxy_net_engine::Result<Vec<IpAddr>>> + Send + 'a>>
    {
        Box::pin(async move {
            self.router
                .resolve_a(host)
                .await
                .map_err(|e| agent_ai_proxy_net_engine::NetError::DnsFailed(format!("{host}: {e}")))
        })
    }
}

#[derive(Debug, Clone, Default)]
struct RuntimeFlags {
    effective_active_profile_id: Option<String>,
    target_label: String,
    exit_ip: Option<String>,
    exit_country: Option<String>,
    last_latency_ms: Option<u32>,
    windows_pac_enabled: bool,
    split_wintun_enabled: bool,
    windows_proxy_env_enabled: bool,
    system_nrpt_enabled: bool,
    winws_active: bool,
    bridge_paused: bool,
    route_verified: bool,
    latest_update: Option<UpdateStatus>,
    last_bg_update_attempt_at: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SidecarHashCacheEntry {
    file_len: u64,
    modified: Option<SystemTime>,
    verified: bool,
}

/// Central desktop backend coordinator owning config, secrets, local bridge, DNS router,
/// Xray sidecar, elevated helper connection, and Tauri event emitter.
pub struct AppCoordinator {
    paths: AppPaths,
    config_store: ConfigStore,
    config: RwLock<AppConfig>,
    config_persist_lock: Mutex<()>,
    secrets: Arc<SecretStore>,
    routing: Arc<RwLock<RoutingConfig>>,
    dns_router: Arc<DomainDnsRouter>,
    dns_lookup: Arc<dyn AsyncDomainLookup>,
    dns_candidate_resolver: Arc<DesktopDnsCandidateResolver>,
    bridge: Arc<LocalProxyBridge>,
    xray_slot: Arc<Mutex<Option<XraySupervisor>>>,
    secondary_xrays: Arc<Mutex<HashMap<AiServiceGroup, XraySupervisor>>>,
    secondary_upstreams: RwLock<HashMap<AiServiceGroup, UpstreamTarget>>,
    service_route_statuses: RwLock<HashMap<AiServiceGroup, ServiceRouteStatusEntry>>,
    stability: Mutex<StabilityTracker>,
    last_network_fingerprint: Mutex<Option<String>>,
    sidecar_hash_cache: Mutex<HashMap<SidecarKind, SidecarHashCacheEntry>>,
    antigravity_proc_cache: Mutex<Option<(Instant, AntigravityProcessStatus)>>,
    sidecar_download_locks: [AsyncMutex<()>; 4],
    route_op_lock: AsyncMutex<()>,
    elevated_client: AsyncMutex<Option<ElevatedClient>>,
    logger: Arc<LogRingBuffer>,
    app_handle: RwLock<Option<AppHandle>>,
    flags: RwLock<RuntimeFlags>,
    log_forward_stop: watch::Sender<bool>,
    resize_suppress_until: Mutex<Option<Instant>>,
    resize_save_seq: AtomicU64,
    resize_dirty: AtomicBool,
    is_test: bool,
}

impl AppCoordinator {
    /// Initializes the production desktop coordinator using standard Windows `%APPDATA%` /
    /// `%LOCALAPPDATA%` / `%ProgramData%` paths and binds `127.0.0.1`.
    pub async fn new(app_handle: Option<AppHandle>) -> Result<Self> {
        let logger = Arc::new(LogRingBuffer::new(LOG_RING_CAPACITY));
        Self::new_with_logger(app_handle, logger).await
    }

    /// Initializes the production desktop coordinator with a pre-created shared `LogRingBuffer`
    /// (typically wired into `tracing_subscriber`'s `RedactingLogLayer`).
    pub async fn new_with_logger(
        app_handle: Option<AppHandle>,
        logger: Arc<LogRingBuffer>,
    ) -> Result<Self> {
        let paths = AppPaths::resolve()?;
        paths.ensure_user_dirs()?;
        let coord = Self::init_internal(paths, app_handle, logger, false).await?;
        coord.write_runtime_discovery_files();
        Ok(coord)
    }

    /// Initializes an isolated coordinator rooted under `data_dir` for integration tests.
    ///
    /// Never reads or writes real `%APPDATA%`, Windows Registry, or system tray state.
    pub async fn new_for_test(data_dir: PathBuf) -> Result<Self> {
        let paths = AppPaths::from_roots(
            data_dir.join("config"),
            data_dir.join("local"),
            data_dir.join("programdata"),
        );
        paths.ensure_user_dirs()?;
        let logger = Arc::new(LogRingBuffer::new(LOG_RING_CAPACITY));
        Self::init_internal(paths, None, logger, true).await
    }

    pub(super) async fn init_internal(
        paths: AppPaths,
        app_handle: Option<AppHandle>,
        logger: Arc<LogRingBuffer>,
        is_test: bool,
    ) -> Result<Self> {
        let config_store = ConfigStore::new(paths.config_dir.clone());
        let is_brand_new_config = !config_store.config_path().exists();
        let mut cfg = config_store.load_or_default()?;
        if is_brand_new_config && cfg.theme == ThemeMode::System {
            cfg.theme = ThemeMode::Light;
        }
        let secrets = Arc::new(SecretStore::open(paths.secrets_file())?);
        let routing = Arc::new(RwLock::new(cfg.routing.clone()));

        let dns_router = Arc::new(DomainDnsRouter::new(
            Arc::clone(&routing),
            cfg.dns_servers.clone(),
            cfg.active_dns_id.clone(),
            cfg.dpi_strategy.clone(),
            Some(Arc::clone(&logger)),
        ));
        let dns_lookup: Arc<dyn AsyncDomainLookup> = Arc::new(RouterDomainLookup {
            router: Arc::clone(&dns_router),
        });
        let dns_candidate_resolver = Arc::new(DesktopDnsCandidateResolver::new(
            Arc::clone(&dns_router),
            cfg.dns_servers.clone(),
        ));

        let (
            initial_upstream,
            initial_dpi,
            initial_label,
            effective_active_profile_id,
            initial_xray,
        ) = Self::resolve_initial_upstream(
            &cfg,
            &secrets,
            &paths,
            &routing,
            &dns_candidate_resolver,
            &logger,
            is_test,
        )
        .await;

        let bridge = if is_test {
            LocalProxyBridge::start(
                0,
                Some(0),
                initial_upstream,
                Arc::clone(&routing),
                initial_dpi,
                Some(Arc::clone(&dns_lookup)),
                Some(Arc::clone(&logger)),
            )
            .await?
        } else {
            let pref_http = cfg.preferred_bridge_port.unwrap_or(DEFAULT_BRIDGE_PORT);
            let pref_socks = cfg.preferred_socks_port.unwrap_or(DEFAULT_SOCKS_PORT);
            LocalProxyBridge::start_with_fallback(
                pref_http,
                Some(pref_socks),
                initial_upstream,
                Arc::clone(&routing),
                initial_dpi,
                Some(Arc::clone(&dns_lookup)),
                Some(Arc::clone(&logger)),
            )
            .await?
        };
        if !is_test {
            let clean_dpi = if matches!(cfg.dpi_strategy, DpiStrategy::Off) {
                DpiStrategy::AutoCombo
            } else {
                cfg.dpi_strategy.clone()
            };
            bridge.set_clean_dns_lookup(Some(Arc::new(CleanDnsLookupAdapter::new(
                Arc::clone(&dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>,
                clean_dpi,
            ))));
        }

        let (windows_pac_enabled, windows_proxy_env_enabled, stale_nrpt_detected) = if is_test {
            (false, false, false)
        } else {
            (
                windows_pac::active_owned_pac().ok().flatten().is_some(),
                windows_pac::has_owned_proxy_env().unwrap_or(false),
                windows_dns::has_owned_nrpt_rules().unwrap_or(false),
            )
        };

        let (log_forward_stop, log_stop_rx) = watch::channel(false);
        let app_handle_lock = RwLock::new(app_handle);

        let prev_wintun_enabled = cfg.wintun_enabled;
        bridge.set_kill_switch(cfg.kill_switch_enabled);
        if cfg.kill_switch_enabled
            && matches!(
                bridge.current_upstream(),
                UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
            )
        {
            bridge.set_kill_switch_tripped(true);
        }

        let initial_net_fp = if is_test {
            None
        } else {
            network_memory::detect_network_fingerprint()
        };
        let stability_path = paths.config_dir.join("node-stability.json");
        let stability = Mutex::new(StabilityTracker::load(
            stability_path,
            unix_millis_u64() / 1000,
        ));

        let coord = Self {
            paths,
            config_store,
            config: RwLock::new(cfg),
            config_persist_lock: Mutex::new(()),
            secrets,
            routing,
            dns_router,
            dns_lookup,
            dns_candidate_resolver,
            bridge: Arc::new(bridge),
            xray_slot: Arc::new(Mutex::new(initial_xray)),
            secondary_xrays: Arc::new(Mutex::new(HashMap::new())),
            secondary_upstreams: RwLock::new(HashMap::new()),
            service_route_statuses: RwLock::new(HashMap::new()),
            stability,
            last_network_fingerprint: Mutex::new(initial_net_fp),
            sidecar_hash_cache: Mutex::new(HashMap::new()),
            antigravity_proc_cache: Mutex::new(None),
            sidecar_download_locks: [
                AsyncMutex::new(()),
                AsyncMutex::new(()),
                AsyncMutex::new(()),
                AsyncMutex::new(()),
            ],
            route_op_lock: AsyncMutex::new(()),
            elevated_client: AsyncMutex::new(None),
            logger,
            app_handle: app_handle_lock,
            flags: RwLock::new(RuntimeFlags {
                effective_active_profile_id,
                target_label: initial_label,
                windows_pac_enabled,
                windows_proxy_env_enabled,
                system_nrpt_enabled: stale_nrpt_detected,
                ..RuntimeFlags::default()
            }),
            log_forward_stop,
            resize_suppress_until: Mutex::new(None),
            resize_save_seq: AtomicU64::new(0),
            resize_dirty: AtomicBool::new(false),
            is_test,
        };

        if !is_test {
            coord.sync_bundled_sidecars_from_install_dir().await;
            coord.sync_boot_proxy_cleanup_guard();
            if stale_nrpt_detected {
                coord.logger.push(
                    LogLevel::Warn,
                    "DNS",
                    "Обнаружены оставшиеся правила Windows NRPT от предыдущего сеанса — при проблемах с сайтами нажмите «Восстановить DNS» или «Восстановить интернет»",
                );
            }
            if prev_wintun_enabled {
                coord.logger.push(
                    LogLevel::Warn,
                    "Wintun",
                    "Split-tunnel Wintun was enabled in previous session; re-enable it to start the elevated helper",
                );
            }
        }

        {
            let init_cfg = coord.snapshot_config();
            coord.sync_service_dpi_and_dns_overrides(&init_cfg);
            if !coord.is_test && !init_cfg.service_route_overrides.is_empty() {
                let _ = coord.apply_service_route_overrides_locked(&init_cfg).await;
            }
        }

        if let Some(handle) = coord.current_app_handle() {
            coord.spawn_log_forwarder(handle.clone(), log_stop_rx.clone());
            coord.spawn_traffic_forwarder(handle, log_stop_rx);
        }

        Ok(coord)
    }

    /// Attaches a Tauri `AppHandle` after builder setup and starts forwarding live log, traffic,
    /// Kill Switch watchdog, and infrequent background update checks.
    pub fn attach_app_handle(self: &Arc<Self>, handle: AppHandle) {
        *self.app_handle.write().unwrap_or_else(|p| p.into_inner()) = Some(handle.clone());
        let rx = self.log_forward_stop.subscribe();
        self.spawn_log_forwarder(handle.clone(), rx.clone());
        self.spawn_traffic_forwarder(handle, rx.clone());
        if !self.is_test {
            self.spawn_kill_switch_watchdog(rx.clone());
            self.spawn_power_monitor(rx.clone());
            self.spawn_startup_artifact_cleanup(rx.clone());
            self.spawn_periodic_update_checker(rx);
        }
    }

    pub(super) fn spawn_kill_switch_watchdog(self: &Arc<Self>, mut stop_rx: watch::Receiver<bool>) {
        let coord = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            let mut tick_count: u64 = 0;
            let mut consecutive_tcp_failures: u32 = 0;
            let mut last_emitted_tripped = coord.bridge.kill_switch_tripped();
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                tick_count = tick_count.wrapping_add(1);

                // Every ~16 seconds, check whether the active OS network fingerprint changed
                // (e.g. Wi-Fi -> mobile hotspot). Never logs raw SSID or MAC addresses.
                if tick_count.is_multiple_of(8) {
                    let current_fp =
                        tokio::task::spawn_blocking(network_memory::detect_network_fingerprint)
                            .await
                            .ok()
                            .flatten();
                    let changed_fp = {
                        let mut guard = coord
                            .last_network_fingerprint
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if let Some(fp) = current_fp
                            && guard.as_deref() != Some(fp.as_str())
                        {
                            let prev_was_some = guard.is_some();
                            *guard = Some(fp.clone());
                            prev_was_some.then_some(fp)
                        } else {
                            None
                        }
                    };
                    if let Some(new_fp) = changed_fp {
                        let cfg = coord.snapshot_config();
                        let paused = coord
                            .flags
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .bridge_paused;
                        if cfg.route_pinned {
                            coord.logger.push(
                                LogLevel::Warn,
                                "Routing",
                                format!(
                                    "Сеть изменилась ({new_fp}) — маршрут закреплён, проверьте соединение или снимите закрепление."
                                ),
                            );
                        } else if !paused {
                            if let Some(mem) = cfg.recall_network_route(&new_fp)
                                && let Some(remembered_id) = mem.last_profile_id.clone()
                                && cfg.active_profile_id.as_deref() != Some(remembered_id.as_str())
                                && cfg
                                    .profiles
                                    .iter()
                                    .any(|p| p.id == remembered_id && p.enabled)
                            {
                                coord.logger.push(
                                    LogLevel::Info,
                                    "Routing",
                                    format!(
                                        "Сеть изменилась ({new_fp}): проверяем запомненный маршрут `{remembered_id}`"
                                    ),
                                );
                                let c2 = Arc::clone(&coord);
                                tauri::async_runtime::spawn(async move {
                                    let _ = c2
                                        .activate_and_verify_profile(
                                            &remembered_id,
                                            AiService::Antigravity,
                                            false,
                                        )
                                        .await;
                                });
                            } else {
                                coord.logger.push(
                                    LogLevel::Info,
                                    "Routing",
                                    format!("Обнаружена смена сети ({new_fp}) — маршрут актуален или ожидает проверки"),
                                );
                            }
                        }
                    }
                }

                if !coord.bridge.kill_switch_enabled() {
                    consecutive_tcp_failures = 0;
                    last_emitted_tripped = false;
                    continue;
                }

                // Propagate UI/tray updates promptly if a live request dial tripped the bridge.
                let cur_tripped = coord.bridge.kill_switch_tripped();
                if cur_tripped != last_emitted_tripped {
                    last_emitted_tripped = cur_tripped;
                    coord.emit_route_state();
                    continue;
                }

                // Capture snapshot under `try_lock`, then immediately drop `_op_guard` before
                // doing any network I/O so we never hold `route_op_lock` across a 1.2s probe.
                let snapshot = {
                    let Ok(_op_guard) = coord.route_op_lock.try_lock() else {
                        continue;
                    };
                    let upstream = coord.bridge.current_upstream();
                    let is_paused = coord
                        .flags
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .bridge_paused;
                    let blocked_country = {
                        let cfg = coord.snapshot_config();
                        let exit = coord
                            .flags
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .exit_country
                            .clone();
                        exit.as_deref().is_some_and(|c| {
                            cfg.blocked_countries
                                .iter()
                                .any(|b| b.eq_ignore_ascii_case(c))
                        })
                    };
                    let xray_alive = if matches!(upstream, UpstreamTarget::Xray { .. }) {
                        let slot = coord.xray_slot.lock().unwrap_or_else(|p| p.into_inner());
                        slot.as_ref().is_some_and(XraySupervisor::is_alive)
                    } else {
                        true
                    };
                    (upstream, is_paused, blocked_country, xray_alive)
                };

                let (upstream, is_paused, blocked_country, xray_alive) = snapshot;

                if cur_tripped {
                    // Attempt recovery only if the bridge isn't paused, exit country isn't blocked,
                    // and the active non-direct upstream is healthy again.
                    if is_paused || blocked_country {
                        continue;
                    }
                    let recovered = match &upstream {
                        UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. } => false,
                        UpstreamTarget::Xray { socks_port } => {
                            xray_alive
                                && probe_tcp_endpoint(
                                    "127.0.0.1",
                                    *socks_port,
                                    Duration::from_millis(500),
                                )
                                .await
                                .is_ok()
                        }
                        _ if tick_count.is_multiple_of(2) => {
                            if let Some((host, port)) = upstream_host_port(&upstream) {
                                probe_tcp_endpoint(&host, port, Duration::from_millis(1200))
                                    .await
                                    .is_ok()
                            } else {
                                true
                            }
                        }
                        _ => false,
                    };
                    if recovered && let Ok(_op_guard) = coord.route_op_lock.try_lock() {
                        let still_same = coord.bridge.kill_switch_enabled()
                            && coord.bridge.current_upstream() == upstream
                            && !coord
                                .flags
                                .read()
                                .unwrap_or_else(|p| p.into_inner())
                                .bridge_paused;
                        if still_same {
                            consecutive_tcp_failures = 0;
                            coord.bridge.set_kill_switch_tripped(false);
                            last_emitted_tripped = false;
                            coord.logger.push(
                                LogLevel::Info,
                                "KillSwitch",
                                "Связь с туннелем восстановилась — Kill Switch снят",
                            );
                            coord.emit_route_state();
                        }
                    }
                    continue;
                }

                let mut immediate_trip_reason: Option<String> = if is_paused {
                    Some("обход отключён/на паузе".to_string())
                } else if blocked_country {
                    Some("выходной IP оказался в заблокированной стране".to_string())
                } else {
                    match &upstream {
                        UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. } => {
                            Some("активен прямой маршрут вместо туннеля".to_string())
                        }
                        UpstreamTarget::Xray { socks_port } => {
                            if !xray_alive {
                                Some(
                                    "процесс туннеля (xray.exe / wireproxy.exe) остановился"
                                        .to_string(),
                                )
                            } else if probe_tcp_endpoint(
                                "127.0.0.1",
                                *socks_port,
                                Duration::from_millis(500),
                            )
                            .await
                            .is_err()
                            {
                                consecutive_tcp_failures =
                                    consecutive_tcp_failures.saturating_add(1);
                                (consecutive_tcp_failures >= 2).then(|| {
                                    format!(
                                        "локальный порт туннеля 127.0.0.1:{socks_port} не отвечает"
                                    )
                                })
                            } else {
                                consecutive_tcp_failures = 0;
                                None
                            }
                        }
                        _ if tick_count.is_multiple_of(2) => {
                            if let Some((host, port)) = upstream_host_port(&upstream) {
                                match probe_tcp_endpoint(&host, port, Duration::from_millis(1200))
                                    .await
                                {
                                    Ok(_) => {
                                        consecutive_tcp_failures = 0;
                                        None
                                    }
                                    Err(err) => {
                                        consecutive_tcp_failures =
                                            consecutive_tcp_failures.saturating_add(1);
                                        (consecutive_tcp_failures >= 2).then(|| {
                                            format!("внешний узел {host}:{port} недоступен ({err})")
                                        })
                                    }
                                }
                            } else {
                                consecutive_tcp_failures = 0;
                                None
                            }
                        }
                        _ => None,
                    }
                };

                if let Some(reason) = immediate_trip_reason.take()
                    && let Ok(_op_guard) = coord.route_op_lock.try_lock()
                {
                    let still_same = coord.bridge.kill_switch_enabled()
                        && coord.bridge.current_upstream() == upstream
                        && coord
                            .flags
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .bridge_paused
                            == is_paused;
                    if still_same {
                        coord.bridge.set_kill_switch_tripped(true);
                        last_emitted_tripped = true;
                        coord.logger.push(
                            LogLevel::Warn,
                            "KillSwitch",
                            format!("Kill Switch сработал ({reason}) — запросы ИИ-агентов заблокированы без утечки IP"),
                        );
                        coord.emit_route_state();
                    }
                }
            }
        });
    }

    pub(super) fn spawn_traffic_forwarder(
        &self,
        handle: AppHandle,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let mut traffic_rx = self.bridge.subscribe_traffic();
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    ev = traffic_rx.recv() => {
                        match ev {
                            Ok(item) => {
                                let _ = handle.emit(EVENT_TRAFFIC_EVENT, &item);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }

    pub(super) fn spawn_log_forwarder(
        &self,
        handle: AppHandle,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let mut log_rx = self.logger.subscribe();
        tauri::async_runtime::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    entry = log_rx.recv() => {
                        match entry {
                            Ok(item) => {
                                let _ = handle.emit(EVENT_LOG_ENTRY, &item);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }

    pub(super) fn write_runtime_discovery_files(&self) {
        if self.is_test {
            return;
        }
        if let Ok(exe_path) = std::env::current_exe() {
            let text = exe_path.to_string_lossy();
            let _ = write_atomic_bytes(&self.paths.install_path_file(), text.as_bytes());
        }
        let port_str = self.bridge.bound_port().to_string();
        let _ = write_atomic_bytes(
            &self.paths.config_dir.join("bridge-port.txt"),
            port_str.as_bytes(),
        );
    }

    pub(super) fn current_app_handle(&self) -> Option<AppHandle> {
        self.app_handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(super) fn emit_event<T: Serialize>(&self, event: &str, payload: &T) {
        if let Some(handle) = self.current_app_handle() {
            let _ = handle.emit(event, payload);
        }
    }

    pub fn available_update_version(&self) -> Option<String> {
        let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
        flags
            .latest_update
            .as_ref()
            .filter(|u| u.update_available && u.error.is_none())
            .and_then(|u| u.latest_version.clone())
    }

    pub(super) fn refresh_tray_with_snapshot(&self, cfg: &AppConfig, snap: &RouteStateSnapshot) {
        if let Some(handle) = self.current_app_handle() {
            let active_id = snap.active_profile_id.as_deref();
            let profiles: Vec<ProxyProfileView> = cfg
                .profiles
                .iter()
                .map(|p| profile_to_view(p, active_id == Some(p.id.as_str())))
                .collect();
            let update_ver = self.available_update_version();
            let active_ag_id = accounts::resolve_valid_active_account_id(
                &cfg.antigravity_accounts,
                cfg.active_antigravity_account_id.as_deref(),
            );
            let service_statuses = self.service_route_statuses_from_cfg(cfg);
            crate::tray::refresh_tray(
                &handle,
                snap,
                &profiles,
                &cfg.antigravity_accounts,
                active_ag_id.as_deref(),
                update_ver.as_deref(),
                &service_statuses,
            );
        }
    }

    pub(super) fn refresh_tray_now(&self) {
        if self.current_app_handle().is_some() {
            let cfg = self.snapshot_config();
            let snap = self.route_state_snapshot_from_cfg(&cfg);
            self.refresh_tray_with_snapshot(&cfg, &snap);
        }
    }

    pub(super) fn emit_route_state(&self) {
        let cfg = self.snapshot_config();
        let snap = self.route_state_snapshot_from_cfg(&cfg);
        self.emit_event(EVENT_ROUTE_STATE_CHANGED, &snap);
        self.refresh_tray_with_snapshot(&cfg, &snap);
    }

    pub(super) fn persist_config(&self, cfg: &AppConfig) -> Result<()> {
        let _persist_guard = self
            .config_persist_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        self.config_store.save_atomic(cfg)?;
        Ok(())
    }

    pub(super) fn snapshot_config(&self) -> AppConfig {
        self.config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn paths(&self) -> &AppPaths {
        &self.paths
    }

    pub fn logger(&self) -> Arc<LogRingBuffer> {
        Arc::clone(&self.logger)
    }

    pub fn bridge_port(&self) -> u16 {
        self.bridge.bound_port()
    }

    pub fn socks_port(&self) -> Option<u16> {
        self.bridge.socks_port()
    }

    pub fn theme(&self) -> ThemeMode {
        self.config.read().unwrap_or_else(|p| p.into_inner()).theme
    }

    pub fn push_log(&self, subsystem: &str, message: &str) {
        self.logger.push(LogLevel::Info, subsystem, message);
    }

    pub fn antigravity_tray_snapshot(&self) -> (Vec<AntigravityAccount>, Option<String>) {
        let cfg = self.snapshot_config();
        let active_id = accounts::resolve_valid_active_account_id(
            &cfg.antigravity_accounts,
            cfg.active_antigravity_account_id.as_deref(),
        );
        (cfg.antigravity_accounts, active_id)
    }

    pub(super) fn record_profile_stability(&self, profile_id: &str, ok: bool) {
        let now_secs = unix_millis_u64() / 1000;
        let mut tracker = self.stability.lock().unwrap_or_else(|p| p.into_inner());
        tracker.record(profile_id, ok, now_secs);
        let _ = tracker.save_atomic();
    }

    pub fn node_stability_snapshot(&self) -> Vec<NodeStabilityEntry> {
        let now_secs = unix_millis_u64() / 1000;
        self.stability
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .snapshot(now_secs)
    }

    pub(super) fn node_stability_scores_24h(&self) -> HashMap<String, u8> {
        let now_secs = unix_millis_u64() / 1000;
        self.stability
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .scores_24h(now_secs)
    }

    // -------------------------------------------------------------------------
    // General & Updates
    // -------------------------------------------------------------------------

    pub fn is_route_ready(&self) -> bool {
        let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
        if flags.bridge_paused || self.bridge.kill_switch_tripped() || !flags.route_verified {
            return false;
        }
        let Some(active_id) = flags.effective_active_profile_id.as_deref() else {
            return false;
        };
        if flags.last_latency_ms.is_none() && flags.exit_ip.is_none() {
            return false;
        }
        match self.bridge.current_upstream() {
            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. } => {
                active_id != "public-pool"
            }
            UpstreamTarget::Http { .. }
            | UpstreamTarget::Https { .. }
            | UpstreamTarget::Socks4 { .. }
            | UpstreamTarget::Socks4a { .. }
            | UpstreamTarget::Socks5 { .. }
            | UpstreamTarget::Socks5h { .. }
            | UpstreamTarget::Socks5s { .. }
            | UpstreamTarget::Xray { .. } => true,
        }
    }

    pub fn route_state_snapshot(&self) -> RouteStateSnapshot {
        let cfg = self.snapshot_config();
        self.route_state_snapshot_from_cfg(&cfg)
    }

    pub(super) fn route_state_snapshot_from_cfg(&self, cfg: &AppConfig) -> RouteStateSnapshot {
        let route_ready = self.is_route_ready();
        let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
        let active_id = flags.effective_active_profile_id.clone();
        let active_name = active_id
            .as_deref()
            .and_then(|id| cfg.profiles.iter().find(|p| p.id == id))
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "Direct + DPI Desync".to_string());
        let target_label = if flags.target_label.is_empty() {
            Self::label_for_profile_id(cfg, active_id.as_deref())
        } else {
            flags.target_label.clone()
        };

        RouteStateSnapshot {
            active_profile_id: active_id,
            active_profile_name: active_name,
            target_label,
            bridge_port: self.bridge.bound_port(),
            socks_port: self.bridge.socks_port(),
            dpi_strategy: cfg.dpi_strategy.clone(),
            exit_ip: flags.exit_ip.clone(),
            exit_country: flags.exit_country.clone(),
            last_latency_ms: flags.last_latency_ms,
            windows_pac_enabled: flags.windows_pac_enabled,
            split_wintun_enabled: flags.split_wintun_enabled,
            windows_proxy_env_enabled: flags.windows_proxy_env_enabled,
            system_nrpt_enabled: flags.system_nrpt_enabled,
            public_pool_enabled: cfg.public_pool_enabled,
            proxy_all_foreign: cfg.routing.proxy_all_foreign,
            bridge_paused: flags.bridge_paused,
            kill_switch_enabled: cfg.kill_switch_enabled,
            kill_switch_tripped: self.bridge.kill_switch_tripped(),
            route_ready,
            route_pinned: cfg.route_pinned,
        }
    }

    async fn cached_antigravity_process_status(&self) -> AntigravityProcessStatus {
        const PROC_CACHE_TTL: Duration = Duration::from_secs(4);
        if self.is_test {
            return AntigravityProcessStatus::default();
        }
        let now = Instant::now();
        if let Some((fetched_at, cached)) = self
            .antigravity_proc_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            && now.duration_since(*fetched_at) < PROC_CACHE_TTL
        {
            return cached.clone();
        }
        let fresh = tokio::task::spawn_blocking(list_antigravity_process_status)
            .await
            .unwrap_or_default();
        *self
            .antigravity_proc_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((Instant::now(), fresh.clone()));
        fresh
    }

    pub async fn get_app_state(&self) -> AppStateSnapshot {
        let cfg = self.snapshot_config();
        let route = self.route_state_snapshot_from_cfg(&cfg);
        let latest_update = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .latest_update
            .clone();
        let sidecars = self.sidecar_statuses().await;
        let proc_status = self.cached_antigravity_process_status().await;
        let oauth_configured = self
            .secrets
            .get(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY)
            .ok()
            .flatten()
            .is_some_and(|v| !v.trim().is_empty());

        let autostart_enabled = if self.is_test {
            cfg.autostart_enabled
        } else {
            autostart::is_windows_autostart_enabled().unwrap_or(cfg.autostart_enabled)
        };

        let active_ag_id = accounts::resolve_valid_active_account_id(
            &cfg.antigravity_accounts,
            cfg.active_antigravity_account_id.as_deref(),
        );
        let service_route_statuses = self.service_route_statuses_from_cfg(&cfg);
        let node_stability = self.node_stability_snapshot();

        AppStateSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            platform: current_platform(),
            theme: cfg.theme,
            ui_mode: cfg.ui_mode,
            check_prereleases: cfg.check_prereleases,
            github_pat_configured: cfg.github_pat_secret_ref.is_some(),
            route,
            routing: cfg.routing,
            active_dns_id: cfg.active_dns_id,
            public_sources: cfg.public_sources,
            blocked_countries: cfg.blocked_countries,
            wintun_allowed_exes: cfg.wintun_allowed_exes,
            sidecars,
            latest_update,
            preferred_bridge_port: cfg.preferred_bridge_port,
            preferred_socks_port: cfg.preferred_socks_port,
            antigravity_accounts: cfg.antigravity_accounts,
            active_antigravity_account_id: active_ag_id,
            antigravity_classic_running: !proc_status.classic_pids.is_empty(),
            antigravity_ide_running: !proc_status.ide_pids.is_empty(),
            antigravity_oauth_configured: oauth_configured,
            autostart_enabled,
            autostart_bypass_mode: cfg.autostart_bypass_mode,
            autostart_minimized: cfg.autostart_minimized,
            service_route_overrides: cfg.service_route_overrides,
            service_route_statuses,
            node_stability,
        }
    }

    pub async fn save_bridge_ports(
        &self,
        bridge_port: Option<u16>,
        socks_port: Option<u16>,
    ) -> Result<AppStateSnapshot> {
        if let Some(p) = bridge_port
            && p < 1024
        {
            return Err(DesktopError::InvalidInput(
                "HTTP bridge port must be between 1024 and 65535".to_string(),
            ));
        }
        if let Some(p) = socks_port
            && p < 1024
        {
            return Err(DesktopError::InvalidInput(
                "SOCKS5 bridge port must be between 1024 and 65535".to_string(),
            ));
        }
        let eff_http = bridge_port.unwrap_or(DEFAULT_BRIDGE_PORT);
        let eff_socks = socks_port.unwrap_or(DEFAULT_SOCKS_PORT);
        if eff_http == eff_socks {
            return Err(DesktopError::InvalidInput(format!(
                "HTTP and SOCKS5 bridge ports must differ (both resolved to {eff_http})"
            )));
        }

        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.preferred_bridge_port = bridge_port;
            cfg.preferred_socks_port = socks_port;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.logger.push(
            LogLevel::Info,
            "Routing",
            format!(
                "Saved preferred bridge ports HTTP={} SOCKS5={} (takes effect on restart)",
                bridge_port.map_or_else(|| "auto (18080)".to_string(), |p| p.to_string()),
                socks_port.map_or_else(|| "auto (18081)".to_string(), |p| p.to_string())
            ),
        );
        Ok(self.get_app_state().await)
    }

    pub fn set_theme(&self, theme: ThemeMode) -> Result<ThemeMode> {
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.theme = theme;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        Ok(theme)
    }

    pub fn set_ui_mode(&self, mode: UiMode) -> Result<UiMode> {
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.ui_mode = mode;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        Ok(mode)
    }

    /// Returns the currently active UI mode (`Simple` or `Extended`).
    pub fn current_ui_mode(&self) -> UiMode {
        self.config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .ui_mode
    }

    /// Returns the persisted logical window size for `mode` (clamped), or the mode default.
    pub fn window_size_for_mode(&self, mode: UiMode) -> WindowSize {
        let cfg = self.config.read().unwrap_or_else(|p| p.into_inner());
        let saved = match mode {
            UiMode::Simple => cfg.simple_window_size,
            UiMode::Extended => cfg.extended_window_size,
        };
        match saved {
            Some(sz) => sz.clamped(),
            None => match mode {
                UiMode::Simple => WindowSize {
                    width: 800,
                    height: 610,
                },
                UiMode::Extended => WindowSize {
                    width: 980,
                    height: 660,
                },
            },
        }
    }

    /// Temporarily ignores `Resized` events triggered by programmatic `window.set_size`.
    pub fn suppress_window_resize_tracking(&self, duration: Duration) {
        let mut guard = self
            .resize_suppress_until
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *guard = Some(Instant::now() + duration);
    }

    /// Records a user-initiated window resize for the current UI mode and debounces persistence.
    pub fn on_user_window_resized(self: &Arc<Self>, width: u32, height: u32) {
        if width < 700 || height < 500 {
            return;
        }
        {
            let guard = self
                .resize_suppress_until
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(until) = *guard
                && Instant::now() < until
            {
                return;
            }
        }
        let clamped = WindowSize { width, height }.clamped();
        let (changed, updated_cfg) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let slot = match cfg.ui_mode {
                UiMode::Simple => &mut cfg.simple_window_size,
                UiMode::Extended => &mut cfg.extended_window_size,
            };
            if *slot == Some(clamped) {
                (false, None)
            } else {
                *slot = Some(clamped);
                (true, Some(cfg.clone()))
            }
        };
        if !changed {
            return;
        }
        if self.is_test {
            if let Some(cfg) = updated_cfg {
                let _ = self.persist_config(&cfg);
            }
            return;
        }
        self.resize_dirty.store(true, Ordering::SeqCst);
        let seq = self.resize_save_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let coord = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if coord.resize_save_seq.load(Ordering::SeqCst) == seq
                && coord.resize_dirty.swap(false, Ordering::SeqCst)
            {
                let cfg = coord.snapshot_config();
                let _ = coord.persist_config(&cfg);
            }
        });
    }

    /// Flushes any pending debounced window resize immediately (e.g. before hiding on close).
    pub fn flush_window_size_if_needed(&self) {
        if self.resize_dirty.swap(false, Ordering::SeqCst) {
            let cfg = self.snapshot_config();
            let _ = self.persist_config(&cfg);
        }
    }

    pub fn set_autostart_settings(
        &self,
        enabled: bool,
        bypass_mode: AutostartBypassMode,
        minimized: bool,
    ) -> Result<AutostartSettingsView> {
        if !self.is_test {
            let exe = std::env::current_exe()?;
            autostart::set_windows_autostart(enabled, &exe, minimized)?;
        }
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.autostart_enabled = enabled;
            cfg.autostart_bypass_mode = bypass_mode;
            cfg.autostart_minimized = minimized;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.logger.push(
            LogLevel::Info,
            "Autostart",
            format!(
                "Windows autostart {} (mode={:?}, minimized={minimized})",
                if enabled { "enabled" } else { "disabled" },
                bypass_mode
            ),
        );
        self.emit_route_state();
        Ok(AutostartSettingsView {
            enabled,
            bypass_mode,
            minimized,
        })
    }

    pub fn spawn_autostart_sequence(self: &Arc<Self>) {
        let coord = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            let cfg = coord.snapshot_config();
            match cfg.autostart_bypass_mode {
                AutostartBypassMode::WithoutBypass => {
                    coord.logger.push(
                        LogLevel::Info,
                        "Autostart",
                        "Автозапуск Windows: запуск без обхода — мост переведён в режим ожидания",
                    );
                    let _ = coord.set_bridge_connected(false).await;
                }
                AutostartBypassMode::WithBypass => {
                    coord.logger.push(
                        LogLevel::Info,
                        "Autostart",
                        "Автозапуск Windows: запуск с автоматическим включением обхода...",
                    );
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    for attempt in 0..2u8 {
                        let latest_cfg = coord.snapshot_config();
                        let res = if latest_cfg.route_pinned
                            && let Some(pinned_id) = latest_cfg.active_profile_id.clone()
                        {
                            coord
                                .activate_and_verify_profile(
                                    &pinned_id,
                                    AiService::Antigravity,
                                    false,
                                )
                                .await
                        } else {
                            coord
                                .run_auto_route_and_prepare(AiService::Antigravity, None, false)
                                .await
                        };
                        match res {
                            Ok(action) if action.probe.ok => {
                                coord.logger.push(
                                    LogLevel::Info,
                                    "Autostart",
                                    format!(
                                        "Автозапуск: обход активирован ({})",
                                        action.summary_message
                                    ),
                                );
                                break;
                            }
                            Ok(action) => {
                                coord.logger.push(
                                    LogLevel::Warn,
                                    "Autostart",
                                    format!(
                                        "Автозапуск (попытка {}/2): обход не подтверждён ({})",
                                        attempt + 1,
                                        action.summary_message
                                    ),
                                );
                            }
                            Err(err) => {
                                coord.logger.push(
                                    LogLevel::Warn,
                                    "Autostart",
                                    format!(
                                        "Автозапуск (попытка {}/2): ошибка включения обхода: {}",
                                        attempt + 1,
                                        redact_secrets(&err.to_string())
                                    ),
                                );
                            }
                        }
                        if attempt == 0 {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    }
                }
            }
        });
    }

    /// Cleanly terminates `XraySupervisor`, requests graceful `elevated-helper` teardown,
    /// clears owned Windows PAC/proxy environment settings, stops the local bridge listener,
    /// and halts the log event forwarder.
    pub async fn shutdown(&self) {
        let _ = self.log_forward_stop.send(true);
        self.bridge.clear_service_upstreams();
        self.bridge.clear_service_dpis();
        self.bridge.clear_service_dns_lookups();
        self.stop_secondary_xrays().await;
        self.stop_xray_sidecar().await;

        let maybe_client = {
            let mut guard = self.elevated_client.lock().await;
            guard.take()
        };
        if let Some(client) = maybe_client
            && client.is_alive()
        {
            let _ = tokio::time::timeout(ELEVATED_SHUTDOWN_TIMEOUT, client.shutdown()).await;
        }

        if !self.is_test {
            match tokio::task::spawn_blocking(|| {
                let pac_res = windows_pac::disable_owned_pac();
                let env_res = windows_pac::clear_owned_proxy_env();
                let _ = autostart::clear_boot_proxy_cleanup_guard();
                (pac_res, env_res)
            })
            .await
            {
                Ok((pac_res, env_res)) => {
                    if let Err(err) = pac_res {
                        self.logger.push(
                            LogLevel::Warn,
                            "Shutdown",
                            format!("Failed to disable owned Windows PAC on exit: {err}"),
                        );
                    }
                    if let Err(err) = env_res {
                        self.logger.push(
                            LogLevel::Warn,
                            "Shutdown",
                            format!("Failed to clear owned Windows proxy env on exit: {err}"),
                        );
                    }
                }
                Err(err) => {
                    self.logger.push(
                        LogLevel::Warn,
                        "Shutdown",
                        format!("PAC/proxy env shutdown cleanup task failed: {err}"),
                    );
                }
            }
        }

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.windows_pac_enabled = false;
            flags.windows_proxy_env_enabled = false;
            flags.split_wintun_enabled = false;
            flags.system_nrpt_enabled = false;
            flags.winws_active = false;
            flags.bridge_paused = true;
            flags.route_verified = false;
        }

        self.bridge.shutdown();
    }

    /// Fast, non-blocking shutdown path invoked from Windows `WM_ENDSESSION` when the OS is
    /// restarting, shutting down, or signing out.
    ///
    /// Clears owned Windows PAC/ProxyEnv and `RunOnce` synchronously without broadcasting
    /// `WM_SETTINGCHANGE` (which can stall during OS shutdown), then stops sidecars and
    /// signals `elevated-helper` within a strict 2-second budget.
    pub async fn shutdown_for_os_session_end(&self) {
        let _ = self.log_forward_stop.send(true);

        if !self.is_test {
            let _ = windows_pac::disable_owned_pac_no_notify();
            let _ = windows_pac::clear_owned_proxy_env_no_notify();
            let _ = autostart::clear_boot_proxy_cleanup_guard();
        }

        self.bridge.clear_service_upstreams();
        self.bridge.clear_service_dpis();
        self.bridge.clear_service_dns_lookups();
        self.stop_secondary_xrays().await;
        self.stop_xray_sidecar().await;

        let maybe_client = {
            let mut guard = self.elevated_client.lock().await;
            guard.take()
        };
        if let Some(client) = maybe_client
            && client.is_alive()
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), client.shutdown()).await;
        }

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.windows_pac_enabled = false;
            flags.windows_proxy_env_enabled = false;
            flags.split_wintun_enabled = false;
            flags.system_nrpt_enabled = false;
            flags.winws_active = false;
            flags.bridge_paused = true;
            flags.route_verified = false;
        }

        self.bridge.shutdown();
    }

    pub(super) fn sync_boot_proxy_cleanup_guard(&self) {
        if self.is_test {
            return;
        }
        let needs_guard = {
            let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
            flags.windows_pac_enabled || flags.windows_proxy_env_enabled
        };
        if needs_guard {
            if let Ok(exe) = std::env::current_exe() {
                let _ = autostart::set_boot_proxy_cleanup_guard(&exe);
            }
        } else {
            let _ = autostart::clear_boot_proxy_cleanup_guard();
        }
    }

    pub(super) async fn replace_xray_sidecar(&self, new_xray: Option<XraySupervisor>) {
        let old = {
            let mut guard = self.xray_slot.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *guard, new_xray)
        };
        if let Some(mut sup) = old {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }
    }

    pub(super) async fn stop_xray_sidecar(&self) {
        self.replace_xray_sidecar(None).await;
    }

    pub(super) async fn send_elevated(&self, req: HelperRequest) -> Result<HelperResponse> {
        let mut guard = self.elevated_client.lock().await;
        if let Some(client) = guard.as_ref()
            && client.is_alive()
        {
            match client.send(req.clone()).await {
                Ok(resp) => return Ok(resp),
                Err(_) => {
                    *guard = None;
                }
            }
        }

        let helper_exe = self.resolve_elevated_helper_exe()?;
        let client = ElevatedClient::ensure_running(&helper_exe, std::process::id()).await?;
        let resp = client.send(req).await?;
        *guard = Some(client);
        Ok(resp)
    }

    pub(super) async fn send_elevated_if_running(
        &self,
        req: HelperRequest,
    ) -> Result<Option<HelperResponse>> {
        let mut guard = self.elevated_client.lock().await;
        let Some(client) = guard.as_ref() else {
            return Ok(None);
        };
        if !client.is_alive() {
            *guard = None;
            return Err(DesktopError::Helper(HelperError::Ipc(
                "elevated helper process exited unexpectedly".to_string(),
            )));
        }
        match client.send(req).await {
            Ok(resp) => Ok(Some(resp)),
            Err(err) => {
                *guard = None;
                Err(DesktopError::Helper(err))
            }
        }
    }

    pub(super) fn clear_split_wintun_state_if_active(&self) {
        let was_wintun = {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            let prev = flags.split_wintun_enabled;
            flags.split_wintun_enabled = false;
            prev
        };
        if was_wintun {
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.wintun_enabled = false;
                cfg.clone()
            };
            let _ = self.persist_config(&updated);
        }
    }

    pub(super) async fn sync_elevated_runtime_if_active(&self) {
        if self.is_test {
            return;
        }
        let (split_wintun, system_nrpt) = {
            let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
            (flags.split_wintun_enabled, flags.system_nrpt_enabled)
        };
        if !split_wintun && !system_nrpt {
            return;
        }

        let cfg = self.snapshot_config();
        let domains = collect_routing_domains(&cfg.routing);
        let dns_servers = ordered_dns_servers_for_helper(&cfg);
        let req = if split_wintun {
            HelperRequest::StartSplitTun {
                bridge_port: self.bridge.bound_port(),
                domains,
                dns_servers,
                active_dns_id: cfg.active_dns_id.clone(),
                routing: cfg.routing,
                dpi: cfg.dpi_strategy,
                allowed_exes: cfg.wintun_allowed_exes,
            }
        } else {
            HelperRequest::EnableSessionNrpt {
                domains,
                dns_servers,
                active_dns_id: cfg.active_dns_id.clone(),
                routing: cfg.routing,
                dpi: cfg.dpi_strategy,
            }
        };

        match self.send_elevated_if_running(req).await {
            Ok(Some(HelperResponse::Ok { .. })) => {}
            Ok(Some(HelperResponse::Err { message })) => {
                self.logger.push(
                    LogLevel::Warn,
                    "Elevated",
                    format!("Live elevated helper config reload rejected: {message}"),
                );
                self.flags
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .system_nrpt_enabled = false;
                self.clear_split_wintun_state_if_active();
                self.emit_route_state();
            }
            Ok(None) => {
                self.logger.push(
                    LogLevel::Warn,
                    "Elevated",
                    "Elevated helper is not running; cleared active Wintun/NRPT flags",
                );
                self.flags
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .system_nrpt_enabled = false;
                self.clear_split_wintun_state_if_active();
                self.emit_route_state();
            }
            Err(err) => {
                self.logger.push(
                    LogLevel::Warn,
                    "Elevated",
                    format!("Live elevated helper config reload failed: {err}"),
                );
                self.flags
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .system_nrpt_enabled = false;
                self.clear_split_wintun_state_if_active();
                self.emit_route_state();
            }
        }
    }

    pub(super) fn usque_config_path(&self) -> PathBuf {
        self.paths.config_dir.join("usque-warp.json")
    }

    /// Starts built-in Cloudflare WARP trying `usque` HTTP/3 Post-Quantum MASQUE first,
    /// then automatically falling back to WireGuard/AmneziaWG (`DNS = 1.1.1.1` + parallel fast race).
    pub(super) async fn start_builtin_warp_with_masque_fallback(
        &self,
        service: AiService,
        cfg: &AppConfig,
        probe_timeout: Duration,
    ) -> Result<WarpStartOutcome> {
        let usque_bin = self.ensure_sidecar_ready(SidecarKind::Usque).await.ok();
        let wp_res = self.ensure_sidecar_ready(SidecarKind::Wireproxy).await;
        let wp_bin = match wp_res {
            Ok(p) => p,
            Err(err) => {
                if usque_bin.is_some() {
                    self.paths.local_bin_dir().join(if cfg!(windows) {
                        "wireproxy.exe"
                    } else {
                        "wireproxy"
                    })
                } else {
                    return Err(err);
                }
            }
        };
        let xray_bin = self.ensure_sidecar_ready(SidecarKind::Xray).await.ok();
        let usque_cfg_path = self.usque_config_path();
        let warp_cfg = WarpStartConfig {
            wireproxy_bin: &wp_bin,
            xray_bin: xray_bin.as_deref(),
            allow_unpinned: false,
            secrets: self.secrets.as_ref(),
            service,
            blocked_countries: &cfg.blocked_countries,
            routing: Arc::clone(&self.routing),
            dpi: &cfg.dpi_strategy,
            probe_timeout,
            dns_resolver: Some(
                Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>
            ),
            logger: Some(Arc::clone(&self.logger)),
        };
        let outcome = start_and_verify_builtin_warp_with_masque(
            &warp_cfg,
            usque_bin.as_deref(),
            Some(usque_cfg_path.as_path()),
        )
        .await?;
        Ok(outcome)
    }

    /// Rebuilds per-service DPI strategy and pinned SmartDNS lookup maps in `LocalProxyBridge`
    /// from `cfg.routing.service_dpi_overrides` and `cfg.routing.service_dns_overrides`.
    pub(super) fn sync_service_dpi_and_dns_overrides(&self, cfg: &AppConfig) {
        let is_paused = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .bridge_paused;
        if is_paused {
            self.bridge.clear_service_dpis();
            self.bridge.clear_service_dns_lookups();
            return;
        }

        let mut dpi_map: HashMap<AiServiceGroup, DpiStrategy> = HashMap::new();
        for (&group, strategy) in &cfg.routing.service_dpi_overrides {
            dpi_map.insert(group, strategy.clone());
        }
        if dpi_map.is_empty() {
            self.bridge.clear_service_dpis();
        } else {
            self.bridge.set_service_dpis(dpi_map);
        }

        let mut dns_map: HashMap<AiServiceGroup, Arc<dyn AsyncDomainLookup>> = HashMap::new();
        for (&group, server_id) in &cfg.routing.service_dns_overrides {
            if let Some(server) = cfg.dns_servers.iter().find(|s| s.id == *server_id) {
                let eff_dpi = cfg
                    .routing
                    .service_dpi_overrides
                    .get(&group)
                    .cloned()
                    .unwrap_or_else(|| cfg.dpi_strategy.clone());
                let lookup: Arc<dyn AsyncDomainLookup> = Arc::new(ServerPinnedDnsLookup::new(
                    Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>,
                    server.clone(),
                    eff_dpi,
                ));
                dns_map.insert(group, lookup);
            }
        }
        if dns_map.is_empty() {
            self.bridge.clear_service_dns_lookups();
        } else {
            self.bridge.set_service_dns_lookups(dns_map);
        }
    }

    pub(super) fn resolve_install_dir(&self) -> Result<PathBuf> {
        let exe = std::env::current_exe()?;
        exe.parent().map(PathBuf::from).ok_or_else(|| {
            DesktopError::NotFound("unable to determine installation directory".to_string())
        })
    }

    pub(super) fn resolve_shim_exe(&self) -> Result<PathBuf> {
        let bin_name = if cfg!(windows) {
            "agent-ai-shim.exe"
        } else {
            "agent-ai-shim"
        };
        let dir = self.resolve_install_dir()?;
        let direct = dir.join(bin_name);
        if direct.is_file() {
            return Ok(direct);
        }
        let local = self.paths.local_bin_dir().join(bin_name);
        if local.is_file() {
            return Ok(local);
        }
        Err(DesktopError::NotFound(format!(
            "{bin_name} not found in `{}` or `{}`",
            dir.display(),
            self.paths.local_bin_dir().display()
        )))
    }

    pub(super) fn resolve_elevated_helper_exe(&self) -> Result<PathBuf> {
        let bin_name = if cfg!(windows) {
            "agent-ai-elevated-helper.exe"
        } else {
            "agent-ai-elevated-helper"
        };
        let dir = self.resolve_install_dir()?;
        let direct = dir.join(bin_name);
        if direct.is_file() {
            return Ok(direct);
        }
        let local = self.paths.local_bin_dir().join(bin_name);
        if local.is_file() {
            return Ok(local);
        }
        Err(DesktopError::NotFound(format!(
            "{bin_name} not found in `{}`",
            dir.display()
        )))
    }

    pub(super) async fn resolve_initial_upstream(
        cfg: &AppConfig,
        secrets: &Arc<SecretStore>,
        paths: &AppPaths,
        routing: &Arc<RwLock<RoutingConfig>>,
        dns_resolver: &Arc<DesktopDnsCandidateResolver>,
        logger: &Arc<LogRingBuffer>,
        is_test: bool,
    ) -> (
        UpstreamTarget,
        DpiStrategy,
        String,
        Option<String>,
        Option<XraySupervisor>,
    ) {
        let direct_fallback = || {
            (
                UpstreamTarget::Direct,
                cfg.dpi_strategy.clone(),
                "direct".to_string(),
                fallback_direct_id(cfg),
                None,
            )
        };

        let Some(active_id) = cfg.active_profile_id.as_deref() else {
            return direct_fallback();
        };
        let Some(profile) = cfg.profiles.iter().find(|p| p.id == active_id) else {
            logger.push(
                LogLevel::Warn,
                "Startup",
                format!(
                    "Persisted active profile `{active_id}` was not found; falling back to Direct + DPI Desync"
                ),
            );
            return direct_fallback();
        };

        match &profile.kind {
            ProfileKind::Direct => (
                UpstreamTarget::Direct,
                cfg.dpi_strategy.clone(),
                "direct".to_string(),
                Some(profile.id.clone()),
                None,
            ),
            ProfileKind::SmartDnsOnly => (
                UpstreamTarget::SmartDnsDirect {
                    resolved_ips: Vec::new(),
                },
                cfg.dpi_strategy.clone(),
                "smart-dns".to_string(),
                Some(profile.id.clone()),
                None,
            ),
            ProfileKind::Http {
                host,
                port,
                tls,
                secret_ref,
            } => {
                let auth = load_secret_credentials(secrets, secret_ref.as_deref())
                    .ok()
                    .flatten();
                let scheme = if *tls { "https" } else { "http" };
                let up = if *tls {
                    UpstreamTarget::Https {
                        host: host.clone(),
                        port: *port,
                        sni: None,
                        auth,
                        allow_insecure: false,
                    }
                } else {
                    UpstreamTarget::Http {
                        host: host.clone(),
                        port: *port,
                        auth,
                    }
                };
                (
                    up,
                    DpiStrategy::Off,
                    format!("{scheme}://{host}:{port}"),
                    Some(profile.id.clone()),
                    None,
                )
            }
            ProfileKind::Socks {
                version,
                host,
                port,
                secret_ref,
            } => {
                let auth = load_secret_credentials(secrets, secret_ref.as_deref())
                    .ok()
                    .flatten();
                let (scheme, up) = build_socks_upstream(*version, host, *port, auth);
                (
                    up,
                    DpiStrategy::Off,
                    format!("{scheme}://{host}:{port}"),
                    Some(profile.id.clone()),
                    None,
                )
            }
            ProfileKind::Xray {
                raw_uri_secret_ref,
                summary,
                ..
            } => {
                if is_test {
                    logger.push(
                        LogLevel::Warn,
                        "Startup",
                        format!(
                            "Skipping Xray startup for persisted profile `{}` in test mode; falling back to Direct + DPI Desync",
                            profile.id
                        ),
                    );
                    return direct_fallback();
                }

                let raw_uri = match secrets.get(raw_uri_secret_ref) {
                    Ok(Some(uri)) => uri,
                    Ok(None) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "Persisted Xray profile `{}` secret is missing; falling back to Direct + DPI Desync",
                                profile.id
                            ),
                        );
                        return direct_fallback();
                    }
                    Err(err) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "Failed to read secret for persisted Xray profile `{}` ({}); falling back to Direct + DPI Desync",
                                profile.id,
                                redact_secrets(&err.to_string())
                            ),
                        );
                        return direct_fallback();
                    }
                };

                let outbound = match parse_share_uri(&raw_uri) {
                    Ok(o) => o,
                    Err(err) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "Failed to parse persisted Xray profile `{}` ({}); falling back to Direct + DPI Desync",
                                profile.id,
                                redact_secrets(&err.to_string())
                            ),
                        );
                        return direct_fallback();
                    }
                };

                let xray_bin =
                    paths
                        .local_bin_dir()
                        .join(if cfg!(windows) { "xray.exe" } else { "xray" });
                let logger_clone = Arc::clone(logger);
                let started = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start(&xray_bin, &outbound, false, Some(logger_clone))
                })
                .await;

                match started {
                    Ok(Ok(sup)) => {
                        let socks_port = sup.socks_port();
                        (
                            UpstreamTarget::Xray { socks_port },
                            DpiStrategy::Off,
                            format!("xray://{}:{}", summary.host, summary.port),
                            Some(profile.id.clone()),
                            Some(sup),
                        )
                    }
                    Ok(Err(err)) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "Could not start Xray for persisted profile `{}` ({}); falling back to Direct + DPI Desync",
                                profile.id,
                                redact_secrets(&err.to_string())
                            ),
                        );
                        direct_fallback()
                    }
                    Err(err) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "Xray startup task failed for persisted profile `{}` ({err}); falling back to Direct + DPI Desync",
                                profile.id
                            ),
                        );
                        direct_fallback()
                    }
                }
            }
            ProfileKind::AmneziaWg {
                raw_config_secret_ref,
                summary,
            } => {
                if is_test {
                    logger.push(
                        LogLevel::Warn,
                        "Startup",
                        format!(
                            "Skipping AmneziaWG startup for persisted profile `{}` in test mode; falling back to Direct + DPI Desync",
                            profile.id
                        ),
                    );
                    return direct_fallback();
                }

                let Ok(Some(raw_cfg)) = secrets.get(raw_config_secret_ref) else {
                    logger.push(
                        LogLevel::Warn,
                        "Startup",
                        format!(
                            "Persisted AmneziaWG profile `{}` secret is missing; falling back to Direct + DPI Desync",
                            profile.id
                        ),
                    );
                    return direct_fallback();
                };

                let Ok(ImportedAmneziaPayload::AmneziaWg(parsed)) =
                    parse_amnezia_or_wireguard(&raw_cfg)
                else {
                    logger.push(
                        LogLevel::Warn,
                        "Startup",
                        format!(
                            "Failed to parse persisted AmneziaWG profile `{}`; falling back to Direct + DPI Desync",
                            profile.id
                        ),
                    );
                    return direct_fallback();
                };

                let wp_bin = paths.local_bin_dir().join(if cfg!(windows) {
                    "wireproxy.exe"
                } else {
                    "wireproxy"
                });
                let logger_clone = Arc::clone(logger);
                let started = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start_wireproxy(
                        &wp_bin,
                        |port| parsed.to_wireproxy_ini(port),
                        false,
                        Some(logger_clone),
                    )
                })
                .await;

                match started {
                    Ok(Ok(sup)) => {
                        let socks_port = sup.socks_port();
                        (
                            UpstreamTarget::Xray { socks_port },
                            DpiStrategy::Off,
                            format!("awg://{}:{}", summary.host, summary.port),
                            Some(profile.id.clone()),
                            Some(sup),
                        )
                    }
                    Ok(Err(err)) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "Could not start wireproxy for persisted profile `{}` ({}); falling back to Direct + DPI Desync",
                                profile.id,
                                redact_secrets(&err.to_string())
                            ),
                        );
                        direct_fallback()
                    }
                    Err(err) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "wireproxy startup task failed for persisted profile `{}` ({err}); falling back to Direct + DPI Desync",
                                profile.id
                            ),
                        );
                        direct_fallback()
                    }
                }
            }
            ProfileKind::BuiltInWarp => {
                if is_test {
                    logger.push(
                        LogLevel::Warn,
                        "Startup",
                        "Skipping BuiltInWarp startup in test mode; falling back to Direct + DPI Desync",
                    );
                    return direct_fallback();
                }
                let usque_bin =
                    paths
                        .local_bin_dir()
                        .join(if cfg!(windows) { "usque.exe" } else { "usque" });
                let wp_bin = paths.local_bin_dir().join(if cfg!(windows) {
                    "wireproxy.exe"
                } else {
                    "wireproxy"
                });
                let xray_bin =
                    paths
                        .local_bin_dir()
                        .join(if cfg!(windows) { "xray.exe" } else { "xray" });
                if !usque_bin.is_file() && !wp_bin.is_file() {
                    logger.push(
                        LogLevel::Warn,
                        "Startup",
                        "Persisted BuiltInWarp profile needs usque or wireproxy sidecar on startup; falling back to Direct + DPI Desync",
                    );
                    return direct_fallback();
                }
                let usque_cfg_path = paths.config_dir.join("usque-warp.json");
                let warp_cfg = WarpStartConfig {
                    wireproxy_bin: &wp_bin,
                    xray_bin: xray_bin.is_file().then_some(xray_bin.as_path()),
                    allow_unpinned: false,
                    secrets: secrets.as_ref(),
                    service: AiService::Antigravity,
                    blocked_countries: &cfg.blocked_countries,
                    routing: Arc::clone(routing),
                    dpi: &cfg.dpi_strategy,
                    probe_timeout: AUTO_ROUTE_PROBE_TIMEOUT,
                    dns_resolver: Some(
                        Arc::clone(dns_resolver) as Arc<dyn AsyncDnsCandidateResolver>
                    ),
                    logger: Some(Arc::clone(logger)),
                };
                match start_and_verify_builtin_warp_with_masque(
                    &warp_cfg,
                    usque_bin.is_file().then_some(usque_bin.as_path()),
                    Some(usque_cfg_path.as_path()),
                )
                .await
                {
                    Ok(outcome) => {
                        let socks_port = outcome.supervisor.socks_port();
                        let label = format_warp_transport_label(&outcome);
                        (
                            UpstreamTarget::Xray { socks_port },
                            DpiStrategy::Off,
                            label,
                            Some(profile.id.clone()),
                            Some(outcome.supervisor),
                        )
                    }
                    Err(err) => {
                        logger.push(
                            LogLevel::Warn,
                            "Startup",
                            format!(
                                "Could not start BuiltInWarp on startup ({}); falling back to Direct + DPI Desync",
                                redact_secrets(&err.to_string())
                            ),
                        );
                        direct_fallback()
                    }
                }
            }
            ProfileKind::PublicPool => {
                if !is_test {
                    let cache = TunnelCache::load(&paths.tunnel_cache_file()).unwrap_or_default();
                    if let Some(best) = cache.ranked_fresh(1800).into_iter().next()
                        && let Ok((up, _, _, _)) = parse_proxy_uri_to_upstream(&best.uri)
                    {
                        return (
                            up,
                            DpiStrategy::Off,
                            redact_secrets(&best.uri),
                            Some(profile.id.clone()),
                            None,
                        );
                    }
                }
                logger.push(
                    LogLevel::Warn,
                    "Startup",
                    "Persisted PublicPool profile has no fresh cached tunnel on startup; falling back to Direct + DPI Desync",
                );
                direct_fallback()
            }
        }
    }

    pub(super) fn label_for_profile_id(cfg: &AppConfig, profile_id: Option<&str>) -> String {
        let Some(active_id) = profile_id else {
            return "direct".to_string();
        };
        let Some(profile) = cfg.profiles.iter().find(|p| p.id == active_id) else {
            return "direct".to_string();
        };
        match &profile.kind {
            ProfileKind::Direct => "direct".to_string(),
            ProfileKind::SmartDnsOnly => "smart-dns".to_string(),
            ProfileKind::PublicPool => "public-pool".to_string(),
            ProfileKind::Http {
                host, port, tls, ..
            } => format!("{}://{host}:{port}", if *tls { "https" } else { "http" }),
            ProfileKind::Socks {
                version,
                host,
                port,
                ..
            } => format!("{}://{host}:{port}", socks_scheme(*version)),
            ProfileKind::Xray { summary, .. } => {
                format!("xray://{}:{}", summary.host, summary.port)
            }
            ProfileKind::AmneziaWg { summary, .. } => {
                format!("awg://{}:{}", summary.host, summary.port)
            }
            ProfileKind::BuiltInWarp => "builtin-warp".to_string(),
        }
    }
}

#[cfg(test)]
mod dns_wire_tests {
    use super::*;

    #[test]
    fn builds_valid_rfc1035_type_a_query_wire_packet() {
        let pkt = build_dns_a_query_wire("api.openai.com").unwrap();
        // Header (12 bytes) + 3 "api" + 6 "openai" + 3 "com" + 0 + QTYPE(2) + QCLASS(2)
        assert_eq!(pkt.len(), 12 + 1 + 3 + 1 + 6 + 1 + 3 + 1 + 4);
        // RD=1, QDCOUNT=1
        assert_eq!(&pkt[2..6], &[0x01, 0x00, 0x00, 0x01]);
        // QTYPE=A (1), QCLASS=IN (1)
        assert_eq!(&pkt[pkt.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
        assert!(build_dns_a_query_wire("").is_err());
        assert!(build_dns_a_query_wire("bad..host").is_err());
    }
}

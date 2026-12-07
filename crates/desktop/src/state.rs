use std::collections::HashMap;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::file_dialog::{FilePickerKind, pick_file_dialog};
use agent_ai_proxy_app_manager::antigravity::{
    AntigravityProcessStatus, AntigravityTokenSecret, CapturedAntigravityAccount,
    ClassicCredentialPayload, ClientSwitchStatus, SwitchTarget,
    default_antigravity_tools_accounts_dir, default_ide_state_db_path, discover_all_local_accounts,
    fetch_antigravity_quota, hot_switch_classic, import_accounts_from_path, is_token_expiring_soon,
    list_antigravity_process_status, read_classic_credential, read_ide_account_from_db,
    refresh_google_access_token, switch_ide_account,
};
use agent_ai_proxy_app_manager::diagnostics::{
    ClientAuditItem, SystemConflictReport, run_client_audit, run_service_diagnostics,
    run_system_conflict_scan,
};
use agent_ai_proxy_app_manager::external_proxies::{
    DiscoveredExternalProxy, discover_external_proxies,
};
use agent_ai_proxy_app_manager::recovery::{RecoveryOptions, RecoveryReport, recover_internet};
use agent_ai_proxy_app_manager::updater::{
    DEFAULT_GITHUB_REPO, UpdateStatus, check_github_release_with_proxy,
    download_and_verify_release_with_proxy,
};
use agent_ai_proxy_app_manager::{
    AppEntry, AppFamily, AppPathOverride, RollbackReport, SetupReport, VerifyReport,
    apply_app_overrides, export_browser_extension, find_running_desktop_apps, launch_via_proxy,
    load_app_overrides_file, load_custom_apps_file, rollback_app, scan_installed_apps, setup_app,
    validate_app_id, verify_and_repair_app, windows_pac,
};
use agent_ai_proxy_core::{
    AiService, AntigravityAccount, AntigravityQuotaSnapshot, AppConfig, AppPaths, ConfigStore,
    DnsRoutingScope, DnsServerConfig, DpiStrategy, LogEntry, LogLevel, LogRingBuffer, ProfileKind,
    ProfileSubscription, ProxyProfile, RoutingConfig, SecretStore, SidecarKind, SocksVersion,
    ThemeMode, XrayProtocol, pinned_artifacts, redact_secrets, verify_file_sha256,
};
use agent_ai_proxy_dns_engine::{
    DnsBenchRow, DomainDnsRouter, parse_mobileconfig, run_dns_benchmark, windows_dns,
};
use agent_ai_proxy_elevated_helper::{ElevatedClient, HelperError, HelperRequest, HelperResponse};
use agent_ai_proxy_net_engine::TrafficEvent;
use agent_ai_proxy_net_engine::autoroute::{
    AutoRouteAttempt, AutoRouteProgress, AutoRouteRequest, AutoRouteResult, AutoRouter, RouteTier,
};
use agent_ai_proxy_net_engine::bridge::{AsyncDomainLookup, LocalProxyBridge};
use agent_ai_proxy_net_engine::dpi_probe::{
    DpiProbeReport, DpiStrategyProbeResult, probe_userspace_strategies,
};
use agent_ai_proxy_net_engine::finder::{
    ScanProgress, TunnelCache, TunnelFinder, VerifiedTunnel, default_public_proxy_sources,
    parse_proxy_uri_to_upstream,
};
use agent_ai_proxy_net_engine::pac::generate_pac;
use agent_ai_proxy_net_engine::probe::{
    EndpointProbeDetail, ServiceProbeResult, primary_target_host,
    probe_antigravity_code_assist_via_proxy, probe_tcp_endpoint,
};
use agent_ai_proxy_net_engine::upstream::{ProxyCredentials, UpstreamTarget};
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;
use base64::Engine as _;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, Semaphore, watch};
use tokio::task::JoinSet;

use crate::{DesktopError, Result};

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
const GITHUB_PAT_SECRET_KEY: &str = "github:pat";
const ANTIGRAVITY_OAUTH_CLIENT_ID_KEY: &str = "antigravity:oauth:client_id";
const ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY: &str = "antigravity:oauth:client_secret";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Tauri event channel names emitted to the frontend.
pub const EVENT_LOG_ENTRY: &str = "log-entry";
pub const EVENT_AUTOROUTE_PROGRESS: &str = "autoroute-progress";
pub const EVENT_TUNNEL_SCAN_PROGRESS: &str = "tunnel-scan-progress";
pub const EVENT_DNS_BENCH_PROGRESS: &str = "dns-bench-progress";
pub const EVENT_ROUTE_STATE_CHANGED: &str = "route-state-changed";
pub const EVENT_UPDATE_STATUS: &str = "update-status";
pub const EVENT_TRAFFIC_EVENT: &str = "traffic-event";

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

/// Parsed startup CLI mode handled before constructing the Tauri GUI window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    RunGui { minimized: bool },
    Recover { dry_run: bool },
}

/// Parses `AgentAIProxy.exe` CLI flags (`--minimized`, `--recover [--dry-run]`).
pub fn parse_cli_args(args: &[String]) -> Result<CliCommand> {
    let mut minimized = false;
    let mut recover = false;
    let mut dry_run = false;

    for raw in args {
        match raw.as_str() {
            "--minimized" => minimized = true,
            "--recover" => recover = true,
            "--dry-run" => dry_run = true,
            other => {
                return Err(DesktopError::InvalidInput(format!(
                    "unknown CLI flag `{other}` (supported: --minimized, --recover [--dry-run])"
                )));
            }
        }
    }

    if dry_run && !recover {
        return Err(DesktopError::InvalidInput(
            "`--dry-run` may only be combined with `--recover`".to_string(),
        ));
    }

    if recover {
        Ok(CliCommand::Recover { dry_run })
    } else {
        Ok(CliCommand::RunGui { minimized })
    }
}

/// Executes offline recovery without starting the GUI or acquiring the single-instance mutex.
pub fn run_cli_recover(dry_run: bool) -> RecoveryReport {
    let backup_dir = AppPaths::resolve()
        .map(|p| p.app_backups_dir())
        .unwrap_or_else(|_| PathBuf::from("app-backups"));
    let custom_apps = AppPaths::resolve()
        .map(|p| load_custom_apps_file(&p.config_dir.join("custom-apps.json")))
        .unwrap_or_default();
    let overrides = AppPaths::resolve()
        .map(|p| load_app_overrides_file(&p.config_dir.join("app-overrides.json")))
        .unwrap_or_default();
    let app_entries = apply_app_overrides(scan_installed_apps(&custom_apps), &overrides);

    recover_internet(RecoveryOptions {
        dry_run,
        gui_pid: None,
        backup_dir,
        app_entries,
    })
}

/// Secret-free proxy profile summary returned to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfileView {
    pub id: String,
    pub name: String,
    pub kind_label: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub transport: Option<String>,
    pub security: Option<String>,
    pub sni: Option<String>,
    pub has_secret: bool,
    pub enabled: bool,
    pub active: bool,
    pub last_latency_ms: Option<u32>,
    pub last_country: Option<String>,
}

/// Live routing/connection snapshot emitted via `route-state-changed` and returned on changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteStateSnapshot {
    pub active_profile_id: Option<String>,
    pub active_profile_name: String,
    pub target_label: String,
    pub bridge_port: u16,
    pub socks_port: Option<u16>,
    pub dpi_strategy: DpiStrategy,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub last_latency_ms: Option<u32>,
    pub windows_pac_enabled: bool,
    pub split_wintun_enabled: bool,
    pub windows_proxy_env_enabled: bool,
    pub system_nrpt_enabled: bool,
    pub public_pool_enabled: bool,
}

/// Verification and presence status for a pinned sidecar binary (`xray.exe`, `wintun.dll`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarStatus {
    pub id: String,
    pub kind: SidecarKind,
    pub version: String,
    pub file_name: String,
    pub installed: bool,
    pub verified: bool,
    pub path: PathBuf,
}

/// Aggregate application state returned by `get_app_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStateSnapshot {
    pub version: String,
    pub theme: ThemeMode,
    pub check_prereleases: bool,
    pub github_pat_configured: bool,
    pub route: RouteStateSnapshot,
    pub routing: RoutingConfig,
    pub active_dns_id: Option<String>,
    pub public_sources: Vec<String>,
    pub blocked_countries: Vec<String>,
    pub wintun_allowed_exes: Option<Vec<String>>,
    pub sidecars: Vec<SidecarStatus>,
    pub latest_update: Option<UpdateStatus>,
    pub preferred_bridge_port: Option<u16>,
    pub preferred_socks_port: Option<u16>,
    pub antigravity_accounts: Vec<AntigravityAccount>,
    pub active_antigravity_account_id: Option<String>,
    pub antigravity_classic_running: bool,
    pub antigravity_ide_running: bool,
    pub antigravity_oauth_configured: bool,
}

/// Result of switching the active Antigravity account in Classic and/or IDE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntigravitySwitchResult {
    pub account_id: String,
    pub email: String,
    pub target: String,
    pub classic: Option<ClientSwitchStatus>,
    pub ide: Option<ClientSwitchStatus>,
}

/// Result of scanning local Windows external VPN/proxy clients (`v2rayN`, `Hiddify`, `Clash`, `sing-box`, `Happ`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalProxyScanResult {
    pub discovered: Vec<DiscoveredExternalProxy>,
    pub added_count: usize,
    pub updated_count: usize,
    pub profiles: Vec<ProxyProfileView>,
}

/// Secret-free subscription metadata returned to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionView {
    pub id: String,
    pub name: String,
    pub url_preview: String,
    pub enabled: bool,
    pub last_updated_unix: Option<u64>,
    pub last_node_count: usize,
    pub last_error: Option<String>,
}

/// Result of adding or refreshing a remote proxy subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionRefreshResult {
    pub subscription: SubscriptionView,
    pub imported_count: usize,
    pub skipped_count: usize,
}

/// Result of a parallel TCP reachability check for a saved profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePingResult {
    pub profile_id: String,
    pub ok: bool,
    pub latency_ms: Option<u32>,
    pub detail: String,
}

/// Input payload for creating or updating a proxy profile from the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveProfileInput {
    pub id: Option<String>,
    pub name: String,
    /// Protocol kind: `"http"`, `"https"`, `"socks4"`, `"socks4a"`, `"socks5"`, `"socks5h"`,
    /// `"socks5s"`, `"vless"`, `"vmess"`, `"trojan"`, `"ss"`, `"direct"`, `"smart_dns_only"`, `"public_pool"`.
    pub protocol: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Optional raw Xray/proxy URI (stored encrypted in DPAPI for Xray profiles).
    pub raw_uri: Option<String>,
    pub enabled: Option<bool>,
}

/// Input payload for registering a user-defined application entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomAppInput {
    pub id: Option<String>,
    pub display_name: String,
    pub family: Option<AppFamily>,
    pub exe_path: String,
    pub config_path: Option<String>,
    pub is_cli: bool,
}

/// Serializable DTO for a single DPI strategy probe result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiStrategyProbeResultView {
    pub strategy: DpiStrategy,
    pub label: String,
    pub success: bool,
    pub latency_ms: Option<u32>,
    pub error: Option<String>,
}

/// Serializable DTO for a DPI probe report across strategies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiProbeReportView {
    pub host: String,
    pub ip: String,
    pub best_strategy: Option<DpiStrategy>,
    pub results: Vec<DpiStrategyProbeResultView>,
}

impl From<DpiProbeReport> for DpiProbeReportView {
    fn from(rep: DpiProbeReport) -> Self {
        Self {
            host: rep.host,
            ip: rep.ip.to_string(),
            best_strategy: rep.best_strategy,
            results: rep
                .results
                .into_iter()
                .map(|r: DpiStrategyProbeResult| DpiStrategyProbeResultView {
                    strategy: r.strategy,
                    label: r.label,
                    success: r.success,
                    latency_ms: r.latency_ms,
                    error: r.error,
                })
                .collect(),
        }
    }
}

/// Summary of Windows PAC and client-app launch preparation applied after a route check passes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPrepSummary {
    pub pac_enabled: bool,
    pub pac_note: Option<String>,
    pub configured_apps: Vec<String>,
    pub failed_apps: Vec<String>,
    pub running_app_warnings: Vec<String>,
}

/// Unified outcome for profile activation, DPI strategy scans, and auto-route preparation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRouteResult {
    pub route: RouteStateSnapshot,
    pub probe: ServiceProbeResult,
    pub attempts: Vec<AutoRouteAttempt>,
    pub dpi_report: Option<DpiProbeReportView>,
    pub launch_prep: Option<LaunchPrepSummary>,
    pub summary_message: String,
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
    latest_update: Option<UpdateStatus>,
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
    bridge: Arc<LocalProxyBridge>,
    xray_slot: Arc<Mutex<Option<XraySupervisor>>>,
    sidecar_hash_cache: Mutex<HashMap<SidecarKind, SidecarHashCacheEntry>>,
    sidecar_download_locks: [AsyncMutex<()>; 2],
    route_op_lock: AsyncMutex<()>,
    elevated_client: AsyncMutex<Option<ElevatedClient>>,
    logger: Arc<LogRingBuffer>,
    app_handle: RwLock<Option<AppHandle>>,
    flags: RwLock<RuntimeFlags>,
    log_forward_stop: watch::Sender<bool>,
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

    async fn init_internal(
        paths: AppPaths,
        app_handle: Option<AppHandle>,
        logger: Arc<LogRingBuffer>,
        is_test: bool,
    ) -> Result<Self> {
        let config_store = ConfigStore::new(paths.config_dir.clone());
        let cfg = config_store.load_or_default()?;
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

        let (
            initial_upstream,
            initial_dpi,
            initial_label,
            effective_active_profile_id,
            initial_xray,
        ) = Self::resolve_initial_upstream(&cfg, &secrets, &paths, &logger, is_test).await;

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

        let (windows_pac_enabled, windows_proxy_env_enabled) = if is_test {
            (false, false)
        } else {
            (
                windows_pac::active_owned_pac().ok().flatten().is_some(),
                windows_pac::has_owned_proxy_env().unwrap_or(false),
            )
        };

        let (log_forward_stop, log_stop_rx) = watch::channel(false);
        let app_handle_lock = RwLock::new(app_handle);

        let prev_wintun_enabled = cfg.wintun_enabled;
        let coord = Self {
            paths,
            config_store,
            config: RwLock::new(cfg),
            config_persist_lock: Mutex::new(()),
            secrets,
            routing,
            dns_router,
            dns_lookup,
            bridge: Arc::new(bridge),
            xray_slot: Arc::new(Mutex::new(initial_xray)),
            sidecar_hash_cache: Mutex::new(HashMap::new()),
            sidecar_download_locks: [AsyncMutex::new(()), AsyncMutex::new(())],
            route_op_lock: AsyncMutex::new(()),
            elevated_client: AsyncMutex::new(None),
            logger,
            app_handle: app_handle_lock,
            flags: RwLock::new(RuntimeFlags {
                effective_active_profile_id,
                target_label: initial_label,
                windows_pac_enabled,
                windows_proxy_env_enabled,
                ..RuntimeFlags::default()
            }),
            log_forward_stop,
            is_test,
        };

        if !is_test && prev_wintun_enabled {
            coord.logger.push(
                LogLevel::Warn,
                "Wintun",
                "Split-tunnel Wintun was enabled in previous session; re-enable it to start the elevated helper",
            );
        }

        if let Some(handle) = coord.current_app_handle() {
            coord.spawn_log_forwarder(handle.clone(), log_stop_rx.clone());
            coord.spawn_traffic_forwarder(handle, log_stop_rx);
        }

        Ok(coord)
    }

    /// Attaches a Tauri `AppHandle` after builder setup and starts forwarding live log & traffic events.
    pub fn attach_app_handle(&self, handle: AppHandle) {
        *self.app_handle.write().unwrap_or_else(|p| p.into_inner()) = Some(handle.clone());
        let rx = self.log_forward_stop.subscribe();
        self.spawn_log_forwarder(handle.clone(), rx.clone());
        self.spawn_traffic_forwarder(handle, rx);
    }

    fn spawn_traffic_forwarder(&self, handle: AppHandle, mut stop_rx: watch::Receiver<bool>) {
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

    fn spawn_log_forwarder(&self, handle: AppHandle, mut stop_rx: watch::Receiver<bool>) {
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

    fn write_runtime_discovery_files(&self) {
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

    fn current_app_handle(&self) -> Option<AppHandle> {
        self.app_handle
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn emit_event<T: Serialize>(&self, event: &str, payload: &T) {
        if let Some(handle) = self.current_app_handle() {
            let _ = handle.emit(event, payload);
        }
    }

    fn refresh_tray_now(&self) {
        if let Some(handle) = self.current_app_handle() {
            let snap = self.route_state_snapshot();
            let cfg = self.snapshot_config();
            crate::tray::refresh_tray(
                &handle,
                &snap,
                &self.list_profiles(),
                &cfg.antigravity_accounts,
                cfg.active_antigravity_account_id.as_deref(),
            );
        }
    }

    fn emit_route_state(&self) {
        let snap = self.route_state_snapshot();
        self.emit_event(EVENT_ROUTE_STATE_CHANGED, &snap);
        self.refresh_tray_now();
    }

    fn persist_config(&self, _cfg: &AppConfig) -> Result<()> {
        let _persist_guard = self
            .config_persist_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let latest = self.snapshot_config();
        self.config_store.save_atomic(&latest)?;
        Ok(())
    }

    fn snapshot_config(&self) -> AppConfig {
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
        (cfg.antigravity_accounts, cfg.active_antigravity_account_id)
    }

    // -------------------------------------------------------------------------
    // General & Updates
    // -------------------------------------------------------------------------

    pub fn route_state_snapshot(&self) -> RouteStateSnapshot {
        let cfg = self.snapshot_config();
        let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
        let active_id = flags.effective_active_profile_id.clone();
        let active_name = active_id
            .as_deref()
            .and_then(|id| cfg.profiles.iter().find(|p| p.id == id))
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "Direct + DPI Desync".to_string());
        let target_label = if flags.target_label.is_empty() {
            Self::label_for_profile_id(&cfg, active_id.as_deref())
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
        }
    }

    pub async fn get_app_state(&self) -> AppStateSnapshot {
        let cfg = self.snapshot_config();
        let route = self.route_state_snapshot();
        let latest_update = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .latest_update
            .clone();
        let sidecars = self.sidecar_statuses().await;
        let proc_status = if self.is_test {
            AntigravityProcessStatus::default()
        } else {
            tokio::task::spawn_blocking(list_antigravity_process_status)
                .await
                .unwrap_or_default()
        };
        let oauth_configured = self
            .secrets
            .get(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY)
            .ok()
            .flatten()
            .is_some_and(|v| !v.trim().is_empty());

        AppStateSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            theme: cfg.theme,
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
            active_antigravity_account_id: cfg.active_antigravity_account_id,
            antigravity_classic_running: !proc_status.classic_pids.is_empty(),
            antigravity_ide_running: !proc_status.ide_pids.is_empty(),
            antigravity_oauth_configured: oauth_configured,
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

    /// Test-only helper to seed cached authoritative release metadata without network calls.
    #[doc(hidden)]
    pub fn seed_update_status_for_test(&self, status: UpdateStatus) {
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .latest_update = Some(status);
        }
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

    pub fn save_github_pat(&self, pat: Option<String>) -> Result<bool> {
        let cleaned = pat
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let configured = if let Some(token) = cleaned {
            self.secrets.put(GITHUB_PAT_SECRET_KEY, &token)?;
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.github_pat_secret_ref = Some(GITHUB_PAT_SECRET_KEY.to_string());
                cfg.clone()
            };
            self.persist_config(&updated)?;
            self.logger
                .push(LogLevel::Info, "Updater", "Saved GitHub PAT in DPAPI store");
            true
        } else {
            self.secrets.delete(GITHUB_PAT_SECRET_KEY)?;
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.github_pat_secret_ref = None;
                cfg.clone()
            };
            self.persist_config(&updated)?;
            self.logger.push(
                LogLevel::Info,
                "Updater",
                "Cleared GitHub PAT from DPAPI store",
            );
            false
        };

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .latest_update = None;

        Ok(configured)
    }

    pub async fn check_updates(&self, include_prereleases: Option<bool>) -> Result<UpdateStatus> {
        let (check_pre, pat_ref) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(flag) = include_prereleases {
                cfg.check_prereleases = flag;
            }
            (cfg.check_prereleases, cfg.github_pat_secret_ref.clone())
        };
        if include_prereleases.is_some() {
            let snapshot = self.snapshot_config();
            self.persist_config(&snapshot)?;
        }

        let pat = match pat_ref {
            Some(ref key) => self.secrets.get(key)?,
            None => None,
        };

        let local_proxy =
            (!self.is_test).then(|| format!("http://127.0.0.1:{}", self.bridge.bound_port()));
        let status = check_github_release_with_proxy(
            DEFAULT_GITHUB_REPO,
            env!("CARGO_PKG_VERSION"),
            check_pre,
            pat.as_deref(),
            local_proxy.as_deref(),
        )
        .await;

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.latest_update = Some(status.clone());
        }
        self.emit_event(EVENT_UPDATE_STATUS, &status);
        Ok(status)
    }

    pub async fn download_and_apply_update(
        &self,
        asset_url: Option<String>,
        checksums_url: Option<String>,
        _latest_version: Option<String>,
    ) -> Result<String> {
        let cached = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .latest_update
            .clone()
            .filter(|u| u.asset_url.is_some() && u.checksums_url.is_some());

        // Reject untrusted caller-supplied URLs immediately before any network check
        // when no authoritative update metadata is cached.
        if cached.is_none() {
            if let Some(ref supplied) = asset_url
                && !is_trusted_release_url(supplied)
            {
                return Err(DesktopError::InvalidInput(
                    "untrusted update asset URL; only authoritative GitHub release URLs are permitted"
                        .to_string(),
                ));
            }
            if let Some(ref supplied) = checksums_url
                && !is_trusted_release_url(supplied)
            {
                return Err(DesktopError::InvalidInput(
                    "untrusted update checksums URL; only authoritative GitHub release URLs are permitted"
                        .to_string(),
                ));
            }
        }

        let from_cached = cached.is_some();
        let status = if let Some(prev) = cached {
            prev
        } else {
            self.check_updates(None).await?
        };

        let auth_asset_url = status.asset_url.clone().ok_or_else(|| {
            DesktopError::InvalidInput("release status has no downloadable asset URL".to_string())
        })?;
        let auth_checksums_url = status.checksums_url.clone().ok_or_else(|| {
            DesktopError::InvalidInput("release status has no SHA256SUMS URL".to_string())
        })?;

        let allow_test_cached = self.is_test && from_cached;
        if !is_trusted_release_url(&auth_asset_url)
            && !(allow_test_cached && is_test_loopback_url(&auth_asset_url))
        {
            return Err(DesktopError::InvalidInput(
                "authoritative release asset URL is not from trusted GitHub repository".to_string(),
            ));
        }
        if !is_trusted_release_url(&auth_checksums_url)
            && !(allow_test_cached && is_test_loopback_url(&auth_checksums_url))
        {
            return Err(DesktopError::InvalidInput(
                "authoritative release checksums URL is not from trusted GitHub repository"
                    .to_string(),
            ));
        }

        if let Some(ref supplied) = asset_url
            && supplied != &auth_asset_url
        {
            return Err(DesktopError::InvalidInput(
                "supplied asset_url does not match authoritative release metadata".to_string(),
            ));
        }
        if let Some(ref supplied) = checksums_url
            && supplied != &auth_checksums_url
        {
            return Err(DesktopError::InvalidInput(
                "supplied checksums_url does not match authoritative release metadata".to_string(),
            ));
        }

        let asset_name = derive_release_asset_name(
            status.asset_name.as_deref(),
            status.latest_version.as_deref(),
            &auth_asset_url,
        );

        let pat_ref = self.snapshot_config().github_pat_secret_ref;
        let pat = match pat_ref {
            Some(ref key) => self.secrets.get(key)?,
            None => None,
        };

        let updates_dir = self.paths.data_dir.join("updates");
        self.logger.push(
            LogLevel::Info,
            "Updater",
            format!("Downloading verified update asset `{asset_name}`"),
        );

        let local_proxy =
            (!self.is_test).then(|| format!("http://127.0.0.1:{}", self.bridge.bound_port()));
        let downloaded_zip = download_and_verify_release_with_proxy(
            &auth_asset_url,
            &auth_checksums_url,
            &asset_name,
            &updates_dir,
            pat.as_deref(),
            local_proxy.as_deref(),
        )
        .await?;

        let staging_dir = updates_dir.join(format!("staging-{}", unix_millis_u64()));
        let zip_clone = downloaded_zip.clone();
        let staging_clone = staging_dir.clone();
        tokio::task::spawn_blocking(move || extract_zip_safely(&zip_clone, &staging_clone))
            .await
            .map_err(|e| DesktopError::Archive(format!("update extraction task failed: {e}")))??;
        let _ = tokio::fs::remove_file(&downloaded_zip).await;

        let effective_staging = unwrap_single_root_dir(&staging_dir);
        let install_dir = self.resolve_install_dir()?;
        let shim_exe = self.resolve_shim_exe()?;
        if !shim_exe.is_file() {
            return Err(DesktopError::NotFound(format!(
                "agent-ai-shim.exe not found at `{}`",
                shim_exe.display()
            )));
        }

        let current_pid = std::process::id();
        let mut cmd = Command::new(&shim_exe);
        let log_path = self.paths.logs_dir().join("update-apply.log");
        let (stdout_cfg, stderr_cfg) =
            match OpenOptions::new().create(true).append(true).open(&log_path) {
                Ok(out_file) => match out_file.try_clone() {
                    Ok(err_file) => (Stdio::from(out_file), Stdio::from(err_file)),
                    Err(_) => (Stdio::from(out_file), Stdio::null()),
                },
                Err(_) => (Stdio::null(), Stdio::null()),
            };
        cmd.arg("--apply-update")
            .arg(&effective_staging)
            .arg(&install_dir)
            .arg(current_pid.to_string())
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg)
            .creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()?;

        self.logger.push(
            LogLevel::Info,
            "Updater",
            "Verified update staged; launching agent-ai-shim to apply and restart",
        );

        let handle = self.current_app_handle();
        self.shutdown().await;
        if let Some(h) = handle {
            h.exit(0);
        }

        Ok(format!(
            "Update staged from `{asset_name}`; restarting via agent-ai-shim"
        ))
    }

    pub async fn recover_internet_cmd(&self, dry_run: bool) -> Result<RecoveryReport> {
        let backup_dir = self.paths.app_backups_dir();
        let custom_apps = self.list_custom_apps();
        let overrides = self.list_app_overrides();
        let gui_pid = if self.is_test {
            None
        } else {
            Some(std::process::id())
        };

        let report = tokio::task::spawn_blocking(move || {
            let apps = apply_app_overrides(scan_installed_apps(&custom_apps), &overrides);
            recover_internet(RecoveryOptions {
                dry_run,
                gui_pid,
                backup_dir,
                app_entries: apps,
            })
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("recovery task failed: {e}")))?;

        if !dry_run {
            {
                let mut client_guard = self.elevated_client.lock().await;
                *client_guard = None;
            }
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.windows_pac_enabled = false;
                flags.windows_proxy_env_enabled = false;
                flags.split_wintun_enabled = false;
                flags.system_nrpt_enabled = false;
                flags.winws_active = false;
            }
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.wintun_enabled = false;
                cfg.clone()
            };
            let _ = self.persist_config(&updated);
            self.emit_route_state();
        }

        self.logger.push(
            LogLevel::Info,
            "Recovery",
            format!(
                "Internet recovery (dry_run={dry_run}) finished: succeeded={}, actions={}, errors={}",
                report.succeeded,
                report.actions.len(),
                report.errors.len()
            ),
        );
        Ok(report)
    }

    fn sidecar_lock(&self, kind: SidecarKind) -> &AsyncMutex<()> {
        match kind {
            SidecarKind::Xray => &self.sidecar_download_locks[0],
            SidecarKind::Wintun => &self.sidecar_download_locks[1],
        }
    }

    fn build_sidecar_http_client(&self, via_bridge: bool) -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .user_agent("AgentAIProxy")
            .https_only(true)
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(15))
            .timeout(SIDECAR_DOWNLOAD_TIMEOUT);

        if via_bridge {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("x-agentaiproxy-sidecar"),
                HeaderValue::from_static("1"),
            );
            let proxy =
                reqwest::Proxy::https(format!("http://127.0.0.1:{}", self.bridge.bound_port()))
                    .map_err(|e| {
                        DesktopError::Http(format!("failed to construct bridge proxy: {e}"))
                    })?
                    .headers(headers);
            builder = builder.proxy(proxy);
        } else {
            // Prevent env/system HTTP_PROXY from hijacking direct attempts without the sidecar header.
            builder = builder.no_proxy();
        }

        builder
            .build()
            .map_err(|e| DesktopError::Http(format!("failed to create HTTP client: {e}")))
    }

    pub async fn download_sidecar(&self, kind: SidecarKind) -> Result<SidecarStatus> {
        let _guard = self.sidecar_lock(kind).lock().await;
        self.download_sidecar_locked(kind).await
    }

    async fn download_sidecar_locked(&self, kind: SidecarKind) -> Result<SidecarStatus> {
        let artifact = pinned_artifacts()
            .iter()
            .find(|a| a.kind == kind)
            .ok_or_else(|| {
                DesktopError::NotFound(format!("no pinned sidecar artifact for {kind:?}"))
            })?;

        let bin_dir = self.paths.local_bin_dir();
        tokio::fs::create_dir_all(&bin_dir).await?;

        let final_path = bin_dir.join(artifact.file_name);
        if let Ok(meta) = tokio::fs::metadata(&final_path).await
            && meta.is_file()
        {
            let check_path = final_path.clone();
            let expected_sha = artifact.sha256;
            let already_valid =
                tokio::task::spawn_blocking(move || verify_file_sha256(&check_path, expected_sha))
                    .await
                    .map_err(|e| {
                        DesktopError::Archive(format!("sidecar hash verification task failed: {e}"))
                    })??;
            if already_valid {
                self.record_sidecar_hash_cache(
                    artifact.kind,
                    meta.len(),
                    meta.modified().ok(),
                    true,
                );
                return Ok(SidecarStatus {
                    id: artifact.id.to_string(),
                    kind: artifact.kind,
                    version: artifact.version.to_string(),
                    file_name: artifact.file_name.to_string(),
                    installed: true,
                    verified: true,
                    path: final_path,
                });
            }
        }

        self.logger.push(
            LogLevel::Info,
            "Sidecars",
            format!(
                "Downloading pinned {} {} from {}",
                artifact.id, artifact.version, artifact.archive_url
            ),
        );

        let has_proxy_upstream = !matches!(
            self.bridge.current_upstream(),
            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
        );
        let transports = sidecar_transport_order(has_proxy_upstream);

        let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let zip_tmp = bin_dir.join(format!(
            ".{}.zip.part.{}.{seq}",
            artifact.id,
            std::process::id()
        ));
        let bin_tmp = bin_dir.join(format!(
            ".{}.bin.part.{}.{seq}",
            artifact.file_name,
            std::process::id()
        ));

        let mut errors: Vec<(&'static str, String)> = Vec::with_capacity(transports.len());
        let mut downloaded = false;
        for (idx, &via_bridge) in transports.iter().enumerate() {
            let label = if via_bridge {
                "active tunnel"
            } else {
                "direct"
            };
            let client = match self.build_sidecar_http_client(via_bridge) {
                Ok(c) => c,
                Err(err) => {
                    errors.push((label, err.to_string()));
                    continue;
                }
            };
            match download_archive_attempt(
                &client,
                artifact.archive_url,
                &zip_tmp,
                artifact.archive_sha256,
            )
            .await
            {
                Ok(()) => {
                    downloaded = true;
                    break;
                }
                Err(err) => {
                    let msg = err.to_string();
                    errors.push((label, msg.clone()));
                    if idx + 1 < transports.len() {
                        let next_label = if transports[idx + 1] {
                            "active tunnel"
                        } else {
                            "direct"
                        };
                        self.logger.push(
                            LogLevel::Warn,
                            "Sidecars",
                            format!(
                                "Sidecar {} download via {} failed ({}); retrying via {}",
                                artifact.id, label, msg, next_label
                            ),
                        );
                    }
                }
            }
        }

        if !downloaded {
            let summary = if has_proxy_upstream {
                errors
                    .iter()
                    .map(|(label, msg)| format!("via {label} ({msg})"))
                    .collect::<Vec<_>>()
                    .join(" and ")
            } else {
                let first = errors
                    .first()
                    .map(|(_, msg)| msg.as_str())
                    .unwrap_or("unknown error");
                format!(
                    "{first} (ISP/TSPU may throttle direct downloads from {} — activate a proxy/VLESS profile and retry)",
                    artifact.archive_url
                )
            };
            return Err(DesktopError::Http(redact_secrets(&format!(
                "download failed: {summary}"
            ))));
        }

        let zip_for_extract = zip_tmp.clone();
        let bin_for_extract = bin_tmp.clone();
        let target_name = artifact.file_name;
        let extract_res = tokio::task::spawn_blocking(move || {
            extract_sidecar_binary_from_zip(&zip_for_extract, kind, target_name, &bin_for_extract)
        })
        .await
        .map_err(|e| DesktopError::Archive(format!("sidecar extraction task failed: {e}")));

        let _ = tokio::fs::remove_file(&zip_tmp).await;
        match extract_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) | Err(err) => {
                let _ = tokio::fs::remove_file(&bin_tmp).await;
                return Err(err);
            }
        }

        let bin_for_hash = bin_tmp.clone();
        let bin_expected = artifact.sha256;
        let bin_res =
            tokio::task::spawn_blocking(move || verify_file_sha256(&bin_for_hash, bin_expected))
                .await;
        let bin_ok = match bin_res {
            Ok(Ok(ok)) => ok,
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_file(&bin_tmp).await;
                return Err(e.into());
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&bin_tmp).await;
                return Err(DesktopError::Archive(format!(
                    "sidecar hash verification task failed: {e}"
                )));
            }
        };
        if !bin_ok {
            let _ = tokio::fs::remove_file(&bin_tmp).await;
            return Err(DesktopError::Archive(format!(
                "SHA-256 verification failed for extracted `{}`",
                artifact.file_name
            )));
        }

        if let Err(err) = tokio::fs::rename(&bin_tmp, &final_path).await {
            let _ = tokio::fs::remove_file(&bin_tmp).await;
            return Err(DesktopError::Io(err));
        }

        if let Ok(meta) = tokio::fs::metadata(&final_path).await {
            self.record_sidecar_hash_cache(artifact.kind, meta.len(), meta.modified().ok(), true);
        }

        self.logger.push(
            LogLevel::Info,
            "Sidecars",
            format!(
                "Verified and installed {} {} at {}",
                artifact.id,
                artifact.version,
                final_path.display()
            ),
        );

        Ok(SidecarStatus {
            id: artifact.id.to_string(),
            kind: artifact.kind,
            version: artifact.version.to_string(),
            file_name: artifact.file_name.to_string(),
            installed: true,
            verified: true,
            path: final_path,
        })
    }

    /// Ensures `kind` (`xray.exe` / `wintun.dll`) is present and SHA-256 verified in
    /// `%LOCALAPPDATA%\AgentAIProxy\bin`, copying an adjacent portable copy if present or
    /// automatically downloading it when running interactively (`!self.is_test`).
    async fn ensure_sidecar_ready(&self, kind: SidecarKind) -> Result<PathBuf> {
        let _guard = self.sidecar_lock(kind).lock().await;
        let artifact = pinned_artifacts()
            .iter()
            .find(|a| a.kind == kind)
            .ok_or_else(|| {
                DesktopError::NotFound(format!("no pinned sidecar artifact for {kind:?}"))
            })?;

        let bin_dir = self.paths.local_bin_dir();
        let target = bin_dir.join(artifact.file_name);

        // 1. Check existing file in local_bin_dir
        let target_check = target.clone();
        let expected_sha = artifact.sha256;
        let local_valid = tokio::task::spawn_blocking(move || {
            target_check.is_file()
                && verify_file_sha256(&target_check, expected_sha).unwrap_or(false)
        })
        .await
        .map_err(|e| DesktopError::Archive(format!("sidecar verify task failed: {e}")))?;
        if local_valid {
            return Ok(target);
        }

        if self.is_test {
            return Err(DesktopError::NotFound(format!(
                "{} is not installed (automatic sidecar provisioning disabled in test mode)",
                artifact.file_name
            )));
        }

        // 2. Check portable binary adjacent to AgentAIProxy.exe (`<dir>\<name>` or `<dir>\bin\<name>`)
        if let Ok(install_dir) = self.resolve_install_dir() {
            let candidates = [
                install_dir.join(artifact.file_name),
                install_dir.join("bin").join(artifact.file_name),
            ];
            let target_dest = target.clone();
            let bin_dir_create = bin_dir.clone();
            let copied = tokio::task::spawn_blocking(move || -> Result<bool> {
                for cand in candidates {
                    if cand.is_file() && verify_file_sha256(&cand, expected_sha).unwrap_or(false) {
                        std::fs::create_dir_all(&bin_dir_create)?;
                        let bytes = std::fs::read(&cand)?;
                        write_atomic_bytes(&target_dest, &bytes)?;
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .await
            .map_err(|e| DesktopError::Archive(format!("portable sidecar check failed: {e}")))??;

            if copied {
                if let Ok(meta) = tokio::fs::metadata(&target).await {
                    self.record_sidecar_hash_cache(
                        artifact.kind,
                        meta.len(),
                        meta.modified().ok(),
                        true,
                    );
                }
                return Ok(target);
            }
        }

        // 3. Auto-download & verify SHA-256 seamlessly on first activation
        let status = self.download_sidecar_locked(kind).await?;
        Ok(status.path)
    }

    fn record_sidecar_hash_cache(
        &self,
        kind: SidecarKind,
        file_len: u64,
        modified: Option<SystemTime>,
        verified: bool,
    ) {
        let mut cache = self
            .sidecar_hash_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        cache.insert(
            kind,
            SidecarHashCacheEntry {
                file_len,
                modified,
                verified,
            },
        );
    }

    async fn sidecar_statuses(&self) -> Vec<SidecarStatus> {
        let bin_dir = self.paths.local_bin_dir();
        let artifacts = pinned_artifacts();
        let mut statuses = Vec::with_capacity(artifacts.len());

        for a in artifacts {
            let path = bin_dir.join(a.file_name);
            let (installed, verified) = match tokio::fs::metadata(&path).await {
                Ok(meta) if meta.is_file() => {
                    let file_len = meta.len();
                    let modified = meta.modified().ok();
                    let cached = {
                        let cache = self
                            .sidecar_hash_cache
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        cache
                            .get(&a.kind)
                            .filter(|e| e.file_len == file_len && e.modified == modified)
                            .map(|e| e.verified)
                    };
                    let verified = match cached {
                        Some(v) => v,
                        None => {
                            let hash_path = path.clone();
                            let expected = a.sha256;
                            let v = tokio::task::spawn_blocking(move || {
                                verify_file_sha256(&hash_path, expected).unwrap_or(false)
                            })
                            .await
                            .unwrap_or(false);
                            self.record_sidecar_hash_cache(a.kind, file_len, modified, v);
                            v
                        }
                    };
                    (true, verified)
                }
                _ => {
                    self.sidecar_hash_cache
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&a.kind);
                    (false, false)
                }
            };

            statuses.push(SidecarStatus {
                id: a.id.to_string(),
                kind: a.kind,
                version: a.version.to_string(),
                file_name: a.file_name.to_string(),
                installed,
                verified,
                path,
            });
        }

        statuses
    }

    // -------------------------------------------------------------------------
    // Apps (Tab 1)
    // -------------------------------------------------------------------------

    pub fn list_custom_apps(&self) -> Vec<AppEntry> {
        load_custom_apps_file(&self.paths.config_dir.join("custom-apps.json"))
    }

    fn save_custom_apps(&self, apps: &[AppEntry]) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(apps)?;
        write_atomic_bytes(&self.paths.config_dir.join("custom-apps.json"), &bytes)
    }

    fn list_app_overrides(&self) -> Vec<AppPathOverride> {
        load_app_overrides_file(&self.paths.config_dir.join("app-overrides.json"))
    }

    fn save_app_overrides(&self, overrides: &[AppPathOverride]) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(overrides)?;
        write_atomic_bytes(&self.paths.config_dir.join("app-overrides.json"), &bytes)
    }

    pub async fn scan_apps(&self) -> Result<Vec<AppEntry>> {
        let custom = self.list_custom_apps();
        let overrides = self.list_app_overrides();
        let backup_dir = self.paths.app_backups_dir();
        tokio::task::spawn_blocking(move || {
            let scanned = scan_installed_apps(&custom);
            let mut entries = apply_app_overrides(scanned, &overrides);
            for entry in &mut entries {
                entry.configured = backup_dir.join(&entry.id).join("manifest.json").is_file();
            }
            entries
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("scan_apps task failed: {e}")))
    }

    pub async fn pick_file_cmd(
        filter_kind: Option<String>,
        initial_path: Option<String>,
        owner_hwnd: Option<isize>,
    ) -> Result<Option<String>> {
        let kind = FilePickerKind::parse(filter_kind.as_deref());
        let initial = initial_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let picked = tokio::task::spawn_blocking(move || {
            pick_file_dialog(kind, initial.as_deref(), owner_hwnd)
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("file picker task failed: {e}")))?
        .map_err(DesktopError::InvalidInput)?;
        Ok(picked.map(|p| p.to_string_lossy().into_owned()))
    }

    pub async fn update_app_paths(
        &self,
        app_id: &str,
        exe_path: Option<String>,
        config_path: Option<String>,
        reset: bool,
    ) -> Result<AppEntry> {
        let clean_id = validate_app_id(app_id)?.to_string();
        let current = self.resolve_app_entry(&clean_id).await?;
        if current.configured {
            return Err(DesktopError::InvalidInput(format!(
                "cannot modify paths while `{clean_id}` is configured; roll back first"
            )));
        }

        let exe = if reset {
            None
        } else {
            validate_user_path_input(exe_path, "exe_path", true)?
        };
        let cfg = if reset {
            None
        } else {
            validate_user_path_input(config_path, "config_path", false)?
        };

        let mut custom = self.list_custom_apps();
        if let Some(entry) = custom
            .iter_mut()
            .find(|a| a.id.eq_ignore_ascii_case(&clean_id))
        {
            if reset {
                return Err(DesktopError::InvalidInput(
                    "auto-detect reset is only supported for built-in applications".to_string(),
                ));
            }
            let Some(new_exe) = exe else {
                return Err(DesktopError::InvalidInput(
                    "exe_path must not be empty for custom applications".to_string(),
                ));
            };
            entry.installed = new_exe.is_file();
            entry.exe_path = Some(new_exe);
            entry.config_path = cfg;
            let updated = entry.clone();
            self.save_custom_apps(&custom)?;
            self.logger.push(
                LogLevel::Info,
                "Apps",
                format!(
                    "Updated custom app paths for `{}` ({clean_id})",
                    updated.display_name
                ),
            );
            return Ok(updated);
        }

        // Built-in discovered app: store or clear override in `app-overrides.json`.
        let mut overrides = self.list_app_overrides();
        if reset || (exe.is_none() && cfg.is_none()) {
            overrides.retain(|o| !o.id.eq_ignore_ascii_case(&clean_id));
            self.save_app_overrides(&overrides)?;
            self.logger.push(
                LogLevel::Info,
                "Apps",
                format!("Cleared custom path override for `{clean_id}`"),
            );
            return self.resolve_app_entry(&clean_id).await;
        }

        let existing_flag_only = overrides
            .iter()
            .find(|o| o.id.eq_ignore_ascii_case(&clean_id))
            .and_then(|o| o.chromium_flag_only);

        let new_override = AppPathOverride {
            id: current.id.clone(),
            clear_exe: exe.is_none(),
            clear_config: cfg.is_none(),
            exe_path: exe,
            config_path: cfg,
            chromium_flag_only: existing_flag_only,
        };
        if let Some(slot) = overrides
            .iter_mut()
            .find(|o| o.id.eq_ignore_ascii_case(&clean_id))
        {
            *slot = new_override;
        } else {
            overrides.push(new_override);
        }
        self.save_app_overrides(&overrides)?;
        let updated = self.resolve_app_entry(&clean_id).await?;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Saved path override for `{}` ({})",
                updated.display_name, updated.id
            ),
        );
        Ok(updated)
    }

    pub fn add_custom_app(&self, input: CustomAppInput) -> Result<AppEntry> {
        let name = input.display_name.trim();
        if name.is_empty() {
            return Err(DesktopError::InvalidInput(
                "display_name must not be empty".to_string(),
            ));
        }
        let Some(exe_path) = validate_user_path_input(Some(input.exe_path), "exe_path", true)?
        else {
            return Err(DesktopError::InvalidInput(
                "exe_path must not be empty".to_string(),
            ));
        };
        let config_path = validate_user_path_input(input.config_path, "config_path", false)?;

        let id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(slugify_identifier)
            .unwrap_or_else(|| format!("custom-{}", slugify_identifier(name)));

        let entry = AppEntry {
            id: id.clone(),
            display_name: name.to_string(),
            family: input.family.unwrap_or(AppFamily::Custom),
            installed: exe_path.is_file(),
            exe_path: Some(exe_path),
            config_path,
            is_cli: input.is_cli,
            is_msix: false,
            configured: self
                .paths
                .app_backups_dir()
                .join(&id)
                .join("manifest.json")
                .is_file(),
            custom: true,
            chromium_flag_only: false,
        };

        let mut list = self.list_custom_apps();
        if let Some(existing) = list.iter_mut().find(|a| a.id == entry.id) {
            *existing = entry.clone();
        } else {
            list.push(entry.clone());
        }
        self.save_custom_apps(&list)?;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Registered custom app `{}` ({})",
                entry.display_name, entry.id
            ),
        );
        Ok(entry)
    }

    pub fn remove_custom_app(&self, app_id: &str) -> Result<bool> {
        let target = app_id.trim();
        if target.is_empty() {
            return Err(DesktopError::InvalidInput(
                "app_id must not be empty".to_string(),
            ));
        }
        let mut list = self.list_custom_apps();
        let before = list.len();
        list.retain(|a| a.id != target);
        let removed = list.len() != before;
        if removed {
            self.save_custom_apps(&list)?;
            self.logger.push(
                LogLevel::Info,
                "Apps",
                format!("Removed custom app `{target}`"),
            );
        }
        Ok(removed)
    }

    async fn resolve_app_entry(&self, app_id: &str) -> Result<AppEntry> {
        let target = app_id.trim().to_string();
        if target.is_empty() {
            return Err(DesktopError::InvalidInput(
                "app_id must not be empty".to_string(),
            ));
        }
        let apps = self.scan_apps().await?;
        apps.into_iter()
            .find(|a| a.id.eq_ignore_ascii_case(&target))
            .ok_or_else(|| DesktopError::NotFound(format!("application `{target}` not found")))
    }

    pub async fn launch_app(&self, app_id: &str) -> Result<u32> {
        let app = self.resolve_app_entry(app_id).await?;
        let port = self.bridge.bound_port();
        let app_name = app.display_name.clone();
        let pid = tokio::task::spawn_blocking(move || launch_via_proxy(&app, port))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("launch task failed: {e}")))??;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!("Launched `{app_name}` via 127.0.0.1:{port} (PID {pid})"),
        );
        Ok(pid)
    }

    pub async fn check_antigravity_preflight(&self) -> EndpointProbeDetail {
        if self.is_test {
            return EndpointProbeDetail::ok("cloudcode-pa.googleapis.com", 401, 1);
        }
        let detail = probe_antigravity_code_assist_via_proxy(
            self.bridge.bound_port(),
            Duration::from_millis(3500),
        )
        .await;
        self.logger.push(
            if detail.ok {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            "Antigravity",
            format!(
                "Code Assist preflight {}: {} ({} ms)",
                if detail.ok { "ok" } else { "failed" },
                detail.detail,
                detail.latency_ms
            ),
        );
        detail
    }

    pub async fn setup_app_cmd(&self, app_id: &str) -> Result<SetupReport> {
        let app = self.resolve_app_entry(app_id).await?;
        let shim_exe = self.resolve_shim_exe()?;
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();
        let shims_dir = self.paths.shims_dir();
        let is_test = self.is_test;

        let report = tokio::task::spawn_blocking(move || {
            if is_test {
                agent_ai_proxy_app_manager::configurator::setup_app_with_paths(
                    &app,
                    &shim_exe,
                    port,
                    &backup_dir,
                    Some(&shims_dir),
                    &[],
                )
            } else {
                setup_app(&app, &shim_exe, port, &backup_dir)
            }
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("setup_app task failed: {e}")))??;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Configured `{}` ({} files, {} shims, {} shortcuts)",
                report.app_id,
                report.modified_files.len(),
                report.created_shims.len(),
                report.modified_shortcuts.len()
            ),
        );
        Ok(report)
    }

    pub async fn rollback_app_cmd(&self, app_id: &str) -> Result<RollbackReport> {
        let app = self.resolve_app_entry(app_id).await?;
        let backup_dir = self.paths.app_backups_dir();

        let report = tokio::task::spawn_blocking(move || rollback_app(&app, &backup_dir))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("rollback_app task failed: {e}")))??;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Rolled back `{}` ({} restored, {} removed)",
                report.app_id,
                report.restored_files.len(),
                report.removed_files.len()
            ),
        );
        Ok(report)
    }

    pub async fn verify_repair_app_cmd(&self, app_id: &str, repair: bool) -> Result<VerifyReport> {
        let app = self.resolve_app_entry(app_id).await?;
        let shim_exe = self.resolve_shim_exe()?;
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();

        let report = tokio::task::spawn_blocking(move || {
            verify_and_repair_app(&app, &shim_exe, port, &backup_dir, repair)
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("verify_repair task failed: {e}")))??;
        Ok(report)
    }

    pub async fn set_block_updaters(&self, enabled: bool) -> Result<bool> {
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.routing.block_updater_domains = enabled;
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated.routing.clone();
        self.dns_router.clear_cache();
        self.persist_config(&updated)?;
        self.sync_elevated_runtime_if_active().await;
        self.logger.push(
            LogLevel::Info,
            "Routing",
            format!("Updater domain blocking set to {enabled}"),
        );
        Ok(enabled)
    }

    pub async fn set_app_launch_options(
        &self,
        app_id: &str,
        chromium_flag_only: bool,
    ) -> Result<AppEntry> {
        let clean_id = validate_app_id(app_id)?;
        let current = self.resolve_app_entry(clean_id).await?;
        let mut overrides = self.list_app_overrides();
        if let Some(slot) = overrides
            .iter_mut()
            .find(|o| o.id.eq_ignore_ascii_case(clean_id))
        {
            slot.chromium_flag_only = Some(chromium_flag_only);
        } else {
            overrides.push(AppPathOverride {
                id: current.id.clone(),
                exe_path: None,
                config_path: None,
                clear_exe: false,
                clear_config: false,
                chromium_flag_only: Some(chromium_flag_only),
            });
        }
        self.save_app_overrides(&overrides)?;
        let updated = self.resolve_app_entry(clean_id).await?;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Set launch option chromium_flag_only={chromium_flag_only} for `{}`",
                updated.display_name
            ),
        );
        Ok(updated)
    }

    // -------------------------------------------------------------------------
    // Connection & Routing (Tab 2)
    // -------------------------------------------------------------------------

    pub fn list_profiles(&self) -> Vec<ProxyProfileView> {
        let cfg = self.snapshot_config();
        let active_id = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .effective_active_profile_id
            .clone();
        cfg.profiles
            .iter()
            .map(|p| profile_to_view(p, active_id.as_deref() == Some(p.id.as_str())))
            .collect()
    }

    pub async fn import_uri(&self, uri: &str) -> Result<String> {
        let trimmed = uri.trim();
        let profile = self.build_profile_from_uri(trimmed, None)?;
        let id = profile.id.clone();
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.profiles.push(profile);
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.emit_route_state();
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!("Imported profile `{id}` ({})", redact_secrets(trimmed)),
        );
        Ok(id)
    }

    fn build_profile_from_uri(
        &self,
        trimmed: &str,
        subscription_id: Option<&str>,
    ) -> Result<ProxyProfile> {
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidInput(
                "profile URI must not be empty".to_string(),
            ));
        }

        let lower = trimmed.to_ascii_lowercase();
        let sub_id = subscription_id.map(str::to_string);
        let profile = if lower.starts_with("vless://")
            || lower.starts_with("vmess://")
            || lower.starts_with("trojan://")
            || lower.starts_with("ss://")
        {
            let parsed = parse_share_uri(trimmed)?;
            let summary = parsed.summary();
            let id =
                generate_profile_id("xray", summary.remark.as_deref().unwrap_or(&summary.host));
            let secret_key = format!("profile:{id}:uri");
            self.secrets.put(&secret_key, trimmed)?;
            let name = summary
                .remark
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    format!("{:?} {}:{}", parsed.protocol, summary.host, summary.port)
                });

            ProxyProfile {
                id,
                name,
                kind: ProfileKind::Xray {
                    protocol: parsed.protocol,
                    raw_uri_secret_ref: secret_key,
                    summary,
                },
                enabled: true,
                last_latency_ms: None,
                last_country: None,
                subscription_id: sub_id,
            }
        } else {
            let (without_frag, remark) = match trimmed.split_once('#') {
                Some((head, frag)) => {
                    let dec = percent_decode_simple(frag);
                    let r = if dec.trim().is_empty() {
                        None
                    } else {
                        Some(dec)
                    };
                    (head.trim(), r)
                }
                None => (trimmed, None),
            };

            let (upstream, host, port, proto) = parse_proxy_uri_to_upstream(without_frag)?;
            let id = generate_profile_id(&proto, remark.as_deref().unwrap_or(&host));
            let name =
                remark.unwrap_or_else(|| format!("{} {}:{}", proto.to_uppercase(), host, port));

            let secret_ref = match extract_upstream_credentials(&upstream) {
                Some(creds) => {
                    let key = format!("profile:{id}:creds");
                    let raw = format!("{}:{}", creds.username, creds.password);
                    self.secrets.put(&key, &raw)?;
                    Some(key)
                }
                None => None,
            };

            let kind = match proto.as_str() {
                "http" => ProfileKind::Http {
                    host,
                    port,
                    tls: false,
                    secret_ref,
                },
                "https" => ProfileKind::Http {
                    host,
                    port,
                    tls: true,
                    secret_ref,
                },
                "socks4" => ProfileKind::Socks {
                    version: SocksVersion::V4,
                    host,
                    port,
                    secret_ref,
                },
                "socks4a" => ProfileKind::Socks {
                    version: SocksVersion::V4a,
                    host,
                    port,
                    secret_ref,
                },
                "socks5" => ProfileKind::Socks {
                    version: SocksVersion::V5,
                    host,
                    port,
                    secret_ref,
                },
                "socks5h" => ProfileKind::Socks {
                    version: SocksVersion::V5h,
                    host,
                    port,
                    secret_ref,
                },
                "socks5s" => ProfileKind::Socks {
                    version: SocksVersion::V5s,
                    host,
                    port,
                    secret_ref,
                },
                other => {
                    return Err(DesktopError::InvalidInput(format!(
                        "unsupported proxy protocol `{other}`"
                    )));
                }
            };

            ProxyProfile {
                id,
                name,
                kind,
                enabled: true,
                last_latency_ms: None,
                last_country: None,
                subscription_id: sub_id,
            }
        };

        Ok(profile)
    }

    pub async fn scan_external_vpn_proxies(&self) -> Result<ExternalProxyScanResult> {
        if self.is_test {
            return Ok(ExternalProxyScanResult {
                discovered: Vec::new(),
                added_count: 0,
                updated_count: 0,
                profiles: self.list_profiles(),
            });
        }

        let mut excluded_ports = vec![self.bridge.bound_port()];
        if let Some(socks_p) = self.bridge.socks_port() {
            excluded_ports.push(socks_p);
        }
        if let Ok(guard) = self.xray_slot.lock()
            && let Some(sup) = guard.as_ref()
        {
            excluded_ports.push(sup.socks_port());
        }
        let excluded_pids = vec![std::process::id()];

        let discovered = tokio::task::spawn_blocking(move || {
            discover_external_proxies(&excluded_ports, &excluded_pids)
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("external proxy scan failed: {e}")))?;

        let mut added_count = 0usize;
        let mut updated_count = 0usize;
        let updated_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            for item in &discovered {
                let id = format!("ext-{}-{}", item.client_id, item.port);
                let kind = if item.protocol == "socks5" {
                    ProfileKind::Socks {
                        version: SocksVersion::V5h,
                        host: item.host.clone(),
                        port: item.port,
                        secret_ref: None,
                    }
                } else {
                    ProfileKind::Http {
                        host: item.host.clone(),
                        port: item.port,
                        tls: false,
                        secret_ref: None,
                    }
                };
                if let Some(existing) = cfg.profiles.iter_mut().find(|p| p.id == id) {
                    if existing.name != item.display_name
                        || existing.kind != kind
                        || !existing.enabled
                    {
                        existing.name = item.display_name.clone();
                        existing.kind = kind;
                        existing.enabled = true;
                        updated_count += 1;
                    }
                } else {
                    cfg.profiles.push(ProxyProfile {
                        id,
                        name: item.display_name.clone(),
                        kind,
                        enabled: true,
                        last_latency_ms: None,
                        last_country: None,
                        subscription_id: None,
                    });
                    added_count += 1;
                }
            }
            if added_count > 0 || updated_count > 0 {
                Some(cfg.clone())
            } else {
                None
            }
        };

        if let Some(cfg) = updated_cfg {
            self.persist_config(&cfg)?;
            self.emit_route_state();
        }
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!(
                "External VPN client scan found {} listener(s) (+{} added, {} updated)",
                discovered.len(),
                added_count,
                updated_count
            ),
        );

        Ok(ExternalProxyScanResult {
            discovered,
            added_count,
            updated_count,
            profiles: self.list_profiles(),
        })
    }

    pub async fn save_profile(&self, input: SaveProfileInput) -> Result<ProxyProfileView> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(DesktopError::InvalidInput(
                "profile name must not be empty".to_string(),
            ));
        }

        let proto = input.protocol.trim().to_ascii_lowercase();
        let enabled = input.enabled.unwrap_or(true);
        let existing_profile = input.id.as_deref().and_then(|id| {
            self.config
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
        });

        let id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| generate_profile_id(&proto, name));

        if matches!(id.as_str(), "public-pool" | "smart-dns-only" | "direct") {
            return Err(DesktopError::InvalidInput(format!(
                "built-in profile `{id}` cannot be overwritten"
            )));
        }

        let kind = match proto.as_str() {
            "direct" => ProfileKind::Direct,
            "smart_dns_only" | "smart_dns" => ProfileKind::SmartDnsOnly,
            "public_pool" => ProfileKind::PublicPool,
            "vless" | "vmess" | "trojan" | "ss" | "shadowsocks" | "xray" => {
                if let Some(raw_uri) = input
                    .raw_uri
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let parsed = parse_share_uri(raw_uri)?;
                    let summary = parsed.summary();
                    let secret_key = format!("profile:{id}:uri");
                    self.secrets.put(&secret_key, raw_uri)?;
                    ProfileKind::Xray {
                        protocol: parsed.protocol,
                        raw_uri_secret_ref: secret_key,
                        summary,
                    }
                } else if let Some(ProfileKind::Xray {
                    protocol,
                    raw_uri_secret_ref,
                    mut summary,
                }) = existing_profile.as_ref().map(|p| p.kind.clone())
                {
                    if let Some(h) = input
                        .host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        summary.host = h.to_string();
                    }
                    if let Some(p) = input.port.filter(|&p| p > 0) {
                        summary.port = p;
                    }
                    summary.remark = Some(name.to_string());
                    ProfileKind::Xray {
                        protocol,
                        raw_uri_secret_ref,
                        summary,
                    }
                } else {
                    return Err(DesktopError::InvalidInput(
                        "Xray profile requires `raw_uri`".to_string(),
                    ));
                }
            }
            "http" | "https" => {
                let host = require_non_empty_host(input.host.as_deref())?;
                let port = require_port(input.port)?;
                let existing_ref = match existing_profile.as_ref().map(|p| &p.kind) {
                    Some(ProfileKind::Http { secret_ref, .. }) => secret_ref.clone(),
                    _ => None,
                };
                let secret_ref = self.update_profile_credentials(
                    &id,
                    input.username.as_deref(),
                    input.password.as_deref(),
                    existing_ref,
                )?;
                ProfileKind::Http {
                    host,
                    port,
                    tls: proto == "https",
                    secret_ref,
                }
            }
            "socks4" | "socks4a" | "socks5" | "socks5h" | "socks5s" => {
                let host = require_non_empty_host(input.host.as_deref())?;
                let port = require_port(input.port)?;
                let version = match proto.as_str() {
                    "socks4" => SocksVersion::V4,
                    "socks4a" => SocksVersion::V4a,
                    "socks5" => SocksVersion::V5,
                    "socks5h" => SocksVersion::V5h,
                    _ => SocksVersion::V5s,
                };
                let existing_ref = match existing_profile.as_ref().map(|p| &p.kind) {
                    Some(ProfileKind::Socks { secret_ref, .. }) => secret_ref.clone(),
                    _ => None,
                };
                let secret_ref = self.update_profile_credentials(
                    &id,
                    input.username.as_deref(),
                    input.password.as_deref(),
                    existing_ref,
                )?;
                ProfileKind::Socks {
                    version,
                    host,
                    port,
                    secret_ref,
                }
            }
            other => {
                return Err(DesktopError::InvalidInput(format!(
                    "unsupported profile protocol `{other}`"
                )));
            }
        };

        let profile = ProxyProfile {
            id: id.clone(),
            name: name.to_string(),
            kind,
            enabled,
            last_latency_ms: existing_profile.as_ref().and_then(|p| p.last_latency_ms),
            last_country: existing_profile
                .as_ref()
                .and_then(|p| p.last_country.clone()),
            subscription_id: existing_profile
                .as_ref()
                .and_then(|p| p.subscription_id.clone()),
        };

        let updated_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = cfg.profiles.iter_mut().find(|p| p.id == id) {
                *slot = profile.clone();
            } else {
                cfg.profiles.push(profile.clone());
            }
            cfg.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.emit_route_state();
        let is_active = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .effective_active_profile_id
            .as_deref()
            == Some(id.as_str());

        Ok(profile_to_view(&profile, is_active))
    }

    pub async fn delete_profile(&self, profile_id: &str) -> Result<bool> {
        let target = profile_id.trim();
        if matches!(target, "public-pool" | "smart-dns-only" | "direct") {
            return Err(DesktopError::InvalidInput(format!(
                "built-in profile `{target}` cannot be deleted"
            )));
        }

        let was_effective_active = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .effective_active_profile_id
            .as_deref()
            == Some(target);

        let (removed_profile, updated_cfg, was_active) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let idx = cfg.profiles.iter().position(|p| p.id == target);
            let Some(i) = idx else {
                return Ok(false);
            };
            let removed = cfg.profiles.remove(i);
            let was_config_active = cfg.active_profile_id.as_deref() == Some(target);
            if was_config_active {
                cfg.active_profile_id = Some("direct".to_string());
            }
            (
                removed,
                cfg.clone(),
                was_config_active || was_effective_active,
            )
        };

        if let Some(secret_ref) = profile_secret_ref(&removed_profile.kind) {
            let _ = self.secrets.delete(secret_ref);
        }
        self.persist_config(&updated_cfg)?;

        if was_active {
            self.stop_xray_sidecar().await;
            self.bridge.swap_upstream(UpstreamTarget::Direct);
            self.bridge.swap_dpi(updated_cfg.dpi_strategy.clone());
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.effective_active_profile_id = fallback_direct_id(&updated_cfg);
                flags.target_label = "direct".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
            }
            self.emit_route_state();
        } else {
            self.emit_route_state();
        }
        Ok(true)
    }

    pub fn list_subscriptions(&self) -> Vec<SubscriptionView> {
        let cfg = self.snapshot_config();
        cfg.subscriptions
            .iter()
            .map(|sub| self.subscription_to_view(sub))
            .collect()
    }

    fn subscription_to_view(&self, sub: &ProfileSubscription) -> SubscriptionView {
        let url_preview = self
            .secrets
            .get(&sub.url_secret_ref)
            .ok()
            .flatten()
            .map(|raw| redact_secrets(&raw))
            .unwrap_or_else(|| "[encrypted]".to_string());
        SubscriptionView {
            id: sub.id.clone(),
            name: sub.name.clone(),
            url_preview,
            enabled: sub.enabled,
            last_updated_unix: sub.last_updated_unix,
            last_node_count: sub.last_node_count,
            last_error: sub.last_error.clone(),
        }
    }

    fn validate_subscription_url(&self, raw: &str) -> Result<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidInput(
                "subscription URL must not be empty".to_string(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let allowed_test_http = self.is_test
            && (lower.starts_with("http://127.0.0.1:")
                || lower.starts_with("http://127.0.0.1/")
                || lower.starts_with("http://localhost:")
                || lower.starts_with("http://localhost/"));
        if !lower.starts_with("https://") && !allowed_test_http {
            return Err(DesktopError::InvalidInput(
                "subscription URL must use https://".to_string(),
            ));
        }
        Ok(trimmed.to_string())
    }

    pub async fn add_subscription(
        &self,
        name: &str,
        url: &str,
    ) -> Result<SubscriptionRefreshResult> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(DesktopError::InvalidInput(
                "subscription name must not be empty".to_string(),
            ));
        }
        let validated_url = self.validate_subscription_url(url)?;
        let id = generate_profile_id("sub", clean_name);
        let url_secret_ref = format!("sub:{id}:url");
        self.secrets.put(&url_secret_ref, &validated_url)?;

        let sub = ProfileSubscription {
            id: id.clone(),
            name: clean_name.to_string(),
            url_secret_ref,
            enabled: true,
            last_updated_unix: None,
            last_node_count: 0,
            last_error: None,
        };
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.subscriptions.push(sub);
            cfg.clone()
        };
        self.persist_config(&updated)?;

        match self.refresh_subscription(&id).await {
            Ok(res) => Ok(res),
            Err(err) => {
                // Clean up freshly created subscription if initial fetch failed before importing anything.
                let _ = self.delete_subscription(&id, true).await;
                Err(err)
            }
        }
    }

    pub async fn refresh_subscription(
        &self,
        subscription_id: &str,
    ) -> Result<SubscriptionRefreshResult> {
        let sub_id = subscription_id.trim();
        let sub = self
            .snapshot_config()
            .subscriptions
            .into_iter()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| DesktopError::NotFound(format!("subscription `{sub_id}` not found")))?;

        let raw_url = self
            .secrets
            .get(&sub.url_secret_ref)?
            .ok_or_else(|| DesktopError::NotFound("subscription URL secret missing".to_string()))?;
        let validated_url = self.validate_subscription_url(&raw_url)?;
        let now_unix = unix_millis_u64() / 1000;

        let body = match self.fetch_subscription_body(&validated_url).await {
            Ok(text) => text,
            Err(err) => {
                let redacted = redact_secrets(&err.to_string());
                let updated = {
                    let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                    if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                        slot.last_updated_unix = Some(now_unix);
                        slot.last_error = Some(redacted.clone());
                    }
                    cfg.clone()
                };
                let _ = self.persist_config(&updated);
                return Err(err);
            }
        };

        let lines = parse_subscription_uris(&body);
        let mut new_profiles = Vec::new();
        let mut skipped_count = 0usize;
        for line in lines {
            if new_profiles.len() >= MAX_SUBSCRIPTION_NODES {
                skipped_count += 1;
                continue;
            }
            match self.build_profile_from_uri(&line, Some(sub_id)) {
                Ok(p) => new_profiles.push(p),
                Err(_) => skipped_count += 1,
            }
        }

        if new_profiles.is_empty() {
            let msg = "subscription returned zero supported proxy URIs".to_string();
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                    slot.last_updated_unix = Some(now_unix);
                    slot.last_error = Some(msg.clone());
                }
                cfg.clone()
            };
            let _ = self.persist_config(&updated);
            return Err(DesktopError::InvalidInput(msg));
        }

        let imported_count = new_profiles.len();
        let mut removed_profiles = Vec::new();
        let (updated_sub, updated_cfg, reset_active_to_direct) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let mut kept = Vec::with_capacity(cfg.profiles.len());
            for p in cfg.profiles.drain(..) {
                if p.subscription_id.as_deref() == Some(sub_id) {
                    removed_profiles.push(p);
                } else {
                    kept.push(p);
                }
            }
            cfg.profiles = kept;
            cfg.profiles.extend(new_profiles);

            let reset_active = cfg.active_profile_id.as_deref().is_some_and(|aid| {
                !matches!(aid, "public-pool" | "smart-dns-only" | "direct")
                    && removed_profiles.iter().any(|r| r.id == aid)
            });
            if reset_active {
                cfg.active_profile_id = Some("direct".to_string());
            }

            let mut sub_out = None;
            if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                slot.last_updated_unix = Some(now_unix);
                slot.last_node_count = imported_count;
                slot.last_error = None;
                sub_out = Some(slot.clone());
            }
            (sub_out.unwrap_or(sub), cfg.clone(), reset_active)
        };

        for old in &removed_profiles {
            if let Some(sref) = profile_secret_ref(&old.kind) {
                let _ = self.secrets.delete(sref);
            }
        }
        self.persist_config(&updated_cfg)?;

        if reset_active_to_direct {
            self.stop_xray_sidecar().await;
            self.bridge.swap_upstream(UpstreamTarget::Direct);
            self.bridge.swap_dpi(updated_cfg.dpi_strategy.clone());
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.effective_active_profile_id = fallback_direct_id(&updated_cfg);
                flags.target_label = "direct".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
        }
        self.emit_route_state();
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!(
                "Refreshed subscription `{}` ({imported_count} nodes imported, {skipped_count} skipped)",
                updated_sub.name
            ),
        );

        Ok(SubscriptionRefreshResult {
            subscription: self.subscription_to_view(&updated_sub),
            imported_count,
            skipped_count,
        })
    }

    pub async fn delete_subscription(
        &self,
        subscription_id: &str,
        remove_profiles: bool,
    ) -> Result<bool> {
        let sub_id = subscription_id.trim();
        let mut removed_profiles = Vec::new();
        let (removed_sub, updated_cfg, reset_active_to_direct) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let Some(pos) = cfg.subscriptions.iter().position(|s| s.id == sub_id) else {
                return Ok(false);
            };
            let sub = cfg.subscriptions.remove(pos);
            let mut reset_active = false;
            if remove_profiles {
                let prev_active_id = cfg.active_profile_id.clone();
                let mut kept = Vec::with_capacity(cfg.profiles.len());
                for p in cfg.profiles.drain(..) {
                    if p.subscription_id.as_deref() == Some(sub_id) {
                        if prev_active_id.as_deref() == Some(p.id.as_str()) {
                            reset_active = true;
                        }
                        removed_profiles.push(p);
                    } else {
                        kept.push(p);
                    }
                }
                cfg.profiles = kept;
                if reset_active {
                    cfg.active_profile_id = Some("direct".to_string());
                }
            } else {
                for p in &mut cfg.profiles {
                    if p.subscription_id.as_deref() == Some(sub_id) {
                        p.subscription_id = None;
                    }
                }
            }
            (sub, cfg.clone(), reset_active)
        };

        let _ = self.secrets.delete(&removed_sub.url_secret_ref);
        for old in &removed_profiles {
            if let Some(sref) = profile_secret_ref(&old.kind) {
                let _ = self.secrets.delete(sref);
            }
        }
        self.persist_config(&updated_cfg)?;

        if reset_active_to_direct {
            self.stop_xray_sidecar().await;
            self.bridge.swap_upstream(UpstreamTarget::Direct);
            self.bridge.swap_dpi(updated_cfg.dpi_strategy.clone());
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.effective_active_profile_id = fallback_direct_id(&updated_cfg);
                flags.target_label = "direct".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
        }
        self.emit_route_state();
        Ok(true)
    }

    async fn fetch_subscription_body(&self, url: &str) -> Result<String> {
        let build_client =
            |proxy_port: Option<u16>| -> std::result::Result<reqwest::Client, reqwest::Error> {
                let mut builder = reqwest::Client::builder()
                    .timeout(SUBSCRIPTION_FETCH_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::limited(5))
                    .user_agent(concat!("AgentAIProxy/", env!("CARGO_PKG_VERSION")));
                if let Some(port) = proxy_port
                    && let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
                {
                    builder = builder.proxy(proxy);
                }
                builder.build()
            };

        let direct_client = build_client(None)
            .map_err(|e| DesktopError::InvalidInput(format!("HTTP client init failed: {e}")))?;
        let resp = match direct_client.get(url).send().await {
            Ok(r) if r.status().is_success() => r,
            direct_res => {
                if self.is_test {
                    match direct_res {
                        Ok(r) => {
                            return Err(DesktopError::InvalidInput(format!(
                                "subscription HTTP {}",
                                r.status()
                            )));
                        }
                        Err(e) => {
                            return Err(DesktopError::InvalidInput(format!(
                                "subscription fetch failed: {e}"
                            )));
                        }
                    }
                }
                let proxied = build_client(Some(self.bridge.bound_port()))
                    .map_err(|e| DesktopError::InvalidInput(format!("proxy client error: {e}")))?;
                let r2 = proxied.get(url).send().await.map_err(|e| {
                    DesktopError::InvalidInput(format!("subscription fetch failed: {e}"))
                })?;
                if !r2.status().is_success() {
                    return Err(DesktopError::InvalidInput(format!(
                        "subscription HTTP {}",
                        r2.status()
                    )));
                }
                r2
            }
        };

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("failed reading subscription: {e}")))?;
        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "subscription exceeds {} bytes limit",
                MAX_SUBSCRIPTION_BYTES
            )));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub async fn ping_all_profiles(&self) -> Result<Vec<ProfilePingResult>> {
        let cfg = self.snapshot_config();
        let targets: Vec<(String, String, u16)> = cfg
            .profiles
            .iter()
            .filter(|p| p.enabled)
            .filter_map(|p| {
                profile_remote_endpoint(&p.kind).map(|(host, port)| (p.id.clone(), host, port))
            })
            .collect();

        let sem = Arc::new(Semaphore::new(12));
        let mut join_set = JoinSet::new();
        let is_test = self.is_test;

        for (id, host, port) in targets {
            let permit_sem = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                if is_test && !is_loopback_host(&host) {
                    return ProfilePingResult {
                        profile_id: id,
                        ok: false,
                        latency_ms: None,
                        detail: "Offline test mode".to_string(),
                    };
                }
                match probe_tcp_endpoint(&host, port, Duration::from_millis(2500)).await {
                    Ok(ms) => ProfilePingResult {
                        profile_id: id,
                        ok: true,
                        latency_ms: Some(ms),
                        detail: format!("{ms} мс"),
                    },
                    Err(err) => ProfilePingResult {
                        profile_id: id,
                        ok: false,
                        latency_ms: None,
                        detail: err,
                    },
                }
            });
        }

        let mut results = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok(item) = joined {
                results.push(item);
            }
        }

        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            for item in &results {
                if let Some(p) = c.profiles.iter_mut().find(|p| p.id == item.profile_id) {
                    p.last_latency_ms = item.latency_ms;
                }
            }
            c.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.emit_route_state();
        Ok(results)
    }

    // -------------------------------------------------------------------------
    // Antigravity Accounts & Quotas
    // -------------------------------------------------------------------------

    fn account_secret_key(account_id: &str) -> String {
        format!("antigravity:account:{account_id}")
    }

    fn save_account_secret(&self, account_id: &str, token: &AntigravityTokenSecret) -> Result<()> {
        let json = serde_json::to_string(token)?;
        self.secrets
            .put(&Self::account_secret_key(account_id), &json)?;
        Ok(())
    }

    fn load_account_secret(&self, account_id: &str) -> Result<AntigravityTokenSecret> {
        let raw = self
            .secrets
            .get(&Self::account_secret_key(account_id))?
            .ok_or_else(|| {
                DesktopError::NotFound(format!(
                    "OAuth token for Antigravity account `{account_id}` is missing in DPAPI store"
                ))
            })?;
        let token: AntigravityTokenSecret = serde_json::from_str(&raw)?;
        Ok(token)
    }

    fn make_account_id(email: &str) -> String {
        let slug: String = email
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let trimmed = slug.trim_matches('-');
        let prefix = if trimmed.is_empty() {
            "account"
        } else {
            &trimmed[..trimmed.len().min(32)]
        };
        let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        format!("ag-{prefix}-{}-{seq}", unix_millis_u64() % 100_000)
    }

    fn upsert_captured_account(
        &self,
        captured: CapturedAntigravityAccount,
        make_active: bool,
    ) -> Result<AntigravityAccount> {
        let now_ms = unix_millis_u64();
        let email_clean = captured.email.trim().to_string();
        if email_clean.is_empty() {
            return Err(DesktopError::InvalidInput(
                "Antigravity account email cannot be empty".to_string(),
            ));
        }

        let (account_id, updated_cfg) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let existing_idx = cfg
                .antigravity_accounts
                .iter()
                .position(|a| a.email.eq_ignore_ascii_case(&email_clean));
            let id = match existing_idx {
                Some(idx) => {
                    let acc = &mut cfg.antigravity_accounts[idx];
                    if captured.name.is_some() {
                        acc.name = captured.name.clone();
                    }
                    if captured.project_id.is_some() {
                        acc.project_id = captured.project_id.clone();
                    }
                    if captured.token.expiry.is_some() {
                        acc.expiry_iso = captured.token.expiry.clone();
                    }
                    acc.source = captured.source.clone();
                    if make_active {
                        acc.last_used_ms = now_ms;
                    }
                    if let Some(new_q) = captured.quota.clone() {
                        let replace = match &acc.quota {
                            None => true,
                            Some(old_q) => {
                                new_q.error.is_none()
                                    && (old_q.error.is_some()
                                        || new_q.fetched_at_ms >= old_q.fetched_at_ms)
                            }
                        };
                        if replace {
                            acc.quota = Some(new_q);
                        }
                    }
                    acc.id.clone()
                }
                None => {
                    let new_id = Self::make_account_id(&email_clean);
                    cfg.antigravity_accounts.push(AntigravityAccount {
                        id: new_id.clone(),
                        email: email_clean,
                        name: captured.name,
                        project_id: captured.project_id,
                        expiry_iso: captured.token.expiry.clone(),
                        source: captured.source,
                        last_used_ms: if make_active { now_ms } else { 0 },
                        quota: captured.quota,
                    });
                    new_id
                }
            };
            if make_active {
                cfg.active_antigravity_account_id = Some(id.clone());
            }
            (id, cfg.clone())
        };

        let mut merged_token = captured.token;
        if let Ok(prev) = self.load_account_secret(&account_id) {
            if merged_token.refresh_token.is_empty() {
                merged_token.refresh_token = prev.refresh_token;
            }
            if merged_token.access_token.is_empty() {
                merged_token.access_token = prev.access_token;
            }
            if merged_token.id_token.is_none() {
                merged_token.id_token = prev.id_token;
            }
        }
        self.save_account_secret(&account_id, &merged_token)?;
        self.persist_config(&updated_cfg)?;
        let saved = updated_cfg
            .antigravity_accounts
            .into_iter()
            .find(|a| a.id == account_id)
            .ok_or_else(|| DesktopError::NotFound("saved account missing".to_string()))?;
        Ok(saved)
    }

    async fn sync_live_antigravity_tokens(&self) {
        if self.is_test {
            return;
        }
        let Ok(live_pairs) = tokio::task::spawn_blocking(discover_all_local_accounts).await else {
            return;
        };

        if live_pairs.is_empty() {
            return;
        }
        let stored = self.snapshot_config().antigravity_accounts;
        for live in live_pairs {
            let Some(existing) = stored
                .iter()
                .find(|a| a.email.eq_ignore_ascii_case(&live.email))
            else {
                continue;
            };
            let live_exp = live
                .token
                .expiry
                .as_deref()
                .and_then(agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs)
                .unwrap_or(0);
            let prev_exp = existing
                .expiry_iso
                .as_deref()
                .and_then(agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs)
                .unwrap_or(0);
            if !live.token.access_token.is_empty() || !live.token.refresh_token.is_empty() {
                let should_update_token = match self.load_account_secret(&existing.id) {
                    Ok(prev) => {
                        live_exp > prev_exp
                            || (prev.access_token.is_empty() && !live.token.access_token.is_empty())
                            || (!live.token.refresh_token.is_empty()
                                && prev.refresh_token.is_empty())
                    }
                    Err(_) => true,
                };
                if should_update_token {
                    let mut merged = live.token.clone();
                    if let Ok(prev) = self.load_account_secret(&existing.id) {
                        if merged.refresh_token.is_empty() {
                            merged.refresh_token = prev.refresh_token;
                        }
                        if merged.id_token.is_none() {
                            merged.id_token = prev.id_token;
                        }
                    }
                    let _ = self.save_account_secret(&existing.id, &merged);
                }
            }

            let existing_has_stale_auth_err = existing
                .quota
                .as_ref()
                .and_then(|q| q.error.as_deref())
                .is_some_and(|e| e.contains("401") || e.contains("403"));
            let synced_quota_is_newer = match (&existing.quota, &live.quota) {
                (None, Some(nq)) => nq.error.is_none(),
                (Some(pq), Some(nq)) => {
                    nq.error.is_none()
                        && (pq.error.is_some() || nq.fetched_at_ms > pq.fetched_at_ms)
                }
                _ => false,
            };
            if synced_quota_is_newer || live_exp > prev_exp || existing_has_stale_auth_err {
                let updated_cfg = {
                    let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                    if let Some(acc) = cfg
                        .antigravity_accounts
                        .iter_mut()
                        .find(|a| a.id == existing.id)
                    {
                        if let Some(exp) = &live.token.expiry {
                            let new_s =
                                agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs(
                                    exp,
                                )
                                .unwrap_or(0);
                            let old_s = acc
                                .expiry_iso
                                .as_deref()
                                .and_then(
                                    agent_ai_proxy_app_manager::antigravity::parse_iso_to_unix_secs,
                                )
                                .unwrap_or(0);
                            if new_s > old_s {
                                acc.expiry_iso = Some(exp.clone());
                            }
                        }
                        if synced_quota_is_newer {
                            acc.quota = live.quota;
                            acc.source = live.source;
                        } else if existing_has_stale_auth_err && let Some(ref mut q) = acc.quota {
                            q.error = None;
                        }
                        if acc.project_id.is_none() {
                            acc.project_id = live.project_id;
                        }
                        if acc.name.is_none() {
                            acc.name = live.name;
                        }
                    }
                    cfg.clone()
                };
                let _ = self.persist_config(&updated_cfg);
            }
        }
    }

    async fn resolve_fresh_account_token(
        &self,
        account_id: &str,
        force_refresh: bool,
    ) -> Result<AntigravityTokenSecret> {
        let mut secret = self.load_account_secret(account_id)?;
        if self.is_test || secret.refresh_token.trim().is_empty() {
            return Ok(secret);
        }
        let needs_refresh = force_refresh
            || secret.access_token.trim().is_empty()
            || is_token_expiring_soon(secret.expiry.as_deref());
        if !needs_refresh {
            return Ok(secret);
        }

        let client_id = self
            .secrets
            .get(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY)
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let client_secret = self
            .secrets
            .get(ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY)
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let (Some(cid), Some(csec)) = (client_id, client_secret)
            && let Ok((new_access, new_exp_in, new_exp_iso)) = refresh_google_access_token(
                &secret.refresh_token,
                &cid,
                &csec,
                Some(self.bridge.bound_port()),
            )
            .await
        {
            secret.access_token = new_access;
            secret.expires_in = new_exp_in.or(secret.expires_in);
            secret.expiry = new_exp_iso.or(secret.expiry);
            let _ = self.save_account_secret(account_id, &secret);
            let updated_cfg = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(acc) = cfg
                    .antigravity_accounts
                    .iter_mut()
                    .find(|a| a.id == account_id)
                {
                    acc.expiry_iso = secret.expiry.clone();
                }
                cfg.clone()
            };
            let _ = self.persist_config(&updated_cfg);
        }

        Ok(secret)
    }

    pub async fn list_antigravity_accounts(&self) -> Vec<AntigravityAccount> {
        self.sync_live_antigravity_tokens().await;
        self.snapshot_config().antigravity_accounts
    }

    pub async fn capture_current_antigravity_account(
        &self,
        target: &str,
    ) -> Result<AntigravityAccount> {
        if self.is_test {
            return Err(DesktopError::NotFound(
                "live Antigravity credential capture is disabled in test mode".to_string(),
            ));
        }
        let target_norm = target.trim().to_ascii_lowercase();
        let captured = tokio::task::spawn_blocking(move || -> Result<CapturedAntigravityAccount> {
            let try_classic = matches!(target_norm.as_str(), "" | "auto" | "classic");
            let try_ide = matches!(target_norm.as_str(), "" | "auto" | "ide");

            if try_classic
                && let Ok(Some(cred)) = read_classic_credential()
                && let Some(email) = cred.id_token_email.as_deref().map(str::trim)
                && !email.is_empty()
            {
                return Ok(CapturedAntigravityAccount {
                    email: email.to_string(),
                    name: None,
                    project_id: None,
                    source: "classic".to_string(),
                    token: AntigravityTokenSecret {
                        access_token: cred.token.access_token,
                        refresh_token: cred.token.refresh_token,
                        token_type: cred.token.token_type,
                        expiry: cred.token.expiry,
                        expires_in: cred.token.expires_in,
                        id_token: None,
                        writer_id: cred.writer_id,
                        auth_method: cred.auth_method,
                    },
                    quota: None,
                });
            }

            if try_ide
                && let Some(db_path) = default_ide_state_db_path()
                && let Some(ide_acc) = read_ide_account_from_db(&db_path)?
            {
                return Ok(ide_acc);
            }

            Err(DesktopError::NotFound(
                "Не найден активный аккаунт Antigravity (ни в Windows Credential Manager, ни в Antigravity IDE)."
                    .to_string(),
            ))
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("capture task failed: {e}")))??;

        let saved = self.upsert_captured_account(captured, true)?;
        let refreshed = self
            .refresh_antigravity_quotas(Some(saved.id.clone()))
            .await?;
        let out = refreshed
            .into_iter()
            .find(|a| a.id == saved.id)
            .unwrap_or(saved);
        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!(
                "Captured Antigravity account `{}` ({})",
                out.email, out.source
            ),
        );
        self.refresh_tray_now();
        Ok(out)
    }

    pub async fn import_antigravity_tools_accounts(&self) -> Result<Vec<AntigravityAccount>> {
        if self.is_test {
            let dir = default_antigravity_tools_accounts_dir()
                .ok_or_else(|| DesktopError::NotFound("USERPROFILE is not set".to_string()))?;
            return self.import_antigravity_tools_accounts_from_dir(&dir).await;
        }
        self.scan_all_antigravity_accounts().await
    }

    pub async fn scan_all_antigravity_accounts(&self) -> Result<Vec<AntigravityAccount>> {
        if self.is_test {
            return Ok(self.snapshot_config().antigravity_accounts);
        }
        let discovered = tokio::task::spawn_blocking(discover_all_local_accounts)
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("scan task failed: {e}")))?;

        if discovered.is_empty() {
            return Err(DesktopError::NotFound(
                "На ПК не найдено аккаунтов Antigravity (проверены .antigravity-agent/cloud_accounts.db, .antigravity_tools, AntigravityManager, Antigravity IDE и Classic)."
                    .to_string(),
            ));
        }

        let count = discovered.len();
        for item in discovered {
            let _ = self.upsert_captured_account(item, false)?;
        }

        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!("Discovered and imported {count} local Antigravity account(s)"),
        );
        self.refresh_tray_now();
        Ok(self.snapshot_config().antigravity_accounts)
    }

    pub async fn import_antigravity_accounts_from_path(
        &self,
        path: &str,
    ) -> Result<Vec<AntigravityAccount>> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidInput(
                "Укажите путь к папке или файлу аккаунтов".to_string(),
            ));
        }
        self.import_antigravity_tools_accounts_from_dir(Path::new(trimmed))
            .await
    }

    pub async fn import_antigravity_tools_accounts_from_dir(
        &self,
        dir: &Path,
    ) -> Result<Vec<AntigravityAccount>> {
        let dir_owned = dir.to_path_buf();
        let imported = tokio::task::spawn_blocking(move || import_accounts_from_path(&dir_owned))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("import task failed: {e}")))??;

        if imported.is_empty() {
            return Err(DesktopError::NotFound(format!(
                "В `{}` не найдено аккаунтов Antigravity (.json, cloud_accounts.db или state.vscdb).",
                dir.display()
            )));
        }

        let count = imported.len();
        for item in imported {
            let _ = self.upsert_captured_account(item, false)?;
        }

        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!("Imported {count} account(s) from {}", dir.display()),
        );
        self.refresh_tray_now();
        Ok(self.snapshot_config().antigravity_accounts)
    }

    pub async fn switch_antigravity_account(
        &self,
        account_id: &str,
        target: &str,
        allow_restart_fallback: bool,
    ) -> Result<AntigravitySwitchResult> {
        let parsed_target = SwitchTarget::parse(target)?;
        let cfg = self.snapshot_config();
        let account = cfg
            .antigravity_accounts
            .iter()
            .find(|a| a.id == account_id.trim())
            .cloned()
            .ok_or_else(|| {
                DesktopError::NotFound(format!("Antigravity account `{account_id}` not found"))
            })?;

        let secret = self.resolve_fresh_account_token(&account.id, false).await?;
        let apps = self.scan_apps().await.unwrap_or_default();
        let classic_app = apps
            .iter()
            .find(|a| a.id == "google-antigravity" || a.id == "antigravity-classic")
            .cloned();
        let ide_app = apps.iter().find(|a| a.id == "antigravity-ide").cloned();
        let bridge_port = self.bridge.bound_port();

        let email = account.email.clone();
        let name = account.name.clone();
        let secret_for_blocking = secret.clone();

        let (classic_status, ide_status) = if self.is_test {
            (
                matches!(parsed_target, SwitchTarget::Classic | SwitchTarget::Both).then(|| {
                    ClientSwitchStatus {
                        mode: "written_offline".to_string(),
                        restarted_client: false,
                        detail: "test mode switch".to_string(),
                    }
                }),
                matches!(parsed_target, SwitchTarget::Ide | SwitchTarget::Both).then(|| {
                    ClientSwitchStatus {
                        mode: "written_offline".to_string(),
                        restarted_client: false,
                        detail: "test mode switch".to_string(),
                    }
                }),
            )
        } else {
            tokio::task::spawn_blocking(
                move || -> Result<(Option<ClientSwitchStatus>, Option<ClientSwitchStatus>)> {
                    let c_res =
                        if matches!(parsed_target, SwitchTarget::Classic | SwitchTarget::Both) {
                            let payload = ClassicCredentialPayload::from_account(
                                &email,
                                &secret_for_blocking,
                            );
                            Some(hot_switch_classic(
                                &payload,
                                classic_app.as_ref(),
                                bridge_port,
                                allow_restart_fallback,
                            )?)
                        } else {
                            None
                        };

                    let i_res = if matches!(parsed_target, SwitchTarget::Ide | SwitchTarget::Both) {
                        let db_path = default_ide_state_db_path().ok_or_else(|| {
                            DesktopError::NotFound(
                                "APPDATA path for Antigravity IDE not found".to_string(),
                            )
                        })?;
                        if db_path.is_file() {
                            Some(switch_ide_account(
                                &db_path,
                                &email,
                                name.as_deref(),
                                &secret_for_blocking,
                                ide_app.as_ref(),
                                bridge_port,
                            )?)
                        } else if parsed_target == SwitchTarget::Ide {
                            return Err(DesktopError::NotFound(format!(
                                "База Antigravity IDE не найдена по пути `{}`",
                                db_path.display()
                            )));
                        } else {
                            Some(ClientSwitchStatus {
                                mode: "skipped".to_string(),
                                restarted_client: false,
                                detail: "Antigravity IDE state.vscdb не найден — пропущено."
                                    .to_string(),
                            })
                        }
                    } else {
                        None
                    };

                    Ok((c_res, i_res))
                },
            )
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("switch task failed: {e}")))??
        };

        let now_ms = unix_millis_u64();
        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            c.active_antigravity_account_id = Some(account.id.clone());
            if let Some(acc) = c
                .antigravity_accounts
                .iter_mut()
                .find(|a| a.id == account.id)
            {
                acc.last_used_ms = now_ms;
            }
            c.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.emit_route_state();

        self.logger.push(
            LogLevel::Info,
            "Antigravity",
            format!(
                "Switched Antigravity account to `{}` (target={}, classic={:?}, ide={:?})",
                account.email,
                target,
                classic_status.as_ref().map(|s| s.mode.as_str()),
                ide_status.as_ref().map(|s| s.mode.as_str())
            ),
        );

        Ok(AntigravitySwitchResult {
            account_id: account.id,
            email: account.email,
            target: target.to_string(),
            classic: classic_status,
            ide: ide_status,
        })
    }

    pub async fn refresh_antigravity_quotas(
        &self,
        account_id: Option<String>,
    ) -> Result<Vec<AntigravityAccount>> {
        self.sync_live_antigravity_tokens().await;
        let targets: Vec<AntigravityAccount> = {
            let accounts = self.snapshot_config().antigravity_accounts;
            match account_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(id) => accounts.into_iter().filter(|a| a.id == id).collect(),
                None => accounts,
            }
        };

        if self.is_test {
            return Ok(self.snapshot_config().antigravity_accounts);
        }

        let bridge_port = Some(self.bridge.bound_port());
        let mut updates: Vec<(String, Option<String>, AntigravityQuotaSnapshot)> =
            Vec::with_capacity(targets.len());

        for acc in targets {
            let secret = match self.resolve_fresh_account_token(&acc.id, false).await {
                Ok(s) => s,
                Err(e) => {
                    let mut snap = acc.quota.unwrap_or_default();
                    snap.error = Some(redact_secrets(&e.to_string()));
                    updates.push((acc.id, acc.project_id, snap));
                    continue;
                }
            };

            let mut quota_res = fetch_antigravity_quota(
                &secret.access_token,
                acc.project_id.as_deref(),
                bridge_port,
            )
            .await;

            if let Err(ref err) = quota_res
                && err.to_string().contains("HTTP 401")
                && let Ok(refreshed) = self.resolve_fresh_account_token(&acc.id, true).await
                && refreshed.access_token != secret.access_token
            {
                quota_res = fetch_antigravity_quota(
                    &refreshed.access_token,
                    acc.project_id.as_deref(),
                    bridge_port,
                )
                .await;
            }

            match quota_res {
                Ok((proj, snap)) => {
                    updates.push((acc.id, proj.or(acc.project_id), snap));
                }
                Err(err) => {
                    let mut snap = acc.quota.unwrap_or_default();
                    let raw_msg = redact_secrets(&err.to_string());
                    if raw_msg.contains("HTTP 401") {
                        // Offline/inactive access tokens expire after 1h and cannot be refreshed
                        // without the originating OAuth client secret; preserve cached tier/models silently.
                        snap.error = None;
                        self.logger.push(
                            LogLevel::Info,
                            "Antigravity",
                            format!(
                                "Skipped subscription/models refresh for `{}` (token inactive/expired: 401)",
                                acc.email
                            ),
                        );
                    } else {
                        snap.error = Some(raw_msg);
                    }
                    updates.push((acc.id, acc.project_id, snap));
                }
            }
        }

        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            for (id, proj, snap) in updates {
                if let Some(acc) = c.antigravity_accounts.iter_mut().find(|a| a.id == id) {
                    acc.project_id = proj;
                    acc.quota = Some(snap);
                }
            }
            c.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.refresh_tray_now();
        Ok(updated_cfg.antigravity_accounts)
    }

    pub async fn delete_antigravity_account(&self, account_id: &str) -> Result<bool> {
        let id_clean = account_id.trim();
        let (removed, updated_cfg) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let before = cfg.antigravity_accounts.len();
            cfg.antigravity_accounts.retain(|a| a.id != id_clean);
            let removed = cfg.antigravity_accounts.len() < before;
            if cfg.active_antigravity_account_id.as_deref() == Some(id_clean) {
                cfg.active_antigravity_account_id = None;
            }
            (removed, cfg.clone())
        };
        if removed {
            let _ = self.secrets.delete(&Self::account_secret_key(id_clean));
            self.persist_config(&updated_cfg)?;
            self.refresh_tray_now();
        }
        Ok(removed)
    }

    pub async fn save_antigravity_oauth_client(
        &self,
        client_id: Option<String>,
        client_secret: Option<String>,
    ) -> Result<bool> {
        let cid = client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let csec = client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        match (cid, csec) {
            (Some(id), Some(sec)) => {
                self.secrets.put(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY, &id)?;
                self.secrets.put(ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY, &sec)?;
                Ok(true)
            }
            (None, None) => {
                let _ = self.secrets.delete(ANTIGRAVITY_OAUTH_CLIENT_ID_KEY);
                let _ = self.secrets.delete(ANTIGRAVITY_OAUTH_CLIENT_SECRET_KEY);
                Ok(false)
            }
            _ => Err(DesktopError::InvalidInput(
                "Укажите оба поля (OAuth Client ID и Client Secret) или оставьте оба пустыми для очистки."
                    .to_string(),
            )),
        }
    }

    pub async fn activate_profile(&self, profile_id: &str) -> Result<RouteStateSnapshot> {
        let _route_guard = self.route_op_lock.lock().await;
        let (snap, old_xray) = self.activate_profile_with_prev_xray(profile_id).await?;
        if let Some(mut sup) = old_xray {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }
        Ok(snap)
    }

    async fn activate_profile_with_prev_xray(
        &self,
        profile_id: &str,
    ) -> Result<(RouteStateSnapshot, Option<XraySupervisor>)> {
        let cfg = self.snapshot_config();
        let profile = cfg
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| DesktopError::NotFound(format!("profile `{profile_id}` not found")))?;

        let (upstream, target_label, new_xray, dpi_for_bridge) = match &profile.kind {
            ProfileKind::Direct => (
                UpstreamTarget::Direct,
                "direct".to_string(),
                None,
                cfg.dpi_strategy.clone(),
            ),
            ProfileKind::SmartDnsOnly => (
                UpstreamTarget::SmartDnsDirect {
                    resolved_ips: Vec::new(),
                },
                "smart-dns".to_string(),
                None,
                cfg.dpi_strategy.clone(),
            ),
            ProfileKind::Http {
                host,
                port,
                tls,
                secret_ref,
            } => {
                let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())?;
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
                    format!("{scheme}://{host}:{port}"),
                    None,
                    DpiStrategy::Off,
                )
            }
            ProfileKind::Socks {
                version,
                host,
                port,
                secret_ref,
            } => {
                let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())?;
                let (scheme, up) = build_socks_upstream(*version, host, *port, auth);
                (
                    up,
                    format!("{scheme}://{host}:{port}"),
                    None,
                    DpiStrategy::Off,
                )
            }
            ProfileKind::Xray {
                raw_uri_secret_ref,
                summary,
                ..
            } => {
                let raw_uri = self.secrets.get(raw_uri_secret_ref)?.ok_or_else(|| {
                    DesktopError::NotFound("Xray profile URI secret missing".into())
                })?;
                let outbound = parse_share_uri(&raw_uri)?;
                let xray_bin = self.ensure_sidecar_ready(SidecarKind::Xray).await?;
                let logger = Arc::clone(&self.logger);
                let supervisor = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start(&xray_bin, &outbound, false, Some(logger))
                })
                .await
                .map_err(|e| {
                    DesktopError::InvalidInput(format!("Xray start task failed: {e}"))
                })??;
                let port = supervisor.socks_port();
                (
                    UpstreamTarget::Xray { socks_port: port },
                    format!("xray://{}:{}", summary.host, summary.port),
                    Some(supervisor),
                    DpiStrategy::Off,
                )
            }
            ProfileKind::PublicPool => {
                let cache = TunnelCache::load(&self.paths.tunnel_cache_file()).unwrap_or_default();
                if let Some(best) = cache.ranked_fresh(1800).into_iter().next() {
                    let (up, _, _, _) = parse_proxy_uri_to_upstream(&best.uri)?;
                    let label = redact_secrets(&best.uri);
                    (up, label, None, DpiStrategy::Off)
                } else {
                    (
                        UpstreamTarget::Direct,
                        "public-pool (no cached tunnel; run auto-route)".to_string(),
                        None,
                        cfg.dpi_strategy.clone(),
                    )
                }
            }
        };

        self.bridge.swap_upstream(upstream);
        self.bridge.swap_dpi(dpi_for_bridge);
        let old_xray = {
            let mut guard = self.xray_slot.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *guard, new_xray)
        };

        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            c.active_profile_id = Some(profile.id.clone());
            c.clone()
        };
        self.persist_config(&updated_cfg)?;

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.effective_active_profile_id = Some(profile.id.clone());
            flags.target_label = target_label;
            flags.last_latency_ms = profile.last_latency_ms;
            flags.exit_country = profile.last_country.clone();
            flags.exit_ip = None;
        }

        let snap = self.route_state_snapshot();
        self.emit_event(EVENT_ROUTE_STATE_CHANGED, &snap);
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!("Activated profile `{}` ({})", profile.name, profile.id),
        );
        Ok((snap, old_xray))
    }

    pub async fn run_auto_route(
        &self,
        service: AiService,
        public_pool_enabled: Option<bool>,
    ) -> Result<AutoRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        self.run_auto_route_locked(service, public_pool_enabled, false, true)
            .await
    }

    pub async fn run_auto_route_and_prepare(
        &self,
        service: AiService,
        public_pool_enabled: Option<bool>,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        let res = self
            .run_auto_route_locked(service, public_pool_enabled, false, false)
            .await?;
        let launch_prep = if res.probe.ok && auto_apply_launch {
            Some(self.prepare_route_for_launch(true).await)
        } else {
            None
        };
        let route = self.route_state_snapshot();
        let summary_message =
            build_action_summary_message(&res.target_label, &res.probe, launch_prep.as_ref());
        Ok(ActionRouteResult {
            route,
            probe: res.probe,
            attempts: res.attempts,
            dpi_report: None,
            launch_prep,
            summary_message,
        })
    }

    pub async fn activate_and_verify_profile(
        &self,
        profile_id: &str,
        service: AiService,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        let prev_cfg = self.snapshot_config();
        let profile = prev_cfg
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| DesktopError::NotFound(format!("profile `{profile_id}` not found")))?;

        let remote = profile_remote_endpoint(&profile.kind);
        // Fast TCP pre-check BEFORE mutating active route/bridge or downloading/starting Xray.
        if let Some((host, port)) = &remote {
            let is_local = is_loopback_host(host);
            if !self.is_test || is_local {
                let tcp_start = std::time::Instant::now();
                if let Err(tcp_err) =
                    probe_tcp_endpoint(host, *port, Duration::from_millis(2500)).await
                {
                    let elapsed =
                        u32::try_from(tcp_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                    let failure_msg = format!(
                        "Удалённый сервер {host}:{port} не отвечает ({tcp_err}) — узел недоступен или заблокирован"
                    );
                    let probe = ServiceProbeResult {
                        ok: false,
                        latency_ms: elapsed,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some(failure_msg.clone()),
                    };
                    let route = self.route_state_snapshot();
                    let summary_message = build_action_summary_message(&profile.name, &probe, None);
                    return Ok(ActionRouteResult {
                        route,
                        probe,
                        attempts: vec![AutoRouteAttempt {
                            tier: RouteTier::Current,
                            candidate_label: profile.name.clone(),
                            ok: false,
                            rolled_back: false,
                            detail: failure_msg,
                        }],
                        dpi_report: None,
                        launch_prep: None,
                        summary_message,
                    });
                }
            }
        }

        let prev_active_profile_id = prev_cfg.active_profile_id.clone();
        let prev_upstream = self.bridge.current_upstream();
        let prev_dpi = self.bridge.current_dpi();
        let prev_flags = self.flags.read().unwrap_or_else(|p| p.into_inner()).clone();

        let (_route_after_activate, prev_xray) =
            self.activate_profile_with_prev_xray(profile_id).await?;

        let probe = if let Some((host, _)) = &remote {
            let is_local = is_loopback_host(host);
            if !self.is_test {
                match self.run_service_diagnostics_cmd(service).await {
                    Ok(p) => p,
                    Err(err) => ServiceProbeResult {
                        ok: false,
                        latency_ms: 0,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some(redact_secrets(&err.to_string())),
                    },
                }
            } else if is_local {
                ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some("Offline test mode: endpoint HTTP probe skipped".to_string()),
                }
            } else {
                ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some("Offline test mode: live probe skipped".to_string()),
                }
            }
        } else if !self.is_test {
            match self.run_service_diagnostics_cmd(service).await {
                Ok(p) => p,
                Err(err) => ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some(redact_secrets(&err.to_string())),
                },
            }
        } else {
            ServiceProbeResult {
                ok: true,
                latency_ms: 1,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: None,
            }
        };

        if probe.ok {
            if let Some(mut sup) = prev_xray {
                let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
            }
            let updated_cfg = {
                let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(p) = c.profiles.iter_mut().find(|p| p.id == profile_id) {
                    p.last_latency_ms = Some(probe.latency_ms);
                    p.last_country = probe.exit_country.clone();
                }
                c.clone()
            };
            self.persist_config(&updated_cfg)?;

            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.exit_ip = probe.exit_ip.clone();
                flags.exit_country = probe.exit_country.clone();
                flags.last_latency_ms = Some(probe.latency_ms);
            }
            self.emit_route_state();

            let launch_prep = if auto_apply_launch {
                Some(self.prepare_route_for_launch(true).await)
            } else {
                None
            };
            let route = self.route_state_snapshot();
            let attempt = AutoRouteAttempt {
                tier: RouteTier::Current,
                candidate_label: profile.name.clone(),
                ok: true,
                rolled_back: false,
                detail: format!("Работает ({} мс)", probe.latency_ms),
            };
            let summary_message =
                build_action_summary_message(&profile.name, &probe, launch_prep.as_ref());
            return Ok(ActionRouteResult {
                route,
                probe,
                attempts: vec![attempt],
                dpi_report: None,
                launch_prep,
                summary_message,
            });
        }

        // Verification failed: restore prior upstream, DPI, Xray sidecar, active profile, and flags.
        self.bridge.swap_upstream(prev_upstream);
        self.bridge.swap_dpi(prev_dpi);
        self.replace_xray_sidecar(prev_xray).await;

        let reverted_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            c.active_profile_id = prev_active_profile_id;
            if let Some(p) = c.profiles.iter_mut().find(|p| p.id == profile_id) {
                p.last_latency_ms = None;
                p.last_country = None;
            }
            c.clone()
        };
        let _ = self.persist_config(&reverted_cfg);

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            *flags = prev_flags;
        }
        self.emit_route_state();

        let reason = probe
            .failure
            .clone()
            .unwrap_or_else(|| "проверка не пройдена".to_string());
        let route = self.route_state_snapshot();
        let attempt = AutoRouteAttempt {
            tier: RouteTier::Current,
            candidate_label: profile.name.clone(),
            ok: false,
            rolled_back: true,
            detail: format!("Не прошёл проверку (откат): {reason}"),
        };
        let summary_message = build_action_summary_message(&profile.name, &probe, None);
        Ok(ActionRouteResult {
            route,
            probe,
            attempts: vec![attempt],
            dpi_report: None,
            launch_prep: None,
            summary_message,
        })
    }

    pub async fn apply_strategy_and_scan(
        &self,
        strategy: DpiStrategy,
        service: AiService,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        let prev_strategy = self.snapshot_config().dpi_strategy;
        let applied = self.set_dpi_strategy_locked(strategy).await?;

        if self.is_test {
            let launch_prep = if auto_apply_launch {
                Some(self.prepare_route_for_launch(false).await)
            } else {
                None
            };
            let route = self.route_state_snapshot();
            let probe = ServiceProbeResult {
                ok: true,
                latency_ms: 1,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: None,
            };
            let summary_message =
                build_action_summary_message(&route.target_label, &probe, launch_prep.as_ref());
            return Ok(ActionRouteResult {
                route,
                probe,
                attempts: vec![AutoRouteAttempt {
                    tier: RouteTier::DirectDpi,
                    candidate_label: format!("{applied:?}"),
                    ok: true,
                    rolled_back: false,
                    detail: "Стратегия применена (test mode)".to_string(),
                }],
                dpi_report: None,
                launch_prep,
                summary_message,
            });
        }

        let res = match self.run_auto_route_locked(service, None, true, false).await {
            Ok(r) => r,
            Err(e) => {
                let _ = self.set_dpi_strategy_locked(prev_strategy).await;
                return Err(e);
            }
        };
        if !res.probe.ok {
            let _ = self.set_dpi_strategy_locked(prev_strategy).await;
        }
        let launch_prep = if res.probe.ok && auto_apply_launch {
            Some(self.prepare_route_for_launch(true).await)
        } else {
            None
        };
        let route = self.route_state_snapshot();
        let summary_message =
            build_action_summary_message(&res.target_label, &res.probe, launch_prep.as_ref());
        Ok(ActionRouteResult {
            route,
            probe: res.probe,
            attempts: res.attempts,
            dpi_report: None,
            launch_prep,
            summary_message,
        })
    }

    pub async fn probe_and_apply_dpi(
        &self,
        service: AiService,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        if self.is_test {
            let launch_prep = if auto_apply_launch {
                Some(self.prepare_route_for_launch(false).await)
            } else {
                None
            };
            let route = self.route_state_snapshot();
            let probe = ServiceProbeResult {
                ok: true,
                latency_ms: 1,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: None,
            };
            return Ok(ActionRouteResult {
                route,
                probe,
                attempts: Vec::new(),
                dpi_report: None,
                launch_prep,
                summary_message: "Подбор DPI завершён (test mode)".to_string(),
            });
        }

        let prev_strategy = self.snapshot_config().dpi_strategy;
        let target_host = primary_target_host(service).to_string();
        let dpi_report = self.probe_dpi_strategies(Some(target_host)).await.ok();
        let mut applied_best = false;
        if let Some(best) = dpi_report.as_ref().and_then(|r| r.best_strategy.clone()) {
            self.set_dpi_strategy_locked(best).await?;
            applied_best = true;
        }

        let res = match self
            .run_auto_route_locked(service, None, applied_best, false)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if applied_best {
                    let _ = self.set_dpi_strategy_locked(prev_strategy).await;
                }
                return Err(e);
            }
        };
        if applied_best && !res.probe.ok {
            let _ = self.set_dpi_strategy_locked(prev_strategy).await;
        }
        let launch_prep = if res.probe.ok && auto_apply_launch {
            Some(self.prepare_route_for_launch(true).await)
        } else {
            None
        };
        let route = self.route_state_snapshot();
        let summary_message =
            build_action_summary_message(&res.target_label, &res.probe, launch_prep.as_ref());
        Ok(ActionRouteResult {
            route,
            probe: res.probe,
            attempts: res.attempts,
            dpi_report,
            launch_prep,
            summary_message,
        })
    }

    async fn prepare_route_for_launch(&self, setup_installed_apps: bool) -> LaunchPrepSummary {
        let mut summary = LaunchPrepSummary::default();

        if self.is_test {
            summary.pac_enabled = self.toggle_windows_pac(true).await.is_ok();
            return summary;
        }

        match self.toggle_windows_pac(true).await {
            Ok(enabled) => summary.pac_enabled = enabled,
            Err(err) => {
                summary.pac_enabled = self.route_state_snapshot().windows_pac_enabled;
                summary.pac_note = Some(redact_secrets(&err.to_string()));
            }
        }

        let apps = self.scan_apps().await.unwrap_or_default();
        let shim_res = self.resolve_shim_exe();
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();

        let (configured_apps, failed_apps, running_app_warnings) =
            tokio::task::spawn_blocking(move || {
                let mut configured = Vec::new();
                let mut failed = Vec::new();
                let running = find_running_desktop_apps(&apps);

                let shim_exe = match shim_res {
                    Ok(p) => p,
                    Err(err) => {
                        failed.push(redact_secrets(&format!(
                            "Настройка ярлыков пропущена: {err}"
                        )));
                        return (configured, failed, running);
                    }
                };

                for app in &apps {
                    if !app.installed || app.exe_path.is_none() {
                        continue;
                    }
                    if app.configured {
                        match verify_and_repair_app(app, &shim_exe, port, &backup_dir, true) {
                            Ok(rep) if rep.ok => {
                                if rep.repaired {
                                    configured.push(app.display_name.clone());
                                }
                            }
                            Ok(_) | Err(_) => match setup_app(app, &shim_exe, port, &backup_dir) {
                                Ok(_) => configured.push(app.display_name.clone()),
                                Err(err) => failed.push(format!(
                                    "{}: {}",
                                    app.display_name,
                                    redact_secrets(&err.to_string())
                                )),
                            },
                        }
                    } else if setup_installed_apps {
                        match setup_app(app, &shim_exe, port, &backup_dir) {
                            Ok(_) => configured.push(app.display_name.clone()),
                            Err(err) => failed.push(format!(
                                "{}: {}",
                                app.display_name,
                                redact_secrets(&err.to_string())
                            )),
                        }
                    }
                }

                (configured, failed, running)
            })
            .await
            .unwrap_or_default();

        summary.configured_apps = configured_apps;
        summary.failed_apps = failed_apps;
        summary.running_app_warnings = running_app_warnings;
        summary
    }

    async fn run_auto_route_locked(
        &self,
        service: AiService,
        public_pool_enabled: Option<bool>,
        prefer_dpi_first: bool,
        fail_on_all_failed: bool,
    ) -> Result<AutoRouteResult> {
        let cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(flag) = public_pool_enabled {
                c.public_pool_enabled = flag;
            }
            c.clone()
        };
        if public_pool_enabled.is_some() {
            self.persist_config(&cfg)?;
        }

        let has_enabled_xray = cfg
            .profiles
            .iter()
            .any(|p| p.enabled && matches!(p.kind, ProfileKind::Xray { .. }));
        let xray_bin = if has_enabled_xray {
            match self.ensure_sidecar_ready(SidecarKind::Xray).await {
                Ok(p) => Some(p),
                Err(err) => {
                    self.logger.push(
                        LogLevel::Warn,
                        "AutoRoute",
                        format!(
                            "Failed to prepare xray.exe sidecar; Xray profiles will be skipped: {err}"
                        ),
                    );
                    None
                }
            }
        } else {
            let p = self.paths.local_bin_dir().join("xray.exe");
            p.is_file().then_some(p)
        };
        // Use a dedicated temporary slot so `AutoRouter` never drops an old `XraySupervisor`
        // while holding `self.xray_slot` on a Tokio worker thread.
        let temp_xray_slot: Arc<Mutex<Option<XraySupervisor>>> = Arc::new(Mutex::new(None));
        let req = AutoRouteRequest {
            service,
            current_profile_id: cfg.active_profile_id.clone(),
            profiles: cfg.profiles.clone(),
            dpi_strategy: cfg.dpi_strategy.clone(),
            blocked_countries: cfg.blocked_countries.clone(),
            public_pool_enabled: cfg.public_pool_enabled,
            public_sources: cfg.public_sources.clone(),
            cache_path: Some(self.paths.tunnel_cache_file()),
            cache_max_age_secs: 1800,
            probe_timeout: AUTO_ROUTE_PROBE_TIMEOUT,
            xray_bin,
            allow_unpinned_xray: false,
            secrets: Some(Arc::clone(&self.secrets)),
            routing: Arc::clone(&self.routing),
            dns_lookup: Some(Arc::clone(&self.dns_lookup)),
            bridge: Some(Arc::clone(&self.bridge)),
            xray_slot: Some(Arc::clone(&temp_xray_slot)),
            prefer_dpi_first,
        };

        let app_handle = self.current_app_handle();
        let on_progress = move |progress: AutoRouteProgress| {
            if let Some(h) = &app_handle {
                let _ = h.emit(EVENT_AUTOROUTE_PROGRESS, &progress);
            }
        };
        let mut res = if fail_on_all_failed {
            AutoRouter::select_and_verify(req, on_progress).await?
        } else {
            AutoRouter::select_and_verify_outcome(req, on_progress).await?
        };

        if res.probe.ok {
            let new_xray = temp_xray_slot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            self.replace_xray_sidecar(new_xray).await;

            if let Some(tunnel) = res.selected_tunnel.as_mut() {
                tunnel.uri = redact_secrets(&tunnel.uri);
            }

            let updated_cfg = {
                let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(sel_id) = &res.selected_profile_id {
                    c.active_profile_id = Some(sel_id.clone());
                    if let Some(p) = c.profiles.iter_mut().find(|p| &p.id == sel_id) {
                        p.last_latency_ms = Some(res.probe.latency_ms);
                        p.last_country = res.probe.exit_country.clone();
                    }
                }
                c.clone()
            };
            self.persist_config(&updated_cfg)?;

            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                if let Some(sel_id) = &res.selected_profile_id {
                    flags.effective_active_profile_id = Some(sel_id.clone());
                }
                flags.target_label = res.target_label.clone();
                flags.exit_ip = res.probe.exit_ip.clone();
                flags.exit_country = res.probe.exit_country.clone();
                flags.last_latency_ms = Some(res.probe.latency_ms);
            }
            self.emit_route_state();
        } else {
            let stale_xray = temp_xray_slot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            if let Some(mut sup) = stale_xray {
                let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
            }
            self.emit_route_state();
        }
        Ok(res)
    }

    pub async fn scan_public_tunnels(
        &self,
        service: AiService,
        force_fresh: bool,
    ) -> Result<Vec<VerifiedTunnel>> {
        let cfg = self.snapshot_config();
        let sources = if cfg.public_sources.is_empty() {
            default_public_proxy_sources()
        } else {
            cfg.public_sources
        };
        let cache_path = self.paths.tunnel_cache_file();
        let mut cache = TunnelCache::load(&cache_path).unwrap_or_default();
        let app_handle = self.current_app_handle();

        let on_progress = move |progress: ScanProgress| {
            if let Some(h) = &app_handle {
                let _ = h.emit(EVENT_TUNNEL_SCAN_PROGRESS, &progress);
            }
        };

        let mut tunnels = if force_fresh {
            TunnelFinder::scan_fresh(
                &sources,
                service,
                &mut cache,
                &cfg.blocked_countries,
                on_progress,
            )
            .await?
        } else {
            TunnelFinder::scan(
                &sources,
                service,
                &mut cache,
                &cfg.blocked_countries,
                on_progress,
            )
            .await?
        };
        let _ = cache.save_atomic(&cache_path);
        for t in &mut tunnels {
            t.uri = redact_secrets(&t.uri);
        }
        Ok(tunnels)
    }

    pub async fn set_dpi_strategy(&self, strategy: DpiStrategy) -> Result<DpiStrategy> {
        let _route_guard = self.route_op_lock.lock().await;
        self.set_dpi_strategy_locked(strategy).await
    }

    async fn set_dpi_strategy_locked(&self, strategy: DpiStrategy) -> Result<DpiStrategy> {
        let current_cfg = self.snapshot_config();

        match &strategy {
            DpiStrategy::ExternalPacketEngine { preset } => {
                if self.is_test {
                    return Err(DesktopError::InvalidInput(
                        "ExternalPacketEngine requires elevated helper (unavailable in test mode)"
                            .to_string(),
                    ));
                }
                let hosts = collect_routing_domains(&current_cfg.routing);
                let resp = self
                    .send_elevated(HelperRequest::StartWinws {
                        preset: preset.clone(),
                        hosts,
                    })
                    .await?;
                ensure_helper_ok(resp)?;
                self.flags
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .winws_active = true;
            }
            _ => {
                let was_winws = self
                    .flags
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .winws_active;
                if was_winws && !self.is_test {
                    if let Some(resp) = self
                        .send_elevated_if_running(HelperRequest::StopWinws)
                        .await?
                    {
                        ensure_helper_ok(resp)?;
                    }
                    self.flags
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .winws_active = false;
                }
            }
        }

        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.dpi_strategy = strategy.clone();
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.bridge.swap_dpi(strategy.clone());
        self.dns_router.update_dpi(strategy.clone());
        self.sync_elevated_runtime_if_active().await;

        self.emit_route_state();
        Ok(strategy)
    }

    pub async fn probe_dpi_strategies(&self, host: Option<String>) -> Result<DpiProbeReportView> {
        let target_host = host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("cloudcode-pa.googleapis.com")
            .to_string();

        let ip = match self.dns_router.resolve_a(&target_host).await {
            Ok(ips) if !ips.is_empty() => ips[0],
            _ => tokio::net::lookup_host((target_host.as_str(), 443))
                .await
                .map_err(|e| {
                    DesktopError::InvalidInput(format!(
                        "failed to resolve `{target_host}` for DPI probe: {e}"
                    ))
                })?
                .next()
                .map(|a| a.ip())
                .ok_or_else(|| {
                    DesktopError::InvalidInput(format!(
                        "no IP addresses resolved for `{target_host}`"
                    ))
                })?,
        };

        let report = probe_userspace_strategies(&target_host, ip, DPI_PROBE_TIMEOUT).await;
        Ok(DpiProbeReportView::from(report))
    }

    pub async fn toggle_windows_pac(&self, enabled: bool) -> Result<bool> {
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .windows_pac_enabled = enabled;
            return Ok(enabled);
        }

        let port = self.bridge.bound_port();
        tokio::task::spawn_blocking(move || -> Result<()> {
            if enabled {
                windows_pac::enable_selective_pac(port)?;
            } else {
                let _ = windows_pac::disable_owned_pac()?;
            }
            Ok(())
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("PAC toggle task failed: {e}")))??;

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .windows_pac_enabled = enabled;
        self.emit_route_state();
        Ok(enabled)
    }

    pub async fn toggle_windows_proxy_env(&self, enabled: bool) -> Result<bool> {
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .windows_proxy_env_enabled = enabled;
            return Ok(enabled);
        }

        let port = self.bridge.bound_port();
        tokio::task::spawn_blocking(move || -> Result<()> {
            if enabled {
                windows_pac::set_user_proxy_env(port)?;
            } else {
                let _ = windows_pac::clear_owned_proxy_env()?;
            }
            Ok(())
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("proxy env toggle task failed: {e}")))??;

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .windows_proxy_env_enabled = enabled;
        self.emit_route_state();
        Ok(enabled)
    }

    pub async fn toggle_split_wintun(&self, enabled: bool) -> Result<bool> {
        if self.is_test {
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.wintun_enabled = enabled;
                cfg.clone()
            };
            self.persist_config(&updated)?;
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .split_wintun_enabled = enabled;
            return Ok(enabled);
        }

        if enabled {
            let elevated_wintun = self.paths.elevated_bin_dir().join("wintun.dll");
            let expected_sha = pinned_artifacts()
                .iter()
                .find(|a| a.kind == SidecarKind::Wintun)
                .map(|a| a.sha256);
            let staged_valid = if let Some(sha) = expected_sha {
                let check_path = elevated_wintun.clone();
                tokio::task::spawn_blocking(move || {
                    check_path.is_file() && verify_file_sha256(&check_path, sha).unwrap_or(false)
                })
                .await
                .unwrap_or(false)
            } else {
                false
            };
            if !staged_valid {
                let local_wintun = self.ensure_sidecar_ready(SidecarKind::Wintun).await?;
                let stage_resp = self
                    .send_elevated(HelperRequest::StageBinary {
                        kind: SidecarKind::Wintun,
                        source_path: local_wintun,
                    })
                    .await?;
                ensure_helper_ok(stage_resp)?;
            }

            let cfg = self.snapshot_config();
            let domains = collect_routing_domains(&cfg.routing);
            let dns_servers = ordered_dns_servers_for_helper(&cfg);
            let resp = self
                .send_elevated(HelperRequest::StartSplitTun {
                    bridge_port: self.bridge.bound_port(),
                    domains,
                    dns_servers,
                    active_dns_id: cfg.active_dns_id.clone(),
                    routing: cfg.routing,
                    dpi: cfg.dpi_strategy,
                    allowed_exes: cfg.wintun_allowed_exes,
                })
                .await?;
            ensure_helper_ok(resp)?;
        } else if let Some(resp) = self
            .send_elevated_if_running(HelperRequest::StopSplitTun)
            .await?
        {
            ensure_helper_ok(resp)?;
        }

        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.wintun_enabled = enabled;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.split_wintun_enabled = enabled;
            flags.system_nrpt_enabled = enabled;
        }
        self.emit_route_state();
        Ok(enabled)
    }

    pub fn export_browser_extension_cmd(&self, dest_dir: Option<String>) -> Result<PathBuf> {
        let target_dir = dest_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.paths.data_dir.join("browser-extension"));

        let routing = self
            .routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let port = self.bridge.bound_port();
        let pac_script = generate_pac(&routing, port, true);
        export_browser_extension(&target_dir, port, &pac_script)?;
        self.logger.push(
            LogLevel::Info,
            "Extension",
            format!(
                "Exported browser extension bundle to {}",
                target_dir.display()
            ),
        );
        Ok(target_dir)
    }

    pub async fn save_routing_rules(
        &self,
        routing: RoutingConfig,
        public_sources: Option<Vec<String>>,
        blocked_countries: Option<Vec<String>>,
        wintun_allowed_exes: Option<Vec<String>>,
        public_pool_enabled: Option<bool>,
    ) -> Result<RoutingConfig> {
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.routing = routing.clone();
            if let Some(sources) = public_sources {
                cfg.public_sources = sources;
            }
            if let Some(blocked) = blocked_countries {
                cfg.blocked_countries = blocked;
            }
            if let Some(allowed) = wintun_allowed_exes {
                let cleaned: Vec<String> = allowed
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                cfg.wintun_allowed_exes = if cleaned.is_empty() {
                    None
                } else {
                    Some(cleaned)
                };
            }
            if let Some(pool) = public_pool_enabled {
                cfg.public_pool_enabled = pool;
            }
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = routing.clone();
        self.dns_router.clear_cache();
        self.persist_config(&updated)?;
        self.sync_elevated_runtime_if_active().await;
        self.emit_route_state();
        Ok(routing)
    }

    // -------------------------------------------------------------------------
    // DNS (Tab 3)
    // -------------------------------------------------------------------------

    pub fn list_dns_servers(&self) -> Vec<DnsServerConfig> {
        self.config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .dns_servers
            .clone()
    }

    pub async fn save_custom_dns(&self, mut server: DnsServerConfig) -> Result<DnsServerConfig> {
        if server.name.trim().is_empty() {
            return Err(DesktopError::InvalidInput(
                "DNS server name must not be empty".to_string(),
            ));
        }
        if server.endpoint.trim().is_empty() {
            return Err(DesktopError::InvalidInput(
                "DNS server endpoint must not be empty".to_string(),
            ));
        }
        if server.id.trim().is_empty() {
            server.id = format!("custom-{}", slugify_identifier(&server.name));
        }
        server.built_in = false;

        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = cfg.dns_servers.iter_mut().find(|s| s.id == server.id) {
                if existing.built_in {
                    return Err(DesktopError::InvalidInput(format!(
                        "built-in DNS server `{}` cannot be overwritten",
                        server.id
                    )));
                }
                *existing = server.clone();
            } else {
                cfg.dns_servers.push(server.clone());
            }
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.dns_router
            .update_servers(updated.dns_servers, updated.active_dns_id);
        self.sync_elevated_runtime_if_active().await;
        Ok(server)
    }

    pub async fn delete_custom_dns(&self, server_id: &str) -> Result<()> {
        let target = server_id.trim();
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let idx = cfg
                .dns_servers
                .iter()
                .position(|s| s.id == target)
                .ok_or_else(|| {
                    DesktopError::NotFound(format!("DNS server `{target}` not found"))
                })?;
            if cfg.dns_servers[idx].built_in {
                return Err(DesktopError::InvalidInput(format!(
                    "built-in DNS server `{target}` cannot be deleted"
                )));
            }
            cfg.dns_servers.remove(idx);
            if cfg.active_dns_id.as_deref() == Some(target) {
                cfg.active_dns_id = cfg.dns_servers.first().map(|s| s.id.clone());
            }
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.dns_router
            .update_servers(updated.dns_servers, updated.active_dns_id);
        self.sync_elevated_runtime_if_active().await;
        Ok(())
    }

    pub async fn import_mobileconfig_cmd(
        &self,
        path: Option<String>,
        content_base64: Option<String>,
    ) -> Result<Vec<DnsServerConfig>> {
        let bytes = if let Some(b64) = content_base64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if b64.trim_start().starts_with("<?xml") || b64.trim_start().starts_with("<plist") {
                b64.as_bytes().to_vec()
            } else {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| {
                        DesktopError::InvalidInput(format!("invalid mobileconfig base64: {e}"))
                    })?
            }
        } else if let Some(p) = path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            std::fs::read(p)?
        } else {
            return Err(DesktopError::InvalidInput(
                "either `path` or `content_base64` is required for mobileconfig import".to_string(),
            ));
        };

        let parsed = parse_mobileconfig(&bytes)?;
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            for srv in &parsed {
                if let Some(existing) = cfg.dns_servers.iter_mut().find(|s| s.id == srv.id) {
                    if !existing.built_in {
                        *existing = srv.clone();
                    }
                } else {
                    cfg.dns_servers.push(srv.clone());
                }
            }
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.dns_router
            .update_servers(updated.dns_servers, updated.active_dns_id);
        self.sync_elevated_runtime_if_active().await;
        Ok(parsed)
    }

    pub async fn select_active_dns(&self, server_id: &str) -> Result<String> {
        let target = server_id.trim();
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if !cfg.dns_servers.iter().any(|s| s.id == target) {
                return Err(DesktopError::NotFound(format!(
                    "DNS server `{target}` not found"
                )));
            }
            cfg.active_dns_id = Some(target.to_string());
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.dns_router
            .update_servers(updated.dns_servers, updated.active_dns_id);
        self.sync_elevated_runtime_if_active().await;
        Ok(target.to_string())
    }

    pub async fn run_dns_benchmark_cmd(
        &self,
        server_ids: Option<Vec<String>>,
        verify_api: bool,
    ) -> Result<Vec<DnsBenchRow>> {
        let cfg = self.snapshot_config();
        let servers: Vec<DnsServerConfig> = match server_ids {
            Some(ids) if !ids.is_empty() => cfg
                .dns_servers
                .into_iter()
                .filter(|s| ids.iter().any(|id| id == &s.id))
                .collect(),
            _ => cfg.dns_servers,
        };

        let app_handle = self.current_app_handle();
        let rows = run_dns_benchmark(&servers, &cfg.dpi_strategy, verify_api, move |row| {
            if let Some(h) = &app_handle {
                let _ = h.emit(EVENT_DNS_BENCH_PROGRESS, &row);
            }
        })
        .await;
        Ok(rows)
    }

    pub async fn toggle_system_nrpt(&self, enabled: bool) -> Result<bool> {
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .system_nrpt_enabled = enabled;
            if !enabled {
                self.clear_split_wintun_state_if_active();
            }
            self.emit_route_state();
            return Ok(enabled);
        }

        if enabled {
            let cfg = self.snapshot_config();
            let domains = collect_routing_domains(&cfg.routing);
            let dns_servers = ordered_dns_servers_for_helper(&cfg);
            let resp = self
                .send_elevated(HelperRequest::EnableSessionNrpt {
                    domains,
                    dns_servers,
                    active_dns_id: cfg.active_dns_id.clone(),
                    routing: cfg.routing,
                    dpi: cfg.dpi_strategy,
                })
                .await?;
            ensure_helper_ok(resp)?;
        } else if let Some(resp) = self
            .send_elevated_if_running(HelperRequest::DisableSessionNrpt)
            .await?
        {
            ensure_helper_ok(resp)?;
        }

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .system_nrpt_enabled = enabled;
        if !enabled {
            self.clear_split_wintun_state_if_active();
        }
        self.emit_route_state();
        Ok(enabled)
    }

    pub async fn apply_manual_adapter_dns_cmd(
        &self,
        adapters: Vec<String>,
        ipv4: Vec<String>,
        ipv6: Vec<String>,
    ) -> Result<String> {
        let mut parsed_v4 = Vec::with_capacity(ipv4.len());
        for raw in &ipv4 {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip: Ipv4Addr = trimmed.parse().map_err(|_| {
                DesktopError::InvalidInput(format!("invalid IPv4 DNS address `{trimmed}`"))
            })?;
            parsed_v4.push(ip);
        }
        let mut parsed_v6 = Vec::with_capacity(ipv6.len());
        for raw in &ipv6 {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip: Ipv6Addr = trimmed.parse().map_err(|_| {
                DesktopError::InvalidInput(format!("invalid IPv6 DNS address `{trimmed}`"))
            })?;
            parsed_v6.push(ip);
        }
        windows_dns::validate_manual_adapter_ips(&parsed_v4, &parsed_v6)?;

        let target_adapters = if adapters.is_empty() {
            windows_dns::list_network_adapters()
                .await?
                .into_iter()
                .filter(|a| a.status.eq_ignore_ascii_case("Up"))
                .map(|a| a.name)
                .collect()
        } else {
            adapters
        };
        if target_adapters.is_empty() {
            return Err(DesktopError::InvalidInput(
                "no active network adapters specified or found".to_string(),
            ));
        }

        if self.is_test {
            return Ok("manual adapter DNS validated (test mode)".to_string());
        }

        let resp = self
            .send_elevated(HelperRequest::ApplyManualAdapterDns {
                adapters: target_adapters,
                v4: parsed_v4,
                v6: parsed_v6,
            })
            .await?;
        ensure_helper_ok(resp)
    }

    pub async fn restore_system_dns(&self) -> Result<String> {
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .system_nrpt_enabled = false;
            self.clear_split_wintun_state_if_active();
            self.emit_route_state();
            return Ok("system DNS restored (test mode)".to_string());
        }

        let resp = match self
            .send_elevated_if_running(HelperRequest::RestoreDns)
            .await
        {
            Ok(Some(resp)) => resp,
            Ok(None) => self.send_elevated(HelperRequest::RestoreDns).await?,
            Err(err) => {
                self.logger.push(
                    LogLevel::Warn,
                    "Elevated",
                    format!(
                        "Running elevated helper unreachable during RestoreDns ({err}); starting a fresh helper"
                    ),
                );
                self.send_elevated(HelperRequest::RestoreDns).await?
            }
        };
        let msg = ensure_helper_ok(resp)?;
        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .system_nrpt_enabled = false;
        self.clear_split_wintun_state_if_active();
        self.emit_route_state();
        Ok(msg)
    }

    pub async fn full_reset_dns_nrpt(&self) -> Result<String> {
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .system_nrpt_enabled = false;
            self.clear_split_wintun_state_if_active();
            self.emit_route_state();
            return Ok("full DNS and NRPT reset (test mode)".to_string());
        }

        let resp = self.send_elevated(HelperRequest::FullResetDns).await?;
        let msg = ensure_helper_ok(resp)?;
        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .system_nrpt_enabled = false;
        self.clear_split_wintun_state_if_active();
        self.emit_route_state();
        Ok(msg)
    }

    // -------------------------------------------------------------------------
    // Logs (Tab 4)
    // -------------------------------------------------------------------------

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.logger.snapshot()
    }

    pub fn clear_logs(&self) {
        self.logger.clear();
    }

    pub fn get_traffic_events(&self) -> Vec<TrafficEvent> {
        self.bridge.recent_traffic()
    }

    pub fn clear_traffic_events(&self) -> bool {
        self.bridge.clear_traffic();
        true
    }

    pub fn export_redacted_logs(&self, dest_path: Option<PathBuf>) -> Result<String> {
        let entries = self.logger.snapshot();
        let mut text = String::new();
        for e in entries {
            let line = format!(
                "[{}] [{:?}] [{}] {}\n",
                e.timestamp_ms, e.level, e.subsystem, e.message
            );
            text.push_str(&redact_secrets(&line));
        }

        if let Some(path) = dest_path {
            let raw = path.to_string_lossy().into_owned();
            let validated =
                validate_user_path_input(Some(raw), "export path", false)?.ok_or_else(|| {
                    DesktopError::InvalidInput("export path must not be empty".to_string())
                })?;
            write_atomic_bytes(&validated, text.as_bytes())?;
        }
        Ok(text)
    }

    // -------------------------------------------------------------------------
    // Diagnostics (Tab 5)
    // -------------------------------------------------------------------------

    pub async fn run_service_diagnostics_cmd(
        &self,
        service: AiService,
    ) -> Result<ServiceProbeResult> {
        let blocked = self.snapshot_config().blocked_countries;
        let port = self.bridge.bound_port();
        Ok(run_service_diagnostics(port, service, &blocked).await)
    }

    pub async fn run_client_audit_cmd(&self) -> Result<Vec<ClientAuditItem>> {
        let apps = self.scan_apps().await?;
        let shim_exe = self.resolve_shim_exe()?;
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();

        tokio::task::spawn_blocking(move || run_client_audit(&apps, &shim_exe, port, &backup_dir))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("client audit task failed: {e}")))
    }

    pub async fn run_system_conflict_scan_cmd(&self) -> Result<SystemConflictReport> {
        let port = self.bridge.bound_port();
        tokio::task::spawn_blocking(move || run_system_conflict_scan(port))
            .await
            .map_err(|e| {
                DesktopError::InvalidInput(format!("system conflict scan task failed: {e}"))
            })
    }

    // -------------------------------------------------------------------------
    // Lifecycle & Shutdown
    // -------------------------------------------------------------------------

    /// Cleanly terminates `XraySupervisor`, requests graceful `elevated-helper` teardown,
    /// clears owned Windows PAC/proxy environment settings, stops the local bridge listener,
    /// and halts the log event forwarder.
    pub async fn shutdown(&self) {
        let _ = self.log_forward_stop.send(true);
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
        }

        self.bridge.shutdown();
    }

    async fn replace_xray_sidecar(&self, new_xray: Option<XraySupervisor>) {
        let old = {
            let mut guard = self.xray_slot.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *guard, new_xray)
        };
        if let Some(mut sup) = old {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }
    }

    async fn stop_xray_sidecar(&self) {
        self.replace_xray_sidecar(None).await;
    }

    async fn send_elevated(&self, req: HelperRequest) -> Result<HelperResponse> {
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

    async fn send_elevated_if_running(&self, req: HelperRequest) -> Result<Option<HelperResponse>> {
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

    fn clear_split_wintun_state_if_active(&self) {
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

    async fn sync_elevated_runtime_if_active(&self) {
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

    fn resolve_install_dir(&self) -> Result<PathBuf> {
        let exe = std::env::current_exe()?;
        exe.parent().map(PathBuf::from).ok_or_else(|| {
            DesktopError::NotFound("unable to determine installation directory".to_string())
        })
    }

    fn resolve_shim_exe(&self) -> Result<PathBuf> {
        let dir = self.resolve_install_dir()?;
        let direct = dir.join("agent-ai-shim.exe");
        if direct.is_file() {
            return Ok(direct);
        }
        let local = self.paths.local_bin_dir().join("agent-ai-shim.exe");
        if local.is_file() {
            return Ok(local);
        }
        Err(DesktopError::NotFound(format!(
            "agent-ai-shim.exe not found in `{}` or `{}`",
            dir.display(),
            self.paths.local_bin_dir().display()
        )))
    }

    fn resolve_elevated_helper_exe(&self) -> Result<PathBuf> {
        let dir = self.resolve_install_dir()?;
        let direct = dir.join("agent-ai-elevated-helper.exe");
        if direct.is_file() {
            return Ok(direct);
        }
        let local = self
            .paths
            .local_bin_dir()
            .join("agent-ai-elevated-helper.exe");
        if local.is_file() {
            return Ok(local);
        }
        Err(DesktopError::NotFound(format!(
            "agent-ai-elevated-helper.exe not found in `{}`",
            dir.display()
        )))
    }

    fn update_profile_credentials(
        &self,
        profile_id: &str,
        username: Option<&str>,
        password: Option<&str>,
        existing_ref: Option<String>,
    ) -> Result<Option<String>> {
        let user = username.map(str::trim).unwrap_or("");
        let pass = password.map(str::trim).unwrap_or("");
        if user.is_empty() && pass.is_empty() {
            return Ok(existing_ref);
        }
        let key = format!("profile:{profile_id}:creds");
        self.secrets.put(&key, &format!("{user}:{pass}"))?;
        Ok(Some(key))
    }

    async fn resolve_initial_upstream(
        cfg: &AppConfig,
        secrets: &Arc<SecretStore>,
        paths: &AppPaths,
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

                let xray_bin = paths.local_bin_dir().join("xray.exe");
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

    fn label_for_profile_id(cfg: &AppConfig, profile_id: Option<&str>) -> String {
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
        }
    }
}

fn ensure_helper_ok(resp: HelperResponse) -> Result<String> {
    match resp {
        HelperResponse::Ok { message, .. } => Ok(message),
        HelperResponse::Err { message } => Err(DesktopError::InvalidInput(format!(
            "elevated helper error: {message}"
        ))),
    }
}

fn profile_to_view(profile: &ProxyProfile, active: bool) -> ProxyProfileView {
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
    }
}

fn xray_protocol_label(protocol: XrayProtocol) -> &'static str {
    match protocol {
        XrayProtocol::Vless => "vless",
        XrayProtocol::Vmess => "vmess",
        XrayProtocol::Trojan => "trojan",
        XrayProtocol::Shadowsocks => "ss",
    }
}

fn socks_scheme(version: SocksVersion) -> &'static str {
    match version {
        SocksVersion::V4 => "socks4",
        SocksVersion::V4a => "socks4a",
        SocksVersion::V5 => "socks5",
        SocksVersion::V5h => "socks5h",
        SocksVersion::V5s => "socks5s",
    }
}

fn build_socks_upstream(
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

fn extract_upstream_credentials(upstream: &UpstreamTarget) -> Option<ProxyCredentials> {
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

fn profile_secret_ref(kind: &ProfileKind) -> Option<&str> {
    match kind {
        ProfileKind::Http { secret_ref, .. } | ProfileKind::Socks { secret_ref, .. } => {
            secret_ref.as_deref()
        }
        ProfileKind::Xray {
            raw_uri_secret_ref, ..
        } => Some(raw_uri_secret_ref.as_str()),
        ProfileKind::Direct | ProfileKind::PublicPool | ProfileKind::SmartDnsOnly => None,
    }
}

fn load_secret_credentials(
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

fn collect_routing_domains(routing: &RoutingConfig) -> Vec<String> {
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

fn fallback_direct_id(cfg: &AppConfig) -> Option<String> {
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

fn is_test_loopback_url(raw_url: &str) -> bool {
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
            (lower.ends_with(".zip") || lower.ends_with(".msi") || lower.ends_with(".exe"))
                && !s.contains("..")
        })
    {
        return seg.to_string();
    }
    if let Some(ver) = latest_version.map(str::trim).filter(|s| !s.is_empty()) {
        let stripped = ver
            .strip_prefix('v')
            .or_else(|| ver.strip_prefix('V'))
            .unwrap_or(ver);
        return format!("AgentAIProxy-v{stripped}-windows-x64.zip");
    }
    "AgentAIProxy-windows-x64.zip".to_string()
}

fn extract_sidecar_binary_from_zip(
    zip_path: &Path,
    kind: SidecarKind,
    target_file_name: &str,
    dest_path: &Path,
) -> Result<()> {
    let file = std::fs::File::open(zip_path)?;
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
            SidecarKind::Wintun => norm.ends_with("amd64/wintun.dll") || norm == "wintun.dll",
            SidecarKind::Xray => rel_path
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
            return Ok(());
        }
    }

    Err(DesktopError::Archive(format!(
        "target binary `{target_file_name}` not found inside archive"
    )))
}

fn extract_zip_safely(zip_path: &Path, dest_dir: &Path) -> Result<()> {
    let file = std::fs::File::open(zip_path)?;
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
    }
    Ok(())
}

fn unwrap_single_root_dir(staging_dir: &Path) -> PathBuf {
    let Ok(entries) = std::fs::read_dir(staging_dir) else {
        return staging_dir.to_path_buf();
    };
    let items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    if items.len() == 1 && items[0].is_dir() && items[0].join("AgentAIProxy.exe").is_file() {
        items[0].clone()
    } else {
        staging_dir.to_path_buf()
    }
}

fn validate_user_path_input(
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

fn write_atomic_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        DesktopError::InvalidInput(format!("target path has no parent: {}", target.display()))
    })?;
    std::fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.tmp");
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    if let Err(err) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(DesktopError::Io(err));
    }
    Ok(())
}

fn require_non_empty_host(host: Option<&str>) -> Result<String> {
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

fn require_port(port: Option<u16>) -> Result<u16> {
    port.filter(|&p| p > 0)
        .ok_or_else(|| DesktopError::InvalidInput("port must be 1..=65535".to_string()))
}

fn generate_profile_id(prefix: &str, hint: &str) -> String {
    let slug = slugify_identifier(hint);
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = unix_millis_u64() % 100_000;
    format!("{prefix}-{slug}-{ts}{seq}")
}

fn slugify_identifier(input: &str) -> String {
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

fn percent_decode_simple(input: &str) -> String {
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

fn profile_remote_endpoint(kind: &ProfileKind) -> Option<(String, u16)> {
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
        ProfileKind::Direct | ProfileKind::SmartDnsOnly | ProfileKind::PublicPool => None,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim().trim_matches(['[', ']']);
    clean.eq_ignore_ascii_case("localhost") || clean == "127.0.0.1" || clean == "::1"
}

fn build_action_summary_message(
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
        if !p.configured_apps.is_empty() {
            parts.push(format!("настроены: {}", p.configured_apps.join(", ")));
        }
        if !p.failed_apps.is_empty() {
            parts.push(format!(
                "ошибок настройки приложений: {}",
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

fn unix_millis_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn parse_subscription_uris(body: &str) -> Vec<String> {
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

fn sidecar_transport_order(has_proxy_upstream: bool) -> &'static [bool] {
    if has_proxy_upstream {
        // When a tunnel/VLESS profile is active, prefer it first so ISP/TSPU throttling (e.g. 16 KB drop on wintun.net) is bypassed.
        &[true, false]
    } else {
        &[false]
    }
}

async fn download_archive_attempt(
    client: &reqwest::Client,
    url: &str,
    zip_tmp: &Path,
    expected_archive_sha256: &str,
) -> Result<()> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| DesktopError::Http(redact_secrets(&e.to_string())))?;

    if !resp.status().is_success() {
        return Err(DesktopError::Http(format!(
            "HTTP {}",
            resp.status().as_u16()
        )));
    }

    let write_res: Result<()> = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(zip_tmp)
            .await?;
        let mut total = 0usize;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| DesktopError::Http(redact_secrets(&format!("read error: {e}"))))?
        {
            total = total.saturating_add(chunk.len());
            if total > MAX_SIDECAR_ARCHIVE_BYTES {
                return Err(DesktopError::Archive(format!(
                    "sidecar archive exceeded {} bytes limit",
                    MAX_SIDECAR_ARCHIVE_BYTES
                )));
            }
            file.write_all(&chunk).await?;
        }
        file.sync_all().await?;
        Ok(())
    }
    .await;

    if let Err(err) = write_res {
        let _ = tokio::fs::remove_file(zip_tmp).await;
        return Err(err);
    }

    let zip_for_hash = zip_tmp.to_path_buf();
    let expected = expected_archive_sha256.to_string();
    let archive_res =
        tokio::task::spawn_blocking(move || verify_file_sha256(&zip_for_hash, &expected)).await;
    let archive_ok = match archive_res {
        Ok(Ok(ok)) => ok,
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(zip_tmp).await;
            return Err(e.into());
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(zip_tmp).await;
            return Err(DesktopError::Archive(format!(
                "archive hash verification task failed: {e}"
            )));
        }
    };
    if !archive_ok {
        let _ = tokio::fs::remove_file(zip_tmp).await;
        return Err(DesktopError::Archive(
            "SHA-256 verification failed for downloaded archive".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_ai_proxy_core::sidecars::file_sha256_hex;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn sidecar_transport_order_prefers_active_tunnel_before_direct() {
        assert_eq!(sidecar_transport_order(true), &[true, false]);
        assert_eq!(sidecar_transport_order(false), &[false]);
    }

    #[tokio::test]
    async fn download_archive_attempt_rejects_mid_body_truncation_and_cleans_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .read_timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        // 1. Server sends HTTP 200 with Content-Length: 65536, streams 16 KB, then drops connection.
        let truncated_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let truncated_addr = truncated_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = truncated_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let header =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(header).await;
                let partial = vec![b'X'; 16 * 1024];
                let _ = sock.write_all(&partial).await;
                let _ = sock.shutdown().await;
            }
        });

        let truncated_tmp = dir.path().join("truncated.zip.part");
        let err = download_archive_attempt(
            &client,
            &format!("http://{truncated_addr}/wintun.zip"),
            &truncated_tmp,
            "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
        )
        .await
        .expect_err("mid-body truncation after HTTP 200 must fail");
        assert!(
            !err.to_string().is_empty(),
            "error message should describe failed body read"
        );
        assert!(
            !truncated_tmp.exists(),
            "truncated partial archive should be cleaned up on failure"
        );

        // 2. Server sends complete body matching expected SHA-256.
        let full_payload = b"agent-ai-proxy-valid-sidecar-payload".to_vec();
        let ref_file = dir.path().join("expected.bin");
        std::fs::write(&ref_file, &full_payload).unwrap();
        let expected_sha = file_sha256_hex(&ref_file).unwrap();

        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let payload_len = full_payload.len();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = ok_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&full_payload).await;
                let _ = sock.shutdown().await;
            }
        });

        let ok_tmp = dir.path().join("ok.zip.part");
        download_archive_attempt(
            &client,
            &format!("http://{ok_addr}/wintun.zip"),
            &ok_tmp,
            &expected_sha,
        )
        .await
        .expect("complete response with matching SHA-256 should succeed");
        assert_eq!(
            std::fs::read(&ok_tmp).unwrap(),
            b"agent-ai-proxy-valid-sidecar-payload"
        );
    }
}

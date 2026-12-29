use std::collections::BTreeMap;
use std::path::PathBuf;

use agent_ai_proxy_app_manager::antigravity::ClientSwitchStatus;
use agent_ai_proxy_app_manager::external_proxies::DiscoveredExternalProxy;
use agent_ai_proxy_app_manager::recovery::{RecoveryOptions, RecoveryReport, recover_internet};
use agent_ai_proxy_app_manager::updater::UpdateStatus;
use agent_ai_proxy_app_manager::{
    AppFamily, apply_app_overrides, load_app_overrides_file, load_custom_apps_file,
    scan_installed_apps,
};
use agent_ai_proxy_core::{
    AiService, AiServiceGroup, AntigravityAccount, AppPaths, AutostartBypassMode, DpiStrategy,
    RoutingConfig, SidecarKind, ThemeMode, UiMode,
};
use agent_ai_proxy_net_engine::autoroute::AutoRouteAttempt;
use agent_ai_proxy_net_engine::dpi_probe::{DpiProbeReport, DpiStrategyProbeResult};
use agent_ai_proxy_net_engine::probe::ServiceProbeResult;
use serde::{Deserialize, Serialize};

use crate::{DesktopError, Result};

/// Tauri event channel names emitted to the frontend.
pub const EVENT_LOG_ENTRY: &str = "log-entry";
pub const EVENT_AUTOROUTE_PROGRESS: &str = "autoroute-progress";
pub const EVENT_TUNNEL_SCAN_PROGRESS: &str = "tunnel-scan-progress";
pub const EVENT_DNS_BENCH_PROGRESS: &str = "dns-bench-progress";
pub const EVENT_ROUTE_STATE_CHANGED: &str = "route-state-changed";
pub const EVENT_UPDATE_STATUS: &str = "update-status";
pub const EVENT_OPEN_UPDATE_MODAL: &str = "open-update-modal";
pub const EVENT_TRAFFIC_EVENT: &str = "traffic-event";
pub const EVENT_DEEP_SWEEP_PROGRESS: &str = "deep-sweep-progress";

/// Parsed startup CLI mode handled before constructing the Tauri GUI window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    RunGui { minimized: bool, autostart: bool },
    Recover { dry_run: bool },
    RecoverProxyOnBoot,
}

/// Parses `AgentAIProxy.exe` CLI flags (`--minimized`, `--autostart`, `--recover [--dry-run]`,
/// `--recover-proxy-on-boot`).
pub fn parse_cli_args(args: &[String]) -> Result<CliCommand> {
    let mut minimized = false;
    let mut autostart = false;
    let mut recover = false;
    let mut dry_run = false;
    let mut recover_proxy_on_boot = false;

    for raw in args {
        match raw.as_str() {
            "--minimized" => minimized = true,
            "--autostart" => autostart = true,
            "--recover" => recover = true,
            "--dry-run" => dry_run = true,
            "--recover-proxy-on-boot" => recover_proxy_on_boot = true,
            other => {
                return Err(DesktopError::InvalidInput(format!(
                    "unknown CLI flag `{other}` (supported: --minimized, --autostart, --recover [--dry-run], --recover-proxy-on-boot)"
                )));
            }
        }
    }

    if recover_proxy_on_boot {
        if minimized || autostart || recover || dry_run {
            return Err(DesktopError::InvalidInput(
                "`--recover-proxy-on-boot` cannot be combined with other CLI flags".to_string(),
            ));
        }
        return Ok(CliCommand::RecoverProxyOnBoot);
    }

    if dry_run && !recover {
        return Err(DesktopError::InvalidInput(
            "`--dry-run` may only be combined with `--recover`".to_string(),
        ));
    }

    if autostart && recover {
        return Err(DesktopError::InvalidInput(
            "`--autostart` may not be combined with `--recover`".to_string(),
        ));
    }

    if recover {
        Ok(CliCommand::Recover { dry_run })
    } else {
        Ok(CliCommand::RunGui {
            minimized,
            autostart,
        })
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
    #[serde(default)]
    pub proxy_all_foreign: bool,
    #[serde(default)]
    pub bridge_paused: bool,
    #[serde(default)]
    pub kill_switch_enabled: bool,
    #[serde(default)]
    pub kill_switch_tripped: bool,
    #[serde(default)]
    pub route_ready: bool,
    #[serde(default)]
    pub route_pinned: bool,
}

/// Structured result of manual Windows adapter DNS application (with rollback details on error).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualDnsApplyResult {
    pub applied: bool,
    pub applied_adapters: Vec<String>,
    pub rolled_back: bool,
    pub rollback_succeeded: Option<bool>,
    pub rollback_error: Option<String>,
    pub message: String,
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

/// Windows autostart configuration returned to and updated by the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutostartSettingsView {
    pub enabled: bool,
    pub bypass_mode: AutostartBypassMode,
    pub minimized: bool,
}

/// Returns the compile-time OS platform identifier exposed to the UI (`"windows"`, `"linux"`, or `"macos"`).
pub fn current_platform() -> String {
    if cfg!(target_os = "linux") {
        "linux".to_string()
    } else if cfg!(target_os = "macos") {
        "macos".to_string()
    } else {
        "windows".to_string()
    }
}

/// Health state of an AI provider group's route (either following main or an independent override).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRouteHealthState {
    FollowingMain,
    Starting,
    Healthy,
    Degraded,
    Failed,
    Paused,
    SmartDns,
}

/// Live per-provider service route status exposed in `AppStateSnapshot` and `probe_service_route`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRouteStatusEntry {
    pub group: AiServiceGroup,
    pub profile_id: Option<String>,
    pub profile_name: String,
    pub state: ServiceRouteHealthState,
    pub exit_country: Option<String>,
    pub exit_ip: Option<String>,
    pub latency_ms: Option<u32>,
    pub detail: Option<String>,
    pub last_checked_ms: Option<u64>,
}

/// Rolling 1-hour and 24-hour probe stability metrics for a proxy profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeStabilityEntry {
    pub profile_id: String,
    pub uptime_1h_pct: Option<u8>,
    pub samples_1h: u32,
    pub uptime_24h_pct: Option<u8>,
    pub samples_24h: u32,
}

/// Aggregate application state returned by `get_app_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppStateSnapshot {
    pub version: String,
    #[serde(default = "current_platform")]
    pub platform: String,
    pub theme: ThemeMode,
    #[serde(default)]
    pub ui_mode: UiMode,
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
    #[serde(default)]
    pub autostart_enabled: bool,
    #[serde(default)]
    pub autostart_bypass_mode: AutostartBypassMode,
    #[serde(default)]
    pub autostart_minimized: bool,
    #[serde(default)]
    pub service_route_overrides: BTreeMap<AiServiceGroup, String>,
    #[serde(default)]
    pub service_route_statuses: Vec<ServiceRouteStatusEntry>,
    #[serde(default)]
    pub node_stability: Vec<NodeStabilityEntry>,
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

/// Summary of Windows system routing, extension sync, and existing app checks applied after a route check passes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchPrepSummary {
    pub pac_enabled: bool,
    pub pac_note: Option<String>,
    #[serde(default)]
    pub proxy_env_enabled: bool,
    #[serde(default)]
    pub proxy_env_note: Option<String>,
    #[serde(default)]
    pub extension_synced: bool,
    #[serde(default)]
    pub wintun_enabled: bool,
    #[serde(default)]
    pub wintun_note: Option<String>,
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

/// Result of checking a single AI service endpoint live through the local proxy bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelServiceCheckItem {
    pub service: AiService,
    pub label: String,
    pub ok: bool,
    pub http_status: Option<u16>,
    pub latency_ms: u32,
    pub geo_blocked: bool,
    pub summary_ru: String,
    pub technical_detail: String,
}

/// Result of checking live AI model responses without reconnecting or restarting Xray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelResponseCheckResult {
    pub ok: bool,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub checked_at_ms: u64,
    pub items: Vec<ModelServiceCheckItem>,
}

/// Result of importing a settings/profiles JSON bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportBundleReport {
    pub imported_profiles: usize,
    pub updated_profiles: usize,
    pub imported_domains: usize,
    pub included_secrets: bool,
}

/// Health report for Windows NRPT effective DNS routing into Fake-IP `198.18.0.0/15`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NrptHealthStatus {
    pub rules_present: bool,
    pub effective: bool,
    pub test_domain: String,
    pub resolved_ips: Vec<String>,
    pub summary_ru: String,
    pub technical_detail: String,
}

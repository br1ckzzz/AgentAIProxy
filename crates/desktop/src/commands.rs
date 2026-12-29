use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use agent_ai_proxy_app_manager::diagnostics::{
    ClientAuditItem, DiagnosticsReport, SystemConflictReport,
};
use agent_ai_proxy_app_manager::recovery::RecoveryReport;
use agent_ai_proxy_app_manager::updater::UpdateStatus;
use agent_ai_proxy_app_manager::{AppEntry, RollbackReport, SetupReport, VerifyReport};
use agent_ai_proxy_core::{
    AiService, AiServiceGroup, AntigravityAccount, AutostartBypassMode, DnsServerConfig,
    DpiStrategy, LogEntry, RoutingConfig, SidecarKind, ThemeMode, UiMode, redact_secrets,
};
use agent_ai_proxy_dns_engine::DnsBenchRow;
use agent_ai_proxy_net_engine::TrafficEvent;
use agent_ai_proxy_net_engine::autoroute::{
    AutoRouteResult, DeepSweepRecommendation, DeepSweepResult,
};
use agent_ai_proxy_net_engine::finder::VerifiedTunnel;
use agent_ai_proxy_net_engine::probe::{EndpointProbeDetail, ServiceProbeResult};
use tauri::State;

use crate::state::{
    ActionRouteResult, AntigravitySwitchResult, AppCoordinator, AppStateSnapshot,
    AutostartSettingsView, CustomAppInput, DpiProbeReportView, ExternalProxyScanResult,
    ImportBundleReport, ManualDnsApplyResult, ModelResponseCheckResult, NrptHealthStatus,
    ProfilePingResult, ProxyProfileView, RouteStateSnapshot, SaveProfileInput,
    ServiceRouteStatusEntry, SidecarStatus, SubscriptionRefreshResult, SubscriptionView,
};

type CmdResult<T> = std::result::Result<T, String>;

fn map_err(err: crate::DesktopError) -> String {
    redact_secrets(&err.to_string())
}

// =============================================================================
// General & Updates (7 commands)
// =============================================================================

#[tauri::command]
pub async fn get_app_state(state: State<'_, Arc<AppCoordinator>>) -> CmdResult<AppStateSnapshot> {
    Ok(state.get_app_state().await)
}

#[tauri::command]
pub async fn set_theme(
    state: State<'_, Arc<AppCoordinator>>,
    theme: ThemeMode,
) -> CmdResult<ThemeMode> {
    state.set_theme(theme).map_err(map_err)
}

#[tauri::command]
pub async fn set_ui_mode(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<AppCoordinator>>,
    mode: UiMode,
) -> CmdResult<UiMode> {
    state.suppress_window_resize_tracking(std::time::Duration::from_millis(450));
    let saved = state.set_ui_mode(mode).map_err(map_err)?;
    let sz = state.window_size_for_mode(saved);
    let _ = window.set_size(tauri::LogicalSize::new(
        f64::from(sz.width),
        f64::from(sz.height),
    ));
    Ok(saved)
}

#[tauri::command]
pub async fn check_model_response_live(
    state: State<'_, Arc<AppCoordinator>>,
    service: Option<AiService>,
) -> CmdResult<ModelResponseCheckResult> {
    state
        .check_model_response_live(service)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn export_settings_bundle(
    state: State<'_, Arc<AppCoordinator>>,
    include_secrets: bool,
    dest_path: Option<String>,
) -> CmdResult<String> {
    let dest = dest_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    state
        .export_settings_bundle(include_secrets, dest)
        .map_err(map_err)
}

#[tauri::command]
pub async fn import_settings_bundle(
    state: State<'_, Arc<AppCoordinator>>,
    path: String,
) -> CmdResult<ImportBundleReport> {
    state.import_settings_bundle(&path).map_err(map_err)
}

#[tauri::command]
pub async fn check_nrpt_effective(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<NrptHealthStatus> {
    state.check_nrpt_effective().await.map_err(map_err)
}

#[tauri::command]
pub async fn set_autostart_settings(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
    bypass_mode: AutostartBypassMode,
    minimized: bool,
) -> CmdResult<AutostartSettingsView> {
    state
        .set_autostart_settings(enabled, bypass_mode, minimized)
        .map_err(map_err)
}

#[tauri::command]
pub async fn set_check_prereleases(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<bool> {
    state.set_check_prereleases(enabled).map_err(map_err)
}

#[tauri::command]
pub async fn check_updates(
    state: State<'_, Arc<AppCoordinator>>,
    include_prereleases: Option<bool>,
) -> CmdResult<UpdateStatus> {
    state
        .check_updates(include_prereleases)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn download_and_apply_update(
    state: State<'_, Arc<AppCoordinator>>,
    asset_url: Option<String>,
    checksums_url: Option<String>,
    latest_version: Option<String>,
) -> CmdResult<String> {
    state
        .download_and_apply_update(asset_url, checksums_url, latest_version)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn save_github_pat(
    state: State<'_, Arc<AppCoordinator>>,
    pat: Option<String>,
) -> CmdResult<bool> {
    state.save_github_pat(pat).map_err(map_err)
}

#[tauri::command]
pub async fn recover_internet(
    state: State<'_, Arc<AppCoordinator>>,
    dry_run: Option<bool>,
) -> CmdResult<RecoveryReport> {
    state
        .recover_internet_cmd(dry_run.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn download_sidecar(
    state: State<'_, Arc<AppCoordinator>>,
    kind: SidecarKind,
) -> CmdResult<SidecarStatus> {
    state.download_sidecar(kind).await.map_err(map_err)
}

// =============================================================================
// Apps — Tab 1 (8 commands)
// =============================================================================

#[tauri::command]
pub async fn scan_apps(state: State<'_, Arc<AppCoordinator>>) -> CmdResult<Vec<AppEntry>> {
    state.scan_apps().await.map_err(map_err)
}

#[tauri::command]
pub async fn add_custom_app(
    state: State<'_, Arc<AppCoordinator>>,
    input: CustomAppInput,
) -> CmdResult<AppEntry> {
    state.add_custom_app(input).map_err(map_err)
}

#[tauri::command]
pub async fn remove_custom_app(
    state: State<'_, Arc<AppCoordinator>>,
    app_id: String,
) -> CmdResult<bool> {
    state.remove_custom_app(&app_id).map_err(map_err)
}

#[tauri::command]
pub async fn update_app_paths(
    state: State<'_, Arc<AppCoordinator>>,
    app_id: String,
    exe_path: Option<String>,
    config_path: Option<String>,
    reset: Option<bool>,
) -> CmdResult<AppEntry> {
    state
        .update_app_paths(&app_id, exe_path, config_path, reset.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn pick_file(
    window: tauri::WebviewWindow,
    filter_kind: Option<String>,
    initial_path: Option<String>,
) -> CmdResult<Option<String>> {
    #[cfg(windows)]
    let owner_hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let owner_hwnd: Option<isize> = {
        let _ = &window;
        None
    };
    AppCoordinator::pick_file_cmd(filter_kind, initial_path, owner_hwnd)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn launch_app(state: State<'_, Arc<AppCoordinator>>, app_id: String) -> CmdResult<u32> {
    state.launch_app(&app_id).await.map_err(map_err)
}

#[tauri::command]
pub async fn setup_app(
    state: State<'_, Arc<AppCoordinator>>,
    app_id: String,
) -> CmdResult<SetupReport> {
    state.setup_app_cmd(&app_id).await.map_err(map_err)
}

#[tauri::command]
pub async fn rollback_app(
    state: State<'_, Arc<AppCoordinator>>,
    app_id: String,
) -> CmdResult<RollbackReport> {
    state.rollback_app_cmd(&app_id).await.map_err(map_err)
}

#[tauri::command]
pub async fn verify_repair_app(
    state: State<'_, Arc<AppCoordinator>>,
    app_id: String,
    repair: Option<bool>,
) -> CmdResult<VerifyReport> {
    state
        .verify_repair_app_cmd(&app_id, repair.unwrap_or(true))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn set_block_updaters(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<bool> {
    state.set_block_updaters(enabled).await.map_err(map_err)
}

#[tauri::command]
pub async fn set_app_launch_options(
    state: State<'_, Arc<AppCoordinator>>,
    app_id: String,
    chromium_flag_only: bool,
) -> CmdResult<AppEntry> {
    state
        .set_app_launch_options(&app_id, chromium_flag_only)
        .await
        .map_err(map_err)
}

// =============================================================================
// Connection & Routing — Tab 2 (18 commands)
// =============================================================================

#[tauri::command]
pub async fn list_profiles(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<ProxyProfileView>> {
    Ok(state.list_profiles())
}

#[tauri::command]
pub async fn import_profile_uri(
    state: State<'_, Arc<AppCoordinator>>,
    uri: String,
) -> CmdResult<String> {
    state.import_uri(&uri).await.map_err(map_err)
}

#[tauri::command]
pub async fn save_profile(
    state: State<'_, Arc<AppCoordinator>>,
    input: SaveProfileInput,
) -> CmdResult<ProxyProfileView> {
    state.save_profile(input).await.map_err(map_err)
}

#[tauri::command]
pub async fn delete_profile(
    state: State<'_, Arc<AppCoordinator>>,
    profile_id: String,
) -> CmdResult<bool> {
    state.delete_profile(&profile_id).await.map_err(map_err)
}

#[tauri::command]
pub async fn activate_profile(
    state: State<'_, Arc<AppCoordinator>>,
    profile_id: String,
) -> CmdResult<RouteStateSnapshot> {
    state.activate_profile(&profile_id).await.map_err(map_err)
}

#[tauri::command]
pub async fn activate_and_verify_profile(
    state: State<'_, Arc<AppCoordinator>>,
    profile_id: String,
    service: AiService,
    auto_apply_launch: Option<bool>,
) -> CmdResult<ActionRouteResult> {
    state
        .activate_and_verify_profile(&profile_id, service, auto_apply_launch.unwrap_or(true))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn run_auto_route(
    state: State<'_, Arc<AppCoordinator>>,
    service: AiService,
    public_pool_enabled: Option<bool>,
) -> CmdResult<AutoRouteResult> {
    state
        .run_auto_route(service, public_pool_enabled)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn run_auto_route_and_prepare(
    state: State<'_, Arc<AppCoordinator>>,
    service: AiService,
    public_pool_enabled: Option<bool>,
    auto_apply_launch: Option<bool>,
) -> CmdResult<ActionRouteResult> {
    state
        .run_auto_route_and_prepare(
            service,
            public_pool_enabled,
            auto_apply_launch.unwrap_or(true),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn scan_public_tunnels(
    state: State<'_, Arc<AppCoordinator>>,
    service: AiService,
    force_fresh: Option<bool>,
) -> CmdResult<Vec<VerifiedTunnel>> {
    state
        .scan_public_tunnels(service, force_fresh.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn set_dpi_strategy(
    state: State<'_, Arc<AppCoordinator>>,
    strategy: DpiStrategy,
) -> CmdResult<DpiStrategy> {
    state.set_dpi_strategy(strategy).await.map_err(map_err)
}

#[tauri::command]
pub async fn apply_strategy_and_scan(
    state: State<'_, Arc<AppCoordinator>>,
    strategy: DpiStrategy,
    service: AiService,
    auto_apply_launch: Option<bool>,
) -> CmdResult<ActionRouteResult> {
    state
        .apply_strategy_and_scan(strategy, service, auto_apply_launch.unwrap_or(true))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn probe_dpi_strategies(
    state: State<'_, Arc<AppCoordinator>>,
    host: Option<String>,
) -> CmdResult<DpiProbeReportView> {
    state.probe_dpi_strategies(host).await.map_err(map_err)
}

#[tauri::command]
pub async fn probe_and_apply_dpi(
    state: State<'_, Arc<AppCoordinator>>,
    service: AiService,
    auto_apply_launch: Option<bool>,
) -> CmdResult<ActionRouteResult> {
    state
        .probe_and_apply_dpi(service, auto_apply_launch.unwrap_or(true))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn toggle_windows_pac(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<bool> {
    state.toggle_windows_pac(enabled).await.map_err(map_err)
}

#[tauri::command]
pub async fn toggle_split_wintun(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<bool> {
    state.toggle_split_wintun(enabled).await.map_err(map_err)
}

#[tauri::command]
pub async fn toggle_windows_proxy_env(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<bool> {
    state
        .toggle_windows_proxy_env(enabled)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn export_browser_extension(
    state: State<'_, Arc<AppCoordinator>>,
    dest_dir: Option<String>,
) -> CmdResult<String> {
    state
        .export_browser_extension_cmd(dest_dir)
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(map_err)
}

#[tauri::command]
pub async fn save_routing_rules(
    state: State<'_, Arc<AppCoordinator>>,
    routing: RoutingConfig,
    public_sources: Option<Vec<String>>,
    blocked_countries: Option<Vec<String>>,
    wintun_allowed_exes: Option<Vec<String>>,
    public_pool_enabled: Option<bool>,
) -> CmdResult<RoutingConfig> {
    state
        .save_routing_rules(
            routing,
            public_sources,
            blocked_countries,
            wintun_allowed_exes,
            public_pool_enabled,
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn set_proxy_all_foreign(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<RouteStateSnapshot> {
    state.set_proxy_all_foreign(enabled).await.map_err(map_err)
}

#[tauri::command]
pub async fn set_bridge_connected(
    state: State<'_, Arc<AppCoordinator>>,
    connected: bool,
) -> CmdResult<RouteStateSnapshot> {
    state.set_bridge_connected(connected).await.map_err(map_err)
}

#[tauri::command]
pub async fn set_kill_switch(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<RouteStateSnapshot> {
    state.set_kill_switch(enabled).await.map_err(map_err)
}

#[tauri::command]
pub async fn set_route_pinned(
    state: State<'_, Arc<AppCoordinator>>,
    pinned: bool,
) -> CmdResult<RouteStateSnapshot> {
    state.set_route_pinned(pinned).await.map_err(map_err)
}

#[tauri::command]
pub async fn set_service_route_override(
    state: State<'_, Arc<AppCoordinator>>,
    group: AiServiceGroup,
    profile_id: Option<String>,
) -> CmdResult<BTreeMap<AiServiceGroup, String>> {
    state
        .set_service_route_override(group, profile_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn set_service_route_config(
    state: State<'_, Arc<AppCoordinator>>,
    group: AiServiceGroup,
    profile_id: Option<String>,
    dns_server_id: Option<String>,
    dpi_strategy: Option<DpiStrategy>,
) -> CmdResult<ServiceRouteStatusEntry> {
    state
        .set_service_route_config(group, profile_id, dns_server_id, dpi_strategy)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn auto_route_service_group(
    state: State<'_, Arc<AppCoordinator>>,
    group: AiServiceGroup,
) -> CmdResult<ServiceRouteStatusEntry> {
    state.auto_route_service_group(group).await.map_err(map_err)
}

#[tauri::command]
pub async fn run_deep_strategy_sweep(
    state: State<'_, Arc<AppCoordinator>>,
    include_public_pool: Option<bool>,
) -> CmdResult<DeepSweepResult> {
    state
        .run_deep_strategy_sweep(include_public_pool.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn apply_deep_sweep_result(
    state: State<'_, Arc<AppCoordinator>>,
    recommendation: DeepSweepRecommendation,
) -> CmdResult<RouteStateSnapshot> {
    state
        .apply_deep_sweep_result(recommendation)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn probe_service_route(
    state: State<'_, Arc<AppCoordinator>>,
    group: AiServiceGroup,
) -> CmdResult<ServiceRouteStatusEntry> {
    state.probe_service_route(group).await.map_err(map_err)
}

#[tauri::command]
pub async fn save_bridge_ports(
    state: State<'_, Arc<AppCoordinator>>,
    bridge_port: Option<u16>,
    socks_port: Option<u16>,
) -> CmdResult<AppStateSnapshot> {
    state
        .save_bridge_ports(bridge_port, socks_port)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn list_subscriptions(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<SubscriptionView>> {
    Ok(state.list_subscriptions())
}

#[tauri::command]
pub async fn add_subscription(
    state: State<'_, Arc<AppCoordinator>>,
    name: String,
    url: String,
) -> CmdResult<SubscriptionRefreshResult> {
    state.add_subscription(&name, &url).await.map_err(map_err)
}

#[tauri::command]
pub async fn refresh_subscription(
    state: State<'_, Arc<AppCoordinator>>,
    subscription_id: String,
) -> CmdResult<SubscriptionRefreshResult> {
    state
        .refresh_subscription(&subscription_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn delete_subscription(
    state: State<'_, Arc<AppCoordinator>>,
    subscription_id: String,
    remove_profiles: Option<bool>,
) -> CmdResult<bool> {
    state
        .delete_subscription(&subscription_id, remove_profiles.unwrap_or(true))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn ping_all_profiles(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<ProfilePingResult>> {
    state.ping_all_profiles().await.map_err(map_err)
}

// =============================================================================
// DNS — Tab 3 (10 commands)
// =============================================================================

#[tauri::command]
pub async fn list_dns_servers(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<DnsServerConfig>> {
    Ok(state.list_dns_servers())
}

#[tauri::command]
pub async fn save_custom_dns(
    state: State<'_, Arc<AppCoordinator>>,
    server: DnsServerConfig,
) -> CmdResult<DnsServerConfig> {
    state.save_custom_dns(server).await.map_err(map_err)
}

#[tauri::command]
pub async fn delete_custom_dns(
    state: State<'_, Arc<AppCoordinator>>,
    server_id: String,
) -> CmdResult<()> {
    state.delete_custom_dns(&server_id).await.map_err(map_err)
}

#[tauri::command]
pub async fn import_mobileconfig(
    state: State<'_, Arc<AppCoordinator>>,
    path: Option<String>,
    content_base64: Option<String>,
) -> CmdResult<Vec<DnsServerConfig>> {
    state
        .import_mobileconfig_cmd(path, content_base64)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn select_active_dns(
    state: State<'_, Arc<AppCoordinator>>,
    server_id: String,
) -> CmdResult<String> {
    state.select_active_dns(&server_id).await.map_err(map_err)
}

#[tauri::command]
pub async fn run_dns_benchmark(
    state: State<'_, Arc<AppCoordinator>>,
    server_ids: Option<Vec<String>>,
    verify_api: Option<bool>,
) -> CmdResult<Vec<DnsBenchRow>> {
    state
        .run_dns_benchmark_cmd(server_ids, verify_api.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn toggle_system_nrpt(
    state: State<'_, Arc<AppCoordinator>>,
    enabled: bool,
) -> CmdResult<bool> {
    state.toggle_system_nrpt(enabled).await.map_err(map_err)
}

#[tauri::command]
pub async fn apply_manual_adapter_dns(
    state: State<'_, Arc<AppCoordinator>>,
    adapters: Vec<String>,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
) -> CmdResult<ManualDnsApplyResult> {
    state
        .apply_manual_adapter_dns_cmd(adapters, ipv4, ipv6)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn restore_system_dns(state: State<'_, Arc<AppCoordinator>>) -> CmdResult<String> {
    state.restore_system_dns().await.map_err(map_err)
}

#[tauri::command]
pub async fn full_reset_dns_nrpt(state: State<'_, Arc<AppCoordinator>>) -> CmdResult<String> {
    state.full_reset_dns_nrpt().await.map_err(map_err)
}

// =============================================================================
// Logs — Tab 4 (3 commands)
// =============================================================================

#[tauri::command]
pub async fn get_logs(state: State<'_, Arc<AppCoordinator>>) -> CmdResult<Vec<LogEntry>> {
    Ok(state.get_logs())
}

#[tauri::command]
pub async fn clear_logs(state: State<'_, Arc<AppCoordinator>>) -> CmdResult<()> {
    state.clear_logs();
    Ok(())
}

#[tauri::command]
pub async fn export_redacted_logs(
    state: State<'_, Arc<AppCoordinator>>,
    dest_path: Option<String>,
) -> CmdResult<String> {
    let dest = dest_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    state.export_redacted_logs(dest).map_err(map_err)
}

#[tauri::command]
pub async fn get_traffic_events(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<TrafficEvent>> {
    Ok(state.get_traffic_events())
}

#[tauri::command]
pub async fn clear_traffic_events(state: State<'_, Arc<AppCoordinator>>) -> CmdResult<bool> {
    Ok(state.clear_traffic_events())
}

// =============================================================================
// Diagnostics — Tab 5 (3 commands)
// =============================================================================

#[tauri::command]
pub async fn run_service_diagnostics(
    state: State<'_, Arc<AppCoordinator>>,
    service: AiService,
) -> CmdResult<ServiceProbeResult> {
    state
        .run_service_diagnostics_cmd(service)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn run_client_audit(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<ClientAuditItem>> {
    state.run_client_audit_cmd().await.map_err(map_err)
}

#[tauri::command]
pub async fn run_system_conflict_scan(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<SystemConflictReport> {
    state.run_system_conflict_scan_cmd().await.map_err(map_err)
}

#[tauri::command]
pub async fn run_full_diagnostics(
    state: State<'_, Arc<AppCoordinator>>,
    service: AiService,
) -> CmdResult<DiagnosticsReport> {
    state
        .run_full_diagnostics_cmd(service)
        .await
        .map_err(map_err)
}

// =============================================================================
// Antigravity Accounts & Quotas (7 commands)
// =============================================================================

#[tauri::command]
pub async fn check_antigravity_preflight(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<EndpointProbeDetail> {
    Ok(state.check_antigravity_preflight().await)
}

#[tauri::command]
pub async fn scan_external_vpn_proxies(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<ExternalProxyScanResult> {
    state.scan_external_vpn_proxies().await.map_err(map_err)
}

#[tauri::command]
pub async fn list_antigravity_accounts(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<AntigravityAccount>> {
    Ok(state.list_antigravity_accounts().await)
}

#[tauri::command]
pub async fn capture_current_antigravity_account(
    state: State<'_, Arc<AppCoordinator>>,
    target: Option<String>,
) -> CmdResult<AntigravityAccount> {
    state
        .capture_current_antigravity_account(target.as_deref().unwrap_or("auto"))
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn import_antigravity_tools_accounts(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<AntigravityAccount>> {
    state
        .import_antigravity_tools_accounts()
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn scan_all_antigravity_accounts(
    state: State<'_, Arc<AppCoordinator>>,
) -> CmdResult<Vec<AntigravityAccount>> {
    state.scan_all_antigravity_accounts().await.map_err(map_err)
}

#[tauri::command]
pub async fn import_antigravity_accounts_from_path(
    state: State<'_, Arc<AppCoordinator>>,
    path: String,
) -> CmdResult<Vec<AntigravityAccount>> {
    state
        .import_antigravity_accounts_from_path(&path)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn switch_antigravity_account(
    state: State<'_, Arc<AppCoordinator>>,
    account_id: String,
    target: Option<String>,
    allow_restart_fallback: Option<bool>,
) -> CmdResult<AntigravitySwitchResult> {
    state
        .switch_antigravity_account(
            &account_id,
            target.as_deref().unwrap_or("classic"),
            allow_restart_fallback.unwrap_or(true),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn refresh_antigravity_quotas(
    state: State<'_, Arc<AppCoordinator>>,
    account_id: Option<String>,
) -> CmdResult<Vec<AntigravityAccount>> {
    state
        .refresh_antigravity_quotas(account_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn delete_antigravity_account(
    state: State<'_, Arc<AppCoordinator>>,
    account_id: String,
) -> CmdResult<bool> {
    state
        .delete_antigravity_account(&account_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
pub async fn save_antigravity_oauth_client(
    state: State<'_, Arc<AppCoordinator>>,
    client_id: Option<String>,
    client_secret: Option<String>,
) -> CmdResult<bool> {
    state
        .save_antigravity_oauth_client(client_id, client_secret)
        .await
        .map_err(map_err)
}

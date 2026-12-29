// Exact TypeScript DTOs & enums mirroring Rust serde contracts across
// crates/core, crates/dns-engine, crates/net-engine, crates/app-manager, and crates/desktop.

export type ThemeMode = "system" | "dark" | "light";

export type UiMode = "simple" | "extended";

export type AiService = "antigravity" | "gemini" | "codex" | "claude" | "cursor";

export type AiServiceGroup = "google" | "open_ai" | "anthropic" | "cursor";

export type SidecarKind = "xray" | "wintun" | "wireproxy" | "usque";

export type AppFamily =
  | "antigravity"
  | "vs_code"
  | "cursor"
  | "windsurf"
  | "vscodium"
  | "codex"
  | "claude"
  | "gemini"
  | "open_code"
  | "jet_brains"
  | "git"
  | "custom";

export type DnsProtocol = "doh" | "dot" | "doq" | "udp" | "tcp";

export type DnsRoutingScope =
  | { scope: "global_ai_domains" }
  | { scope: "specific_domains"; domains: string[] }
  | { scope: "fallback_only" };

export interface DnsServerConfig {
  id: string;
  name: string;
  protocol: DnsProtocol;
  endpoint: string;
  bootstrap_ips: string[];
  port: number | null;
  sni_override: string | null;
  use_dpi_desync: boolean;
  routing_scope: DnsRoutingScope;
  built_in: boolean;
}

export type DnsVerdict = "good" | "slow" | "flaky" | "bogus" | "dead";

export interface DnsBenchRow {
  server_id: string;
  name: string;
  rtt_median_ms: number | null;
  tls_ms: number | null;
  availability: number;
  bogus: boolean;
  api_ok: boolean | null;
  verdict: DnsVerdict;
  resolved_sample: string[];
  detail: string;
}

export type DpiStrategy =
  | { mode: "off" }
  | { mode: "tls_record_split" }
  | { mode: "tls_record_multi_chunk"; chunk_size: number }
  | { mode: "tcp_multi_split"; delay_ms: number }
  | { mode: "auto_combo" }
  | { mode: "external_packet_engine"; preset: string };

export type DomainMatchKind = "exact" | "suffix" | "keyword";

export interface DomainRule {
  pattern: string;
  kind: DomainMatchKind;
}

export interface RoutingConfig {
  ai_domains: DomainRule[];
  custom_proxy_domains: DomainRule[];
  direct_bypass_domains: DomainRule[];
  smart_dns_domains: DomainRule[];
  tspu_assist_domains?: DomainRule[];
  updater_domains: DomainRule[];
  block_updater_domains: boolean;
  proxy_all_foreign?: boolean;
  service_dpi_overrides?: Partial<Record<AiServiceGroup, DpiStrategy>>;
  service_dns_overrides?: Partial<Record<AiServiceGroup, string>>;
}

export type LogLevel = "TRACE" | "DEBUG" | "INFO" | "WARN" | "ERROR";

export interface LogEntry {
  id: number;
  timestamp_ms: number;
  level: LogLevel;
  subsystem: string;
  message: string;
}

export type ProfileKind =
  | { type: "direct" }
  | { type: "smart_dns_only" }
  | { type: "public_pool" }
  | { type: "built_in_warp" }
  | { type: string; [key: string]: unknown };

export type ServiceRouteHealthState =
  | "following_main"
  | "starting"
  | "healthy"
  | "degraded"
  | "failed"
  | "paused"
  | "smart_dns";

export interface ServiceRouteStatusEntry {
  group: AiServiceGroup;
  profile_id?: string | null;
  profile_name: string;
  state: ServiceRouteHealthState;
  exit_country?: string | null;
  exit_ip?: string | null;
  latency_ms?: number | null;
  detail?: string | null;
  last_checked_ms?: number | null;
}

export interface NodeStabilityEntry {
  profile_id: string;
  uptime_1h_pct?: number | null;
  samples_1h: number;
  uptime_24h_pct?: number | null;
  samples_24h: number;
}

export interface ProxyProfileView {
  id: string;
  name: string;
  kind_label: string;
  host: string | null;
  port: number | null;
  transport: string | null;
  security: string | null;
  sni: string | null;
  has_secret: boolean;
  enabled: boolean;
  active: boolean;
  last_latency_ms: number | null;
  last_country: string | null;
}

export interface RouteStateSnapshot {
  active_profile_id: string | null;
  active_profile_name: string;
  target_label: string;
  bridge_port: number;
  socks_port: number | null;
  dpi_strategy: DpiStrategy;
  exit_ip: string | null;
  exit_country: string | null;
  last_latency_ms: number | null;
  windows_pac_enabled: boolean;
  split_wintun_enabled: boolean;
  windows_proxy_env_enabled: boolean;
  system_nrpt_enabled: boolean;
  public_pool_enabled: boolean;
  proxy_all_foreign?: boolean;
  bridge_paused?: boolean;
  kill_switch_enabled?: boolean;
  kill_switch_tripped?: boolean;
  route_ready?: boolean;
  route_pinned?: boolean;
}

export interface ManualDnsApplyResult {
  applied: boolean;
  applied_adapters: string[];
  rolled_back: boolean;
  rollback_succeeded: boolean | null;
  rollback_error: string | null;
  message: string;
}

export interface SidecarStatus {
  id: string;
  kind: SidecarKind;
  version: string;
  file_name: string;
  installed: boolean;
  verified: boolean;
  path: string;
}

export interface UpdateStatus {
  current_version: string;
  latest_version: string | null;
  update_available: boolean;
  release_url: string | null;
  asset_url: string | null;
  asset_name: string | null;
  checksums_url: string | null;
  release_notes: string | null;
  checked_at_unix: number;
  error: string | null;
}

export type AutostartBypassMode = "without_bypass" | "with_bypass";

export interface AutostartSettingsView {
  enabled: boolean;
  bypass_mode: AutostartBypassMode;
  minimized: boolean;
}

export interface AppStateSnapshot {
  version: string;
  platform?: "windows" | "linux" | "macos" | string;
  theme: ThemeMode;
  ui_mode?: UiMode;
  check_prereleases: boolean;
  github_pat_configured: boolean;
  route: RouteStateSnapshot;
  routing: RoutingConfig;
  active_dns_id: string | null;
  public_sources: string[];
  blocked_countries: string[];
  wintun_allowed_exes: string[] | null;
  sidecars: SidecarStatus[];
  latest_update: UpdateStatus | null;
  preferred_bridge_port: number | null;
  preferred_socks_port: number | null;
  antigravity_accounts: AntigravityAccount[];
  active_antigravity_account_id: string | null;
  antigravity_classic_running: boolean;
  antigravity_ide_running: boolean;
  antigravity_oauth_configured: boolean;
  autostart_enabled?: boolean;
  autostart_bypass_mode?: AutostartBypassMode;
  autostart_minimized?: boolean;
  service_route_overrides?: Partial<Record<AiServiceGroup, string>>;
  service_route_statuses?: ServiceRouteStatusEntry[];
  node_stability?: NodeStabilityEntry[];
}

export interface AntigravityModelQuota {
  model_id: string;
  display_name: string;
  remaining_percent: number;
  reset_time: string | null;
}

export interface AntigravityQuotaGroup {
  group_name: string;
  window_label: string;
  remaining_percent: number;
  reset_time: string | null;
}

export interface AntigravityQuotaSnapshot {
  tier: string | null;
  models: AntigravityModelQuota[];
  groups?: AntigravityQuotaGroup[];
  fetched_at_ms: number;
  error: string | null;
  token_expired?: boolean;
}

export interface AntigravityAccount {
  id: string;
  email: string;
  name: string | null;
  project_id: string | null;
  expiry_iso: string | null;
  source: string;
  last_used_ms: number;
  quota: AntigravityQuotaSnapshot | null;
}

export interface ClientSwitchStatus {
  mode: string;
  restarted_client: boolean;
  detail: string;
}

export interface AntigravitySwitchResult {
  account_id: string;
  email: string;
  target: string;
  classic: ClientSwitchStatus | null;
  ide: ClientSwitchStatus | null;
}

export interface SubscriptionView {
  id: string;
  name: string;
  url_preview: string;
  enabled: boolean;
  last_updated_unix: number | null;
  last_node_count: number;
  last_error: string | null;
}

export interface SubscriptionRefreshResult {
  subscription: SubscriptionView;
  imported_count: number;
  skipped_count: number;
}

export interface ProfilePingResult {
  profile_id: string;
  ok: boolean;
  latency_ms: number | null;
  detail: string;
}

export type RouteAction = "direct" | "proxy" | "smart_dns" | "block_updater";

export interface TrafficEvent {
  id: number;
  timestamp_ms: number;
  protocol: string;
  host: string;
  port: number;
  action: RouteAction;
  ok: boolean;
  latency_ms: number;
  detail: string | null;
}

export interface SaveProfileInput {
  id: string | null;
  name: string;
  protocol: string;
  host: string | null;
  port: number | null;
  username: string | null;
  password: string | null;
  raw_uri: string | null;
  enabled: boolean | null;
}

export interface CustomAppInput {
  id: string | null;
  display_name: string;
  family: AppFamily | null;
  exe_path: string;
  config_path: string | null;
  is_cli: boolean;
}

export interface AppEntry {
  id: string;
  display_name: string;
  family: AppFamily;
  exe_path: string | null;
  config_path: string | null;
  is_cli: boolean;
  is_msix: boolean;
  installed: boolean;
  configured: boolean;
  custom: boolean;
  chromium_flag_only: boolean;
  icon_data_url?: string | null;
}

export interface SetupReport {
  app_id: string;
  modified_files: string[];
  modified_shortcuts: string[];
  created_shims: string[];
}

export interface RollbackReport {
  app_id: string;
  restored_files: string[];
  removed_files: string[];
}

export interface VerifyReport {
  app_id: string;
  ok: boolean;
  drifted_items: string[];
  repaired: boolean;
}

export interface RecoveryReport {
  dry_run: boolean;
  succeeded: boolean;
  actions: string[];
  errors: string[];
}

export type RouteTier =
  | "current"
  | "private_profile"
  | "direct_dpi"
  | "smart_dns_dpi"
  | "built_in_warp"
  | "public_pool";

export interface AutoRouteProgress {
  stage: string;
  tier: RouteTier;
  candidate_label: string;
  detail: string;
}

export interface AutoRouteAttempt {
  tier: RouteTier;
  candidate_label: string;
  ok: boolean;
  rolled_back: boolean;
  detail: string;
}

export interface VerifiedTunnel {
  uri: string;
  protocol: string;
  latency_ms: number;
  country: string | null;
  verified_at_unix: number;
}

export type ProbeFailureKind =
  | "dns"
  | "tls"
  | "timeout"
  | "proxy_tunnel"
  | "geo_blocked"
  | "bot_challenge"
  | "policy_or_safety"
  | "subscription_or_quota"
  | "redirect_mismatch"
  | "http_error"
  | "unknown";

export interface EndpointProbeDetail {
  host: string;
  status: number | null;
  ok: boolean;
  latency_ms: number;
  detail: string;
  required?: boolean;
  failure_kind?: ProbeFailureKind | null;
}

export interface ServiceProbeResult {
  ok: boolean;
  latency_ms: number;
  exit_ip: string | null;
  exit_country: string | null;
  details: EndpointProbeDetail[];
  failure: string | null;
}

export interface AutoRouteResult {
  selected_profile_id: string | null;
  tier: RouteTier;
  target_label: string;
  probe: ServiceProbeResult;
  selected_tunnel: VerifiedTunnel | null;
  selected_dns_id?: string | null;
  rolled_back: boolean;
  attempts: AutoRouteAttempt[];
}

export interface ScanProgress {
  stage: string;
  fetched: number;
  tcp_alive: number;
  verified: number;
  best_ms: number | null;
}

export interface DpiStrategyProbeResultView {
  strategy: DpiStrategy;
  label: string;
  success: boolean;
  latency_ms: number | null;
  error: string | null;
}

export interface DpiProbeReportView {
  host: string;
  ip: string;
  best_strategy: DpiStrategy | null;
  results: DpiStrategyProbeResultView[];
}

export interface ClientAuditItem {
  app_id: string;
  display_name: string;
  report: VerifyReport;
}

export interface SystemConflictReport {
  port_53_in_use_by: string | null;
  active_vpn_adapters: string[];
  has_fake_ip_dns: boolean;
  proxy_loop_detected: boolean;
  browser_doh_notes: string[];
  summary: string;
  scan_warnings?: string[];
  dead_loopback_proxies?: string[];
  fake_ip_adapters?: string[];
}

export interface LaunchPrepSummary {
  pac_enabled: boolean;
  pac_note: string | null;
  proxy_env_enabled?: boolean;
  proxy_env_note?: string | null;
  extension_synced?: boolean;
  wintun_enabled?: boolean;
  wintun_note?: string | null;
  configured_apps: string[];
  failed_apps: string[];
  running_app_warnings: string[];
}

export interface ActionRouteResult {
  route: RouteStateSnapshot;
  probe: ServiceProbeResult;
  attempts: AutoRouteAttempt[];
  dpi_report: DpiProbeReportView | null;
  launch_prep: LaunchPrepSummary | null;
  summary_message: string;
}

export interface DiscoveredExternalProxy {
  client_id: string;
  display_name: string;
  protocol: string;
  host: string;
  port: number;
  process_name: string | null;
  source: string;
}

export interface ExternalProxyScanResult {
  discovered: DiscoveredExternalProxy[];
  added_count: number;
  updated_count: number;
  profiles: ProxyProfileView[];
}

export interface ModelServiceCheckItem {
  service: AiService;
  label: string;
  ok: boolean;
  http_status: number | null;
  latency_ms: number;
  geo_blocked: boolean;
  summary_ru: string;
  technical_detail: string;
}

export interface ModelResponseCheckResult {
  ok: boolean;
  exit_ip: string | null;
  exit_country: string | null;
  checked_at_ms: number;
  items: ModelServiceCheckItem[];
}

export interface ImportBundleReport {
  imported_profiles: number;
  updated_profiles: number;
  imported_domains: number;
  included_secrets: boolean;
}

export interface NrptHealthStatus {
  rules_present: boolean;
  effective: boolean;
  test_domain: string;
  resolved_ips: string[];
  summary_ru: string;
  technical_detail: string;
}

export type DeepSweepStepStatus =
  | "pending"
  | "running"
  | "succeeded"
  | "partial"
  | "skipped"
  | "failed";

export interface DeepSweepStepResult {
  id: string;
  title: string;
  status: DeepSweepStepStatus;
  detail: string;
  unblocked_groups: AiServiceGroup[];
}

export interface DeepSweepProgress {
  stage_index: number;
  total_stages: number;
  elapsed_ms: number;
  summary: string;
  steps: DeepSweepStepResult[];
}

export type DeepSweepMode = "single" | "hybrid" | "none";

export interface DeepSweepRecommendation {
  mode: DeepSweepMode;
  summary: string;
  main_profile_id: string | null;
  main_dns_server_id: string | null;
  main_dpi_strategy: DpiStrategy | null;
  service_profile_overrides: Partial<Record<AiServiceGroup, string>>;
  service_dns_overrides: Partial<Record<AiServiceGroup, string>>;
  service_dpi_overrides: Partial<Record<AiServiceGroup, DpiStrategy>>;
  covered_groups: AiServiceGroup[];
  missing_groups: AiServiceGroup[];
}

export interface DeepSweepResult {
  ok: boolean;
  elapsed_ms: number;
  steps: DeepSweepStepResult[];
  recommendation: DeepSweepRecommendation;
}

export type TabId = "apps" | "connection" | "accounts" | "dns" | "logs" | "diagnostics";

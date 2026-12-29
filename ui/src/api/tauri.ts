import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ActionRouteResult,
  AiService,
  AiServiceGroup,
  AntigravityAccount,
  AntigravitySwitchResult,
  AppEntry,
  AppStateSnapshot,
  AutoRouteProgress,
  AutostartBypassMode,
  AutostartSettingsView,
  ClientAuditItem,
  CustomAppInput,
  DeepSweepProgress,
  DeepSweepRecommendation,
  DeepSweepResult,
  DnsBenchRow,
  DnsServerConfig,
  DpiStrategy,
  EndpointProbeDetail,
  ExternalProxyScanResult,
  ImportBundleReport,
  LogEntry,
  ManualDnsApplyResult,
  ModelResponseCheckResult,
  NrptHealthStatus,
  ProfilePingResult,
  ProxyProfileView,
  RecoveryReport,
  RollbackReport,
  RouteStateSnapshot,
  RoutingConfig,
  SaveProfileInput,
  ScanProgress,
  ServiceProbeResult,
  ServiceRouteStatusEntry,
  SetupReport,
  SidecarKind,
  SidecarStatus,
  SubscriptionRefreshResult,
  SubscriptionView,
  SystemConflictReport,
  ThemeMode,
  TrafficEvent,
  UiMode,
  UpdateStatus,
  VerifiedTunnel,
  VerifyReport,
} from "../types/backend";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

async function callBackend<T>(cmd: string, args?: Record<string, unknown>, fallback?: () => T): Promise<T> {
  if (!isTauriRuntime()) {
    if (fallback) {
      return fallback();
    }
    throw new Error(`Команда «${cmd}» доступна только в настольном приложении AgentAIProxy.`);
  }
  return invoke<T>(cmd, args);
}

// =============================================================================
// Browser Preview Fallback State (only used when running outside Tauri webview)
// =============================================================================

const PREVIEW_STATE: AppStateSnapshot = {
  version: "0.7.0",
  theme: "light",
  ui_mode: "simple",
  check_prereleases: false,
  github_pat_configured: false,
  route: {
    active_profile_id: "public-pool",
    active_profile_name: "Public Tunnel Pool (Auto)",
    target_label: "Smart DNS + DPI Desync",
    bridge_port: 18080,
    socks_port: 18081,
    dpi_strategy: { mode: "auto_combo" },
    exit_ip: null,
    exit_country: null,
    last_latency_ms: null,
    windows_pac_enabled: false,
    split_wintun_enabled: false,
    windows_proxy_env_enabled: false,
    system_nrpt_enabled: false,
    public_pool_enabled: true,
    proxy_all_foreign: false,
    bridge_paused: false,
    kill_switch_enabled: false,
    kill_switch_tripped: false,
    route_ready: false,
    route_pinned: false,
  },
  routing: {
    ai_domains: [
      { kind: "suffix", pattern: "googleapis.com" },
      { kind: "suffix", pattern: "openai.com" },
      { kind: "suffix", pattern: "anthropic.com" },
      { kind: "suffix", pattern: "cursor.sh" },
    ],
    custom_proxy_domains: [],
    direct_bypass_domains: [
      { kind: "suffix", pattern: ".ru" },
      { kind: "suffix", pattern: ".su" },
      { kind: "suffix", pattern: "localhost" },
      { kind: "suffix", pattern: ".local" },
    ],
    smart_dns_domains: [],
    tspu_assist_domains: [],
    updater_domains: [{ kind: "suffix", pattern: "update.code.visualstudio.com" }],
    block_updater_domains: false,
    proxy_all_foreign: false,
    service_dpi_overrides: {},
    service_dns_overrides: {},
  },
  active_dns_id: "lunemi-doh",
  public_sources: [
    "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all&ssl=all&anonymity=all",
    "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
  ],
  blocked_countries: ["RU", "BY", "CN", "IR", "KP", "SY", "CU"],
  wintun_allowed_exes: null,
  sidecars: [
    {
      id: "xray-core",
      kind: "xray",
      version: "v26.11.9",
      file_name: "xray.exe",
      installed: false,
      verified: false,
      path: "%LOCALAPPDATA%\\AgentAIProxy\\bin\\xray.exe",
    },
    {
      id: "wintun",
      kind: "wintun",
      version: "0.14.1",
      file_name: "wintun.dll",
      installed: false,
      verified: false,
      path: "%LOCALAPPDATA%\\AgentAIProxy\\bin\\wintun.dll",
    },
    {
      id: "usque",
      kind: "usque",
      version: "v5.0.0",
      file_name: "usque.exe",
      installed: false,
      verified: false,
      path: "%LOCALAPPDATA%\\AgentAIProxy\\bin\\usque.exe",
    },
  ],
  latest_update: null,
  preferred_bridge_port: null,
  preferred_socks_port: null,
  antigravity_accounts: [],
  active_antigravity_account_id: null,
  antigravity_classic_running: false,
  antigravity_ide_running: false,
  antigravity_oauth_configured: false,
  autostart_enabled: false,
  autostart_bypass_mode: "without_bypass",
  autostart_minimized: true,
};

const PREVIEW_APPS: AppEntry[] = [
  {
    id: "antigravity",
    display_name: "Google Antigravity",
    family: "antigravity",
    exe_path: "C:\\Users\\User\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe",
    config_path: null,
    is_cli: false,
    is_msix: false,
    installed: true,
    configured: false,
    custom: false,
    chromium_flag_only: false,
  },
  {
    id: "cursor",
    display_name: "Cursor",
    family: "cursor",
    exe_path: "C:\\Users\\User\\AppData\\Local\\Programs\\cursor\\Cursor.exe",
    config_path: "C:\\Users\\User\\AppData\\Roaming\\Cursor\\User\\settings.json",
    is_cli: false,
    is_msix: false,
    installed: true,
    configured: true,
    custom: false,
    chromium_flag_only: false,
  },
  {
    id: "claude-code",
    display_name: "Claude Code CLI",
    family: "claude",
    exe_path: "C:\\Users\\User\\AppData\\Roaming\\npm\\claude.cmd",
    config_path: null,
    is_cli: true,
    is_msix: false,
    installed: true,
    configured: false,
    custom: false,
    chromium_flag_only: false,
  },
];

const PREVIEW_PROFILES: ProxyProfileView[] = [
  {
    id: "public-pool",
    name: "Public Tunnel Pool (Auto)",
    kind_label: "PublicPool",
    host: null,
    port: null,
    transport: null,
    security: null,
    sni: null,
    has_secret: false,
    enabled: true,
    active: true,
    last_latency_ms: null,
    last_country: null,
  },
  {
    id: "smart-dns-only",
    name: "Smart DNS + DPI Desync",
    kind_label: "SmartDnsOnly",
    host: null,
    port: null,
    transport: null,
    security: null,
    sni: null,
    has_secret: false,
    enabled: true,
    active: false,
    last_latency_ms: null,
    last_country: null,
  },
];

const PREVIEW_DNS: DnsServerConfig[] = [
  {
    id: "comss",
    name: "Comss.one DNS",
    protocol: "doh",
    endpoint: "https://dns.comss.one/dns-query",
    bootstrap_ips: [],
    port: 443,
    sni_override: null,
    use_dpi_desync: true,
    routing_scope: { scope: "global_ai_domains" },
    built_in: true,
  },
  {
    id: "lunemi-doh",
    name: "Lunemi DNS (DoH)",
    protocol: "doh",
    endpoint: "https://lunemi.ru/dns-query",
    bootstrap_ips: [],
    port: 443,
    sni_override: null,
    use_dpi_desync: true,
    routing_scope: { scope: "global_ai_domains" },
    built_in: true,
  },
  {
    id: "lunemi-dot",
    name: "Lunemi DNS (DoT)",
    protocol: "dot",
    endpoint: "tls://lunemi.ru:853",
    bootstrap_ips: [],
    port: 853,
    sni_override: "lunemi.ru",
    use_dpi_desync: true,
    routing_scope: { scope: "global_ai_domains" },
    built_in: true,
  },
  {
    id: "lunemi-doq",
    name: "Lunemi DNS (DoQ)",
    protocol: "doq",
    endpoint: "quic://lunemi.ru:853",
    bootstrap_ips: [],
    port: 853,
    sni_override: "lunemi.ru",
    use_dpi_desync: false,
    routing_scope: { scope: "global_ai_domains" },
    built_in: true,
  },
  {
    id: "magicdns",
    name: "MagicDNS",
    protocol: "doh",
    endpoint: "https://api.magicinfo.art/rpc",
    bootstrap_ips: [],
    port: 443,
    sni_override: null,
    use_dpi_desync: true,
    routing_scope: { scope: "global_ai_domains" },
    built_in: true,
  },
  {
    id: "geohide",
    name: "GeoHide DNS",
    protocol: "doh",
    endpoint: "https://dns.geohide.ru/dns-query",
    bootstrap_ips: [],
    port: 443,
    sni_override: null,
    use_dpi_desync: true,
    routing_scope: { scope: "global_ai_domains" },
    built_in: true,
  },
  {
    id: "pereval",
    name: "Pereval SmartDNS",
    protocol: "doh",
    endpoint: "https://free.pereval.top/dns-query",
    bootstrap_ips: [],
    port: 443,
    sni_override: null,
    use_dpi_desync: true,
    routing_scope: { scope: "global_ai_domains" },
    built_in: true,
  },
  {
    id: "cloudflare",
    name: "Cloudflare DNS",
    protocol: "doh",
    endpoint: "https://cloudflare-dns.com/dns-query",
    bootstrap_ips: ["1.1.1.1", "1.0.0.1"],
    port: 443,
    sni_override: null,
    use_dpi_desync: false,
    routing_scope: { scope: "fallback_only" },
    built_in: true,
  },
];

// =============================================================================
// General & Updates (7 commands)
// =============================================================================

export const getAppState = (): Promise<AppStateSnapshot> =>
  callBackend("get_app_state", undefined, () => structuredClone(PREVIEW_STATE));

export const setTheme = (theme: ThemeMode): Promise<ThemeMode> =>
  callBackend("set_theme", { theme }, () => theme);

export const setUiMode = (mode: UiMode): Promise<UiMode> =>
  callBackend("set_ui_mode", { mode }, () => mode);

export const checkModelResponseLive = (
  service?: AiService | null,
): Promise<ModelResponseCheckResult> =>
  callBackend(
    "check_model_response_live",
    { service: service ?? null },
    () => ({
      ok: true,
      exit_ip: "203.0.113.10",
      exit_country: "NL",
      checked_at_ms: Date.now(),
      items: [
        {
          service: "antigravity",
          label: "Antigravity / Gemini",
          ok: true,
          http_status: 200,
          latency_ms: 142,
          geo_blocked: false,
          summary_ru: "Отвечает (предпросмотр)",
          technical_detail: "Preview mode",
        },
        {
          service: "codex",
          label: "ChatGPT / Codex",
          ok: true,
          http_status: 200,
          latency_ms: 168,
          geo_blocked: false,
          summary_ru: "Отвечает (предпросмотр)",
          technical_detail: "Preview mode",
        },
      ],
    }),
  );

export const exportSettingsBundle = (
  includeSecrets: boolean,
  destPath?: string | null,
): Promise<string> =>
  callBackend(
    "export_settings_bundle",
    { includeSecrets, destPath: destPath ?? null },
    () => "preview-bundle.json",
  );

export const importSettingsBundle = (path: string): Promise<ImportBundleReport> =>
  callBackend("import_settings_bundle", { path }, () => ({
    imported_profiles: 0,
    updated_profiles: 0,
    imported_domains: 0,
    included_secrets: false,
  }));

export const checkNrptEffective = (): Promise<NrptHealthStatus> =>
  callBackend("check_nrpt_effective", undefined, () => ({
    rules_present: false,
    effective: false,
    test_domain: "api.openai.com",
    resolved_ips: [],
    summary_ru: "Режим предпросмотра в браузере",
    technical_detail: "Preview mode",
  }));

export const setAutostartSettings = (input: {
  enabled: boolean;
  bypassMode: AutostartBypassMode;
  minimized: boolean;
}): Promise<AutostartSettingsView> =>
  callBackend(
    "set_autostart_settings",
    {
      enabled: input.enabled,
      bypassMode: input.bypassMode,
      minimized: input.minimized,
    },
    () => ({
      enabled: input.enabled,
      bypass_mode: input.bypassMode,
      minimized: input.minimized,
    }),
  );

export const setCheckPrereleases = (enabled: boolean): Promise<boolean> =>
  callBackend("set_check_prereleases", { enabled }, () => enabled);

export const checkUpdates = (includePrereleases?: boolean): Promise<UpdateStatus> =>
  callBackend("check_updates", { includePrereleases }, () => ({
    current_version: "0.7.0",
    latest_version: "0.7.0",
    update_available: false,
    release_url: "https://github.com/br1ckzzz/AgentAIProxy/releases",
    asset_url: null,
    asset_name: null,
    checksums_url: null,
    release_notes: null,
    checked_at_unix: Math.floor(Date.now() / 1000),
    error: "Режим предпросмотра в браузере",
  }));

export const downloadAndApplyUpdate = (params?: {
  assetUrl?: string;
  checksumsUrl?: string;
  latestVersion?: string;
}): Promise<string> => callBackend("download_and_apply_update", params);

export const saveGithubPat = (pat: string | null): Promise<boolean> =>
  callBackend("save_github_pat", { pat }, () => Boolean(pat && pat.trim()));

export const recoverInternet = (dryRun?: boolean): Promise<RecoveryReport> =>
  callBackend("recover_internet", { dryRun }, () => ({
    dry_run: Boolean(dryRun),
    succeeded: true,
    actions: ["Режим предпросмотра: системные настройки не изменены."],
    errors: [],
  }));

export const downloadSidecar = (kind: SidecarKind): Promise<SidecarStatus> =>
  callBackend("download_sidecar", { kind });

// =============================================================================
// Apps — Tab 1 (8 commands)
// =============================================================================

export const scanApps = (): Promise<AppEntry[]> =>
  callBackend("scan_apps", undefined, () => structuredClone(PREVIEW_APPS));

export const addCustomApp = (input: CustomAppInput): Promise<AppEntry> =>
  callBackend("add_custom_app", { input });

export const removeCustomApp = (appId: string): Promise<boolean> =>
  callBackend("remove_custom_app", { appId });

export const updateAppPaths = (params: {
  appId: string;
  exePath?: string | null;
  configPath?: string | null;
  reset?: boolean;
}): Promise<AppEntry> => callBackend("update_app_paths", params);

export const pickFile = (
  filterKind: "exe" | "config" | "any" | "folder",
  initialPath?: string,
): Promise<string | null> =>
  callBackend("pick_file", { filterKind, initialPath }, () => null);

export const launchApp = (appId: string): Promise<number> =>
  callBackend("launch_app", { appId });

export const setupApp = (appId: string): Promise<SetupReport> =>
  callBackend("setup_app", { appId });

export const rollbackApp = (appId: string): Promise<RollbackReport> =>
  callBackend("rollback_app", { appId });

export const verifyRepairApp = (appId: string, repair?: boolean): Promise<VerifyReport> =>
  callBackend("verify_repair_app", { appId, repair });

export const setBlockUpdaters = (enabled: boolean): Promise<boolean> =>
  callBackend("set_block_updaters", { enabled }, () => enabled);

export const setAppLaunchOptions = (
  appId: string,
  chromiumFlagOnly: boolean,
): Promise<AppEntry> =>
  callBackend("set_app_launch_options", { appId, chromiumFlagOnly }, () => {
    const found = PREVIEW_APPS.find((a) => a.id === appId) ?? PREVIEW_APPS[0];
    return { ...found, chromium_flag_only: chromiumFlagOnly };
  });

// =============================================================================
// Connection & Routing — Tab 2 (14 commands)
// =============================================================================

export const listProfiles = (): Promise<ProxyProfileView[]> =>
  callBackend("list_profiles", undefined, () => structuredClone(PREVIEW_PROFILES));

export const importProfileUri = (uri: string): Promise<string> =>
  callBackend("import_profile_uri", { uri });

export const saveProfile = (input: SaveProfileInput): Promise<ProxyProfileView> =>
  callBackend("save_profile", { input });

export const deleteProfile = (profileId: string): Promise<boolean> =>
  callBackend("delete_profile", { profileId });

const previewProbeResult = {
  ok: false,
  latency_ms: 0,
  exit_ip: null,
  exit_country: null,
  details: [],
  failure: "Предпросмотр в браузере (нет бэкенда Tauri)",
};

export const activateAndVerifyProfile = (
  profileId: string,
  service: AiService,
  autoApplyLaunch?: boolean,
): Promise<ActionRouteResult> =>
  callBackend(
    "activate_and_verify_profile",
    { profileId, service, autoApplyLaunch },
    () => ({
      route: PREVIEW_STATE.route,
      probe: previewProbeResult,
      attempts: [],
      dpi_report: null,
      launch_prep: null,
      summary_message: previewProbeResult.failure,
    }),
  );

export const runAutoRouteAndPrepare = (
  service: AiService,
  publicPoolEnabled?: boolean,
  autoApplyLaunch?: boolean,
): Promise<ActionRouteResult> =>
  callBackend(
    "run_auto_route_and_prepare",
    { service, publicPoolEnabled, autoApplyLaunch },
    () => ({
      route: PREVIEW_STATE.route,
      probe: previewProbeResult,
      attempts: [],
      dpi_report: null,
      launch_prep: null,
      summary_message: previewProbeResult.failure,
    }),
  );

export const scanPublicTunnels = (
  service: AiService,
  forceFresh?: boolean,
): Promise<VerifiedTunnel[]> =>
  callBackend("scan_public_tunnels", { service, forceFresh });

export const applyStrategyAndScan = (
  strategy: DpiStrategy,
  service: AiService,
  autoApplyLaunch?: boolean,
): Promise<ActionRouteResult> =>
  callBackend("apply_strategy_and_scan", { strategy, service, autoApplyLaunch }, () => ({
    route: { ...PREVIEW_STATE.route, dpi_strategy: strategy },
    probe: previewProbeResult,
    attempts: [],
    dpi_report: null,
    launch_prep: null,
    summary_message: previewProbeResult.failure,
  }));

export const probeAndApplyDpi = (
  service: AiService,
  autoApplyLaunch?: boolean,
): Promise<ActionRouteResult> =>
  callBackend("probe_and_apply_dpi", { service, autoApplyLaunch }, () => ({
    route: PREVIEW_STATE.route,
    probe: previewProbeResult,
    attempts: [],
    dpi_report: null,
    launch_prep: null,
    summary_message: previewProbeResult.failure,
  }));

export const toggleWindowsPac = (enabled: boolean): Promise<boolean> =>
  callBackend("toggle_windows_pac", { enabled }, () => enabled);

export const toggleSplitWintun = (enabled: boolean): Promise<boolean> =>
  callBackend("toggle_split_wintun", { enabled }, () => enabled);

export const toggleWindowsProxyEnv = (enabled: boolean): Promise<boolean> =>
  callBackend("toggle_windows_proxy_env", { enabled }, () => enabled);

export const exportBrowserExtension = (destDir?: string): Promise<string> =>
  callBackend("export_browser_extension", { destDir });

export const saveRoutingRules = (params: {
  routing: RoutingConfig;
  publicSources?: string[];
  blockedCountries?: string[];
  wintunAllowedExes?: string[];
  publicPoolEnabled?: boolean;
}): Promise<RoutingConfig> =>
  callBackend("save_routing_rules", params, () => params.routing);

export const setProxyAllForeign = (enabled: boolean): Promise<RouteStateSnapshot> =>
  callBackend("set_proxy_all_foreign", { enabled }, () => ({
    ...PREVIEW_STATE.route,
    proxy_all_foreign: enabled,
    windows_pac_enabled: enabled ? true : PREVIEW_STATE.route.windows_pac_enabled,
    bridge_paused: false,
  }));

export const setBridgeConnected = (connected: boolean): Promise<RouteStateSnapshot> =>
  callBackend("set_bridge_connected", { connected }, () => ({
    ...PREVIEW_STATE.route,
    bridge_paused: !connected,
    windows_pac_enabled: connected,
    windows_proxy_env_enabled: connected,
    split_wintun_enabled: connected ? PREVIEW_STATE.route.split_wintun_enabled : false,
    system_nrpt_enabled: connected ? PREVIEW_STATE.route.system_nrpt_enabled : false,
  }));

export const setKillSwitch = (enabled: boolean): Promise<RouteStateSnapshot> =>
  callBackend("set_kill_switch", { enabled }, () => ({
    ...PREVIEW_STATE.route,
    kill_switch_enabled: enabled,
    kill_switch_tripped: false,
  }));

export const setRoutePinned = (pinned: boolean): Promise<RouteStateSnapshot> =>
  callBackend("set_route_pinned", { pinned }, () => ({
    ...PREVIEW_STATE.route,
    route_pinned: pinned,
  }));

export const setServiceRouteOverride = (
  group: AiServiceGroup,
  profileId: string | null,
): Promise<Partial<Record<AiServiceGroup, string>>> =>
  callBackend("set_service_route_override", { group, profileId }, () => ({}));

export const setServiceRouteConfig = (
  group: AiServiceGroup,
  profileId: string | null,
  dnsServerId?: string | null,
  dpiStrategy?: DpiStrategy | null,
): Promise<ServiceRouteStatusEntry> =>
  callBackend(
    "set_service_route_config",
    {
      group,
      profileId,
      dnsServerId: dnsServerId ?? null,
      dpiStrategy: dpiStrategy ?? null,
    },
    () => ({
      group,
      profile_id: profileId,
      profile_name:
        profileId === "builtin-warp"
          ? "WARP MASQUE (встроенный)"
          : profileId === "smart-dns-only"
            ? dnsServerId
              ? `Smart DNS · ${dnsServerId}`
              : "Smart DNS"
            : profileId || "Основной профиль",
      state: !profileId
        ? "following_main"
        : profileId === "smart-dns-only"
          ? "smart_dns"
          : "healthy",
      exit_country: profileId && profileId !== "smart-dns-only" ? "NL" : null,
      exit_ip: null,
      latency_ms: profileId ? (profileId === "smart-dns-only" ? 42 : 128) : null,
      detail: "Режим предпросмотра",
      last_checked_ms: Date.now(),
    }),
  );

export const autoRouteServiceGroup = (
  group: AiServiceGroup,
): Promise<ServiceRouteStatusEntry> =>
  callBackend("auto_route_service_group", { group }, () => ({
    group,
    profile_id: group === "google" ? "builtin-warp" : "smart-dns-only",
    profile_name:
      group === "google" ? "WARP MASQUE (встроенный)" : "Smart DNS · Lunemi DNS (DoH)",
    state: group === "google" ? "healthy" : "smart_dns",
    exit_country: group === "google" ? "NL" : null,
    exit_ip: null,
    latency_ms: group === "google" ? 133 : 42,
    detail: "Подобрано автоматически (предпросмотр)",
    last_checked_ms: Date.now(),
  }));

export const runDeepStrategySweep = (
  includePublicPool: boolean,
): Promise<DeepSweepResult> =>
  callBackend("run_deep_strategy_sweep", { includePublicPool }, () => ({
    ok: true,
    elapsed_ms: 1840,
    steps: [
      {
        id: "private_profiles",
        title: "Личные узлы",
        status: "skipped",
        detail: "Личные VPN/прокси-профили не добавлены",
        unblocked_groups: [],
      },
      {
        id: "warp_masque",
        title: "Встроенный WARP MASQUE",
        status: "succeeded",
        detail: "HTTP/3 Post-Quantum (133 мс, NL)",
        unblocked_groups: ["google", "cursor"],
      },
      {
        id: "smart_dns_dpi",
        title: "Smart DNS × DPI",
        status: "succeeded",
        detail: "Lunemi DNS (DoH) + TLS Record Split (42 мс)",
        unblocked_groups: ["open_ai", "anthropic"],
      },
      {
        id: "hybrid_compose",
        title: "Автосборка гибрида",
        status: "succeeded",
        detail: "Собрана гибридная связка для всех сервисов",
        unblocked_groups: ["google", "open_ai", "anthropic", "cursor"],
      },
      {
        id: "public_pool",
        title: "Публичный пул",
        status: includePublicPool ? "skipped" : "skipped",
        detail: "Все сервисы уже покрыты быстрыми маршрутами",
        unblocked_groups: [],
      },
    ],
    recommendation: {
      mode: "hybrid",
      summary:
        "Гибридная связка: Google и Cursor через WARP MASQUE, OpenAI и Claude через Smart DNS (Lunemi).",
      main_profile_id: "builtin-warp",
      main_dns_server_id: "lunemi-doh",
      main_dpi_strategy: { mode: "tls_record_split" },
      service_profile_overrides: {
        google: "builtin-warp",
        open_ai: "smart-dns-only",
        anthropic: "smart-dns-only",
        cursor: "builtin-warp",
      },
      service_dns_overrides: {
        open_ai: "lunemi-doh",
        anthropic: "lunemi-doh",
      },
      service_dpi_overrides: {
        open_ai: { mode: "tls_record_split" },
        anthropic: { mode: "tls_record_split" },
      },
      covered_groups: ["google", "open_ai", "anthropic", "cursor"],
      missing_groups: [],
    },
  }));

export const applyDeepSweepResult = (
  recommendation: DeepSweepRecommendation,
): Promise<RouteStateSnapshot> =>
  callBackend("apply_deep_sweep_result", { recommendation }, () => ({
    ...PREVIEW_STATE.route,
    active_profile_id: recommendation.main_profile_id ?? PREVIEW_STATE.route.active_profile_id,
    route_ready: recommendation.mode !== "none",
    bridge_paused: false,
  }));

export const probeServiceRoute = (
  group: AiServiceGroup,
): Promise<ServiceRouteStatusEntry> =>
  callBackend("probe_service_route", { group }, () => ({
    group,
    profile_id: null,
    profile_name: "Основной профиль",
    state: "following_main",
    exit_country: "NL",
    exit_ip: "203.0.113.10",
    latency_ms: 142,
    detail: "Режим предпросмотра",
    last_checked_ms: Date.now(),
  }));

export const saveBridgePorts = (
  bridgePort: number | null,
  socksPort: number | null,
): Promise<AppStateSnapshot> =>
  callBackend("save_bridge_ports", { bridgePort, socksPort }, () => ({
    ...PREVIEW_STATE,
    preferred_bridge_port: bridgePort,
    preferred_socks_port: socksPort,
  }));

export const listSubscriptions = (): Promise<SubscriptionView[]> =>
  callBackend("list_subscriptions", undefined, () => []);

export const addSubscription = (
  name: string,
  url: string,
): Promise<SubscriptionRefreshResult> =>
  callBackend("add_subscription", { name, url });

export const refreshSubscription = (
  subscriptionId: string,
): Promise<SubscriptionRefreshResult> =>
  callBackend("refresh_subscription", { subscriptionId });

export const deleteSubscription = (
  subscriptionId: string,
  removeProfiles = true,
): Promise<boolean> =>
  callBackend("delete_subscription", { subscriptionId, removeProfiles }, () => true);

export const pingAllProfiles = (): Promise<ProfilePingResult[]> =>
  callBackend("ping_all_profiles", undefined, () => []);

// =============================================================================
// DNS — Tab 3 (10 commands)
// =============================================================================

export const listDnsServers = (): Promise<DnsServerConfig[]> =>
  callBackend("list_dns_servers", undefined, () => structuredClone(PREVIEW_DNS));

export const saveCustomDns = (server: DnsServerConfig): Promise<DnsServerConfig> =>
  callBackend("save_custom_dns", { server });

export const deleteCustomDns = (serverId: string): Promise<void> =>
  callBackend("delete_custom_dns", { serverId });

export const importMobileconfig = (params: {
  path?: string;
  contentBase64?: string;
}): Promise<DnsServerConfig[]> => callBackend("import_mobileconfig", params);

export const selectActiveDns = (serverId: string): Promise<string> =>
  callBackend("select_active_dns", { serverId }, () => serverId);

export const runDnsBenchmark = (params?: {
  serverIds?: string[];
  verifyApi?: boolean;
}): Promise<DnsBenchRow[]> => callBackend("run_dns_benchmark", params);

export const toggleSystemNrpt = (enabled: boolean): Promise<boolean> =>
  callBackend("toggle_system_nrpt", { enabled }, () => enabled);

export const applyManualAdapterDns = (params: {
  adapters: string[];
  ipv4: string[];
  ipv6: string[];
}): Promise<ManualDnsApplyResult> =>
  callBackend("apply_manual_adapter_dns", params, () => ({
    applied: true,
    applied_adapters: params.adapters.length > 0 ? params.adapters : ["Ethernet"],
    rolled_back: false,
    rollback_succeeded: null,
    rollback_error: null,
    message: "Предпросмотр: ручные DNS применены.",
  }));

export const restoreSystemDns = (): Promise<string> => callBackend("restore_system_dns");

export const fullResetDnsNrpt = (): Promise<string> => callBackend("full_reset_dns_nrpt");

// =============================================================================
// Logs — Tab 4 (3 commands)
// =============================================================================

export const getLogs = (): Promise<LogEntry[]> =>
  callBackend("get_logs", undefined, () => [
    {
      id: 1,
      timestamp_ms: Date.now(),
      level: "INFO",
      subsystem: "Preview",
      message: "Запущено в режиме предпросмотра браузера (без Tauri runtime).",
    },
  ]);

export const clearLogs = (): Promise<void> => callBackend("clear_logs", undefined, () => undefined);

export const exportRedactedLogs = (destPath?: string): Promise<string> =>
  callBackend("export_redacted_logs", { destPath });

export const getTrafficEvents = (): Promise<TrafficEvent[]> =>
  callBackend("get_traffic_events", undefined, () => []);

export const clearTrafficEvents = (): Promise<boolean> =>
  callBackend("clear_traffic_events", undefined, () => true);

// =============================================================================
// Diagnostics — Tab 5 (3 commands)
// =============================================================================

export const runServiceDiagnostics = (service: AiService): Promise<ServiceProbeResult> =>
  callBackend("run_service_diagnostics", { service });

export const runClientAudit = (): Promise<ClientAuditItem[]> => callBackend("run_client_audit");

export const runSystemConflictScan = (): Promise<SystemConflictReport> =>
  callBackend("run_system_conflict_scan");

export const checkAntigravityPreflight = (): Promise<EndpointProbeDetail> =>
  callBackend("check_antigravity_preflight");

export const scanExternalVpnProxies = (): Promise<ExternalProxyScanResult> =>
  callBackend("scan_external_vpn_proxies");

// =============================================================================
// Antigravity Accounts & Quotas (7 commands)
// =============================================================================

export const listAntigravityAccounts = (): Promise<AntigravityAccount[]> =>
  callBackend("list_antigravity_accounts", undefined, () => []);

export const captureCurrentAntigravityAccount = (
  target?: "auto" | "classic" | "ide",
): Promise<AntigravityAccount> => callBackend("capture_current_antigravity_account", { target });

export const importAntigravityToolsAccounts = (): Promise<AntigravityAccount[]> =>
  callBackend("import_antigravity_tools_accounts");

export const scanAllAntigravityAccounts = (): Promise<AntigravityAccount[]> =>
  callBackend("scan_all_antigravity_accounts");

export const importAntigravityAccountsFromPath = (path: string): Promise<AntigravityAccount[]> =>
  callBackend("import_antigravity_accounts_from_path", { path });

export const switchAntigravityAccount = (params: {
  accountId: string;
  target?: "classic" | "ide" | "both";
  allowRestartFallback?: boolean;
}): Promise<AntigravitySwitchResult> => callBackend("switch_antigravity_account", params);

export const refreshAntigravityQuotas = (accountId?: string): Promise<AntigravityAccount[]> =>
  callBackend("refresh_antigravity_quotas", { accountId });

export const deleteAntigravityAccount = (accountId: string): Promise<boolean> =>
  callBackend("delete_antigravity_account", { accountId }, () => true);

export const saveAntigravityOauthClient = (params: {
  clientId: string | null;
  clientSecret: string | null;
}): Promise<boolean> => callBackend("save_antigravity_oauth_client", params);

// =============================================================================
// Streaming Event Subscriptions (6 channels)
// =============================================================================

async function safeListen<T>(eventName: string, handler: (payload: T) => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<T>(eventName, (event) => handler(event.payload));
}

export const onLogEntry = (handler: (entry: LogEntry) => void): Promise<UnlistenFn> =>
  safeListen<LogEntry>("log-entry", handler);

export const onAutoRouteProgress = (
  handler: (progress: AutoRouteProgress) => void,
): Promise<UnlistenFn> => safeListen<AutoRouteProgress>("autoroute-progress", handler);

export const onTunnelScanProgress = (
  handler: (progress: ScanProgress) => void,
): Promise<UnlistenFn> => safeListen<ScanProgress>("tunnel-scan-progress", handler);

export const onDnsBenchProgress = (handler: (row: DnsBenchRow) => void): Promise<UnlistenFn> =>
  safeListen<DnsBenchRow>("dns-bench-progress", handler);

export const onRouteStateChanged = (
  handler: (route: RouteStateSnapshot) => void,
): Promise<UnlistenFn> => safeListen<RouteStateSnapshot>("route-state-changed", handler);

export const onUpdateStatus = (handler: (status: UpdateStatus) => void): Promise<UnlistenFn> =>
  safeListen<UpdateStatus>("update-status", handler);

export const onOpenUpdateModal = (handler: () => void): Promise<UnlistenFn> =>
  safeListen<void>("open-update-modal", () => handler());

export const onTrafficEvent = (handler: (ev: TrafficEvent) => void): Promise<UnlistenFn> =>
  safeListen<TrafficEvent>("traffic-event", handler);

export const onDeepSweepProgress = (
  handler: (progress: DeepSweepProgress) => void,
): Promise<UnlistenFn> => safeListen<DeepSweepProgress>("deep-sweep-progress", handler);

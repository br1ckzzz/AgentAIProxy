// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type {
  AntigravityAccount,
  AppEntry,
  AppStateSnapshot,
  LogEntry,
  ProxyProfileView,
  TrafficEvent,
} from "../types/backend";

const mockApi = vi.hoisted(() => ({
  captureCurrentAntigravityAccount: vi.fn(),
  deleteAntigravityAccount: vi.fn(),
  importAntigravityAccountsFromPath: vi.fn(),
  importAntigravityToolsAccounts: vi.fn(),
  listAntigravityAccounts: vi.fn(),
  refreshAntigravityQuotas: vi.fn(),
  saveAntigravityOauthClient: vi.fn(),
  scanAllAntigravityAccounts: vi.fn(),
  switchAntigravityAccount: vi.fn(),
  addCustomApp: vi.fn(),
  checkAntigravityPreflight: vi.fn(),
  checkModelResponseLive: vi.fn(),
  checkNrptEffective: vi.fn(),
  exportSettingsBundle: vi.fn(),
  importSettingsBundle: vi.fn(),
  setUiMode: vi.fn(),
  launchApp: vi.fn(),
  pickFile: vi.fn(),
  recoverInternet: vi.fn(),
  removeCustomApp: vi.fn(),
  rollbackApp: vi.fn(),
  runServiceDiagnostics: vi.fn(),
  setAppLaunchOptions: vi.fn(),
  setBlockUpdaters: vi.fn(),
  setupApp: vi.fn(),
  updateAppPaths: vi.fn(),
  verifyRepairApp: vi.fn(),
  activateAndVerifyProfile: vi.fn(),
  addSubscription: vi.fn(),
  applyStrategyAndScan: vi.fn(),
  deleteProfile: vi.fn(),
  deleteSubscription: vi.fn(),
  downloadSidecar: vi.fn(),
  exportBrowserExtension: vi.fn(),
  importProfileUri: vi.fn(),
  listSubscriptions: vi.fn(),
  pingAllProfiles: vi.fn(),
  probeAndApplyDpi: vi.fn(),
  probeServiceRoute: vi.fn(),
  refreshSubscription: vi.fn(),
  saveBridgePorts: vi.fn(),
  saveProfile: vi.fn(),
  saveRoutingRules: vi.fn(),
  scanExternalVpnProxies: vi.fn(),
  scanPublicTunnels: vi.fn(),
  setAutostartSettings: vi.fn(),
  setBridgeConnected: vi.fn(),
  setKillSwitch: vi.fn(),
  setProxyAllForeign: vi.fn(),
  setRoutePinned: vi.fn(),
  toggleSplitWintun: vi.fn(),
  toggleWindowsPac: vi.fn(),
  toggleWindowsProxyEnv: vi.fn(),
  applyManualAdapterDns: vi.fn(),
  runClientAudit: vi.fn(),
  runSystemConflictScan: vi.fn(),
  clearLogs: vi.fn(),
  clearTrafficEvents: vi.fn(),
  exportRedactedLogs: vi.fn(),
  saveCustomDns: vi.fn(),
  selectActiveDns: vi.fn(),
}));

vi.mock("../api/tauri", () => mockApi);

import { HelpTip } from "../components/HelpTip";
import { AutostartStrip } from "../components/AutostartStrip";
import { OnboardingModal } from "../components/OnboardingModal";
import { RouteBanner } from "../components/RouteBanner";
import { AccountsPage } from "../pages/AccountsPage";
import { AppsPage } from "../pages/AppsPage";
import { ConnectionPage } from "../pages/ConnectionPage";
import { DiagnosticsPage } from "../pages/DiagnosticsPage";
import { DnsPage } from "../pages/DnsPage";
import { LogsPage } from "../pages/LogsPage";

const BASE_STATE: AppStateSnapshot = {
  version: "0.5.8",
  theme: "dark",
  check_prereleases: false,
  github_pat_configured: false,
  route: {
    active_profile_id: "direct",
    active_profile_name: "Direct + DPI Desync",
    target_label: "direct",
    bridge_port: 18080,
    socks_port: 18081,
    dpi_strategy: { mode: "auto_combo" },
    exit_ip: null,
    exit_country: null,
    last_latency_ms: null,
    windows_pac_enabled: true,
    split_wintun_enabled: false,
    windows_proxy_env_enabled: false,
    system_nrpt_enabled: false,
    public_pool_enabled: true,
    proxy_all_foreign: false,
    bridge_paused: false,
    kill_switch_enabled: false,
    kill_switch_tripped: false,
    route_ready: true,
  },
  routing: {
    ai_domains: [{ kind: "suffix", pattern: "openai.com" }],
    custom_proxy_domains: [],
    direct_bypass_domains: [{ kind: "suffix", pattern: ".ru" }],
    smart_dns_domains: [],
    updater_domains: [],
    block_updater_domains: false,
    proxy_all_foreign: false,
  },
  active_dns_id: "comss",
  public_sources: [],
  blocked_countries: ["RU"],
  wintun_allowed_exes: null,
  sidecars: [],
  latest_update: null,
  preferred_bridge_port: 18080,
  preferred_socks_port: 18081,
  antigravity_accounts: [],
  active_antigravity_account_id: null,
  antigravity_classic_running: false,
  antigravity_ide_running: false,
  antigravity_oauth_configured: false,
  autostart_enabled: false,
  autostart_bypass_mode: "without_bypass",
  autostart_minimized: true,
};

afterEach(() => {
  cleanup();
});

beforeEach(() => {
  vi.clearAllMocks();
  mockApi.listSubscriptions.mockResolvedValue([]);
});

describe("AppsPage component", () => {
  it("renders Codex sandbox tip and toggles chromium-flag-only launch option", async () => {
    const codexApp: AppEntry = {
      id: "codex-desktop",
      display_name: "Codex Desktop",
      family: "codex",
      exe_path: "C:\\Apps\\Codex\\ChatGPT.exe",
      config_path: null,
      is_cli: false,
      is_msix: true,
      installed: true,
      configured: false,
      custom: false,
      chromium_flag_only: false,
    };
    mockApi.setAppLaunchOptions.mockResolvedValue({ ...codexApp, chromium_flag_only: true });
    const onScanApps = vi.fn().mockResolvedValue(undefined);
    const onNotify = vi.fn();

    render(
      <AppsPage
        route={BASE_STATE.route}
        blockUpdaters={false}
        apps={[codexApp]}
        scanningApps={false}
        selectedService="codex"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
        onScanApps={onScanApps}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={onNotify}
      />,
    );

    expect(screen.getByText(/Подсказка для Codex/i)).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Отменить настройку" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(
      (screen.getByRole("button", { name: "Проверить и восстановить" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    const flagToggle = screen.getByLabelText(/Только флаг Chromium/i);
    expect(screen.getByText(/Отключает HTTP_PROXY\/HTTPS_PROXY\/NODE_USE_ENV_PROXY/i)).toBeTruthy();
    fireEvent.click(flagToggle);

    await waitFor(() => {
      expect(mockApi.setAppLaunchOptions).toHaveBeenCalledWith("codex-desktop", true);
      expect(onScanApps).toHaveBeenCalled();
    });
  });

  it("runs Code Assist preflight before launching Antigravity and never blocks launch on failure", async () => {
    const agApp: AppEntry = {
      id: "antigravity-classic",
      display_name: "Antigravity Classic",
      family: "antigravity",
      exe_path: "C:\\Apps\\Antigravity\\Antigravity.exe",
      config_path: null,
      is_cli: false,
      is_msix: false,
      installed: true,
      configured: true,
      custom: false,
      chromium_flag_only: false,
    };
    mockApi.checkAntigravityPreflight
      .mockResolvedValueOnce({
        host: "cloudcode-pa.googleapis.com",
        status: 401,
        ok: true,
        latency_ms: 48,
        detail: "HTTP 401",
      })
      .mockResolvedValueOnce({
        host: "cloudcode-pa.googleapis.com",
        status: null,
        ok: false,
        latency_ms: 3500,
        detail: "connection timed out",
      });
    mockApi.launchApp.mockResolvedValue(4242);
    const onNotify = vi.fn();

    render(
      <AppsPage
        route={BASE_STATE.route}
        blockUpdaters={false}
        apps={[agApp]}
        scanningApps={false}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={onNotify}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Запустить через прокси" }));
    await waitFor(() => {
      expect(mockApi.checkAntigravityPreflight).toHaveBeenCalledTimes(1);
      expect(mockApi.launchApp).toHaveBeenCalledWith("antigravity-classic");
      expect(onNotify).toHaveBeenCalledWith(
        "success",
        expect.stringContaining("Code Assist доступен (48 мс)"),
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Запустить через прокси" }));
    await waitFor(() => {
      expect(mockApi.checkAntigravityPreflight).toHaveBeenCalledTimes(2);
      expect(mockApi.launchApp).toHaveBeenCalledTimes(2);
      expect(onNotify).toHaveBeenCalledWith(
        "warn",
        expect.stringContaining("Code Assist недоступен"),
      );
    });
  });

  it("disables proxy launch button when no active route is ready", () => {
    const agApp: AppEntry = {
      id: "antigravity-classic",
      display_name: "Antigravity Classic",
      family: "antigravity",
      exe_path: "C:\\Apps\\Antigravity\\Antigravity.exe",
      config_path: null,
      is_cli: false,
      is_msix: false,
      installed: true,
      configured: true,
      custom: false,
      chromium_flag_only: false,
    };

    render(
      <AppsPage
        route={{ ...BASE_STATE.route, route_ready: false }}
        blockUpdaters={false}
        apps={[agApp]}
        scanningApps={false}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    const launchBtn = screen.getByRole("button", {
      name: "Запустить через прокси",
    }) as HTMLButtonElement;
    expect(launchBtn.disabled).toBe(true);
    expect(screen.getByText(/Маршрут не выбран/i)).toBeTruthy();

    cleanup();
    render(
      <AppsPage
        route={{
          ...BASE_STATE.route,
          active_profile_id: "public-pool",
          exit_ip: null,
          last_latency_ms: null,
          route_ready: undefined,
        }}
        blockUpdaters={false}
        apps={[agApp]}
        scanningApps={false}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );
    expect(
      (screen.getByRole("button", { name: "Запустить через прокси" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });
});

describe("ConnectionPage component", () => {
  it("runs bulk node ping, adds subscription, and saves preferred bridge ports", async () => {
    const profiles: ProxyProfileView[] = [
      {
        id: "node-1",
        name: "SE Node",
        kind_label: "VLESS",
        host: "se.example.com",
        port: 443,
        transport: "xhttp",
        security: "reality",
        sni: "se.example.com",
        has_secret: true,
        enabled: true,
        active: false,
        last_latency_ms: null,
        last_country: null,
      },
    ];
    mockApi.pingAllProfiles.mockResolvedValue([
      { profile_id: "node-1", ok: true, latency_ms: 44, detail: "44 мс" },
    ]);
    mockApi.addSubscription.mockResolvedValue({
      subscription: {
        id: "sub-1",
        name: "MyVPN",
        url_preview: "https://example.com/sub",
        enabled: true,
        last_updated_unix: 1000,
        last_node_count: 3,
        last_error: null,
      },
      imported_count: 3,
      skipped_count: 0,
    });
    mockApi.saveBridgePorts.mockResolvedValue({
      ...BASE_STATE,
      preferred_bridge_port: 19080,
      preferred_socks_port: 19081,
    });
    mockApi.scanExternalVpnProxies.mockResolvedValue({
      discovered: [
        {
          client_id: "v2rayn",
          display_name: "v2rayN (SOCKS5 127.0.0.1:10808)",
          protocol: "socks5",
          host: "127.0.0.1",
          port: 10808,
          process_name: "v2rayn.exe",
          source: "running_process",
        },
      ],
      added_count: 1,
      updated_count: 0,
      profiles,
    });

    const onRefreshAll = vi.fn().mockResolvedValue(undefined);
    const onNotify = vi.fn();

    render(
      <ConnectionPage
        state={BASE_STATE}
        profiles={profiles}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoApplyLaunch={true}
        onChangeAutoApplyLaunch={vi.fn()}
        autoRouteProgress={null}
        onClearAutoRouteProgress={vi.fn()}
        tunnelScanProgress={null}
        onRefreshApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshAll={onRefreshAll}
        onNotify={onNotify}
      />,
    );

    // 1. Bulk ping
    fireEvent.click(screen.getByRole("button", { name: "Проверить все узлы" }));
    await waitFor(() => {
      expect(mockApi.pingAllProfiles).toHaveBeenCalledTimes(1);
      expect(screen.getByText("TCP: 44 мс")).toBeTruthy();
    });

    // 2. Add subscription
    fireEvent.change(screen.getByLabelText("Название подписки"), { target: { value: "MyVPN" } });
    fireEvent.change(screen.getByLabelText(/Подписки по URL/i), {
      target: { value: "https://example.com/sub" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Добавить и загрузить" }));
    await waitFor(() => {
      expect(mockApi.addSubscription).toHaveBeenCalledWith("MyVPN", "https://example.com/sub");
    });

    // 3. Save custom ports in Advanced
    fireEvent.click(screen.getByRole("button", { name: /Дополнительные настройки/i }));
    fireEvent.change(screen.getByLabelText("HTTP порт моста"), { target: { value: "19080" } });
    fireEvent.change(screen.getByLabelText("SOCKS5 порт моста"), { target: { value: "19081" } });
    fireEvent.click(screen.getByRole("button", { name: "Сохранить порты" }));
    await waitFor(() => {
      expect(mockApi.saveBridgePorts).toHaveBeenCalledWith(19080, 19081);
    });

    // 4. Scan running external VPN clients
    fireEvent.click(screen.getByRole("button", { name: "Найти VPN-клиенты" }));
    await waitFor(() => {
      expect(mockApi.scanExternalVpnProxies).toHaveBeenCalledTimes(1);
    });

    // 5. Toggle proxy all foreign websites (for Antigravity built-in browser & PAC)
    mockApi.setProxyAllForeign.mockResolvedValue({
      ...BASE_STATE.route,
      proxy_all_foreign: true,
      windows_pac_enabled: true,
    });
    fireEvent.click(screen.getByRole("switch", { name: "Проксировать все зарубежные сайты" }));
    await waitFor(() => {
      expect(mockApi.setProxyAllForeign).toHaveBeenCalledWith(true);
    });

    // 6. Disconnect bridge cleanly from routing section
    mockApi.setBridgeConnected.mockResolvedValue({
      ...BASE_STATE.route,
      bridge_paused: true,
      windows_pac_enabled: false,
    });
    fireEvent.click(screen.getByRole("button", { name: "Отключить обход" }));
    await waitFor(() => {
      expect(mockApi.setBridgeConnected).toHaveBeenCalledWith(false);
    });

    // 7. Toggle Kill Switch (fail-closed without killing agent processes)
    mockApi.setKillSwitch.mockResolvedValue({
      ...BASE_STATE.route,
      kill_switch_enabled: true,
      kill_switch_tripped: true,
    });
    fireEvent.click(screen.getByRole("switch", { name: "Kill Switch — защита от утечки IP" }));
    await waitFor(() => {
      expect(mockApi.setKillSwitch).toHaveBeenCalledWith(true);
    });
  });
});

describe("LogsPage component", () => {
  it("switches to live traffic view, filters events, and clears traffic", async () => {
    const logs: LogEntry[] = [];
    const traffic: TrafficEvent[] = [
      {
        id: 1,
        timestamp_ms: 1700000001000,
        protocol: "CONNECT",
        host: "chatgpt.com",
        port: 443,
        action: "proxy",
        ok: true,
        latency_ms: 35,
        detail: null,
      },
      {
        id: 2,
        timestamp_ms: 1700000002000,
        protocol: "CONNECT",
        host: "ya.ru",
        port: 443,
        action: "direct",
        ok: true,
        latency_ms: 12,
        detail: null,
      },
    ];
    mockApi.clearTrafficEvents.mockResolvedValue(true);
    const onClearLocalTraffic = vi.fn();

    render(
      <LogsPage
        logs={logs}
        trafficEvents={traffic}
        onClearLocalLogs={vi.fn()}
        onClearLocalTraffic={onClearLocalTraffic}
        onNotify={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Трафик (2)" }));
    expect(screen.getByText("chatgpt.com:443")).toBeTruthy();
    expect(screen.getByText("ya.ru:443")).toBeTruthy();

    fireEvent.change(screen.getByPlaceholderText("Фильтр по домену…"), {
      target: { value: "chatgpt" },
    });
    expect(screen.getByText("chatgpt.com:443")).toBeTruthy();
    expect(screen.queryByText("ya.ru:443")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Очистить трафик" }));
    await waitFor(() => {
      expect(mockApi.clearTrafficEvents).toHaveBeenCalledTimes(1);
      expect(onClearLocalTraffic).toHaveBeenCalledTimes(1);
    });
  });
});

describe("AccountsPage component", () => {
  it("normalizes Dec 2026 Antigravity models (Carbon, Neon, Hydrogen, Orchestrator), hides legacy models by default, and triggers hot-switch & PC scan", async () => {
    window.localStorage.clear();
    const acc: AntigravityAccount = {
      id: "ag-user-1",
      email: "user@example.com",
      name: "Test User",
      project_id: "proj-123",
      expiry_iso: "2026-12-03T00:00:00Z",
      source: "antigravity_manager_db",
      last_used_ms: 1000,
      quota: {
        tier: "PRO",
        fetched_at_ms: 1700000000000,
        error: null,
        groups: [
          {
            group_name: "Gemini Models",
            window_label: "5h",
            remaining_percent: 100,
            reset_time: "2026-12-03T06:00:00Z",
          },
          {
            group_name: "Gemini Models",
            window_label: "weekly",
            remaining_percent: 62,
            reset_time: "2099-12-03T06:00:00Z",
          },
        ],
        models: [
          {
            model_id: "claude-opus-5-5-high",
            display_name: "Claude Opus 5.5 (High)",
            remaining_percent: 95,
            reset_time: "2026-12-03T06:00:00Z",
          },
          {
            model_id: "claude-sonnet-4-6",
            display_name: "Claude Sonnet 4.6",
            remaining_percent: 88,
            reset_time: null,
          },
          {
            model_id: "gemini-4-argon-high",
            display_name: "Gemini 4 Argon (High)",
            remaining_percent: 85,
            reset_time: "2026-12-03T06:00:00Z",
          },
          {
            model_id: "gemini-3.8-flash-high",
            display_name: "Gemini 3.8 Flash (High)",
            remaining_percent: 100,
            reset_time: null,
          },
          {
            model_id: "gpt-oss-120b-medium",
            display_name: "GPT-OSS 120B (Medium)",
            remaining_percent: 100,
            reset_time: null,
          },
          {
            model_id: "gemini-2.5-flash",
            display_name: "Gemini 2.5 Flash Legacy",
            remaining_percent: 82,
            reset_time: null,
          },
          {
            model_id: "gemini-3.5-flash-low",
            display_name: "Gemini 3.5 Flash (Low)",
            remaining_percent: 82,
            reset_time: null,
          },
        ],
      },
    };
    const stateWithAcc: AppStateSnapshot = {
      ...BASE_STATE,
      antigravity_accounts: [acc],
      active_antigravity_account_id: "ag-user-1",
      antigravity_classic_running: true,
    };
    mockApi.listAntigravityAccounts.mockResolvedValue([acc]);
    mockApi.scanAllAntigravityAccounts.mockResolvedValue([acc]);
    mockApi.switchAntigravityAccount.mockResolvedValue({
      account_id: "ag-user-1",
      email: "user@example.com",
      target: "classic",
      classic: {
        mode: "hot_switched",
        restarted_client: false,
        detail: "Аккаунт переключён на лету",
      },
      ide: null,
    });

    const onRefreshState = vi.fn().mockResolvedValue(undefined);
    render(<AccountsPage state={stateWithAcc} onRefreshState={onRefreshState} onNotify={vi.fn()} />);

    expect(screen.getByText("user@example.com")).toBeTruthy();
    expect(screen.getByText("Подписка: Antigravity PRO")).toBeTruthy();
    expect(screen.getByText("Gemini 4 Carbon")).toBeTruthy();
    expect(screen.getByText("Gemini 4 Neon")).toBeTruthy();
    expect(screen.getByText("Gemini 4 Hydrogen")).toBeTruthy();
    expect(screen.getByText("Orchestrator (Carbon)")).toBeTruthy();
    expect(screen.getByText("Orchestrator (Neon)")).toBeTruthy();
    expect(screen.getByText("Claude Opus 5.5 (High)")).toBeTruthy();
    expect(screen.getByText("Classic: запущен")).toBeTruthy();
    // Group quota limits (5h / weekly) are displayed cleanly, while noisy per-model % and retired models stay hidden
    expect(screen.getByText("Лимиты и квоты")).toBeTruthy();
    expect(screen.getByText("Gemini · 5 ч")).toBeTruthy();
    expect(screen.getByText("Gemini · Неделя")).toBeTruthy();
    expect(screen.getByText("62%")).toBeTruthy();
    expect(screen.getByRole("progressbar", { name: "Gemini Неделя" })).toBeTruthy();
    expect(screen.queryByText(/95%|85%/)).toBeNull();
    expect(screen.queryByText("Gemini 4 Argon (High)")).toBeNull();
    expect(screen.queryByText("Gemini 3.8 Flash (High)")).toBeNull();
    expect(screen.queryByText("GPT-OSS 120B (Medium)")).toBeNull();
    expect(screen.queryByText("Gemini 2.5 Flash Legacy")).toBeNull();

    // Toggling off the Dec 2026 filter reveals raw models stored in cache
    fireEvent.click(screen.getByRole("checkbox"));
    expect(screen.getByText("Gemini 4 Argon (High)")).toBeTruthy();
    expect(screen.getByText("Gemini 2.5 Flash Legacy")).toBeTruthy();
    fireEvent.click(screen.getByRole("checkbox"));

    fireEvent.click(screen.getByRole("button", { name: "Сканировать ПК на аккаунты" }));
    await waitFor(() => {
      expect(mockApi.scanAllAntigravityAccounts).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByRole("button", { name: "Переключить" }));
    await waitFor(() => {
      expect(mockApi.switchAntigravityAccount).toHaveBeenCalledWith({
        accountId: "ag-user-1",
        target: "classic",
        allowRestartFallback: true,
      });
    });
  });

  it("detects ordinary Pro (Hydrogen only), allows manual tier override, suppresses 401 clutter, and refreshes models", async () => {
    window.localStorage.clear();
    const acc: AntigravityAccount = {
      id: "ag-user-401",
      email: "expired@example.com",
      name: "Expired User",
      project_id: "proj-401",
      expiry_iso: "2026-12-01T12:00:00Z",
      source: "cloud_accounts.db",
      last_used_ms: 0,
      quota: {
        tier: "PRO",
        fetched_at_ms: 1_796_111_658_083,
        error: "Токен доступа истёк (401). Показана последняя кэшированная квота.",
        groups: [],
        models: [
          {
            model_id: "gemini-2.5-pro",
            display_name: "Gemini 2.5 Pro",
            remaining_percent: 100,
            reset_time: null,
          },
          {
            model_id: "gemini-3.8-flash-high",
            display_name: "Gemini 3.8 Flash (High)",
            remaining_percent: 100,
            reset_time: null,
          },
        ],
      },
    };
    const stateWith401: AppStateSnapshot = {
      ...BASE_STATE,
      antigravity_accounts: [acc],
      active_antigravity_account_id: "ag-user-401",
      antigravity_oauth_configured: false,
    };
    mockApi.refreshAntigravityQuotas.mockResolvedValue([acc]);

    const { container } = render(
      <AccountsPage state={stateWith401} onRefreshState={vi.fn().mockResolvedValue(undefined)} onNotify={vi.fn()} />
    );

    expect(container.querySelector(".page-scroll")).not.toBeNull();
    expect(container.querySelector(".page-stack")).toBeNull();
    expect(screen.getByText("Подписка: Обычная PRO (только Hydrogen)")).toBeTruthy();
    expect(screen.getByText("Gemini 4 Hydrogen")).toBeTruthy();
    expect(screen.queryByText("Gemini 4 Carbon")).toBeNull();
    expect(screen.queryByText("Gemini 3.8 Flash (High)")).toBeNull();
    expect(screen.queryByText(/Токен доступа истёк/i)).toBeNull();
    expect(screen.queryByRole("button", { name: "Настроить OAuth" })).toBeNull();
    expect(screen.queryByPlaceholderText("Google OAuth Client ID")).toBeNull();

    fireEvent.change(screen.getByLabelText("Тариф для expired@example.com"), {
      target: { value: "antigravity_pro" },
    });
    expect(screen.getByText("Подписка: Antigravity PRO")).toBeTruthy();
    expect(screen.getByText("Gemini 4 Carbon")).toBeTruthy();
    expect(screen.getByText("Orchestrator (Carbon)")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Квоты" }));
    await waitFor(() => {
      expect(mockApi.refreshAntigravityQuotas).toHaveBeenCalledWith("ag-user-401");
    });
  });
});

describe("DnsPage component", () => {
  it("adds a custom DNS server and re-renders with increased server list without hook mismatch", async () => {
    const initialServers = [
      {
        id: "comss",
        name: "Comss DNS",
        protocol: "doh" as const,
        endpoint: "https://dns.comss.one/dns-query",
        bootstrap_ips: ["195.133.25.16"],
        port: 443,
        sni_override: null,
        use_dpi_desync: false,
        routing_scope: { scope: "global_ai_domains" as const },
        built_in: true,
      },
    ];
    const addedServer = {
      id: "custom-dns",
      name: "Custom DoH",
      protocol: "doh" as const,
      endpoint: "https://dns.example.com/dns-query",
      bootstrap_ips: [],
      port: null,
      sni_override: null,
      use_dpi_desync: true,
      routing_scope: { scope: "global_ai_domains" as const },
      built_in: false,
    };
    mockApi.saveCustomDns.mockResolvedValue(addedServer);
    const onRefreshDns = vi.fn().mockResolvedValue(undefined);
    const onNotify = vi.fn();

    const { rerender } = render(
      <DnsPage
        servers={initialServers}
        activeDnsId="comss"
        systemNrptEnabled={false}
        benchRows={{}}
        benchmarking={false}
        onStartBenchmark={vi.fn().mockResolvedValue([])}
        onRefreshDns={onRefreshDns}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={onNotify}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Добавить свой DNS…" }));
    fireEvent.change(screen.getByLabelText("Название"), { target: { value: "Custom DoH" } });
    fireEvent.change(screen.getByLabelText(/Адрес \(URL или хост\/IP\)/i), {
      target: { value: "https://dns.example.com/dns-query" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Сохранить DNS" }));

    await waitFor(() => {
      expect(mockApi.saveCustomDns).toHaveBeenCalledTimes(1);
      expect(onRefreshDns).toHaveBeenCalledTimes(1);
    });

    rerender(
      <DnsPage
        servers={[...initialServers, addedServer]}
        activeDnsId="comss"
        systemNrptEnabled={false}
        benchRows={{}}
        benchmarking={false}
        onStartBenchmark={vi.fn().mockResolvedValue([])}
        onRefreshDns={onRefreshDns}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={onNotify}
      />,
    );

    expect(screen.getByText("Custom DoH")).toBeTruthy();
  });

  it("surfaces ManualDnsApplyResult automatic rollback status and refreshes state", async () => {
    mockApi.applyManualAdapterDns.mockResolvedValue({
      applied: false,
      applied_adapters: ["Ethernet"],
      rolled_back: true,
      rollback_succeeded: true,
      rollback_error: null,
      message: "Post-flight verification failed on Ethernet",
    });
    const onRefreshState = vi.fn().mockResolvedValue(undefined);
    const onNotify = vi.fn();

    render(
      <DnsPage
        servers={[]}
        activeDnsId={null}
        systemNrptEnabled={false}
        benchRows={{}}
        benchmarking={false}
        onStartBenchmark={vi.fn().mockResolvedValue([])}
        onRefreshDns={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={onRefreshState}
        onNotify={onNotify}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Ручная настройка адаптеров…" }));
    fireEvent.click(screen.getByRole("button", { name: "Применить (UAC)" }));

    await waitFor(() => {
      expect(mockApi.applyManualAdapterDns).toHaveBeenCalledTimes(1);
      expect(onRefreshState).toHaveBeenCalledTimes(1);
      expect(screen.getByText(/Post-flight verification failed on Ethernet · Выполнен авто-откат DNS/i)).toBeTruthy();
      expect(onNotify).toHaveBeenCalledWith(
        "warn",
        expect.stringContaining("Выполнен авто-откат DNS"),
      );
    });
  });
});

describe("Wave 1 UX guards (RouteBanner, ConnectionPage, AppsPage, DiagnosticsPage)", () => {
  it("pins route, disables auto-route in RouteBanner when pinned, and disables deleting configured custom apps", async () => {
    const pinnedRoute = { ...BASE_STATE.route, route_pinned: true };
    const onTogglePin = vi.fn();

    render(
      <RouteBanner
        route={pinnedRoute}
        selectedService="codex"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePin={onTogglePin}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
      />,
    );

    expect(screen.getByText("Закреплён")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Автоподбор маршрута" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Открепить" }));
    expect(onTogglePin).toHaveBeenCalledWith(false);

    cleanup();

    mockApi.setRoutePinned.mockResolvedValue(pinnedRoute);
    const onRefreshAll = vi.fn().mockResolvedValue(undefined);
    render(
      <ConnectionPage
        state={BASE_STATE}
        profiles={[]}
        selectedService="codex"
        onSelectService={vi.fn()}
        autoApplyLaunch={false}
        onChangeAutoApplyLaunch={vi.fn()}
        autoRouteProgress={null}
        onClearAutoRouteProgress={vi.fn()}
        tunnelScanProgress={null}
        onRefreshApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshAll={onRefreshAll}
        onNotify={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("switch", { name: "Закрепить текущий маршрут" }));
    await waitFor(() => {
      expect(mockApi.setRoutePinned).toHaveBeenCalledWith(true);
      expect(onRefreshAll).toHaveBeenCalled();
    });

    cleanup();

    const customConfigured: AppEntry = {
      id: "custom-configured-app",
      display_name: "My Configured Custom Tool",
      family: "custom",
      exe_path: "C:\\Tools\\custom.exe",
      config_path: null,
      is_cli: false,
      is_msix: false,
      installed: true,
      configured: true,
      custom: true,
      chromium_flag_only: false,
    };
    mockApi.runServiceDiagnostics.mockResolvedValue({
      ok: true,
      latency_ms: 42,
      exit_ip: "203.0.113.10",
      exit_country: "NL",
      details: [
        {
          host: "api.openai.com",
          status: 401,
          ok: true,
          latency_ms: 42,
          detail: "HTTP 401",
          required: true,
          failure_kind: null,
        },
        {
          host: "chatgpt.com",
          status: 403,
          ok: false,
          latency_ms: 60,
          detail: "cf-mitigated",
          required: false,
          failure_kind: "bot_challenge",
        },
      ],
      failure: null,
    });

    render(
      <AppsPage
        route={BASE_STATE.route}
        blockUpdaters={false}
        apps={[customConfigured]}
        scanningApps={false}
        selectedService="codex"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    const deleteBtn = screen.getByRole("button", { name: "Удалить" }) as HTMLButtonElement;
    expect(deleteBtn.disabled).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Маршрут: проверить" }));
    await waitFor(() => {
      expect(screen.getByText(/chatgpt\.com \(опц\.\)/i)).toBeTruthy();
      expect(screen.getByText(/\[Антибот \(Cloudflare\)\]/i)).toBeTruthy();
    });
  });

  it("renders optional host classification and extended conflict fields on DiagnosticsPage", async () => {
    mockApi.runServiceDiagnostics.mockResolvedValue({
      ok: true,
      latency_ms: 35,
      exit_ip: "198.51.100.2",
      exit_country: "DE",
      details: [
        {
          host: "api.openai.com",
          status: 401,
          ok: true,
          latency_ms: 35,
          detail: "HTTP 401",
          required: true,
          failure_kind: null,
        },
        {
          host: "chatgpt.com",
          status: 403,
          ok: false,
          latency_ms: 55,
          detail: "cf-mitigated",
          required: false,
          failure_kind: "bot_challenge",
        },
      ],
      failure: null,
    });
    mockApi.runSystemConflictScan.mockResolvedValue({
      port_53_in_use_by: null,
      active_vpn_adapters: ["AmneziaVPN"],
      has_fake_ip_dns: true,
      proxy_loop_detected: false,
      browser_doh_notes: [],
      summary: "Обнаружены предупреждения",
      scan_warnings: ["PowerShell adapter check failed"],
      dead_loopback_proxies: ["127.0.0.1:7890"],
      fake_ip_adapters: ["sing-tun"],
    });

    render(
      <DiagnosticsPage
        selectedService="codex"
        onSelectService={vi.fn()}
        onNotify={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Проверить маршрут" }));
    await waitFor(() => {
      expect(screen.getByText(/chatgpt\.com \(опц\.\)/i)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Браузеры, порт 53 и VPN" }));
    await waitFor(() => {
      expect(screen.getAllByText(/Мёртвые loopback-прокси: 127\.0\.0\.1:7890/i).length).toBe(2);
      expect(screen.getAllByText(/Fake-IP адаптеры: sing-tun/i).length).toBe(2);
      expect(screen.getByText(/Предупреждения: PowerShell adapter check failed/i)).toBeTruthy();
      expect(screen.getByText(/Предупреждение сканирования: PowerShell adapter check failed/i)).toBeTruthy();
    });
  });
});

describe("Minimalist UI redesign, HelpTip, OnboardingModal, quick modes & profiles accordion", () => {
  it("opens HelpTip on click, displays explanation text, and closes on Escape", () => {
    render(<HelpTip label="Подсказка теста" text="Простое объяснение настройки" />);

    const trigger = screen.getByRole("button", { name: "Подсказка теста" });
    expect(screen.queryByRole("tooltip")).toBeNull();

    fireEvent.click(trigger);
    expect(screen.getByRole("tooltip").textContent).toBe("Простое объяснение настройки");

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).toBeNull();
  });

  it("flips HelpTip upward when trigger is near the bottom of the viewport", () => {
    const origInnerHeight = window.innerHeight;
    Object.defineProperty(window, "innerHeight", { value: 600, configurable: true });
    try {
      render(<HelpTip label="Нижняя подсказка" text="Не обрезается у нижнего края" />);
      const trigger = screen.getByRole("button", { name: "Нижняя подсказка" });
      vi.spyOn(trigger, "getBoundingClientRect").mockReturnValue({
        top: 560,
        bottom: 578,
        left: 120,
        right: 138,
        width: 18,
        height: 18,
        x: 120,
        y: 560,
        toJSON: () => ({}),
      });

      fireEvent.click(trigger);
      const tooltip = screen.getByRole("tooltip");
      expect(tooltip.getAttribute("data-placement")).toBe("top");
      expect(parseFloat(tooltip.style.top)).toBeLessThan(560);
    } finally {
      Object.defineProperty(window, "innerHeight", { value: origInnerHeight, configurable: true });
    }
  });

  it("renders mode cards and 3 hints in OnboardingModal and invokes onSelectMode & onClose(true)", () => {
    const onClose = vi.fn();
    const onOpenConnection = vi.fn();
    const onSelectMode = vi.fn();

    render(
      <OnboardingModal
        open={true}
        currentMode="simple"
        onSelectMode={onSelectMode}
        onClose={onClose}
        onOpenConnection={onOpenConnection}
      />,
    );

    expect(screen.getByText("1. Всё готово сразу")).toBeTruthy();
    expect(screen.getByText("2. Запустите программу")).toBeTruthy();
    expect(screen.getByText("3. Аварийный откат")).toBeTruthy();

    fireEvent.click(screen.getByRole("radio", { name: /Расширенный/i }));
    fireEvent.click(screen.getByRole("button", { name: "Начать в «Расширенном» режиме" }));
    expect(onSelectMode).toHaveBeenCalledWith("extended");
    expect(onClose).toHaveBeenCalledWith(true);
  });

  it("renders quick routing toggles and passive PAC status in RouteBanner", () => {
    const onToggleKillSwitch = vi.fn();
    const onToggleProxyAllForeign = vi.fn();
    const onToggleSplitWintun = vi.fn();
    const onTogglePin = vi.fn();

    render(
      <RouteBanner
        route={{
          ...BASE_STATE.route,
          windows_pac_enabled: true,
          kill_switch_enabled: false,
          proxy_all_foreign: true,
          split_wintun_enabled: false,
          route_pinned: false,
        }}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePin={onTogglePin}
        onToggleKillSwitch={onToggleKillSwitch}
        onToggleProxyAllForeign={onToggleProxyAllForeign}
        onToggleSplitWintun={onToggleSplitWintun}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
      />,
    );

    expect(screen.getByText("PAC активен")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Kill Switch" }));
    expect(onToggleKillSwitch).toHaveBeenCalledWith(true);

    fireEvent.click(screen.getByRole("button", { name: "Все зарубежные" }));
    expect(onToggleProxyAllForeign).toHaveBeenCalledWith(false);

    fireEvent.click(screen.getByRole("button", { name: "Split-Tunnel TUN" }));
    expect(onToggleSplitWintun).toHaveBeenCalledWith(true);

    fireEvent.click(screen.getByRole("button", { name: "Закрепить" }));
    expect(onTogglePin).toHaveBeenCalledWith(true);
  });

  it("collapses > 3 profiles into a searchable accordion while keeping active profile visible", () => {
    const sampleProfiles: ProxyProfileView[] = [
      {
        id: "de-main",
        name: "DE Германия XHTTP",
        kind_label: "vless",
        enabled: true,
        active: true,
        host: "de.example.com",
        port: 443,
        has_secret: true,
        transport: "xhttp",
        security: "reality",
        sni: "example.com",
        last_latency_ms: 194,
        last_country: "DE",
      },
      {
        id: "fi-node",
        name: "FI Финляндия Reality",
        kind_label: "vless",
        enabled: true,
        active: false,
        host: "fi.example.com",
        port: 443,
        has_secret: true,
        transport: "tcp",
        security: "reality",
        sni: "example.com",
        last_latency_ms: 120,
        last_country: "FI",
      },
      {
        id: "se-node",
        name: "SE Швеция WG",
        kind_label: "amneziawg",
        enabled: true,
        active: false,
        host: "se.example.com",
        port: 51820,
        has_secret: true,
        transport: "udp",
        security: "awg",
        sni: null,
        last_latency_ms: 88,
        last_country: "SE",
      },
      {
        id: "direct",
        name: "Direct + DPI Desync",
        kind_label: "direct",
        enabled: true,
        active: false,
        host: null,
        port: null,
        has_secret: false,
        transport: null,
        security: null,
        sni: null,
        last_latency_ms: null,
        last_country: null,
      },
    ];

    render(
      <ConnectionPage
        state={BASE_STATE}
        profiles={sampleProfiles}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoApplyLaunch={false}
        onChangeAutoApplyLaunch={vi.fn()}
        autoRouteProgress={null}
        onClearAutoRouteProgress={vi.fn()}
        tunnelScanProgress={null}
        onRefreshApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshAll={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    expect(screen.getByText("DE Германия XHTTP")).toBeTruthy();

    const trigger = screen.getByRole("button", { name: /Все профили и подписки \(3\)/i });
    expect(trigger.getAttribute("aria-expanded")).toBe("false");

    fireEvent.click(trigger);
    expect(trigger.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByText("FI Финляндия Reality")).toBeTruthy();
    expect(screen.getByText("SE Швеция WG")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Поиск профилей"), { target: { value: "Финляндия" } });
    expect(screen.getByText("FI Финляндия Reality")).toBeTruthy();
    expect(screen.queryByText("SE Швеция WG")).toBeNull();
  });

  it("allows verifying a pinned unverified route from RouteBanner and ConnectionPage without unpinning", async () => {
    const onVerifyPinnedRoute = vi.fn();
    render(
      <RouteBanner
        route={{
          ...BASE_STATE.route,
          route_pinned: true,
          route_ready: false,
          exit_ip: null,
          last_latency_ms: null,
        }}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onVerifyPinnedRoute={onVerifyPinnedRoute}
        onTogglePin={vi.fn()}
        onToggleKillSwitch={vi.fn()}
        onToggleProxyAllForeign={vi.fn()}
        onToggleSplitWintun={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
      />,
    );

    expect(
      (screen.getByRole("button", { name: "Автоподбор маршрута" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    const verifyBtn = screen.getByRole("button", { name: "Проверить маршрут" }) as HTMLButtonElement;
    expect(verifyBtn.disabled).toBe(false);
    fireEvent.click(verifyBtn);
    expect(onVerifyPinnedRoute).toHaveBeenCalledTimes(1);

    cleanup();

    mockApi.activateAndVerifyProfile.mockResolvedValue({
      route: { ...BASE_STATE.route, route_pinned: true, route_ready: true, last_latency_ms: 85 },
      probe: { ok: true, latency_ms: 85, exit_ip: "1.2.3.4", exit_country: "DE", details: [] },
      attempts: [],
      dpi_report: null,
      launch_prep: null,
      summary_message: "Маршрут проверен",
    });

    const activeProfile: ProxyProfileView = {
      id: "de-pinned",
      name: "DE Германия XHTTP",
      kind_label: "vless",
      enabled: true,
      active: true,
      host: "de.example.com",
      port: 443,
      has_secret: true,
      transport: "xhttp",
      security: "reality",
      sni: "example.com",
      last_latency_ms: null,
      last_country: "DE",
    };

    render(
      <ConnectionPage
        state={{ ...BASE_STATE, route: { ...BASE_STATE.route, route_pinned: true, route_ready: false } }}
        profiles={[activeProfile]}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoApplyLaunch={false}
        onChangeAutoApplyLaunch={vi.fn()}
        autoRouteProgress={null}
        onClearAutoRouteProgress={vi.fn()}
        tunnelScanProgress={null}
        onRefreshApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshAll={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    const checkActiveBtn = screen.getByRole("button", { name: "Проверить" }) as HTMLButtonElement;
    expect(checkActiveBtn.disabled).toBe(false);
    fireEvent.click(checkActiveBtn);
    await waitFor(() => {
      expect(mockApi.activateAndVerifyProfile).toHaveBeenCalledWith(
        "de-pinned",
        "antigravity",
        false,
      );
    });
  });

  it("shows Google account region check & change URLs in OnboardingModal with copy action", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(
      <OnboardingModal open={true} onClose={vi.fn()} onOpenConnection={vi.fn()} />,
    );

    expect(screen.getByText("https://policies.google.com/terms")).toBeTruthy();
    expect(screen.getByText("https://policies.google.com/country-association-form")).toBeTruthy();

    const copyButtons = screen.getAllByRole("button", { name: "Копировать" });
    expect(copyButtons.length).toBe(2);
    fireEvent.click(copyButtons[1]);

    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith("https://policies.google.com/country-association-form");
    });
  });

  it("renders single AutostartStrip without duplicating it in ConnectionPage", () => {
    const onUpdate = vi.fn();

    const { rerender } = render(
      <AutostartStrip
        enabled={false}
        bypassMode="without_bypass"
        minimized={true}
        platform="linux"
        onUpdate={onUpdate}
      />,
    );

    const checkbox = screen.getByRole("checkbox", { name: "Автозапуск с системой" });
    expect((checkbox as HTMLInputElement).checked).toBe(false);
    expect(screen.getByText("Выключено")).toBeTruthy();

    fireEvent.click(checkbox);
    expect(onUpdate).toHaveBeenCalledWith({
      enabled: true,
      bypassMode: "without_bypass",
      minimized: true,
    });

    rerender(
      <AutostartStrip
        enabled={true}
        bypassMode="without_bypass"
        minimized={true}
        platform="linux"
        onUpdate={onUpdate}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Сразу с обходом" }));
    expect(onUpdate).toHaveBeenCalledWith({
      enabled: true,
      bypassMode: "with_bypass",
      minimized: true,
    });

    fireEvent.click(screen.getByLabelText("В трей"));
    expect(onUpdate).toHaveBeenCalledWith({
      enabled: true,
      bypassMode: "without_bypass",
      minimized: false,
    });

    const { unmount } = render(
      <ConnectionPage
        state={{ ...BASE_STATE, platform: "linux" }}
        profiles={[]}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoApplyLaunch={false}
        onChangeAutoApplyLaunch={vi.fn()}
        autoRouteProgress={null}
        onClearAutoRouteProgress={vi.fn()}
        tunnelScanProgress={null}
        onRefreshApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshAll={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );
    expect(screen.queryByRole("switch", { name: "Запускать вместе с Windows" })).toBeNull();
    expect(screen.getByText("Системный PAC (GNOME / KDE)")).toBeTruthy();
    unmount();
  });

  it("renders all 6 sections in OnboardingModal and navigates on click", () => {
    const onClose = vi.fn();
    const onSelectTab = vi.fn();

    render(
      <OnboardingModal
        open={true}
        onClose={onClose}
        onOpenConnection={vi.fn()}
        onSelectTab={onSelectTab}
      />,
    );

    for (const title of [
      "Приложения",
      "Подключение",
      "Аккаунты",
      "DNS",
      "Журнал",
      "Диагностика",
    ]) {
      expect(screen.getByText(title)).toBeTruthy();
    }

    fireEvent.click(screen.getByText("DNS").closest("button")!);
    expect(onClose).toHaveBeenCalledWith(true);
    expect(onSelectTab).toHaveBeenCalledWith("dns");
  });

  it("renders and opens HelpTip tooltips in DnsPage, LogsPage, and DiagnosticsPage", () => {
    render(
      <DnsPage
        servers={[]}
        activeDnsId={null}
        systemNrptEnabled={false}
        benchRows={{}}
        benchmarking={false}
        onStartBenchmark={vi.fn().mockResolvedValue([])}
        onRefreshDns={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Как используются DNS-серверы из списка" }));
    expect(screen.getByRole("tooltip").textContent).toContain("Lunemi");

    cleanup();

    render(
      <LogsPage
        logs={[]}
        trafficEvents={[]}
        onClearLocalLogs={vi.fn()}
        onClearLocalTraffic={vi.fn()}
        onNotify={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Что показывают журнал и трафик" }));
    expect(screen.getByRole("tooltip").textContent).toContain("автоматически скрываются");

    cleanup();

    render(
      <DiagnosticsPage
        selectedService="antigravity"
        onSelectService={vi.fn()}
        onNotify={vi.fn()}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Как пользоваться проверками диагностики" }));
    expect(screen.getByRole("tooltip").textContent).toContain("реальную страну выхода");
  });

  it("clarifies direct DNS IP field and warns against NotValidForName in DnsPage modal", () => {
    render(
      <DnsPage
        servers={[]}
        activeDnsId={null}
        systemNrptEnabled={false}
        benchRows={{}}
        benchmarking={false}
        onStartBenchmark={vi.fn().mockResolvedValue([])}
        onRefreshDns={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Добавить свой DNS…" }));
    const bootstrapField = screen.getByLabelText(
      "Прямые IP-адреса самого DNS-сервера (опционально)",
    ) as HTMLTextAreaElement;
    expect(bootstrapField.placeholder).not.toContain("1.1.1.1");
    expect(bootstrapField.placeholder).toContain("автоопределение");

    fireEvent.click(screen.getByRole("button", { name: "Что вводить в прямые IP DNS-сервера" }));
    expect(screen.getByRole("tooltip").textContent).toContain("NotValidForName");
  });
});

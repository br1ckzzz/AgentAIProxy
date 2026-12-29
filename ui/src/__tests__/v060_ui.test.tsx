// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type {
  AntigravityAccount,
  AppEntry,
  AppStateSnapshot,
  ModelResponseCheckResult,
  NrptHealthStatus,
} from "../types/backend";

const mockApi = vi.hoisted(() => ({
  checkModelResponseLive: vi.fn(),
  checkNrptEffective: vi.fn(),
  exportSettingsBundle: vi.fn(),
  importSettingsBundle: vi.fn(),
  launchApp: vi.fn(),
  listSubscriptions: vi.fn(),
  pickFile: vi.fn(),
  probeServiceRoute: vi.fn(),
  recoverInternet: vi.fn(),
  runClientAudit: vi.fn(),
  runServiceDiagnostics: vi.fn(),
  runSystemConflictScan: vi.fn(),
  setAppLaunchOptions: vi.fn(),
  setBlockUpdaters: vi.fn(),
  setUiMode: vi.fn(),
  setupApp: vi.fn(),
  toggleSplitWintun: vi.fn(),
}));

vi.mock("../api/tauri", () => mockApi);

import { Sidebar } from "../components/Sidebar";
import { AccountsPage } from "../pages/AccountsPage";
import { AppsPage } from "../pages/AppsPage";
import { ConnectionPage } from "../pages/ConnectionPage";
import { DiagnosticsPage } from "../pages/DiagnosticsPage";
import { SimpleHomePage } from "../pages/SimpleHomePage";
import { humanizeMessage } from "../utils/humanizeError";

const BASE_STATE: AppStateSnapshot = {
  version: "0.6.0",
  theme: "dark",
  ui_mode: "simple",
  check_prereleases: false,
  github_pat_configured: false,
  route: {
    active_profile_id: "nl-1",
    active_profile_name: "VLESS NL-01",
    target_label: "VLESS Reality",
    bridge_port: 18080,
    socks_port: 18081,
    dpi_strategy: { mode: "auto_combo" },
    exit_ip: "203.0.113.10",
    exit_country: "NL",
    last_latency_ms: 148,
    windows_pac_enabled: true,
    split_wintun_enabled: true,
    windows_proxy_env_enabled: true,
    system_nrpt_enabled: true,
    public_pool_enabled: true,
    proxy_all_foreign: false,
    bridge_paused: false,
    kill_switch_enabled: false,
    kill_switch_tripped: false,
    route_ready: true,
    route_pinned: false,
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

describe("humanizeMessage", () => {
  it("translates known technical errors into plain Russian with technical details", () => {
    const conflict = humanizeMessage(
      "ADDRESS_CONFLICT_198_18_0_1: netsh failed — Этот объект уже существует",
      "error",
    );
    expect(conflict.explanation).toContain("198.18.0.1");
    expect(conflict.explanation).toContain("Восстановить интернет");
    expect(conflict.technical).toContain("ADDRESS_CONFLICT_198_18_0_1");

    const auth = humanizeMessage("HTTP 401 token_expired", "error");
    expect(auth.explanation).toContain("Токен доступа устарел");
    expect(auth.technical).toBe("HTTP 401 token_expired");

    const geo = humanizeMessage("HTTP 403 unsupported_country", "warn");
    expect(geo.explanation).toContain("региональное ограничение");

    const timeout = humanizeMessage("request timed out after 5000ms", "error");
    expect(timeout.explanation).toContain("Сервер не ответил вовремя");

    const tls = humanizeMessage("TLS error: NotValidForName", "error");
    expect(tls.explanation).toContain("TLS");

    const uac = humanizeMessage("UAC elevation cancelled by user", "error");
    expect(uac.explanation).toContain("прав администратора отменён");

    const nrpt = humanizeMessage("NRPT apply failed: access denied", "error");
    expect(nrpt.explanation).toContain("Диагностика");
  });

  it("keeps plain info/success messages untouched without redundant technical spoiler", () => {
    const ok = humanizeMessage("Журнал очищен.", "info");
    expect(ok.explanation).toBe("Журнал очищен.");
    expect(ok.technical).toBeUndefined();
  });
});

describe("Sidebar rail modes", () => {
  const baseProps = {
    activeTab: "apps" as const,
    onSelectTab: vi.fn(),
    theme: "dark" as const,
    onChangeTheme: vi.fn(),
    version: "0.6.0",
    updateStatus: null,
    checkingUpdate: false,
    applyingUpdate: false,
    includePrereleases: false,
    githubPatConfigured: false,
    onTogglePrereleases: vi.fn(),
    onCheckUpdates: vi.fn(),
    onApplyUpdate: vi.fn(),
    onSaveGithubPat: vi.fn().mockResolvedValue(undefined),
    onOpenGuide: vi.fn(),
  };

  it("shows only Start, Acc, and Guide in simple mode", () => {
    render(<Sidebar {...baseProps} uiMode="simple" />);
    expect(screen.getByText("Старт")).toBeTruthy();
    expect(screen.getByText("Акк.")).toBeTruthy();
    expect(screen.getByText("Гид")).toBeTruthy();
    expect(screen.queryByText("Узлы")).toBeNull();
    expect(screen.queryByText("Журнал")).toBeNull();
    expect(screen.queryByText("Диагн.")).toBeNull();
  });

  it("shows all 6 rail items in extended mode", () => {
    render(<Sidebar {...baseProps} uiMode="extended" />);
    for (const label of ["Центр", "Узлы", "Акк.", "DNS", "Журнал", "Диагн."]) {
      expect(screen.getByText(label)).toBeTruthy();
    }
  });
});

describe("SimpleHomePage mini-bento", () => {
  it("supports pinning route, live model check, and launching installed apps", async () => {
    const apps: AppEntry[] = [
      {
        id: "antigravity",
        display_name: "Antigravity",
        family: "antigravity",
        exe_path: "C:\\Apps\\Antigravity.exe",
        config_path: null,
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: true,
        custom: false,
        chromium_flag_only: false,
      },
      {
        id: "codex-desktop",
        display_name: "ChatGPT / Codex",
        family: "codex",
        exe_path: "C:\\Apps\\Codex.exe",
        config_path: null,
        is_cli: false,
        is_msix: true,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
      },
    ];
    const checkResult: ModelResponseCheckResult = {
      ok: true,
      exit_ip: "203.0.113.10",
      exit_country: "NL",
      checked_at_ms: Date.now(),
      items: [
        {
          service: "antigravity",
          label: "Antigravity",
          ok: true,
          http_status: 200,
          latency_ms: 155,
          geo_blocked: false,
          summary_ru: "Отвечает",
          technical_detail: "ok",
        },
        {
          service: "codex",
          label: "Codex",
          ok: true,
          http_status: 200,
          latency_ms: 171,
          geo_blocked: false,
          summary_ru: "Отвечает",
          technical_detail: "ok",
        },
      ],
    };
    const onTogglePin = vi.fn();
    const onCheckModels = vi.fn();
    const onScanApps = vi.fn().mockResolvedValue(undefined);
    mockApi.launchApp.mockResolvedValue(1234);
    mockApi.setupApp.mockResolvedValue({
      app_id: "codex-desktop",
      modified_files: [],
      modified_shortcuts: [],
      created_shims: [],
    });

    render(
      <SimpleHomePage
        route={BASE_STATE.route}
        apps={apps}
        autoRouting={false}
        togglingConnection={false}
        togglingMode={null}
        modelCheckResult={checkResult}
        checkingModels={false}
        onCheckModels={onCheckModels}
        onRunAutoRoute={vi.fn()}
        onToggleConnection={vi.fn()}
        onTogglePin={onTogglePin}
        onScanApps={onScanApps}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    expect(screen.getByText("155 мс")).toBeTruthy();
    expect(screen.getByText("171 мс")).toBeTruthy();
    expect(screen.getByText("Настроено")).toBeTruthy();
    expect(screen.queryByText(/Нужно настроить/i)).toBeNull();
    expect(screen.queryByRole("button", { name: "Открыть Antigravity + Codex" })).toBeNull();
    expect(screen.getByText(/Готово к запуску/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("switch", { name: "Закрепить сервер" }));
    expect(onTogglePin).toHaveBeenCalledWith(true);

    fireEvent.click(screen.getByRole("button", { name: "Проверить ответ" }));
    expect(onCheckModels).toHaveBeenCalledTimes(1);

    const launchButtons = screen.getAllByRole("button", { name: "Запуск" });
    // Already configured app launches directly without setupApp
    fireEvent.click(launchButtons[0]);
    await waitFor(() => {
      expect(mockApi.launchApp).toHaveBeenCalledWith("antigravity");
    });
    expect(mockApi.setupApp).not.toHaveBeenCalled();

    // Unconfigured app auto-runs setupApp before launchApp
    fireEvent.click(launchButtons[1]);
    await waitFor(() => {
      expect(mockApi.setupApp).toHaveBeenCalledWith("codex-desktop");
      expect(mockApi.launchApp).toHaveBeenCalledWith("codex-desktop");
    });
  });

  it("enables Split-Tunnel TUN only when launching an app that needs it, and blocks launch while route is unverified", async () => {
    const apps: AppEntry[] = [
      {
        id: "antigravity",
        display_name: "Antigravity",
        family: "antigravity",
        exe_path: "C:\\Apps\\Antigravity.exe",
        config_path: null,
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: true,
        custom: false,
        chromium_flag_only: false,
      },
      {
        id: "codex-desktop",
        display_name: "Codex Desktop",
        family: "codex",
        exe_path: "C:\\Apps\\Codex.exe",
        config_path: null,
        is_cli: false,
        is_msix: true,
        installed: true,
        configured: true,
        custom: false,
        chromium_flag_only: false,
      },
    ];
    mockApi.launchApp.mockResolvedValue(4321);
    mockApi.toggleSplitWintun.mockResolvedValue(true);

    // 1. Unverified route (even when bridge_paused=false): shows "Старт" and disables all "Запуск" buttons.
    const onSimpleStart = vi.fn();
    const { rerender } = render(
      <SimpleHomePage
        route={{ ...BASE_STATE.route, route_ready: false, bridge_paused: false, split_wintun_enabled: false }}
        apps={apps}
        autoRouting={false}
        togglingConnection={false}
        togglingMode={null}
        modelCheckResult={null}
        checkingModels={false}
        onCheckModels={vi.fn()}
        onRunAutoRoute={vi.fn()}
        onSimpleStart={onSimpleStart}
        onToggleConnection={vi.fn()}
        onTogglePin={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    const startBtn = screen.getByRole("button", { name: "Старт" });
    fireEvent.click(startBtn);
    expect(onSimpleStart).toHaveBeenCalledTimes(1);
    for (const btn of screen.getAllByRole("button", { name: "Запуск" })) {
      expect((btn as HTMLButtonElement).disabled).toBe(true);
    }

    // 2. Verified route with Split-Tunnel TUN OFF: Antigravity skips TUN, Codex MSIX enables TUN automatically.
    rerender(
      <SimpleHomePage
        route={{ ...BASE_STATE.route, route_ready: true, bridge_paused: false, split_wintun_enabled: false }}
        apps={apps}
        autoRouting={false}
        togglingConnection={false}
        togglingMode={null}
        modelCheckResult={null}
        checkingModels={false}
        onCheckModels={vi.fn()}
        onRunAutoRoute={vi.fn()}
        onSimpleStart={onSimpleStart}
        onToggleConnection={vi.fn()}
        onTogglePin={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    const readyButtons = screen.getAllByRole("button", { name: "Запуск" });
    fireEvent.click(readyButtons[0]);
    await waitFor(() => {
      expect(mockApi.launchApp).toHaveBeenCalledWith("antigravity");
    });
    expect(mockApi.toggleSplitWintun).not.toHaveBeenCalled();

    fireEvent.click(readyButtons[1]);
    await waitFor(() => {
      expect(mockApi.toggleSplitWintun).toHaveBeenCalledWith(true);
      expect(mockApi.launchApp).toHaveBeenCalledWith("codex-desktop");
    });
  });
});

describe("v0.6.0 extended page additions", () => {
  it("shows token_expired cached quota badge and hint in AccountsPage", () => {
    const acc: AntigravityAccount = {
      id: "ag-expired",
      email: "cached@example.com",
      name: "Cached",
      project_id: "proj-1",
      expiry_iso: "2026-12-01T00:00:00Z",
      source: "ide",
      last_used_ms: 0,
      quota: {
        tier: "PRO",
        fetched_at_ms: Date.UTC(2026, 11, 15, 10, 0, 0),
        error: null,
        token_expired: true,
        groups: [],
        models: [],
      },
    };
    render(
      <AccountsPage
        state={{ ...BASE_STATE, antigravity_accounts: [acc] }}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    expect(screen.getByText(/Квоты из кэша \(.+\) — токен истёк/)).toBeTruthy();
    expect(
      screen.getByText(/Откройте Antigravity для обновления активной сессии или настройте OAuth-клиент/),
    ).toBeTruthy();
  });

  it("shows chromium_flag_only warning and calls live model check in AppsPage", async () => {
    const codexApp: AppEntry = {
      id: "codex-desktop",
      display_name: "Codex Desktop",
      family: "codex",
      exe_path: "C:\\Apps\\Codex.exe",
      config_path: null,
      is_cli: false,
      is_msix: true,
      installed: true,
      configured: false,
      custom: false,
      chromium_flag_only: false,
    };
    mockApi.checkModelResponseLive.mockResolvedValue({
      ok: true,
      exit_ip: "203.0.113.10",
      exit_country: "NL",
      checked_at_ms: Date.now(),
      items: [],
    });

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
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    expect(
      screen.getByText(/ломает дочерние процессы \(например, codex\.exe и список проектов в Codex Desktop\)/i),
    ).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Проверить ответ" }));
    await waitFor(() => {
      expect(mockApi.checkModelResponseLive).toHaveBeenCalledWith(null);
    });
  });

  it("runs NRPT effective check in DiagnosticsPage", async () => {
    const nrptRes: NrptHealthStatus = {
      rules_present: true,
      effective: true,
      test_domain: "api.openai.com",
      resolved_ips: ["198.18.0.42"],
      summary_ru: "NRPT правила активны и направляют домены в 198.18.0.0/15.",
      technical_detail: "Get-DnsClientNrptRule: 37 rules",
    };
    mockApi.checkNrptEffective.mockResolvedValue(nrptRes);

    render(
      <DiagnosticsPage
        selectedService="antigravity"
        onSelectService={vi.fn()}
        onNotify={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Проверить DNS (NRPT)" }));
    await waitFor(() => {
      expect(mockApi.checkNrptEffective).toHaveBeenCalledTimes(1);
      expect(screen.getByText("198.18.0.42")).toBeTruthy();
      expect(screen.getByText("Применяется")).toBeTruthy();
    });
  });

  it("exports/imports settings bundle with confirmation for secrets in ConnectionPage", async () => {
    mockApi.exportSettingsBundle.mockResolvedValue("C:\\Temp\\bundle.json");
    mockApi.pickFile.mockResolvedValue("C:\\Temp\\bundle.json");
    mockApi.importSettingsBundle.mockResolvedValue({
      imported_profiles: 2,
      updated_profiles: 1,
      imported_domains: 5,
      included_secrets: false,
    });

    render(
      <ConnectionPage
        state={BASE_STATE}
        profiles={[]}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoApplyLaunch={true}
        onChangeAutoApplyLaunch={vi.fn()}
        autoRouteProgress={null}
        onClearAutoRouteProgress={vi.fn()}
        tunnelScanProgress={null}
        onRefreshApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshAll={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Экспорт без секретов" }));
    await waitFor(() => {
      expect(mockApi.exportSettingsBundle).toHaveBeenCalledWith(false, null);
    });

    fireEvent.click(screen.getByRole("button", { name: "Экспорт с секретами" }));
    fireEvent.click(screen.getByRole("button", { name: "Да, экспортировать с секретами" }));
    await waitFor(() => {
      expect(mockApi.exportSettingsBundle).toHaveBeenCalledWith(true, null);
    });

    fireEvent.click(screen.getByRole("button", { name: "Импорт файла" }));
    await waitFor(() => {
      expect(mockApi.pickFile).toHaveBeenCalledWith("any");
      expect(mockApi.importSettingsBundle).toHaveBeenCalledWith("C:\\Temp\\bundle.json");
    });
  });
});

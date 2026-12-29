// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type {
  AppEntry,
  AppStateSnapshot,
  DeepSweepProgress,
  DeepSweepResult,
  DnsServerConfig,
  ModelResponseCheckResult,
  ProxyProfileView,
} from "../types/backend";

const sweepListeners = vi.hoisted(() => ({
  onProgress: null as ((prog: DeepSweepProgress) => void) | null,
}));

const mockApi = vi.hoisted(() => ({
  applyDeepSweepResult: vi.fn(),
  autoRouteServiceGroup: vi.fn(),
  checkModelResponseLive: vi.fn(),
  launchApp: vi.fn(),
  listAntigravityAccounts: vi.fn(),
  listSubscriptions: vi.fn(),
  onDeepSweepProgress: vi.fn(),
  probeServiceRoute: vi.fn(),
  recoverInternet: vi.fn(),
  runDeepStrategySweep: vi.fn(),
  setServiceRouteConfig: vi.fn(),
  setupApp: vi.fn(),
  toggleSplitWintun: vi.fn(),
}));

vi.mock("../api/tauri", () => mockApi);

import { DeepSweepModal } from "../components/DeepSweepModal";
import { OnboardingModal } from "../components/OnboardingModal";
import { RouteBanner } from "../components/RouteBanner";
import { Sidebar } from "../components/Sidebar";
import { ServiceRoutesCard } from "../components/connection/ServiceRoutesCard";
import { AccountsPage } from "../pages/AccountsPage";
import { AppsPage } from "../pages/AppsPage";
import { ConnectionPage } from "../pages/ConnectionPage";
import { DiagnosticsPage } from "../pages/DiagnosticsPage";
import { DnsPage } from "../pages/DnsPage";
import { SimpleHomePage } from "../pages/SimpleHomePage";
import { humanizeError } from "../utils/humanizeError";

const BASE_ROUTE: AppStateSnapshot["route"] = {
  active_profile_id: "nl-vless",
  active_profile_name: "NL-VLESS",
  target_label: "VLESS Reality",
  bridge_port: 18080,
  socks_port: 18081,
  dpi_strategy: { mode: "auto_combo" },
  exit_ip: "203.0.113.10",
  exit_country: "NL",
  last_latency_ms: 92,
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
  route_pinned: false,
};

const SAMPLE_PROFILES: ProxyProfileView[] = [
  {
    id: "nl-vless",
    name: "NL-VLESS",
    kind_label: "VLESS",
    host: "nl.example.com",
    port: 443,
    transport: "tcp",
    security: "reality",
    sni: "www.microsoft.com",
    has_secret: true,
    enabled: true,
    active: true,
    last_latency_ms: 92,
    last_country: "NL",
  },
];

const SAMPLE_DNS: DnsServerConfig[] = [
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
];

const SAMPLE_APPS: AppEntry[] = [
  {
    id: "antigravity",
    display_name: "Google Antigravity",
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

afterEach(() => {
  cleanup();
});

beforeEach(() => {
  vi.clearAllMocks();
  sweepListeners.onProgress = null;
  mockApi.onDeepSweepProgress.mockImplementation(async (cb: (p: DeepSweepProgress) => void) => {
    sweepListeners.onProgress = cb;
    return () => {};
  });
});

describe("Single Warm Architectural Sand theme & original logo", () => {
  it("removes dark/light theme switcher from Sidebar and Update modal while keeping original SVG logo", () => {
    const { container } = render(
      <Sidebar
        uiMode="extended"
        activeTab="apps"
        onSelectTab={vi.fn()}
        version="0.7.0"
        updateStatus={null}
        checkingUpdate={false}
        applyingUpdate={false}
        includePrereleases={false}
        githubPatConfigured={false}
        onTogglePrereleases={vi.fn()}
        onCheckUpdates={vi.fn()}
        onApplyUpdate={vi.fn()}
        onSaveGithubPat={vi.fn().mockResolvedValue(undefined)}
        onOpenGuide={vi.fn()}
        updateModalOpen={true}
      />,
    );

    expect(screen.queryByRole("button", { name: /Переключить на/i })).toBeNull();
    expect(screen.queryByRole("group", { name: "Тема оформления" })).toBeNull();
    expect(screen.queryByText("Тёмная")).toBeNull();

    // Original AgentAIProxy SVG logo colors preserved unchanged
    expect(container.querySelector('path[fill="#2563eb"]')).not.toBeNull();
    expect(container.querySelector('rect[fill="#1e293b"]')).not.toBeNull();
  });

  it("applies matte charcoal hero card class in SimpleHomePage and Extended RouteBanner", () => {
    const { container: simpleContainer } = render(
      <SimpleHomePage
        route={BASE_ROUTE}
        apps={SAMPLE_APPS}
        autoRouting={false}
        togglingConnection={false}
        togglingMode={null}
        modelCheckResult={null}
        checkingModels={false}
        onCheckModels={vi.fn()}
        onRunAutoRoute={vi.fn()}
        onOpenDeepSweep={vi.fn()}
        onToggleConnection={vi.fn()}
        onTogglePin={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );
    expect(simpleContainer.querySelector(".simple-conn-card.card-charcoal")).not.toBeNull();

    cleanup();

    const { container: bannerContainer } = render(
      <RouteBanner
        route={BASE_ROUTE}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
      />,
    );
    expect(bannerContainer.querySelector(".route-banner.card-charcoal")).not.toBeNull();
    expect(screen.getByRole("button", { name: "Что такое основной маршрут" })).toBeTruthy();
  });
});

describe("Variant A Split-Tunneling UX + HelpTips", () => {
  it("supports Один общий / По сервисам switch, geo-block shortcut, route badges, Deep Sweep trigger, and HelpTips in SimpleHomePage", async () => {
    const onOpenDeepSweep = vi.fn();
    const onChangeServiceRoute = vi.fn().mockResolvedValue(undefined);
    const onAutoRouteServiceGroup = vi.fn().mockResolvedValue(undefined);

    const geoBlockedCheck: ModelResponseCheckResult = {
      ok: false,
      exit_ip: "203.0.113.10",
      exit_country: "NL",
      checked_at_ms: Date.now(),
      items: [
        {
          service: "antigravity",
          label: "Antigravity / Gemini",
          ok: false,
          http_status: 403,
          latency_ms: 140,
          geo_blocked: true,
          summary_ru: "Регион ограничен",
          technical_detail: "403",
        },
        {
          service: "codex",
          label: "ChatGPT / Codex",
          ok: true,
          http_status: 200,
          latency_ms: 48,
          geo_blocked: false,
          summary_ru: "Отвечает",
          technical_detail: "200",
        },
      ],
    };

    render(
      <SimpleHomePage
        route={BASE_ROUTE}
        apps={SAMPLE_APPS}
        profiles={SAMPLE_PROFILES}
        dnsServers={SAMPLE_DNS}
        activeDnsId="lunemi-doh"
        serviceRouteOverrides={{ google: "builtin-warp", open_ai: "smart-dns-only" }}
        serviceDnsOverrides={{ open_ai: "lunemi-doh" }}
        autoRouting={false}
        togglingConnection={false}
        togglingMode={null}
        modelCheckResult={geoBlockedCheck}
        checkingModels={false}
        onCheckModels={vi.fn()}
        onRunAutoRoute={vi.fn()}
        onOpenDeepSweep={onOpenDeepSweep}
        onToggleConnection={vi.fn()}
        onTogglePin={vi.fn()}
        onChangeServiceRoute={onChangeServiceRoute}
        onAutoRouteServiceGroup={onAutoRouteServiceGroup}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    // HelpTips present on Simple Mode features
    expect(screen.getByRole("button", { name: "Что такое основной маршрут" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Что делает «Закрепить сервер»" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Как работает автоподбор" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Что такое глубокий подбор" })).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Переключатель «Один общий / По сервисам»" }),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: "Как работает быстрый запуск программ" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Когда нажимать «Восстановить интернет»" })).toBeTruthy();

    // Quick Launch tiles show active route badges under app names
    expect(screen.getByText("WARP MASQUE")).toBeTruthy();
    expect(screen.getByText("Smart DNS · Lunemi")).toBeTruthy();

    // Deep Sweep warm-gold strip opens modal
    fireEvent.click(screen.getByRole("button", { name: /Ничего не работает\? → Глубокий подбор/i }));
    expect(onOpenDeepSweep).toHaveBeenCalledTimes(1);

    // Quick "Отдельный маршрут" button on geo-blocked service switches Card 2 to "По сервисам"
    fireEvent.click(screen.getByRole("button", { name: "Отдельный маршрут" }));
    expect(screen.getByRole("tabpanel", { name: "Маршруты по сервисам" })).toBeTruthy();

    const googleSelect = screen.getByLabelText("Маршрут для Google / AG") as HTMLSelectElement;
    const vals = Array.from(googleSelect.options).map((o) => o.value);
    expect(vals).toContain("builtin-warp");
    expect(vals).toContain("smart-dns::lunemi-doh");
    expect(vals).toContain("smart-dns::magicdns");
    expect(vals).toContain("smart-dns::geohide");
    expect(vals).toContain("smart-dns::pereval");
    expect(vals).toContain("nl-vless");

    fireEvent.change(googleSelect, { target: { value: "smart-dns::lunemi-doh" } });
    await waitFor(() => {
      expect(onChangeServiceRoute).toHaveBeenCalledWith("google", "smart-dns-only", "lunemi-doh", null);
    });

    fireEvent.click(screen.getByRole("button", { name: "Авто для Google / AG" }));
    await waitFor(() => {
      expect(onAutoRouteServiceGroup).toHaveBeenCalledWith("google");
    });
  });

  it("renders elevated split-routes strip and Deep Sweep gold button in Extended AppsPage", async () => {
    const onOpenDeepSweep = vi.fn();
    const onChangeServiceRoute = vi.fn().mockResolvedValue(undefined);
    const onAutoRouteServiceGroup = vi.fn().mockResolvedValue(undefined);
    const onProbeServiceGroup = vi.fn().mockResolvedValue(undefined);

    render(
      <AppsPage
        route={BASE_ROUTE}
        blockUpdaters={false}
        apps={SAMPLE_APPS}
        profiles={SAMPLE_PROFILES}
        dnsServers={SAMPLE_DNS}
        serviceRouteOverrides={{ google: "builtin-warp" }}
        serviceDnsOverrides={{}}
        scanningApps={false}
        selectedService="antigravity"
        onSelectService={vi.fn()}
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onOpenDeepSweep={onOpenDeepSweep}
        onTogglePublicPool={vi.fn()}
        onChangeServiceRoute={onChangeServiceRoute}
        onAutoRouteServiceGroup={onAutoRouteServiceGroup}
        onProbeServiceGroup={onProbeServiceGroup}
        onOpenSettings={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    // Topbar gold Deep Sweep button
    fireEvent.click(screen.getByRole("button", { name: "Не работает? Глубокий подбор" }));
    expect(onOpenDeepSweep).toHaveBeenCalledTimes(1);

    // Elevated split-routes strip with all 4 groups
    expect(screen.getByText("Раздельные маршруты по ИИ-сервисам")).toBeTruthy();
    expect(screen.getByLabelText("Стратегия для Google / AG")).toBeTruthy();
    expect(screen.getByLabelText("Стратегия для OpenAI / Codex")).toBeTruthy();
    expect(screen.getByLabelText("Стратегия для Claude")).toBeTruthy();
    expect(screen.getByLabelText("Стратегия для Cursor")).toBeTruthy();

    fireEvent.change(screen.getByLabelText("Стратегия для OpenAI / Codex"), {
      target: { value: "smart-dns::magicdns" },
    });
    await waitFor(() => {
      expect(onChangeServiceRoute).toHaveBeenCalledWith(
        "open_ai",
        "smart-dns-only",
        "magicdns",
        null,
      );
    });

    fireEvent.click(screen.getByRole("button", { name: "Проверить Claude" }));
    await waitFor(() => {
      expect(onProbeServiceGroup).toHaveBeenCalledWith("anthropic");
    });

    fireEvent.click(screen.getByRole("button", { name: "Автоподбор для всех групп" }));
    await waitFor(() => {
      expect(onAutoRouteServiceGroup).toHaveBeenCalledTimes(4);
    });

    // Toggle to Единый mode
    fireEvent.click(screen.getByRole("button", { name: "Единый" }));
    expect(screen.getByText(/Все ИИ-сервисы идут через основной маршрут/i)).toBeTruthy();
  });

  it("syncs ServiceRoutesCard with Smart DNS server picks and per-group Auto button", () => {
    const onChangeRouteConfig = vi.fn();
    const onAutoRouteGroup = vi.fn();
    render(
      <ServiceRoutesCard
        profiles={SAMPLE_PROFILES}
        dnsServers={SAMPLE_DNS}
        overrides={{}}
        dnsOverrides={{}}
        isBusy={false}
        busyKey={null}
        onChangeOverride={vi.fn()}
        onChangeRouteConfig={onChangeRouteConfig}
        onAutoRouteGroup={onAutoRouteGroup}
      />,
    );

    const select = screen.getByLabelText("Маршрут для Google / Antigravity / Gemini");
    fireEvent.change(select, { target: { value: "smart-dns::pereval" } });
    expect(onChangeRouteConfig).toHaveBeenCalledWith("google", "smart-dns-only", "pereval", null);

    fireEvent.click(
      screen.getByRole("button", { name: "Автоподбор маршрута для Google / Antigravity / Gemini" }),
    );
    expect(onAutoRouteGroup).toHaveBeenCalledWith("google");
  });
});

describe("DeepSweepModal", () => {
  it("runs 5-stage sweep, streams progress, and applies hybrid recommendation", async () => {
    const sweepResult: DeepSweepResult = {
      ok: true,
      elapsed_ms: 2400,
      steps: [
        {
          id: "private_profiles",
          title: "Личные узлы",
          status: "skipped",
          detail: "Нет личных узлов",
          unblocked_groups: [],
        },
        {
          id: "warp_masque",
          title: "Встроенный WARP MASQUE",
          status: "succeeded",
          detail: "133 мс · NL",
          unblocked_groups: ["google"],
        },
        {
          id: "smart_dns_dpi",
          title: "Smart DNS × DPI",
          status: "succeeded",
          detail: "Lunemi + TLS Record Split",
          unblocked_groups: ["open_ai"],
        },
        {
          id: "hybrid_compose",
          title: "Автосборка гибрида",
          status: "succeeded",
          detail: "Собрано",
          unblocked_groups: ["google", "open_ai"],
        },
        {
          id: "public_pool",
          title: "Публичный пул",
          status: "skipped",
          detail: "Не требуется",
          unblocked_groups: [],
        },
      ],
      recommendation: {
        mode: "hybrid",
        summary: "Google через WARP MASQUE, OpenAI через Smart DNS · Lunemi.",
        main_profile_id: "builtin-warp",
        main_dns_server_id: "lunemi-doh",
        main_dpi_strategy: { mode: "tls_record_split" },
        service_profile_overrides: {
          google: "builtin-warp",
          open_ai: "smart-dns-only",
        },
        service_dns_overrides: { open_ai: "lunemi-doh" },
        service_dpi_overrides: {},
        covered_groups: ["google", "open_ai"],
        missing_groups: [],
      },
    };

    let resolveSweep!: (res: DeepSweepResult) => void;
    mockApi.runDeepStrategySweep.mockImplementation(
      () =>
        new Promise<DeepSweepResult>((resolve) => {
          resolveSweep = resolve;
        }),
    );
    mockApi.applyDeepSweepResult.mockResolvedValue(BASE_ROUTE);

    const onApplied = vi.fn().mockResolvedValue(undefined);
    const onClose = vi.fn();

    render(
      <DeepSweepModal
        open={true}
        includePublicPoolDefault={true}
        profiles={SAMPLE_PROFILES}
        dnsServers={SAMPLE_DNS}
        onClose={onClose}
        onApplied={onApplied}
        onOpenNodes={vi.fn()}
        onNotify={vi.fn()}
      />,
    );

    expect(mockApi.runDeepStrategySweep).toHaveBeenCalledWith(true);
    expect(
      screen.getByRole("button", { name: "Чем глубокий подбор отличается от обычного автоподбора" }),
    ).toBeTruthy();

    await waitFor(() => {
      expect(sweepListeners.onProgress).not.toBeNull();
    });

    act(() => {
      sweepListeners.onProgress?.({
        stage_index: 2,
        total_stages: 5,
        elapsed_ms: 800,
        summary: "Проверяем WARP MASQUE…",
        steps: sweepResult.steps.slice(0, 2),
      });
    });
    expect(screen.getByText(/Этап 2 из 5/)).toBeTruthy();

    await act(async () => {
      resolveSweep(sweepResult);
    });

    await waitFor(() => {
      expect(screen.getByText("Найдена гибридная связка по сервисам")).toBeTruthy();
      expect(screen.getByText("Google / AG: WARP MASQUE")).toBeTruthy();
      expect(screen.getByText("OpenAI / Codex: Smart DNS · Lunemi")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Применить эту связку" }));
    await waitFor(() => {
      expect(mockApi.applyDeepSweepResult).toHaveBeenCalledWith(sweepResult.recommendation);
      expect(onApplied).toHaveBeenCalledTimes(1);
      expect(onClose).toHaveBeenCalledTimes(1);
    });
  });

  it("shows Открыть «Узлы» button when sweep returns mode === none", async () => {
    mockApi.runDeepStrategySweep.mockResolvedValue({
      ok: false,
      elapsed_ms: 4100,
      steps: [],
      recommendation: {
        mode: "none",
        summary: "Все автоматические методы заблокированы.",
        main_profile_id: null,
        main_dns_server_id: null,
        main_dpi_strategy: null,
        service_profile_overrides: {},
        service_dns_overrides: {},
        service_dpi_overrides: {},
        covered_groups: [],
        missing_groups: ["google", "open_ai"],
      },
    } satisfies DeepSweepResult);

    const onOpenNodes = vi.fn();
    const onClose = vi.fn();

    render(
      <DeepSweepModal
        open={true}
        onClose={onClose}
        onApplied={vi.fn().mockResolvedValue(undefined)}
        onOpenNodes={onOpenNodes}
        onNotify={vi.fn()}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("Автоматические способы заблокированы провайдером")).toBeTruthy();
    });

    expect(screen.queryByRole("button", { name: "Применить эту связку" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Открыть «Узлы»" }));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onOpenNodes).toHaveBeenCalledTimes(1);
  });
});

describe("OnboardingModal 3-tab guide & manual VPN fallback footnote", () => {
  it("renders Режимы | Подбор и маршруты | Справочник ошибок tabs and all supported VPN/proxy types", () => {
    const onOpenConnection = vi.fn();
    const onClose = vi.fn();

    render(
      <OnboardingModal
        open={true}
        currentMode="simple"
        onClose={onClose}
        onOpenConnection={onOpenConnection}
      />,
    );

    expect(screen.getByRole("tab", { name: "Режимы" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Подбор и маршруты" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Справочник ошибок" })).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Подбор и маршруты" }));
    expect(screen.getByText("1. Один общий")).toBeTruthy();
    expect(screen.getByText("2. По сервисам")).toBeTruthy();
    expect(screen.getByText("3. Глубокий подбор")).toBeTruthy();

    expect(
      screen.getByText("Если ни один автоматический подбор не помог — добавьте свой VPN или прокси"),
    ).toBeTruthy();
    expect(screen.getByText(/VLESS \(Reality, XHTTP, TCP, WS, gRPC\), VMess, Trojan, Shadowsocks/)).toBeTruthy();
    expect(screen.getByText(/WireGuard \/ AmneziaWG/)).toBeTruthy();
    expect(screen.getByText(/HTTP \/ HTTPS и SOCKS4 \/ SOCKS4a \/ SOCKS5/)).toBeTruthy();
    expect(screen.getByText(/v2rayN, Hiddify, NekoRay, Clash, Sing-Box/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Открыть «Узлы»" }));
    expect(onClose).toHaveBeenCalledWith(true);
    expect(onOpenConnection).toHaveBeenCalledTimes(1);
  });
});

describe("Unconfigured client launch guard (#13)", () => {
  it("disables «Запустить через прокси» in AppsPage when configured is false and enables when configured is true + routeReady", () => {
    const unconfiguredApp: AppEntry = {
      ...SAMPLE_APPS[0],
      id: "antigravity-unconf",
      configured: false,
    };

    const { rerender } = render(
      <AppsPage
        route={BASE_ROUTE}
        blockUpdaters={false}
        apps={[unconfiguredApp]}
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
    expect(launchBtn.getAttribute("title")).toBe("Сначала нажмите «Настроить запуск»");

    rerender(
      <AppsPage
        route={BASE_ROUTE}
        blockUpdaters={false}
        apps={[{ ...unconfiguredApp, configured: true }]}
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

    const enabledBtn = screen.getByRole("button", {
      name: "Запустить через прокси",
    }) as HTMLButtonElement;
    expect(enabledBtn.disabled).toBe(false);
    expect(enabledBtn.getAttribute("title")).toBeNull();
  });

  it("aborts launch in SimpleHomePage and reports error when setupApp fails on an unconfigured app", async () => {
    const unconfiguredApp: AppEntry = {
      ...SAMPLE_APPS[0],
      id: "antigravity-unconf",
      configured: false,
    };
    mockApi.setupApp.mockRejectedValueOnce(new Error("permission denied writing .desktop"));
    const onNotify = vi.fn();

    render(
      <SimpleHomePage
        route={BASE_ROUTE}
        apps={[unconfiguredApp]}
        autoRouting={false}
        togglingConnection={false}
        togglingMode={null}
        modelCheckResult={null}
        checkingModels={false}
        onCheckModels={vi.fn()}
        onRunAutoRoute={vi.fn()}
        onToggleConnection={vi.fn()}
        onTogglePin={vi.fn()}
        onScanApps={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={onNotify}
        platform="linux"
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Запуск" }));
    await waitFor(() => {
      expect(mockApi.setupApp).toHaveBeenCalledWith("antigravity-unconf");
      expect(mockApi.launchApp).not.toHaveBeenCalled();
      expect(onNotify).toHaveBeenCalledWith(
        "error",
        expect.stringContaining("Не удалось настроить"),
      );
    });
  });
});

describe("Linux v0.7.0 UI parity wording guards", () => {
  it("avoids Windows-only jargon (DPAPI, NRPT, UAC, HKCU, WinDivert, Wintun) when platform is linux", () => {
    mockApi.listSubscriptions.mockResolvedValue([]);
    mockApi.listAntigravityAccounts.mockResolvedValue([]);

    const linuxState: AppStateSnapshot = {
      version: "0.7.0",
      platform: "linux",
      theme: "light",
      ui_mode: "extended",
      check_prereleases: false,
      github_pat_configured: true,
      route: { ...BASE_ROUTE, system_nrpt_enabled: true },
      routing: {
        ai_domains: [],
        custom_proxy_domains: [],
        direct_bypass_domains: [],
        smart_dns_domains: [],
        updater_domains: [],
        block_updater_domains: false,
      },
      active_dns_id: "lunemi-doh",
      public_sources: [],
      blocked_countries: ["RU"],
      wintun_allowed_exes: null,
      sidecars: [],
      latest_update: null,
      preferred_bridge_port: 18080,
      preferred_socks_port: 18081,
      antigravity_accounts: [
        {
          id: "acc-1",
          email: "linux@example.com",
          name: "Linux User",
          project_id: null,
          expiry_iso: null,
          source: "classic",
          last_used_ms: 0,
          quota: null,
        },
      ],
      active_antigravity_account_id: "acc-1",
      antigravity_classic_running: false,
      antigravity_ide_running: false,
      antigravity_oauth_configured: false,
      autostart_enabled: false,
      autostart_bypass_mode: "without_bypass",
      autostart_minimized: true,
    };

    // 1. Sidebar update modal
    const { container: sb } = render(
      <Sidebar
        uiMode="extended"
        activeTab="apps"
        onSelectTab={vi.fn()}
        platform="linux"
        version="0.7.0"
        updateStatus={null}
        checkingUpdate={false}
        applyingUpdate={false}
        includePrereleases={false}
        githubPatConfigured={true}
        onTogglePrereleases={vi.fn()}
        onCheckUpdates={vi.fn()}
        onApplyUpdate={vi.fn()}
        onSaveGithubPat={vi.fn().mockResolvedValue(undefined)}
        updateModalOpen={true}
      />,
    );
    expect(sb.textContent).toContain("ChaCha20");
    expect(sb.textContent).not.toContain("DPAPI");
    cleanup();

    // 2. RouteBanner
    const { container: rb } = render(
      <RouteBanner
        route={{ ...BASE_ROUTE, system_nrpt_enabled: true }}
        platform="linux"
        autoRouting={false}
        autoRouteProgress={null}
        onRunAutoRoute={vi.fn()}
        onTogglePublicPool={vi.fn()}
        onOpenSettings={vi.fn()}
      />,
    );
    expect(rb.textContent).toContain("Split-DNS");
    expect(rb.textContent).not.toContain("NRPT");
    cleanup();

    // 3. DnsPage
    const { container: dp } = render(
      <DnsPage
        servers={SAMPLE_DNS}
        activeDnsId="lunemi-doh"
        systemNrptEnabled={false}
        platform="linux"
        benchRows={{}}
        benchmarking={false}
        onStartBenchmark={vi.fn().mockResolvedValue([])}
        onRefreshDns={vi.fn().mockResolvedValue(undefined)}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );
    expect(dp.textContent).toContain("systemd-resolved");
    expect(dp.textContent).not.toContain("NRPT");
    expect(dp.textContent).not.toContain("DNS в Windows");
    cleanup();

    // 4. DiagnosticsPage
    const { container: diag } = render(
      <DiagnosticsPage
        selectedService="antigravity"
        platform="linux"
        onSelectService={vi.fn()}
        onNotify={vi.fn()}
      />,
    );
    expect(diag.textContent).toContain("Проверить Split-DNS");
    expect(diag.textContent).not.toContain("NRPT");
    cleanup();

    // 5. AccountsPage
    const { container: acc } = render(
      <AccountsPage
        state={linuxState}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );
    expect(acc.textContent).toContain("Classic (Secret Service)");
    expect(acc.textContent).toContain("ChaCha20");
    expect(acc.textContent).not.toContain("DPAPI");
    expect(acc.textContent).not.toContain("Credential Manager");
    cleanup();

    // 6. ConnectionPage (including expanded AdvancedRoutingCard)
    const { container: cp } = render(
      <ConnectionPage
        state={linuxState}
        profiles={SAMPLE_PROFILES}
        dnsServers={SAMPLE_DNS}
        apps={SAMPLE_APPS}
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
    fireEvent.click(screen.getByRole("button", { name: /Дополнительные настройки/i }));
    expect(cp.textContent).toContain("~/.config/environment.d");
    expect(cp.textContent).toContain("ChaCha20");
    expect(cp.textContent).not.toContain("DPAPI");
    expect(cp.textContent).not.toContain("HKCU");
    expect(cp.textContent).not.toContain("WinDivert");
    expect(cp.textContent).not.toContain("Wintun");
    cleanup();

    // 7. OnboardingModal
    const { container: ob } = render(
      <OnboardingModal
        open={true}
        currentMode="simple"
        platform="linux"
        onClose={vi.fn()}
        onOpenConnection={vi.fn()}
      />,
    );
    expect(ob.textContent).not.toContain("NRPT");
    expect(ob.textContent).not.toContain("Wintun");
    cleanup();

    // 8. humanizeError for Linux systemd-resolved
    const res = humanizeError("resolvectl failed: systemd-resolved inactive");
    expect(res.title).toContain("Split-DNS");
    expect(res.explanation).toContain("systemd-resolved");
  });
});

// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type {
  AntigravityAccount,
  AppEntry,
  AppStateSnapshot,
  ProxyProfileView,
  ServiceRouteStatusEntry,
} from "../types/backend";

const mockApi = vi.hoisted(() => ({
  activateAndVerifyProfile: vi.fn(),
  checkModelResponseLive: vi.fn(),
  deleteProfile: vi.fn(),
  launchApp: vi.fn(),
  listAntigravityAccounts: vi.fn(),
  listSubscriptions: vi.fn(),
  probeServiceRoute: vi.fn(),
  recoverInternet: vi.fn(),
  setServiceRouteOverride: vi.fn(),
  setupApp: vi.fn(),
  switchAntigravityAccount: vi.fn(),
  toggleSplitWintun: vi.fn(),
}));

vi.mock("../api/tauri", () => mockApi);

import { shouldAutoEnableKillSwitch } from "../App";
import { ServiceRoutesCard } from "../components/connection/ServiceRoutesCard";
import {
  AccountsPage,
  formatAccountSwitchToast,
  isAccountActive,
} from "../pages/AccountsPage";
import { AppsPage } from "../pages/AppsPage";
import { ConnectionPage } from "../pages/ConnectionPage";
import { SimpleHomePage } from "../pages/SimpleHomePage";
import { humanizeError, humanizeMessage } from "../utils/humanizeError";
import { formatNodeStability, formatRouteTier, isBuiltInWarpProfile } from "../utils/uiHelpers";

const BASE_STATE: AppStateSnapshot = {
  version: "0.6.5",
  theme: "dark",
  ui_mode: "extended",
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

describe("v0.6.5 Kill Switch auto-enable guard", () => {
  it("never auto-enables Kill Switch for smart-dns-only, smart-dns, or direct, but enables for builtin-warp and private tunnels", () => {
    expect(
      shouldAutoEnableKillSwitch({
        ...BASE_STATE.route,
        active_profile_id: "smart-dns-only",
      }),
    ).toBe(false);
    expect(
      shouldAutoEnableKillSwitch({
        ...BASE_STATE.route,
        active_profile_id: "smart-dns",
      }),
    ).toBe(false);
    expect(
      shouldAutoEnableKillSwitch({
        ...BASE_STATE.route,
        active_profile_id: "direct",
      }),
    ).toBe(false);
    expect(
      shouldAutoEnableKillSwitch({
        ...BASE_STATE.route,
        active_profile_id: "builtin-warp",
      }),
    ).toBe(true);
    expect(
      shouldAutoEnableKillSwitch({
        ...BASE_STATE.route,
        active_profile_id: "vless-nl-01",
      }),
    ).toBe(true);
  });
});

describe("v0.6.5 humanizeError coverage", () => {
  it("translates pkexec/polkit, AutoRouteFailed, NotValidForName, and Wintun conflicts cleanly", () => {
    const polkit = humanizeError(
      new Error("pkexec failed: No authentication agent found for polkit"),
    );
    expect(polkit.title).toContain("Polkit");
    expect(polkit.explanation).toContain("PAC");

    const pkexecCancel = humanizeError("pkexec exited with exit code 126");
    expect(pkexecCancel.explanation).toContain("прав администратора отменён");

    const autoFail = humanizeMessage(
      "AutoRouteFailed: all routes failed while Kill Switch is enabled (503)",
      "error",
    );
    expect(autoFail.explanation).toContain("Smart DNS");
    expect(autoFail.explanation).toContain("WARP");

    const dnsCert = humanizeError("TLS handshake failed: NotValidForName");
    expect(dnsCert.explanation).toContain("TLS");
    expect(dnsCert.explanation).toContain("Bootstrap IP");

    const wintun = humanizeError("Wintun netsh error: Этот объект уже существует");
    expect(wintun.explanation).toContain("198.18.0.1");
    expect(wintun.explanation).toContain("Восстановить интернет");
  });
});

describe("v0.6.5 ServiceRoutesCard (A.1 + B.3)", () => {
  it("renders live statuses, installed app pills, WARP/Smart DNS options, reset action, and probe trigger", () => {
    const apps: AppEntry[] = [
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
        configured: false,
        custom: false,
        chromium_flag_only: false,
      },
      {
        id: "claude-code",
        display_name: "Claude Code CLI",
        family: "claude",
        exe_path: "C:\\Apps\\claude.cmd",
        config_path: null,
        is_cli: true,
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
        exe_path: "C:\\Apps\\Cursor.exe",
        config_path: null,
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: true,
        custom: false,
        chromium_flag_only: false,
      },
    ];

    const statuses: ServiceRouteStatusEntry[] = [
      {
        group: "google",
        profile_id: "vless-de",
        profile_name: "DE Reality",
        state: "healthy",
        exit_country: "DE",
        exit_ip: "198.51.100.2",
        latency_ms: 86,
      },
      {
        group: "open_ai",
        profile_id: "smart-dns-only",
        profile_name: "Smart DNS",
        state: "smart_dns",
        latency_ms: 34,
      },
      {
        group: "anthropic",
        profile_id: "bad-node",
        profile_name: "Bad Node",
        state: "failed",
        detail: "HTTP 403 unsupported_country",
      },
      {
        group: "cursor",
        profile_id: null,
        profile_name: "Основной",
        state: "following_main",
      },
    ];

    const onChangeOverride = vi.fn();
    const onProbeGroup = vi.fn();

    render(
      <ServiceRoutesCard
        profiles={[
          {
            id: "vless-de",
            name: "DE Reality",
            kind_label: "VLESS",
            host: "de.example.com",
            port: 443,
            transport: "tcp",
            security: "reality",
            sni: "www.microsoft.com",
            has_secret: true,
            enabled: true,
            active: false,
            last_latency_ms: 86,
            last_country: "DE",
          },
          {
            id: "builtin-warp",
            name: "Cloudflare WARP",
            kind_label: "BuiltInWarp",
            host: null,
            port: null,
            transport: null,
            security: null,
            sni: null,
            has_secret: false,
            enabled: true,
            active: false,
            last_latency_ms: 72,
            last_country: "DE",
          },
        ]}
        overrides={{ google: "vless-de", open_ai: "smart-dns-only", anthropic: "bad-node" }}
        statuses={statuses}
        apps={apps}
        isBusy={false}
        busyKey={null}
        onChangeOverride={onChangeOverride}
        onProbeGroup={onProbeGroup}
      />,
    );

    expect(screen.getByText("Активен · DE · 86 мс")).toBeTruthy();
    expect(screen.getByText("Только Smart DNS (34 мс)")).toBeTruthy();
    expect(screen.getByText("Сбой узла / Геоблок")).toBeTruthy();
    expect(screen.getByText("Как основной")).toBeTruthy();

    // Installed app pills
    expect(screen.getByText("Google Antigravity")).toBeTruthy();
    expect(screen.getByText("Codex Desktop")).toBeTruthy();
    expect(screen.getByText("Claude Code CLI")).toBeTruthy();

    // Explicit Smart DNS and Built-in WARP options exist in selector
    const googleSelect = screen.getByLabelText("Маршрут для Google / Antigravity / Gemini") as HTMLSelectElement;
    const optionValues = Array.from(googleSelect.options).map((o) => o.value);
    expect(optionValues).toContain("smart-dns-only");
    expect(optionValues).toContain("builtin-warp");
    expect(optionValues.filter((v) => v === "builtin-warp")).toHaveLength(1);

    // Quick reset button on failed route
    fireEvent.click(screen.getByRole("button", { name: "Сбросить на основной" }));
    expect(onChangeOverride).toHaveBeenCalledWith("anthropic", null);

    // Per-group probe button
    fireEvent.click(screen.getByRole("button", { name: "Проверить маршрут для Google / Antigravity / Gemini" }));
    expect(onProbeGroup).toHaveBeenCalledWith("google");
  });
});

describe("v0.6.5 AccountsPage active highlighting (A.5) & switch toast", () => {
  it("matches active account by case-insensitive email fallback and highlights card", () => {
    const acc1: AntigravityAccount = {
      id: "ag-id-1",
      email: "Alice@Example.com",
      name: "Alice",
      project_id: null,
      expiry_iso: null,
      source: "ide",
      last_used_ms: 0,
      quota: null,
    };
    const acc2: AntigravityAccount = {
      id: "ag-id-2",
      email: "bob@example.com",
      name: "Bob",
      project_id: null,
      expiry_iso: null,
      source: "ide",
      last_used_ms: 0,
      quota: null,
    };

    expect(isAccountActive(acc1, "alice@example.com", [acc1, acc2])).toBe(true);
    expect(isAccountActive(acc2, "alice@example.com", [acc1, acc2])).toBe(false);

    const { container } = render(
      <AccountsPage
        state={{
          ...BASE_STATE,
          antigravity_accounts: [acc1, acc2],
          active_antigravity_account_id: "alice@example.com",
        }}
        onRefreshState={vi.fn().mockResolvedValue(undefined)}
        onNotify={vi.fn()}
      />,
    );

    const activeCards = container.querySelectorAll('.profile-card.active[data-active="true"]');
    expect(activeCards).toHaveLength(1);
    expect(screen.getByText("Активный")).toBeTruthy();

    expect(
      formatAccountSwitchToast({
        account_id: "ag-id-1",
        email: "Alice@Example.com",
        target: "classic",
        classic: { mode: "hot", restarted_client: false, detail: "raw detail" },
        ide: null,
      }),
    ).toContain("Classic обновлён на лету");
  });
});

describe("v0.6.5 BuiltInWarp & NodeStability (B.2) in ConnectionPage", () => {
  it("renders BuiltInWarp badge without delete button, shows stability badge, and calls probeServiceRoute", async () => {
    const warpProfile: ProxyProfileView = {
      id: "builtin-warp",
      name: "Cloudflare WARP (AmneziaWG)",
      kind_label: "BuiltInWarp",
      host: null,
      port: null,
      transport: null,
      security: null,
      sni: null,
      has_secret: false,
      enabled: true,
      active: true,
      last_latency_ms: 68,
      last_country: "NL",
    };

    expect(isBuiltInWarpProfile(warpProfile)).toBe(true);
    expect(formatRouteTier("built_in_warp")).toContain("WARP");
    expect(
      formatNodeStability({
        profile_id: "builtin-warp",
        uptime_1h_pct: 100,
        samples_1h: 6,
        uptime_24h_pct: 99.2,
        samples_24h: 48,
      })?.label,
    ).toBe("99% · 24ч");

    mockApi.probeServiceRoute.mockResolvedValue({
      group: "google",
      profile_id: "builtin-warp",
      profile_name: "Cloudflare WARP",
      state: "healthy",
      exit_country: "NL",
      exit_ip: "198.51.100.7",
      latency_ms: 71,
    });

    render(
      <ConnectionPage
        state={{
          ...BASE_STATE,
          node_stability: [
            {
              profile_id: "builtin-warp",
              uptime_1h_pct: 100,
              samples_1h: 6,
              uptime_24h_pct: 99,
              samples_24h: 48,
            },
          ],
        }}
        profiles={[warpProfile]}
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

    expect(screen.getByText("AmneziaWG · Бесплатный")).toBeTruthy();
    expect(screen.getByText("99% · 24ч")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Удалить" })).toBeNull();

    fireEvent.click(
      screen.getByRole("button", {
        name: "Проверить маршрут для Google / Antigravity / Gemini",
      }),
    );
    await waitFor(() => {
      expect(mockApi.probeServiceRoute).toHaveBeenCalledWith("google");
      expect(screen.getByText("Активен · NL · 71 мс")).toBeTruthy();
    });
  });
});

describe("v0.6.5 Local app icons (B.5) with monogram fallback", () => {
  it("renders real icon data URL in SimpleHomePage and AppsPage and falls back to monogram on error", () => {
    const appWithIcon: AppEntry = {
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
      icon_data_url: "data:image/png;base64,AAAA",
    };

    const { container } = render(
      <SimpleHomePage
        route={BASE_STATE.route}
        apps={[appWithIcon]}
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
        onNotify={vi.fn()}
      />,
    );

    const img = container.querySelector("img.app-real-icon") as HTMLImageElement | null;
    expect(img).not.toBeNull();
    expect(img?.getAttribute("src")).toBe("data:image/png;base64,AAAA");

    fireEvent.error(img as HTMLImageElement);
    expect(container.querySelector("img.app-real-icon")).toBeNull();
    expect(screen.getByText("AG")).toBeTruthy();

    cleanup();

    const { container: appsContainer } = render(
      <AppsPage
        route={BASE_STATE.route}
        blockUpdaters={false}
        apps={[appWithIcon]}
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
    const listImg = appsContainer.querySelector("img.app-real-icon");
    expect(listImg).not.toBeNull();
    expect(listImg?.getAttribute("src")).toBe("data:image/png;base64,AAAA");
  });
});

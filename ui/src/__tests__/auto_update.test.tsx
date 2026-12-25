// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { AppStateSnapshot, UpdateStatus } from "../types/backend";

const listeners = vi.hoisted(() => ({
  updateStatus: null as ((status: UpdateStatus) => void) | null,
  openUpdateModal: null as (() => void) | null,
}));

const mockApi = vi.hoisted(() => ({
  activateAndVerifyProfile: vi.fn(),
  checkModelResponseLive: vi.fn(),
  checkUpdates: vi.fn(),
  downloadAndApplyUpdate: vi.fn(),
  getAppState: vi.fn(),
  getLogs: vi.fn(),
  getTrafficEvents: vi.fn(),
  listDnsServers: vi.fn(),
  listProfiles: vi.fn(),
  onAutoRouteProgress: vi.fn(),
  onDnsBenchProgress: vi.fn(),
  onLogEntry: vi.fn(),
  onOpenUpdateModal: vi.fn(),
  onRouteStateChanged: vi.fn(),
  onTrafficEvent: vi.fn(),
  onTunnelScanProgress: vi.fn(),
  onUpdateStatus: vi.fn(),
  runAutoRouteAndPrepare: vi.fn(),
  runDnsBenchmark: vi.fn(),
  saveGithubPat: vi.fn(),
  saveRoutingRules: vi.fn(),
  scanApps: vi.fn(),
  setBridgeConnected: vi.fn(),
  setKillSwitch: vi.fn(),
  setProxyAllForeign: vi.fn(),
  setRoutePinned: vi.fn(),
  setTheme: vi.fn(),
  setUiMode: vi.fn(),
  toggleSplitWintun: vi.fn(),
}));

vi.mock("../api/tauri", () => mockApi);

import App from "../App";
import { ONBOARDING_STORAGE_KEY } from "../components/OnboardingModal";

const INITIAL_STATE: AppStateSnapshot = {
  version: "0.6.2",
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
    last_latency_ms: 140,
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
    ai_domains: [],
    custom_proxy_domains: [],
    direct_bypass_domains: [],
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

beforeEach(() => {
  vi.clearAllMocks();
  listeners.updateStatus = null;
  listeners.openUpdateModal = null;
  window.localStorage.clear();
  window.localStorage.setItem(ONBOARDING_STORAGE_KEY, "1");
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: vi.fn().mockImplementation(() => ({
      matches: false,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    })),
  });

  mockApi.getAppState.mockResolvedValue(INITIAL_STATE);
  mockApi.listProfiles.mockResolvedValue([]);
  mockApi.listDnsServers.mockResolvedValue([]);
  mockApi.getLogs.mockResolvedValue([]);
  mockApi.getTrafficEvents.mockResolvedValue([]);
  mockApi.scanApps.mockResolvedValue([]);
  mockApi.onLogEntry.mockResolvedValue(() => {});
  mockApi.onAutoRouteProgress.mockResolvedValue(() => {});
  mockApi.onTunnelScanProgress.mockResolvedValue(() => {});
  mockApi.onDnsBenchProgress.mockResolvedValue(() => {});
  mockApi.onRouteStateChanged.mockResolvedValue(() => {});
  mockApi.onTrafficEvent.mockResolvedValue(() => {});
  mockApi.onUpdateStatus.mockImplementation(async (cb: (status: UpdateStatus) => void) => {
    listeners.updateStatus = cb;
    return () => {};
  });
  mockApi.onOpenUpdateModal.mockImplementation(async (cb: () => void) => {
    listeners.openUpdateModal = cb;
    return () => {};
  });
});

afterEach(() => {
  cleanup();
});

describe("Background periodic update notifications", () => {
  it("shows top-bar pill and deduplicated toast once per version, opening update modal on click", async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText("AgentAIProxy")).toBeTruthy();
      expect(listeners.updateStatus).not.toBeNull();
    });

    // Silent error update must not show update pill or toast.
    act(() => {
      listeners.updateStatus?.({
        current_version: "0.6.2",
        latest_version: null,
        update_available: false,
        release_url: null,
        asset_url: null,
        asset_name: null,
        checksums_url: null,
        release_notes: null,
        checked_at_unix: 1_700_000_000,
        error: "timeout",
      });
    });
    expect(screen.queryByRole("button", { name: /Обновление/i })).toBeNull();

    const available: UpdateStatus = {
      current_version: "0.6.2",
      latest_version: "v0.6.3",
      update_available: true,
      release_url: "https://github.com/br1ckzzz/AgentAIProxy/releases/tag/v0.6.3",
      asset_url: "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.6.3/AgentAIProxy.zip",
      asset_name: "AgentAIProxy.zip",
      checksums_url: "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.6.3/SHA256SUMS",
      release_notes: "Исправлен туннель и добавлена фоновая проверка обновлений.",
      checked_at_unix: 1_700_000_120,
      error: null,
    };

    act(() => {
      listeners.updateStatus?.(available);
    });

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Обновление v0.6.3" })).toBeTruthy();
      expect(screen.getAllByText(/Вышла новая версия AgentAIProxy v0\.6\.3/)).toHaveLength(1);
    });

    // Repeat event for the same version must not spam a second toast.
    act(() => {
      listeners.updateStatus?.(available);
    });
    expect(screen.getAllByText(/Вышла новая версия AgentAIProxy v0\.6\.3/)).toHaveLength(1);

    // Clicking the toast action opens the GitHub updates modal.
    fireEvent.click(screen.getByRole("button", { name: "Обновить" }));
    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "Обновления GitHub" })).toBeTruthy();
      expect(screen.getByText(/Автоматическая проверка обновлений выполняется в фоне раз в 6 часов/)).toBeTruthy();
      expect(screen.getByRole("button", { name: "Скачать и применить" })).toBeTruthy();
    });
  });

  it("opens the update modal when triggered from the system tray event", async () => {
    render(<App />);
    await waitFor(() => {
      expect(listeners.openUpdateModal).not.toBeNull();
    });

    act(() => {
      listeners.openUpdateModal?.();
    });

    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "Обновления GitHub" })).toBeTruthy();
    });
  });
});

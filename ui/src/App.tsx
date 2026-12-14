import { useCallback, useEffect, useRef, useState } from "react";
import {
  activateAndVerifyProfile,
  checkUpdates,
  downloadAndApplyUpdate,
  getAppState,
  getLogs,
  getTrafficEvents,
  listDnsServers,
  listProfiles,
  onAutoRouteProgress,
  onDnsBenchProgress,
  onLogEntry,
  onRouteStateChanged,
  onTrafficEvent,
  onTunnelScanProgress,
  onUpdateStatus,
  runAutoRouteAndPrepare,
  runDnsBenchmark,
  saveGithubPat,
  saveRoutingRules,
  scanApps,
  setBridgeConnected,
  setKillSwitch,
  setProxyAllForeign,
  setRoutePinned,
  setTheme,
  toggleSplitWintun,
} from "./api/tauri";
import { ONBOARDING_STORAGE_KEY, OnboardingModal } from "./components/OnboardingModal";
import { Sidebar } from "./components/Sidebar";
import { AccountsPage } from "./pages/AccountsPage";
import { AppsPage } from "./pages/AppsPage";
import { ConnectionPage } from "./pages/ConnectionPage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { DnsPage } from "./pages/DnsPage";
import { LogsPage } from "./pages/LogsPage";
import type {
  AiService,
  AppEntry,
  AppStateSnapshot,
  AutoRouteProgress,
  DnsBenchRow,
  DnsServerConfig,
  LogEntry,
  ProxyProfileView,
  ScanProgress,
  TabId,
  ThemeMode,
  TrafficEvent,
  UpdateStatus,
} from "./types/backend";

const AUTO_APPLY_STORAGE_KEY = "agentaiproxy.auto_apply_launch";

function readAutoApplyPreference(): boolean {
  try {
    const raw = window.localStorage.getItem(AUTO_APPLY_STORAGE_KEY);
    return raw === null ? true : raw === "1";
  } catch {
    return true;
  }
}

interface ToastItem {
  id: number;
  kind: "info" | "success" | "warn" | "error";
  text: string;
}

const MAX_UI_LOGS = 2000;
const MAX_UI_TRAFFIC = 200;

function mergeTrafficEvents(prev: TrafficEvent[], incoming: TrafficEvent[]): TrafficEvent[] {
  if (incoming.length === 0) return prev;
  const byId = new Map<number, TrafficEvent>();
  for (const ev of prev) byId.set(ev.id, ev);
  for (const ev of incoming) byId.set(ev.id, ev);
  const merged = Array.from(byId.values()).sort((a, b) => a.id - b.id);
  return merged.length > MAX_UI_TRAFFIC ? merged.slice(merged.length - MAX_UI_TRAFFIC) : merged;
}

function mergeLogEntries(prev: LogEntry[], incoming: LogEntry[]): LogEntry[] {
  if (incoming.length === 0) return prev;
  const byId = new Map<number, LogEntry>();
  for (const entry of prev) {
    byId.set(entry.id, entry);
  }
  for (const entry of incoming) {
    byId.set(entry.id, entry);
  }
  const merged = Array.from(byId.values()).sort((a, b) => a.id - b.id);
  return merged.length > MAX_UI_LOGS ? merged.slice(merged.length - MAX_UI_LOGS) : merged;
}

function applyDocumentTheme(mode: ThemeMode) {
  const root = document.documentElement;
  if (mode === "system") {
    const prefersLight = window.matchMedia("(prefers-color-scheme: light)").matches;
    root.setAttribute("data-theme", prefersLight ? "light" : "dark");
  } else {
    root.setAttribute("data-theme", mode);
  }
}

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("apps");
  const [state, setState] = useState<AppStateSnapshot | null>(null);
  const [initError, setInitError] = useState<string | null>(null);
  const [apps, setApps] = useState<AppEntry[]>([]);
  const [profiles, setProfiles] = useState<ProxyProfileView[]>([]);
  const [dnsServers, setDnsServers] = useState<DnsServerConfig[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [trafficEvents, setTrafficEvents] = useState<TrafficEvent[]>([]);
  const [selectedService, setSelectedService] = useState<AiService>("antigravity");
  const [autoApplyLaunch, setAutoApplyLaunch] = useState<boolean>(readAutoApplyPreference);

  const [scanningApps, setScanningApps] = useState(false);
  const scanSeqRef = useRef(0);
  const pendingLogsRef = useRef<LogEntry[]>([]);
  const pendingTrafficRef = useRef<TrafficEvent[]>([]);
  const [autoRouting, setAutoRouting] = useState(false);
  const [togglingConnection, setTogglingConnection] = useState(false);
  const [togglingMode, setTogglingMode] = useState<string | null>(null);
  const [guideOpen, setGuideOpen] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(ONBOARDING_STORAGE_KEY) !== "1";
    } catch {
      return false;
    }
  });
  const [autoRouteProgress, setAutoRouteProgress] = useState<AutoRouteProgress | null>(null);
  const [tunnelScanProgress, setTunnelScanProgress] = useState<ScanProgress | null>(null);
  const [benchRows, setBenchRows] = useState<Record<string, DnsBenchRow>>({});
  const [benchmarking, setBenchmarking] = useState(false);

  const [updateStatus, setUpdateStatus] = useState<UpdateStatus | null>(null);
  const [includePrereleases, setIncludePrereleases] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [applyingUpdate, setApplyingUpdate] = useState(false);

  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastSeq = useRef(1);

  const notify = useCallback((kind: ToastItem["kind"], text: string) => {
    const id = toastSeq.current++;
    setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 5200);
  }, []);

  const refreshState = useCallback(async () => {
    const snap = await getAppState();
    setState(snap);
    setIncludePrereleases(snap.check_prereleases);
    if (snap.latest_update) {
      setUpdateStatus(snap.latest_update);
    }
  }, []);

  const refreshApps = useCallback(async () => {
    const seq = ++scanSeqRef.current;
    setScanningApps(true);
    try {
      const list = await scanApps();
      if (seq === scanSeqRef.current) {
        setApps(list);
      }
    } catch (err) {
      if (seq === scanSeqRef.current) {
        notify("error", `Не удалось просканировать приложения: ${String(err)}`);
      }
    } finally {
      if (seq === scanSeqRef.current) {
        setScanningApps(false);
      }
    }
  }, [notify]);

  const refreshProfiles = useCallback(async () => {
    const list = await listProfiles();
    setProfiles(list);
  }, []);

  const refreshDns = useCallback(async () => {
    const list = await listDnsServers();
    setDnsServers(list);
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([refreshState(), refreshProfiles(), refreshDns()]);
  }, [refreshState, refreshProfiles, refreshDns]);

  const hydrate = useCallback(async (isCancelled: () => boolean) => {
    setInitError(null);
    try {
      const [snap, profs, dns, initialLogs, initialTraffic] = await Promise.all([
        getAppState(),
        listProfiles(),
        listDnsServers(),
        getLogs(),
        getTrafficEvents(),
      ]);
      if (isCancelled()) return;
      setState(snap);
      setIncludePrereleases(snap.check_prereleases);
      if (snap.latest_update) setUpdateStatus(snap.latest_update);
      setProfiles(profs);
      setDnsServers(dns);
      setLogs((prev) => mergeLogEntries(prev, initialLogs));
      setTrafficEvents((prev) => mergeTrafficEvents(prev, initialTraffic));
    } catch (err) {
      if (!isCancelled()) {
        const msg = String(err);
        setInitError(msg);
        notify("error", `Ошибка загрузки состояния: ${msg}`);
      }
    }
    if (!isCancelled()) {
      await refreshApps();
    }
  }, [notify, refreshApps]);

  // Initial hydration
  useEffect(() => {
    let cancelled = false;
    void hydrate(() => cancelled);
    return () => {
      cancelled = true;
    };
  }, [hydrate]);

  // Theme application & system preference listener
  useEffect(() => {
    const mode = state?.theme ?? "dark";
    applyDocumentTheme(mode);
    if (mode !== "system") return;
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const listener = () => applyDocumentTheme("system");
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, [state?.theme]);

  // Live Tauri event listeners (6 channels)
  useEffect(() => {
    const unlisteners: Array<() => void> = [];
    let disposed = false;

    const subscribe = (promise: Promise<() => void>) => {
      promise
        .then((unlisten) => {
          if (disposed) {
            unlisten();
          } else {
            unlisteners.push(unlisten);
          }
        })
        .catch(() => {
          // Keep remaining event subscriptions alive if a single listener fails
        });
    };

    const flushTimer = window.setInterval(() => {
      if (pendingLogsRef.current.length > 0) {
        const batch = pendingLogsRef.current.splice(0, pendingLogsRef.current.length);
        setLogs((prev) => mergeLogEntries(prev, batch));
      }
      if (pendingTrafficRef.current.length > 0) {
        const batch = pendingTrafficRef.current.splice(0, pendingTrafficRef.current.length);
        setTrafficEvents((prev) => mergeTrafficEvents(prev, batch));
      }
    }, 150);

    subscribe(
      onLogEntry((entry) => {
        pendingLogsRef.current.push(entry);
      }),
    );
    subscribe(
      onAutoRouteProgress((prog) => {
        setAutoRouteProgress(prog);
      }),
    );
    subscribe(
      onTunnelScanProgress((prog) => {
        setTunnelScanProgress(prog);
      }),
    );
    subscribe(
      onDnsBenchProgress((row) => {
        setBenchRows((prev) => ({ ...prev, [row.server_id]: row }));
      }),
    );
    subscribe(
      onRouteStateChanged((route) => {
        setState((prev) => (prev ? { ...prev, route } : prev));
      }),
    );
    subscribe(
      onUpdateStatus((upd) => {
        setUpdateStatus(upd);
      }),
    );
    subscribe(
      onTrafficEvent((ev) => {
        pendingTrafficRef.current.push(ev);
      }),
    );

    return () => {
      disposed = true;
      window.clearInterval(flushTimer);
      for (const unlisten of unlisteners) {
        unlisten();
      }
      unlisteners.length = 0;
    };
  }, []);

  const handleChangeTheme = async (theme: ThemeMode) => {
    applyDocumentTheme(theme);
    setState((prev) => (prev ? { ...prev, theme } : prev));
    try {
      await setTheme(theme);
    } catch (err) {
      notify("error", String(err));
    }
  };

  const handleCheckUpdates = async (prereleases: boolean) => {
    setCheckingUpdate(true);
    try {
      const status = await checkUpdates(prereleases);
      setUpdateStatus(status);
      if (status.error) {
        notify("warn", `Проверка обновлений: ${status.error}`);
      } else if (status.update_available) {
        notify("success", `Доступна новая версия ${status.latest_version ?? ""}!`);
      } else {
        notify("info", `Установлена актуальная версия v${status.current_version}.`);
      }
    } catch (err) {
      notify("error", `Ошибка проверки обновлений: ${String(err)}`);
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleApplyUpdate = async () => {
    if (!updateStatus) return;
    setApplyingUpdate(true);
    try {
      const msg = await downloadAndApplyUpdate({
        assetUrl: updateStatus.asset_url ?? undefined,
        checksumsUrl: updateStatus.checksums_url ?? undefined,
        latestVersion: updateStatus.latest_version ?? undefined,
      });
      notify("success", msg || "Обновление загружено и применяется…");
    } catch (err) {
      notify("error", `Не удалось применить обновление: ${String(err)}`);
    } finally {
      setApplyingUpdate(false);
    }
  };

  const handleSaveGithubPat = async (pat: string | null) => {
    try {
      const configured = await saveGithubPat(pat);
      setState((prev) => (prev ? { ...prev, github_pat_configured: configured } : prev));
      notify(
        "success",
        configured ? "GitHub PAT сохранён в Windows DPAPI." : "GitHub PAT удалён.",
      );
    } catch (err) {
      notify("error", String(err));
    }
  };

  const handleChangeAutoApplyLaunch = useCallback((enabled: boolean) => {
    setAutoApplyLaunch(enabled);
    try {
      window.localStorage.setItem(AUTO_APPLY_STORAGE_KEY, enabled ? "1" : "0");
    } catch {
      // Ignore storage failures in restricted contexts
    }
  }, []);

  const handleRunAutoRoute = async () => {
    if (!state) return;
    setAutoRouting(true);
    setAutoRouteProgress(null);
    try {
      const res = await runAutoRouteAndPrepare(
        selectedService,
        state.route.public_pool_enabled,
        autoApplyLaunch,
      );
      await refreshAll();
      if (res.launch_prep && res.launch_prep.configured_apps.length > 0) {
        await refreshApps();
      }
      notify(res.probe.ok ? "success" : "warn", res.summary_message);
    } catch (err) {
      notify("error", `Автоподбор маршрута не удался: ${String(err)}`);
    } finally {
      setAutoRouting(false);
      setAutoRouteProgress(null);
    }
  };

  const handleToggleConnection = async (connected: boolean) => {
    setTogglingConnection(true);
    try {
      const next = await setBridgeConnected(connected);
      await refreshAll();
      if (connected) {
        notify(
          "success",
          next.split_wintun_enabled
            ? "Обход подключён (PAC, Proxy ENV и Split-Tunnel Wintun активны)."
            : "Обход подключён.",
        );
      } else {
        notify("info", "Соединение с мостом остановлено — весь трафик идёт напрямую.");
      }
    } catch (err) {
      notify("error", `Не удалось ${connected ? "подключить" : "отключить"} обход: ${String(err)}`);
    } finally {
      setTogglingConnection(false);
    }
  };

  const handleTogglePublicPool = async (enabled: boolean) => {
    if (!state) return;
    try {
      await saveRoutingRules({
        routing: state.routing,
        publicPoolEnabled: enabled,
      });
      await refreshState();
    } catch (err) {
      notify("error", String(err));
    }
  };

  const handleVerifyPinnedRoute = async () => {
    if (!state) return;
    const profileId = state.route.active_profile_id;
    if (!profileId) {
      notify("error", "Не выбран профиль для проверки — выберите профиль во вкладке «Подключение».");
      return;
    }
    setAutoRouting(true);
    setAutoRouteProgress(null);
    try {
      const res = await activateAndVerifyProfile(profileId, selectedService, autoApplyLaunch);
      await refreshAll();
      if (res.launch_prep && res.launch_prep.configured_apps.length > 0) {
        await refreshApps();
      }
      notify(res.probe.ok ? "success" : "warn", res.summary_message);
    } catch (err) {
      notify("error", `Не удалось проверить закреплённый маршрут: ${String(err)}`);
    } finally {
      setAutoRouting(false);
      setAutoRouteProgress(null);
    }
  };

  const handleTogglePin = async (pinned: boolean) => {
    setTogglingMode("pin");
    try {
      const next = await setRoutePinned(pinned);
      await refreshAll();
      if (pinned && !next.route_ready && !next.bridge_paused && next.active_profile_id) {
        setAutoRouting(true);
        try {
          const res = await activateAndVerifyProfile(
            next.active_profile_id,
            selectedService,
            autoApplyLaunch,
          );
          await refreshAll();
          if (res.launch_prep && res.launch_prep.configured_apps.length > 0) {
            await refreshApps();
          }
          notify(
            res.probe.ok ? "success" : "warn",
            res.probe.ok
              ? `Маршрут закреплён и проверен: ${res.summary_message}`
              : `Маршрут закреплён, но проверка не прошла: ${res.summary_message}`,
          );
          return;
        } finally {
          setAutoRouting(false);
        }
      }
      notify(
        pinned ? "info" : "success",
        pinned
          ? "Текущий маршрут закреплён — автоподбор не переключит его."
          : "Закрепление маршрута снято.",
      );
    } catch (err) {
      notify("error", String(err));
    } finally {
      setTogglingMode(null);
    }
  };

  const handleToggleKillSwitch = async (enabled: boolean) => {
    setTogglingMode("kill_switch");
    try {
      await setKillSwitch(enabled);
      await refreshAll();
      notify(
        enabled ? "info" : "success",
        enabled
          ? "Kill Switch включён — при обрыве туннеля ИИ-запросы будут заблокированы."
          : "Kill Switch отключён.",
      );
    } catch (err) {
      notify("error", String(err));
    } finally {
      setTogglingMode(null);
    }
  };

  const handleToggleProxyAllForeign = async (enabled: boolean) => {
    setTogglingMode("proxy_all_foreign");
    try {
      await setProxyAllForeign(enabled);
      await refreshAll();
      notify(
        enabled ? "info" : "success",
        enabled
          ? "Включён обход для всех зарубежных сайтов (.ru и локальная сеть напрямую)."
          : "Возвращён выборочный режим (только ИИ-домены).",
      );
    } catch (err) {
      notify("error", String(err));
    } finally {
      setTogglingMode(null);
    }
  };

  const handleToggleSplitWintun = async (enabled: boolean) => {
    setTogglingMode("split_wintun");
    try {
      await toggleSplitWintun(enabled);
      await refreshAll();
      notify(
        enabled ? "success" : "info",
        enabled
          ? "Split-Tunnel Wintun включён (только ИИ-домены через виртуальный адаптер)."
          : "Split-Tunnel Wintun выключен.",
      );
    } catch (err) {
      notify("error", String(err));
    } finally {
      setTogglingMode(null);
    }
  };

  const handleCloseGuide = (dontShowAgain: boolean) => {
    setGuideOpen(false);
    try {
      if (dontShowAgain) {
        window.localStorage.setItem(ONBOARDING_STORAGE_KEY, "1");
      }
    } catch {
      // Ignore storage failures in restricted contexts
    }
  };

  const handleStartDnsBenchmark = async (
    serverIds?: string[],
    verifyApi?: boolean,
  ): Promise<DnsBenchRow[]> => {
    setBenchmarking(true);
    if (!serverIds) {
      setBenchRows({});
    }
    try {
      const rows = await runDnsBenchmark({ serverIds, verifyApi });
      setBenchRows((prev) => {
        const next = { ...prev };
        for (const r of rows) {
          next[r.server_id] = r;
        }
        return next;
      });
      return rows;
    } finally {
      setBenchmarking(false);
    }
  };

  const toastStack = (
    <div className="toast-stack" role="status" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`} role={t.kind === "error" ? "alert" : undefined}>
          <span>{t.text}</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            aria-label="Закрыть уведомление"
            onClick={() => setToasts((prev) => prev.filter((item) => item.id !== t.id))}
          >
            ✕
          </button>
        </div>
      ))}
    </div>
  );

  if (!state) {
    return (
      <>
        {initError ? (
          <div className="empty-state" role="alert" style={{ margin: 24 }}>
            <div style={{ marginBottom: 12 }}>
              Не удалось загрузить состояние AgentAIProxy: {initError}
            </div>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void hydrate(() => false)}
            >
              Повторить
            </button>
          </div>
        ) : (
          <div className="empty-state" style={{ margin: 24 }}>
            Загрузка AgentAIProxy…
          </div>
        )}
        {toastStack}
      </>
    );
  }

  return (
    <div className="app-shell">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        theme={state.theme}
        onChangeTheme={(t) => void handleChangeTheme(t)}
        version={state.version}
        updateStatus={updateStatus}
        checkingUpdate={checkingUpdate}
        applyingUpdate={applyingUpdate}
        includePrereleases={includePrereleases}
        githubPatConfigured={state.github_pat_configured}
        onTogglePrereleases={setIncludePrereleases}
        onCheckUpdates={(pre) => void handleCheckUpdates(pre)}
        onApplyUpdate={() => void handleApplyUpdate()}
        onSaveGithubPat={handleSaveGithubPat}
        onOpenGuide={() => setGuideOpen(true)}
      />

      <main className="main-viewport">
        {activeTab === "apps" && (
          <AppsPage
            route={state.route}
            blockUpdaters={state.routing.block_updater_domains}
            apps={apps}
            scanningApps={scanningApps}
            selectedService={selectedService}
            onSelectService={setSelectedService}
            autoRouting={autoRouting}
            autoRouteProgress={autoRouteProgress}
            togglingConnection={togglingConnection}
            togglingMode={togglingMode}
            onRunAutoRoute={() => void handleRunAutoRoute()}
            onVerifyPinnedRoute={() => void handleVerifyPinnedRoute()}
            onToggleConnection={(connected) => void handleToggleConnection(connected)}
            onTogglePin={(pinned) => void handleTogglePin(pinned)}
            onToggleKillSwitch={(enabled) => void handleToggleKillSwitch(enabled)}
            onToggleProxyAllForeign={(enabled) => void handleToggleProxyAllForeign(enabled)}
            onToggleSplitWintun={(enabled) => void handleToggleSplitWintun(enabled)}
            onTogglePublicPool={(enabled) => void handleTogglePublicPool(enabled)}
            onOpenSettings={() => setActiveTab("connection")}
            onScanApps={refreshApps}
            onRefreshState={refreshState}
            onNotify={notify}
          />
        )}

        {activeTab === "connection" && (
          <ConnectionPage
            state={state}
            profiles={profiles}
            selectedService={selectedService}
            onSelectService={setSelectedService}
            autoApplyLaunch={autoApplyLaunch}
            onChangeAutoApplyLaunch={handleChangeAutoApplyLaunch}
            globalBusy={autoRouting || togglingConnection}
            autoRouteProgress={autoRouteProgress}
            onClearAutoRouteProgress={() => setAutoRouteProgress(null)}
            tunnelScanProgress={tunnelScanProgress}
            onClearTunnelScanProgress={() => setTunnelScanProgress(null)}
            onRefreshApps={refreshApps}
            onRefreshAll={refreshAll}
            onNotify={notify}
          />
        )}

        {activeTab === "accounts" && (
          <AccountsPage state={state} onRefreshState={refreshState} onNotify={notify} />
        )}

        {activeTab === "dns" && (
          <DnsPage
            servers={dnsServers}
            activeDnsId={state.active_dns_id}
            systemNrptEnabled={state.route.system_nrpt_enabled}
            benchRows={benchRows}
            benchmarking={benchmarking}
            onStartBenchmark={handleStartDnsBenchmark}
            onRefreshDns={refreshDns}
            onRefreshState={refreshState}
            onNotify={notify}
          />
        )}

        {activeTab === "logs" && (
          <LogsPage
            logs={logs}
            trafficEvents={trafficEvents}
            onClearLocalLogs={() => setLogs([])}
            onClearLocalTraffic={() => setTrafficEvents([])}
            onNotify={notify}
          />
        )}

        {activeTab === "diagnostics" && (
          <DiagnosticsPage
            selectedService={selectedService}
            onSelectService={setSelectedService}
            onNotify={notify}
          />
        )}

        <OnboardingModal
          open={guideOpen}
          onClose={handleCloseGuide}
          onOpenConnection={() => setActiveTab("connection")}
          onSelectTab={(tab) => setActiveTab(tab)}
        />
        {toastStack}
      </main>
    </div>
  );
}
export default App;

import { useCallback, useEffect, useRef, useState } from "react";
import {
  activateAndVerifyProfile,
  checkModelResponseLive,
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
  onOpenUpdateModal,
  onRouteStateChanged,
  onTrafficEvent,
  onTunnelScanProgress,
  onUpdateStatus,
  runAutoRouteAndPrepare,
  runDnsBenchmark,
  saveGithubPat,
  saveRoutingRules,
  scanApps,
  setAutostartSettings,
  setBridgeConnected,
  setKillSwitch,
  setProxyAllForeign,
  setRoutePinned,
  setTheme,
  setUiMode,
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
import { SimpleHomePage } from "./pages/SimpleHomePage";
import type {
  AiService,
  AppEntry,
  AppStateSnapshot,
  AutoRouteProgress,
  AutostartBypassMode,
  DnsBenchRow,
  DnsServerConfig,
  LogEntry,
  ModelResponseCheckResult,
  ProxyProfileView,
  ScanProgress,
  TabId,
  ThemeMode,
  TrafficEvent,
  UiMode,
  UpdateStatus,
} from "./types/backend";
import { humanizeMessage } from "./utils/humanizeError";

const AUTO_APPLY_STORAGE_KEY = "agentaiproxy.auto_apply_launch";
const NOTIFIED_UPDATE_STORAGE_KEY = "agentaiproxy.notified_update_version";

function readNotifiedUpdateVersion(): string | null {
  try {
    return window.localStorage.getItem(NOTIFIED_UPDATE_STORAGE_KEY);
  } catch {
    return null;
  }
}

function writeNotifiedUpdateVersion(version: string) {
  try {
    window.localStorage.setItem(NOTIFIED_UPDATE_STORAGE_KEY, version);
  } catch {
    // Ignore storage failures in restricted contexts
  }
}

function readAutoApplyPreference(): boolean {
  try {
    const raw = window.localStorage.getItem(AUTO_APPLY_STORAGE_KEY);
    return raw === null ? true : raw === "1";
  } catch {
    return true;
  }
}

interface ToastAction {
  label: string;
  onClick: () => void;
}

interface ToastItem {
  id: number;
  kind: "info" | "success" | "warn" | "error";
  text: string;
  expanded?: boolean;
  action?: ToastAction;
}

function getHeaderTitle(uiMode: UiMode, activeTab: TabId): string {
  if (uiMode === "simple" || activeTab === "apps") return "AgentAIProxy";
  switch (activeTab) {
    case "connection":
      return "Подключение и узлы";
    case "accounts":
      return "Аккаунты";
    case "dns":
      return "DNS и NRPT";
    case "logs":
      return "Журнал и трафик";
    case "diagnostics":
      return "Диагностика";
  }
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
  const [uiMode, setUiModeState] = useState<UiMode>("simple");
  const [state, setState] = useState<AppStateSnapshot | null>(null);
  const [initError, setInitError] = useState<string | null>(null);
  const [apps, setApps] = useState<AppEntry[]>([]);
  const [profiles, setProfiles] = useState<ProxyProfileView[]>([]);
  const [dnsServers, setDnsServers] = useState<DnsServerConfig[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [trafficEvents, setTrafficEvents] = useState<TrafficEvent[]>([]);
  const [selectedService, setSelectedService] = useState<AiService>("antigravity");
  const [autoApplyLaunch, setAutoApplyLaunch] = useState<boolean>(readAutoApplyPreference);
  const [modelCheckResult, setModelCheckResult] = useState<ModelResponseCheckResult | null>(null);
  const [checkingModels, setCheckingModels] = useState(false);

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
  const [updateModalOpen, setUpdateModalOpen] = useState(false);
  const [includePrereleases, setIncludePrereleases] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const notifiedUpdateVersionRef = useRef<string | null>(readNotifiedUpdateVersion());
  const manualUpdateCheckInFlightRef = useRef(false);

  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastSeq = useRef(1);
  const toastTimersRef = useRef<Map<number, number>>(new Map());

  const clearToastTimer = useCallback((id: number) => {
    const timer = toastTimersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimersRef.current.delete(id);
    }
  }, []);

  const dismissToast = useCallback(
    (id: number) => {
      clearToastTimer(id);
      setToasts((prev) => prev.filter((t) => t.id !== id));
    },
    [clearToastTimer],
  );

  const notify = useCallback(
    (kind: ToastItem["kind"], text: string, action?: ToastAction) => {
      const id = toastSeq.current++;
      setToasts((prev) => [...prev.slice(-3), { id, kind, text, expanded: false, action }]);
      const durationMs = action ? 10500 : kind === "error" ? 7500 : 5200;
      const timer = window.setTimeout(() => {
        toastTimersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id || t.expanded));
      }, durationMs);
      toastTimersRef.current.set(id, timer);
    },
    [],
  );

  const announceUpdateIfNew = useCallback(
    (upd: UpdateStatus) => {
      if (!upd.update_available || upd.error || !upd.latest_version) return;
      const ver = upd.latest_version.trim();
      if (!ver || notifiedUpdateVersionRef.current === ver) return;
      notifiedUpdateVersionRef.current = ver;
      writeNotifiedUpdateVersion(ver);
      notify(
        "info",
        `Вышла новая версия AgentAIProxy ${ver} (установлена v${upd.current_version}). Нажмите «Обновить», чтобы посмотреть изменения и установить.`,
        {
          label: "Обновить",
          onClick: () => setUpdateModalOpen(true),
        },
      );
    },
    [notify],
  );

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      for (const timer of timers.values()) {
        window.clearTimeout(timer);
      }
      timers.clear();
    };
  }, []);

  const refreshState = useCallback(async () => {
    const snap = await getAppState();
    setState(snap);
    if (snap.ui_mode) {
      setUiModeState(snap.ui_mode);
    }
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
      if (snap.ui_mode) {
        setUiModeState(snap.ui_mode);
      }
      setIncludePrereleases(snap.check_prereleases);
      if (snap.latest_update) {
        setUpdateStatus(snap.latest_update);
        announceUpdateIfNew(snap.latest_update);
      }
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
        if (!manualUpdateCheckInFlightRef.current) {
          announceUpdateIfNew(upd);
        }
      }),
    );
    subscribe(
      onOpenUpdateModal(() => {
        setUpdateModalOpen(true);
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
  }, [announceUpdateIfNew]);

  const handleChangeTheme = async (theme: ThemeMode) => {
    applyDocumentTheme(theme);
    setState((prev) => (prev ? { ...prev, theme } : prev));
    try {
      await setTheme(theme);
    } catch (err) {
      notify("error", String(err));
    }
  };

  const handleUpdateAutostart = async (next: {
    enabled: boolean;
    bypassMode: AutostartBypassMode;
    minimized: boolean;
  }) => {
    setAutostartBusy(true);
    try {
      const saved = await setAutostartSettings(next);
      setState((prev) =>
        prev
          ? {
              ...prev,
              autostart_enabled: saved.enabled,
              autostart_bypass_mode: saved.bypass_mode,
              autostart_minimized: saved.minimized,
            }
          : prev,
      );
      if (saved.enabled) {
        notify(
          "success",
          saved.bypass_mode === "with_bypass"
            ? "Автозапуск включён: программа будет стартовать с автоматическим обходом."
            : "Автозапуск включён: программа будет стартовать в режиме ожидания без обхода.",
        );
      } else {
        notify("info", "Автозапуск с системой выключен.");
      }
    } catch (err) {
      notify("error", `Не удалось обновить автозапуск: ${String(err)}`);
    } finally {
      setAutostartBusy(false);
    }
  };

  const handleChangeUiMode = async (mode: UiMode) => {
    setUiModeState(mode);
    setState((prev) => (prev ? { ...prev, ui_mode: mode } : prev));
    if (mode === "simple" && activeTab !== "apps" && activeTab !== "accounts") {
      setActiveTab("apps");
    }
    try {
      const applied = await setUiMode(mode);
      setUiModeState(applied);
      setState((prev) => (prev ? { ...prev, ui_mode: applied } : prev));
    } catch (err) {
      notify("error", `Не удалось переключить режим: ${String(err)}`);
    }
  };

  const handleCheckModelsLive = async () => {
    setCheckingModels(true);
    try {
      const res = await checkModelResponseLive(null);
      setModelCheckResult(res);
      if (res.ok) {
        notify("success", "Модели отвечают стабильно — разрыва подключения не было.");
      } else {
        const hasGeo = res.items.some((i) => i.geo_blocked);
        notify(
          "warn",
          hasGeo
            ? "Сервер попал под региональное ограничение ИИ-сервиса. Нажмите «Автоподбор», чтобы найти другой маршрут."
            : "Некоторые ИИ-сервисы не ответили. Проверьте маршрут или выберите другой узел.",
        );
      }
    } catch (err) {
      notify("error", `Не удалось проверить ответ модели: ${String(err)}`);
    } finally {
      setCheckingModels(false);
    }
  };

  const handleCheckUpdates = async (prereleases: boolean) => {
    setCheckingUpdate(true);
    manualUpdateCheckInFlightRef.current = true;
    try {
      const status = await checkUpdates(prereleases);
      setUpdateStatus(status);
      if (status.error) {
        notify("warn", `Проверка обновлений: ${status.error}`);
      } else if (status.update_available) {
        if (status.latest_version) {
          notifiedUpdateVersionRef.current = status.latest_version.trim();
          writeNotifiedUpdateVersion(status.latest_version.trim());
        }
        notify("success", `Доступна новая версия ${status.latest_version ?? ""}!`);
      } else {
        notify("info", `Установлена актуальная версия v${status.current_version}.`);
      }
    } catch (err) {
      notify("error", `Ошибка проверки обновлений: ${String(err)}`);
    } finally {
      manualUpdateCheckInFlightRef.current = false;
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

  const maybeAutoEnableKillSwitch = useCallback(async (route: AppStateSnapshot["route"]) => {
    const profileId = route.active_profile_id;
    if (
      !route.route_ready ||
      route.bridge_paused ||
      route.kill_switch_enabled ||
      !profileId ||
      profileId === "direct" ||
      profileId === "smart-dns"
    ) {
      return false;
    }
    try {
      await setKillSwitch(true);
      return true;
    } catch {
      return false;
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
      const killSwitchAutoEnabled =
        uiMode === "simple" && res.probe.ok
          ? await maybeAutoEnableKillSwitch(res.route)
          : false;
      await refreshAll();
      if (res.launch_prep && res.launch_prep.configured_apps.length > 0) {
        await refreshApps();
      }
      notify(
        res.probe.ok ? "success" : "warn",
        killSwitchAutoEnabled
          ? `${res.summary_message} Защита Kill Switch включена автоматически.`
          : res.summary_message,
      );
    } catch (err) {
      notify("error", `Автоподбор маршрута не удался: ${String(err)}`);
    } finally {
      setAutoRouting(false);
      setAutoRouteProgress(null);
    }
  };

  const handleSimpleStart = async () => {
    if (!state) return;
    setTogglingConnection(true);
    setAutoRouteProgress(null);
    try {
      const pinned = Boolean(state.route.route_pinned);
      const activeProfileId = state.route.active_profile_id;
      const res =
        pinned && activeProfileId
          ? await activateAndVerifyProfile(activeProfileId, selectedService, true)
          : await runAutoRouteAndPrepare(
              selectedService,
              state.route.public_pool_enabled,
              true,
            );
      const killSwitchAutoEnabled = res.probe.ok
        ? await maybeAutoEnableKillSwitch(res.route)
        : false;
      await refreshAll();
      if (res.launch_prep && res.launch_prep.configured_apps.length > 0) {
        await refreshApps();
      }
      if (res.probe.ok) {
        notify(
          "success",
          killSwitchAutoEnabled
            ? `${res.summary_message} Защита Kill Switch включена автоматически.`
            : res.summary_message,
        );
      } else {
        notify(
          "warn",
          `${res.summary_message} Запуск программ заблокирован, пока не будет найден рабочий маршрут.`,
        );
      }
    } catch (err) {
      notify("error", `Не удалось включить обход: ${String(err)}`);
    } finally {
      setTogglingConnection(false);
      setAutoRouteProgress(null);
    }
  };

  const handleToggleConnection = async (connected: boolean) => {
    setTogglingConnection(true);
    try {
      const next = await setBridgeConnected(connected);
      await refreshAll();
      if (connected) {
        if (next.route_ready) {
          notify(
            "success",
            next.split_wintun_enabled
              ? "Обход подключён и проверен (селективный PAC и Split-Tunnel TUN активны)."
              : "Обход подключён и проверен (селективный PAC активен; браузеры без ИИ-доменов идут напрямую).",
          );
        } else {
          notify(
            "warn",
            "Сервер не прошёл проверку — запуск программ заблокирован. Выберите другой узел или нажмите «Автоподбор маршрута».",
          );
        }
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
      {toasts.map((t) => {
        const h = humanizeMessage(t.text, t.kind);
        const showTitle =
          t.kind === "error" || t.kind === "warn" || Boolean(h.technical);
        return (
          <div
            key={t.id}
            className={`toast ${t.kind}`}
            role={t.kind === "error" ? "alert" : undefined}
          >
            <div className="toast-body">
              {showTitle && <div className="toast-title">{h.title}</div>}
              <div className="toast-explanation">{h.explanation}</div>
              {t.action && (
                <div className="toast-action-row">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => {
                      dismissToast(t.id);
                      t.action?.onClick();
                    }}
                  >
                    {t.action.label}
                  </button>
                </div>
              )}
              {h.technical && h.technical !== h.explanation && (
                <details
                  className="toast-details"
                  open={Boolean(t.expanded)}
                  onToggle={(e) => {
                    const isOpen = e.currentTarget.open;
                    if (isOpen) {
                      clearToastTimer(t.id);
                    }
                    setToasts((prev) =>
                      prev.map((item) =>
                        item.id === t.id ? { ...item, expanded: isOpen } : item,
                      ),
                    );
                  }}
                >
                  <summary>Технические детали</summary>
                  <pre className="toast-tech">{h.technical}</pre>
                </details>
              )}
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-sm toast-close"
              aria-label="Закрыть уведомление"
              onClick={() => dismissToast(t.id)}
            >
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path d="M18 6L6 18" />
                <path d="M6 6l12 12" />
              </svg>
            </button>
          </div>
        );
      })}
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

  const bridgePaused = Boolean(state.route.bridge_paused);
  const killTripped = Boolean(state.route.kill_switch_tripped);
  const routeReady = Boolean(state.route.route_ready);
  const bridgePillText = killTripped
    ? "Kill Switch: блок"
    : bridgePaused
      ? "Мост на паузе"
      : !routeReady
        ? "Маршрут не проверен"
        : state.route.kill_switch_enabled
          ? "Защита активна · Kill Switch"
          : "Подключено · .ru напрямую";
  const bridgePillTone = killTripped
    ? "danger"
    : bridgePaused || !routeReady
      ? "warn"
      : "ok";

  return (
    <div className={`app-shell mode-${uiMode}`}>
      <Sidebar
        uiMode={uiMode}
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
        updateModalOpen={updateModalOpen}
        onUpdateModalOpenChange={setUpdateModalOpen}
      />

      <main className="main-viewport">
        <header className="top-bar">
          <div className="top-bar-left">
            <h1 className="top-bar-title">{getHeaderTitle(uiMode, activeTab)}</h1>
            <div className="mode-switch" role="group" aria-label="Режим интерфейса">
              <button
                type="button"
                className={`mode-switch-btn${uiMode === "simple" ? " active" : ""}`}
                aria-pressed={uiMode === "simple"}
                onClick={() => void handleChangeUiMode("simple")}
              >
                Простой
              </button>
              <button
                type="button"
                className={`mode-switch-btn${uiMode === "extended" ? " active" : ""}`}
                aria-pressed={uiMode === "extended"}
                onClick={() => void handleChangeUiMode("extended")}
              >
                Расширенный
              </button>
            </div>
          </div>

          <div className="top-bar-right">
            {updateStatus?.update_available && !updateStatus.error && (
              <button
                type="button"
                className="update-available-pill"
                title={`Доступно обновление ${updateStatus.latest_version ?? ""} — нажмите, чтобы посмотреть и установить`}
                onClick={() => setUpdateModalOpen(true)}
              >
                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" aria-hidden="true">
                  <path d="M12 19V5" />
                  <path d="M5 12l7-7 7 7" />
                </svg>
                <span>Обновление {updateStatus.latest_version ?? ""}</span>
              </button>
            )}
            <span className={`bridge-status-pill tone-${bridgePillTone}`}>
              <span className={`bridge-dot tone-${bridgePillTone}`} aria-hidden="true" />
              <span>{bridgePillText}</span>
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-sm top-theme-btn"
              title={
                state.theme === "light"
                  ? "Переключить на тёмную тему"
                  : "Переключить на светлую тему"
              }
              aria-label={
                state.theme === "light"
                  ? "Переключить на тёмную тему"
                  : "Переключить на светлую тему"
              }
              onClick={() =>
                void handleChangeTheme(state.theme === "light" ? "dark" : "light")
              }
            >
              {state.theme === "light" ? (
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <circle cx="12" cy="12" r="4" />
                  <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" />
                </svg>
              ) : (
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
                  <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
                </svg>
              )}
            </button>
          </div>
        </header>

        <div className="main-content">
        {activeTab === "apps" && uiMode === "simple" && (
          <SimpleHomePage
            route={state.route}
            apps={apps}
            autoRouting={autoRouting}
            togglingConnection={togglingConnection}
            togglingMode={togglingMode}
            modelCheckResult={modelCheckResult}
            checkingModels={checkingModels}
            onCheckModels={() => void handleCheckModelsLive()}
            onRunAutoRoute={() => void handleRunAutoRoute()}
            onSimpleStart={() => void handleSimpleStart()}
            onToggleConnection={(connected) => void handleToggleConnection(connected)}
            onTogglePin={(pinned) => void handleTogglePin(pinned)}
            onScanApps={refreshApps}
            onRefreshState={refreshState}
            onNotify={notify}
            platform={state.platform}
            autostartEnabled={Boolean(state.autostart_enabled)}
            autostartBypassMode={state.autostart_bypass_mode ?? "without_bypass"}
            autostartMinimized={state.autostart_minimized ?? true}
            autostartBusy={autostartBusy}
            onUpdateAutostart={(next) => void handleUpdateAutostart(next)}
          />
        )}

        {activeTab === "apps" && uiMode === "extended" && (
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
            modelCheckResult={modelCheckResult}
            checkingModels={checkingModels}
            onCheckModels={() => void handleCheckModelsLive()}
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
            platform={state.platform}
            autostartEnabled={Boolean(state.autostart_enabled)}
            autostartBypassMode={state.autostart_bypass_mode ?? "without_bypass"}
            autostartMinimized={state.autostart_minimized ?? true}
            autostartBusy={autostartBusy}
            onUpdateAutostart={(next) => void handleUpdateAutostart(next)}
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
          currentMode={uiMode}
          onSelectMode={(mode) => void handleChangeUiMode(mode)}
          onClose={handleCloseGuide}
          onOpenConnection={() => {
            void handleChangeUiMode("extended");
            setActiveTab("connection");
          }}
          onSelectTab={(tab) => {
            if (tab !== "apps" && tab !== "accounts") {
              void handleChangeUiMode("extended");
            }
            setActiveTab(tab);
          }}
        />
        </div>
        {toastStack}
      </main>
    </div>
  );
}
export default App;

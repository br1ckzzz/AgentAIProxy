import { useEffect, useMemo, useState } from "react";
import {
  addCustomApp,
  autoRouteServiceGroup,
  checkAntigravityPreflight,
  checkModelResponseLive,
  launchApp,
  pickFile,
  probeServiceRoute,
  recoverInternet,
  removeCustomApp,
  rollbackApp,
  runServiceDiagnostics,
  setAppLaunchOptions,
  setBlockUpdaters,
  setServiceRouteConfig,
  setupApp,
  updateAppPaths,
  verifyRepairApp,
} from "../api/tauri";
import { AppIconSlot } from "../components/AppIconSlot";
import { AutostartStrip } from "../components/AutostartStrip";
import { HelpTip } from "../components/HelpTip";
import { ModelResponseCard } from "../components/ModelResponseCard";
import { RouteBanner } from "../components/RouteBanner";
import { SplitPane } from "../components/SplitPane";
import type {
  AiService,
  AiServiceGroup,
  AppEntry,
  AppFamily,
  AutoRouteProgress,
  AutostartBypassMode,
  DnsServerConfig,
  DpiStrategy,
  ModelResponseCheckResult,
  ProxyProfileView,
  RecoveryReport,
  RouteStateSnapshot,
  ServiceProbeResult,
  ServiceRouteStatusEntry,
} from "../types/backend";
import { humanizeError, humanizeMessage } from "../utils/humanizeError";
import {
  decodeServiceRouteSelection,
  encodeServiceRouteSelection,
  filterCustomProfiles,
  formatServiceRouteStatusBadge,
  getSmartDnsChoices,
  SERVICE_GROUPS,
  SMART_DNS_PREFIX,
} from "../utils/serviceRoutes";
import {
  formatAppFamily,
  formatCountryBadge,
  formatLatency,
  formatProbeFailureKind,
} from "../utils/uiHelpers";

type AppFilter = "all" | "installed" | "configured";

interface AppsPageProps {
  route: RouteStateSnapshot;
  blockUpdaters: boolean;
  apps: AppEntry[];
  profiles?: ProxyProfileView[];
  dnsServers?: DnsServerConfig[];
  serviceRouteOverrides?: Partial<Record<AiServiceGroup, string>>;
  serviceDnsOverrides?: Partial<Record<AiServiceGroup, string>>;
  serviceRouteStatuses?: ServiceRouteStatusEntry[];
  scanningApps: boolean;
  selectedService: AiService;
  onSelectService: (service: AiService) => void;
  autoRouting: boolean;
  autoRouteProgress: AutoRouteProgress | null;
  togglingConnection?: boolean;
  togglingMode?: string | null;
  modelCheckResult?: ModelResponseCheckResult | null;
  checkingModels?: boolean;
  onCheckModels?: () => void;
  onRunAutoRoute: () => void;
  onOpenDeepSweep?: () => void;
  onVerifyPinnedRoute?: () => void;
  onToggleConnection?: (connected: boolean) => void;
  onTogglePin?: (pinned: boolean) => void;
  onToggleKillSwitch?: (enabled: boolean) => void;
  onToggleProxyAllForeign?: (enabled: boolean) => void;
  onToggleSplitWintun?: (enabled: boolean) => void;
  onTogglePublicPool: (enabled: boolean) => void;
  onChangeServiceRoute?: (
    group: AiServiceGroup,
    profileId: string | null,
    dnsServerId: string | null,
    dpiStrategy?: DpiStrategy | null,
  ) => Promise<void>;
  onAutoRouteServiceGroup?: (group: AiServiceGroup) => Promise<void>;
  onProbeServiceGroup?: (group: AiServiceGroup) => Promise<void>;
  onOpenSettings: () => void;
  onScanApps: () => Promise<void>;
  onRefreshState: () => Promise<void>;
  onNotify: (kind: "info" | "success" | "warn" | "error", text: string) => void;
  platform?: string;
  autostartEnabled?: boolean;
  autostartBypassMode?: AutostartBypassMode;
  autostartMinimized?: boolean;
  autostartBusy?: boolean;
  onUpdateAutostart?: (next: {
    enabled: boolean;
    bypassMode: AutostartBypassMode;
    minimized: boolean;
  }) => void;
}

const APP_FAMILIES: AppFamily[] = [
  "antigravity",
  "vs_code",
  "cursor",
  "windsurf",
  "vscodium",
  "codex",
  "claude",
  "gemini",
  "open_code",
  "jet_brains",
  "git",
  "custom",
];

function inferServiceForApp(app: AppEntry, fallback: AiService): AiService {
  switch (app.family) {
    case "antigravity":
      return "antigravity";
    case "gemini":
      return "gemini";
    case "codex":
      return "codex";
    case "claude":
      return "claude";
    case "cursor":
      return "cursor";
    default:
      return fallback;
  }
}

function isChromiumDesktopApp(app: AppEntry): boolean {
  if (app.is_cli) return false;
  return (
    app.family === "antigravity" ||
    app.family === "vs_code" ||
    app.family === "cursor" ||
    app.family === "windsurf" ||
    app.family === "vscodium" ||
    app.family === "codex" ||
    app.family === "claude" ||
    app.family === "gemini"
  );
}

export function AppsPage({
  route,
  blockUpdaters,
  apps,
  profiles = [],
  dnsServers = [],
  serviceRouteOverrides = {},
  serviceDnsOverrides = {},
  serviceRouteStatuses = [],
  scanningApps,
  selectedService,
  onSelectService,
  autoRouting,
  autoRouteProgress,
  togglingConnection = false,
  togglingMode = null,
  modelCheckResult: externalModelCheckResult,
  checkingModels: externalCheckingModels,
  onCheckModels: externalOnCheckModels,
  onRunAutoRoute,
  onOpenDeepSweep,
  onVerifyPinnedRoute,
  onToggleConnection,
  onTogglePin,
  onToggleKillSwitch,
  onToggleProxyAllForeign,
  onToggleSplitWintun,
  onTogglePublicPool,
  onChangeServiceRoute,
  onAutoRouteServiceGroup,
  onProbeServiceGroup,
  onOpenSettings,
  onScanApps,
  onRefreshState,
  onNotify,
  platform,
  autostartEnabled = false,
  autostartBypassMode = "without_bypass",
  autostartMinimized = true,
  autostartBusy = false,
  onUpdateAutostart,
}: AppsPageProps) {
  const isLinux = platform === "linux";
  const [filter, setFilter] = useState<AppFilter>("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [lastReport, setLastReport] = useState<{ tone: "success" | "warn"; text: string } | null>(
    null,
  );
  const [lastProbe, setLastProbe] = useState<ServiceProbeResult | null>(null);
  const [localModelResult, setLocalModelResult] = useState<ModelResponseCheckResult | null>(null);
  const [localCheckingModels, setLocalCheckingModels] = useState(false);

  const hasAnyOverride = SERVICE_GROUPS.some((g) => Boolean(serviceRouteOverrides[g.id]));
  const [splitStripMode, setSplitStripMode] = useState<"unified" | "split">(
    hasAnyOverride ? "split" : "split",
  );
  const [stripBusyGroup, setStripBusyGroup] = useState<AiServiceGroup | null>(null);
  const [stripAutoAllBusy, setStripAutoAllBusy] = useState(false);
  const [stripLocalStatuses, setStripLocalStatuses] = useState<
    Partial<Record<AiServiceGroup, ServiceRouteStatusEntry>>
  >({});

  const customProfiles = useMemo(() => filterCustomProfiles(profiles), [profiles]);
  const smartDnsChoices = useMemo(() => getSmartDnsChoices(dnsServers), [dnsServers]);
  const stripStatusMap = useMemo(() => {
    const map = new Map<AiServiceGroup, ServiceRouteStatusEntry>();
    for (const s of serviceRouteStatuses) {
      map.set(s.group, s);
    }
    for (const [k, v] of Object.entries(stripLocalStatuses)) {
      if (v) map.set(k as AiServiceGroup, v);
    }
    return map;
  }, [serviceRouteStatuses, stripLocalStatuses]);

  const handleStripStrategyChange = async (group: AiServiceGroup, rawValue: string) => {
    const { profileId, dnsServerId } = decodeServiceRouteSelection(rawValue);
    setStripBusyGroup(group);
    try {
      if (onChangeServiceRoute) {
        await onChangeServiceRoute(group, profileId, dnsServerId, null);
      } else {
        const res = await setServiceRouteConfig(group, profileId, dnsServerId, null);
        setStripLocalStatuses((prev) => ({ ...prev, [group]: res }));
        await onRefreshState();
        onNotify(
          "success",
          profileId
            ? `Маршрут сервиса обновлён (${res.profile_name}).`
            : "Сервис возвращён на основной маршрут.",
        );
      }
    } catch (err) {
      onNotify("error", `Не удалось изменить маршрут сервиса: ${humanizeError(err).explanation}`);
    } finally {
      setStripBusyGroup(null);
    }
  };

  const handleStripAutoGroup = async (group: AiServiceGroup) => {
    setStripBusyGroup(group);
    try {
      if (onAutoRouteServiceGroup) {
        await onAutoRouteServiceGroup(group);
      } else {
        const res = await autoRouteServiceGroup(group);
        setStripLocalStatuses((prev) => ({ ...prev, [group]: res }));
        await onRefreshState();
        onNotify(
          res.state === "failed" || res.state === "degraded" ? "warn" : "success",
          `Автоподбор для группы: ${res.profile_name}.`,
        );
      }
    } catch (err) {
      onNotify("error", `Автоподбор группы не удался: ${humanizeError(err).explanation}`);
    } finally {
      setStripBusyGroup(null);
    }
  };

  const handleStripProbeGroup = async (group: AiServiceGroup) => {
    setStripBusyGroup(group);
    try {
      if (onProbeServiceGroup) {
        await onProbeServiceGroup(group);
      } else {
        const res = await probeServiceRoute(group);
        setStripLocalStatuses((prev) => ({ ...prev, [group]: res }));
        await onRefreshState();
      }
    } catch (err) {
      onNotify("error", `Проверка маршрута не удалась: ${humanizeError(err).explanation}`);
    } finally {
      setStripBusyGroup(null);
    }
  };

  const handleStripAutoAllGroups = async () => {
    setStripAutoAllBusy(true);
    setSplitStripMode("split");
    try {
      for (const grp of SERVICE_GROUPS) {
        setStripBusyGroup(grp.id);
        if (onAutoRouteServiceGroup) {
          await onAutoRouteServiceGroup(grp.id);
        } else {
          const res = await autoRouteServiceGroup(grp.id);
          setStripLocalStatuses((prev) => ({ ...prev, [grp.id]: res }));
        }
      }
      await onRefreshState();
      onNotify("success", "Автоподбор выполнен для всех 4 групп ИИ-сервисов.");
    } catch (err) {
      onNotify("error", `Ошибка автоподбора групп: ${humanizeError(err).explanation}`);
    } finally {
      setStripBusyGroup(null);
      setStripAutoAllBusy(false);
    }
  };

  const handleResetAllServiceRoutes = async () => {
    setStripAutoAllBusy(true);
    try {
      for (const grp of SERVICE_GROUPS) {
        if (!serviceRouteOverrides[grp.id]) continue;
        if (onChangeServiceRoute) {
          await onChangeServiceRoute(grp.id, null, null, null);
        } else {
          await setServiceRouteConfig(grp.id, null, null, null);
        }
      }
      await onRefreshState();
      onNotify("info", "Все ИИ-сервисы переведены на единый основной маршрут.");
    } catch (err) {
      onNotify("error", `Не удалось сбросить раздельные маршруты: ${humanizeError(err).explanation}`);
    } finally {
      setStripAutoAllBusy(false);
    }
  };

  const modelCheckResult = externalModelCheckResult !== undefined ? externalModelCheckResult : localModelResult;
  const checkingModels = externalCheckingModels !== undefined ? externalCheckingModels : localCheckingModels;

  const handleCheckModelsLocal = async () => {
    if (externalOnCheckModels) {
      externalOnCheckModels();
      return;
    }
    setLocalCheckingModels(true);
    try {
      const res = await checkModelResponseLive(null);
      setLocalModelResult(res);
      onNotify(
        res.ok ? "success" : "warn",
        res.ok
          ? "Модели отвечают без разрыва моста."
          : "Некоторые ИИ-сервисы не ответили или ограничены по региону.",
      );
    } catch (err) {
      onNotify("error", `Не удалось проверить ответ модели: ${String(err)}`);
    } finally {
      setLocalCheckingModels(false);
    }
  };

  // Add custom app modal state
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [customName, setCustomName] = useState("");
  const [customFamily, setCustomFamily] = useState<AppFamily>("custom");
  const [customExePath, setCustomExePath] = useState("");
  const [customConfigPath, setCustomConfigPath] = useState("");
  const [customIsCli, setCustomIsCli] = useState(false);

  // Editable path state for the currently selected app
  const [editExePath, setEditExePath] = useState("");
  const [editConfigPath, setEditConfigPath] = useState("");

  // Internet recovery preview/confirm modal state
  const [recoveryPreview, setRecoveryPreview] = useState<RecoveryReport | null>(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);

  const filteredApps = useMemo(() => {
    const q = search.trim().toLowerCase();
    return apps.filter((a) => {
      if (filter === "installed" && !a.installed) return false;
      if (filter === "configured" && !a.configured) return false;
      if (q) {
        const hay = `${a.display_name} ${a.id} ${a.family} ${a.exe_path ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [apps, filter, search]);

  const selectedApp = useMemo(() => {
    if (selectedId) {
      const found = apps.find((a) => a.id === selectedId);
      if (found) return found;
    }
    return filteredApps[0] ?? apps[0] ?? null;
  }, [apps, filteredApps, selectedId]);

  useEffect(() => {
    setEditExePath(selectedApp?.exe_path ?? "");
    setEditConfigPath(selectedApp?.config_path ?? "");
  }, [selectedApp?.id, selectedApp?.exe_path, selectedApp?.config_path]);

  const routeReady =
    route.route_ready ??
    (!(route.bridge_paused ?? false) &&
      !(route.kill_switch_tripped ?? false) &&
      Boolean(route.active_profile_id) &&
      Boolean(route.exit_ip || route.last_latency_ms !== null));

  const routeNotReadyReason = route.kill_switch_tripped
    ? "Kill Switch заблокировал трафик — выберите рабочий маршрут или отключите Kill Switch."
    : route.bridge_paused
      ? "Мост отключён — подключите мост или запустите автоподбор перед запуском приложения."
      : route.route_pinned
        ? "Маршрут закреплён, но ещё не проверен — нажмите «Проверить маршрут» в верхней панели (или снимите «Закрепить» для автоподбора)."
        : "Маршрут не выбран — выберите прокси/VPN-профиль или нажмите «Автоподбор маршрута» во вкладке «Подключение».";

  useEffect(() => {
    setLastReport(null);
    setLastProbe(null);
  }, [selectedApp?.id]);

  const showConfigPathField = Boolean(
    selectedApp &&
      !selectedApp.is_cli &&
      selectedApp.id !== "antigravity-manager" &&
      selectedApp.family !== "git",
  );

  const pathsDirty = Boolean(
    selectedApp &&
      (editExePath !== (selectedApp.exe_path ?? "") ||
        (showConfigPathField && editConfigPath !== (selectedApp.config_path ?? ""))),
  );

  const savePathsForTarget = async (target: AppEntry, nextExeRaw: string, nextCfgRaw: string) => {
    const nextExe = nextExeRaw.trim();
    const nextCfg = showConfigPathField ? nextCfgRaw.trim() : "";
    if (target.configured) {
      onNotify("warn", "Чтобы изменить пути, сначала нажмите «Отменить настройку».");
      return;
    }
    if (target.custom && !nextExe) {
      onNotify("warn", "Для пользовательского приложения путь к исполняемому файлу не может быть пустым.");
      return;
    }
    const updated = await updateAppPaths({
      appId: target.id,
      exePath: nextExe || null,
      configPath: nextCfg || null,
      reset: false,
    });
    await onScanApps();
    setEditExePath(updated.exe_path ?? "");
    setEditConfigPath(updated.config_path ?? "");
    onNotify("success", `Пути для «${updated.display_name}» сохранены.`);
  };

  const handleSaveSelectedPaths = async () => {
    if (!selectedApp) return;
    await runSelectedAction("save_paths", async () => {
      await savePathsForTarget(selectedApp, editExePath, editConfigPath);
    });
  };

  const handleResetSelectedPaths = async () => {
    if (!selectedApp || selectedApp.custom) return;
    if (selectedApp.configured) {
      onNotify("warn", "Чтобы сбросить пути на автопоиск, сначала нажмите «Отменить настройку».");
      return;
    }
    const targetId = selectedApp.id;
    await runSelectedAction("reset_paths", async () => {
      const updated = await updateAppPaths({
        appId: targetId,
        reset: true,
      });
      await onScanApps();
      setEditExePath(updated.exe_path ?? "");
      setEditConfigPath(updated.config_path ?? "");
      onNotify("info", `Пути для «${updated.display_name}» сброшены на автопоиск.`);
    });
  };

  const handleBrowseSelected = async (kind: "exe" | "config") => {
    if (!selectedApp) return;
    if (selectedApp.configured) {
      onNotify("warn", "Чтобы изменить пути, сначала нажмите «Отменить настройку».");
      return;
    }
    const target = selectedApp;
    const prevExe = editExePath;
    const prevCfg = editConfigPath;
    await runSelectedAction("browse", async () => {
      const current = kind === "exe" ? prevExe.trim() : prevCfg.trim();
      const picked = await pickFile(kind, current || undefined);
      if (!picked) return;
      if (kind === "exe") {
        setEditExePath(picked);
        await savePathsForTarget(target, picked, prevCfg);
      } else {
        setEditConfigPath(picked);
        await savePathsForTarget(target, prevExe, picked);
      }
    });
  };

  const handleBrowseCustom = async (kind: "exe" | "config") => {
    setBusyAction("browse_custom");
    try {
      const current = kind === "exe" ? customExePath.trim() : customConfigPath.trim();
      const picked = await pickFile(kind, current || undefined);
      if (!picked) return;
      if (kind === "exe") {
        setCustomExePath(picked);
        if (!customName.trim()) {
          const baseName = picked.split(/[\\/]/).pop()?.replace(/\.[^.]+$/, "") ?? "";
          if (baseName) {
            setCustomName(baseName);
          }
        }
      } else {
        setCustomConfigPath(picked);
      }
    } catch (err) {
      onNotify("error", `Не удалось открыть проводник: ${String(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const handleOpenRecoveryPreview = async () => {
    setRecoveryBusy(true);
    try {
      const preview = await recoverInternet(true);
      setRecoveryPreview(preview);
    } catch (err) {
      onNotify("error", `Не удалось выполнить предпросмотр восстановления: ${String(err)}`);
    } finally {
      setRecoveryBusy(false);
    }
  };

  const handleConfirmRecovery = async () => {
    setRecoveryBusy(true);
    try {
      const report = await recoverInternet(false);
      setRecoveryPreview(null);
      await Promise.all([onRefreshState(), onScanApps()]);
      if (report.succeeded) {
        const hadProxyEnv = report.actions.some(
          (a) => a.includes("HKCU\\Environment") || a.includes("environment.d"),
        );
        onNotify(
          "success",
          hadProxyEnv
            ? `Интернет восстановлен (${report.actions.length} действий). Программы, открытые при активном Proxy ENV, перезапустите для прямого подключения.`
            : `Интернет восстановлен (${report.actions.length} действий): мост остановлен, активные соединения сброшены, DNS-кэш очищен.`,
        );
      } else {
        onNotify(
          "warn",
          `Восстановление завершено с предупреждениями: ${report.errors.join("; ")}`,
        );
      }
    } catch (err) {
      onNotify("error", `Ошибка восстановления интернета: ${String(err)}`);
    } finally {
      setRecoveryBusy(false);
    }
  };

  const handleAddCustomApp = async () => {
    if (!customName.trim() || !customExePath.trim()) {
      onNotify("warn", "Укажите название приложения и путь к исполняемому файлу.");
      return;
    }
    setBusyAction("add_custom");
    try {
      const created = await addCustomApp({
        id: null,
        display_name: customName.trim(),
        family: customFamily,
        exe_path: customExePath.trim(),
        config_path: customConfigPath.trim() ? customConfigPath.trim() : null,
        is_cli: customIsCli,
      });
      setAddModalOpen(false);
      setCustomName("");
      setCustomExePath("");
      setCustomConfigPath("");
      setCustomIsCli(false);
      await onScanApps();
      setSelectedId(created.id);
      onNotify("success", `Приложение «${created.display_name}» добавлено.`);
    } catch (err) {
      onNotify("error", `Не удалось добавить приложение: ${String(err)}`);
    } finally {
      setBusyAction(null);
    }
  };

  const runSelectedAction = async (key: string, fn: () => Promise<void>) => {
    setBusyAction(key);
    setLastProbe(null);
    try {
      await fn();
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBusyAction(null);
    }
  };

  useEffect(() => {
    if (!addModalOpen && !recoveryPreview) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape") return;
      if (addModalOpen && busyAction === null) setAddModalOpen(false);
      if (recoveryPreview && !recoveryBusy) setRecoveryPreview(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [addModalOpen, busyAction, recoveryPreview, recoveryBusy]);

  return (
    <div className="page-fixed apps-page-compact">
      <div className="extended-top-bento">
        <RouteBanner
          route={route}
          platform={platform}
          selectedService={selectedService}
          onSelectService={onSelectService}
          autoRouting={autoRouting}
          autoRouteProgress={autoRouteProgress}
          togglingConnection={togglingConnection}
          togglingMode={togglingMode}
          onRunAutoRoute={onRunAutoRoute}
          onVerifyPinnedRoute={onVerifyPinnedRoute}
          onToggleConnection={onToggleConnection}
          onTogglePin={onTogglePin}
          onToggleKillSwitch={onToggleKillSwitch}
          onToggleProxyAllForeign={onToggleProxyAllForeign}
          onToggleSplitWintun={onToggleSplitWintun}
          onTogglePublicPool={onTogglePublicPool}
          onOpenSettings={onOpenSettings}
        />
        <ModelResponseCard
          result={modelCheckResult}
          checking={checkingModels}
          onCheck={() => void handleCheckModelsLocal()}
          apps={apps}
          variant="compact"
          onOpenPerServiceForGroup={() => setSplitStripMode("split")}
        />
      </div>

      {/* Elevated Compact Per-Service Split-Tunneling Strip */}
      <section className="card split-routes-strip" aria-label="Раздельные маршруты по ИИ-сервисам">
        <div className="split-routes-strip-head">
          <div className="toolbar-group" style={{ gap: 8 }}>
            <span className="bento-card-label field-label-inline">
              <span>Раздельные маршруты по ИИ-сервисам</span>
              <HelpTip
                label="Как работают раздельные маршруты по ИИ-сервисам"
                text="На одном локальном порту :18080 каждая группа ИИ может идти по своему маршруту: например, Google / Antigravity через WARP MASQUE, а OpenAI / Codex через Smart DNS · Lunemi."
              />
            </span>
            <div className="segmented segmented-compact" role="group" aria-label="Режим маршрутизации групп">
              <button
                type="button"
                className={`segmented-btn${splitStripMode === "unified" ? " active" : ""}`}
                aria-pressed={splitStripMode === "unified"}
                onClick={() => setSplitStripMode("unified")}
              >
                Единый
              </button>
              <button
                type="button"
                className={`segmented-btn${splitStripMode === "split" ? " active" : ""}`}
                aria-pressed={splitStripMode === "split"}
                onClick={() => setSplitStripMode("split")}
              >
                Раздельный
              </button>
            </div>
            <HelpTip
              label="Чем отличается «Единый» от «Раздельного»"
              text="В «Едином» режиме все ИИ-сервисы используют один основной маршрут. В «Раздельном» — можно назначить независимый узел, WARP MASQUE или Smart DNS для каждой из 4 групп."
            />
          </div>

          <div className="toolbar-group" style={{ gap: 6 }}>
            {splitStripMode === "unified" && hasAnyOverride && (
              <button
                type="button"
                className="btn btn-sm btn-warn"
                disabled={stripAutoAllBusy || autoRouting}
                onClick={() => void handleResetAllServiceRoutes()}
              >
                Сбросить все на основной
              </button>
            )}
            <button
              type="button"
              className="btn btn-sm btn-gold-soft"
              disabled={stripAutoAllBusy || stripBusyGroup !== null || autoRouting}
              onClick={() => void handleStripAutoAllGroups()}
            >
              {stripAutoAllBusy ? "Подбор групп…" : "Автоподбор для всех групп"}
            </button>
            <HelpTip
              align="right"
              label="Что делает «Автоподбор для всех групп»"
              text="Поочерёдно подбирает рабочий маршрут (личный узел, WARP MASQUE или Smart DNS × DPI) для Google, OpenAI, Anthropic и Cursor."
            />
          </div>
        </div>

        {splitStripMode === "unified" ? (
          <div className="split-routes-unified-note">
            <span>
              Все ИИ-сервисы идут через основной маршрут (<strong>{route.active_profile_name}</strong>).
              {hasAnyOverride
                ? " Сейчас активны отдельные переопределения — переключитесь на «Раздельный» или сбросьте на основной."
                : " Нажмите «Раздельный», чтобы настроить разные стратегии для Google, OpenAI, Claude и Cursor."}
            </span>
          </div>
        ) : (
          <div className="split-routes-strip-grid">
            {SERVICE_GROUPS.map((grp) => {
              const currentProfile = serviceRouteOverrides[grp.id] ?? null;
              const currentDns = serviceDnsOverrides[grp.id] ?? null;
              const currentVal = encodeServiceRouteSelection(currentProfile, currentDns);
              const entry = stripStatusMap.get(grp.id);
              const isGroupBusy = stripBusyGroup === grp.id;
              const badge = formatServiceRouteStatusBadge(
                entry,
                currentVal,
                Boolean(route.bridge_paused),
                isGroupBusy,
              );
              return (
                <div
                  key={grp.id}
                  className={`split-strip-card${
                    badge.state === "failed" || badge.state === "degraded" ? " is-error" : ""
                  }`}
                >
                  <div className="split-strip-card-head">
                    <span className="split-strip-card-title">{grp.shortLabel}</span>
                    <span className={badge.pillClass} title={badge.failureReason ?? undefined}>
                      {badge.label}
                    </span>
                  </div>
                  <div className="split-strip-card-controls">
                    <select
                      className="select split-strip-select"
                      aria-label={`Стратегия для ${grp.shortLabel}`}
                      value={currentVal}
                      disabled={isGroupBusy || stripAutoAllBusy || autoRouting}
                      onChange={(e) => void handleStripStrategyChange(grp.id, e.target.value)}
                    >
                      <option value="">Как основной</option>
                      <option value="builtin-warp">WARP MASQUE</option>
                      <option value="smart-dns-only">Smart DNS (текущий)</option>
                      {smartDnsChoices.map((dns) => (
                        <option key={dns.id} value={`${SMART_DNS_PREFIX}${dns.id}`}>
                          Smart DNS · {dns.shortName}
                        </option>
                      ))}
                      {customProfiles.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      className="btn btn-sm btn-gold-soft"
                      aria-label={`Авто для ${grp.shortLabel}`}
                      disabled={isGroupBusy || stripAutoAllBusy || autoRouting}
                      onClick={() => void handleStripAutoGroup(grp.id)}
                    >
                      Авто
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      aria-label={`Проверить ${grp.shortLabel}`}
                      title={`Проверить маршрут ${grp.shortLabel}`}
                      disabled={isGroupBusy || stripAutoAllBusy || autoRouting}
                      onClick={() => void handleStripProbeGroup(grp.id)}
                    >
                      ↻
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <div className="toolbar">
        <div className="toolbar-group">
          {onOpenDeepSweep && (
            <div className="toolbar-group" style={{ gap: 5 }}>
              <button
                type="button"
                className="btn btn-gold"
                disabled={autoRouting || togglingConnection}
                onClick={onOpenDeepSweep}
              >
                Не работает? Глубокий подбор
              </button>
              <HelpTip
                label="Что делает «Глубокий подбор»"
                text="Запускает 5-этапную проверку всех способов обхода (личные узлы → встроенный WARP MASQUE → Smart DNS × DPI → автосборка гибрида → публичный пул) и предлагает рабочую связку для всех ИИ-сервисов."
              />
            </div>
          )}
          <div className="toolbar-group" style={{ gap: 5 }}>
            <button
              type="button"
              className="btn btn-warn"
              disabled={recoveryBusy}
              onClick={handleOpenRecoveryPreview}
            >
              {recoveryBusy ? "Подготовка…" : "Восстановить интернет"}
            </button>
            <HelpTip
              label="Когда нажимать «Восстановить интернет»"
              text={
                isLinux
                  ? "Аварийный сброс: вернёт обычные настройки прокси и DNS Linux, если что-то в сети перестало открываться."
                  : "Аварийный сброс: вернёт обычные настройки прокси и DNS Windows, если что-то в сети перестало открываться."
              }
            />
          </div>
          <button
            type="button"
            className="btn"
            disabled={scanningApps}
            onClick={() => void onScanApps()}
          >
            {scanningApps ? "Сканирование…" : "Сканировать"}
          </button>
          <button type="button" className="btn" onClick={() => setAddModalOpen(true)}>
            Добавить…
          </button>
        </div>

        <div className="toolbar-group">
          <div className="segmented" role="group" aria-label="Фильтр приложений">
            <button
              type="button"
              className={`segmented-btn${filter === "all" ? " active" : ""}`}
              onClick={() => setFilter("all")}
            >
              Все ({apps.length})
            </button>
            <button
              type="button"
              className={`segmented-btn${filter === "installed" ? " active" : ""}`}
              onClick={() => setFilter("installed")}
            >
              Установленные ({apps.filter((a) => a.installed).length})
            </button>
            <button
              type="button"
              className={`segmented-btn${filter === "configured" ? " active" : ""}`}
              onClick={() => setFilter("configured")}
            >
              Настроенные ({apps.filter((a) => a.configured).length})
            </button>
          </div>
          <input
            type="search"
            className="input"
            aria-label="Поиск приложения"
            style={{ width: 200 }}
            placeholder="Поиск приложения…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <SplitPane
        direction="horizontal"
        initialPercent={46}
        minPercent={28}
        maxPercent={68}
        ariaLabel="Разделитель списка приложений и карточки настроек"
        first={
          <div className="list-panel" role="listbox" aria-label="Список приложений">
            {filteredApps.length === 0 ? (
              <div className="empty-state">
                Приложения не найдены. Нажмите «Сканировать» или «Добавить…».
              </div>
            ) : (
              filteredApps.map((app) => {
                const isSelected = selectedApp?.id === app.id;
                const initials = app.display_name.slice(0, 2).toUpperCase();
                return (
                  <button
                    key={app.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className={`app-row${isSelected ? " selected" : ""}`}
                    disabled={busyAction !== null}
                    onClick={() => {
                      if (busyAction !== null) return;
                      setSelectedId(app.id);
                    }}
                  >
                    <AppIconSlot
                      iconDataUrl={app.icon_data_url}
                      monogram={initials}
                      className="app-avatar"
                    />
                    <div className="app-meta">
                      <span className="app-name">{app.display_name}</span>
                      <span className="app-sub">
                        {formatAppFamily(app.family)}
                        {app.is_cli ? " · CLI" : ""}
                        {app.is_msix ? " · MSIX" : ""}
                      </span>
                    </div>
                    <div className="toolbar-group" style={{ gap: 5 }}>
                      {app.configured && <span className="pill pill-success">Настроен</span>}
                      {app.installed ? (
                        <span className="pill">Установлен</span>
                      ) : (
                        <span className="pill">Не найден</span>
                      )}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        }
        second={
          <div className="card detail-scroll">
            {!selectedApp ? (
              <div className="empty-state">Выберите приложение слева для управления запуском.</div>
            ) : (
              <>
                <div className="card-header">
                  <div>
                    <h2 className="card-title field-label-inline">
                      <span>{selectedApp.display_name}</span>
                      {(selectedApp.family === "antigravity" || selectedApp.family === "gemini") && (
                        <HelpTip
                          label="Если Google пишет «страна не поддерживается»"
                          text="Google проверяет не только IP маршрута, но и страну, привязанную к самому аккаунту (и возраст 18+). Проверить регион можно на policies.google.com/terms, а подать заявку на смену — на policies.google.com/country-association-form через браузер с активным маршрутом нужной страны."
                        />
                      )}
                    </h2>
                    <p className="card-subtitle">
                      Семейство: {formatAppFamily(selectedApp.family)} · ID:{" "}
                      <span className="mono">{selectedApp.id}</span>
                    </p>
                  </div>
                  <div className="toolbar-group">
                    {selectedApp.configured ? (
                      <span className="pill pill-success">Запуск настроен</span>
                    ) : (
                      <span className="pill">По умолчанию</span>
                    )}
                    {selectedApp.custom && (
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        disabled={busyAction !== null || selectedApp.configured}
                        title={
                          selectedApp.configured
                            ? "Сначала нажмите «Отменить настройку», чтобы откатить ярлыки и конфиги"
                            : undefined
                        }
                        onClick={() =>
                          void runSelectedAction("remove", async () => {
                            await removeCustomApp(selectedApp.id);
                            setSelectedId(null);
                            await onScanApps();
                            onNotify("info", `Приложение «${selectedApp.display_name}» удалено.`);
                          })
                        }
                      >
                        Удалить
                      </button>
                    )}
                  </div>
                </div>

                <div className="toolbar-group">
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busyAction !== null || !selectedApp.installed}
                    onClick={() =>
                      void runSelectedAction("setup", async () => {
                        const rep = await setupApp(selectedApp.id);
                        await onScanApps();
                        const summary = [
                          `Изменено конфигов: ${rep.modified_files.length}`,
                          `Обновлено ярлыков: ${rep.modified_shortcuts.length}`,
                          `Создано CLI-обёрток: ${rep.created_shims.length}`,
                        ].join(" · ");
                        setLastReport({ tone: "success", text: `Настройка запуска выполнена. ${summary}` });
                        onNotify("success", `Запуск «${selectedApp.display_name}» настроен.`);
                      })
                    }
                  >
                    {busyAction === "setup" ? "Настройка…" : "Настроить запуск"}
                  </button>
                  <HelpTip
                    label="Что делает «Настроить запуск»"
                    text={
                      isLinux
                        ? "Прописывает локальный мост в конфиг или пользовательский .desktop-ярлык с резервной копией, не изменяя бинарные файлы программы. Откат доступен одной кнопкой."
                        : "Прописывает локальный мост в конфиг или ярлык программы с резервной копией, не изменяя её .exe-файл. Откат доступен одной кнопкой."
                    }
                  />

                  <button
                    type="button"
                    className="btn btn-success"
                    disabled={
                      busyAction !== null ||
                      !selectedApp.installed ||
                      !selectedApp.configured ||
                      !routeReady
                    }
                    title={
                      !selectedApp.configured
                        ? "Сначала нажмите «Настроить запуск»"
                        : !routeReady
                          ? routeNotReadyReason
                          : undefined
                    }
                    onClick={() =>
                      void runSelectedAction("launch", async () => {
                        let preflightNote: string | null = null;
                        let preflightWarn = false;
                        if (selectedApp.family === "antigravity") {
                          try {
                            const pre = await checkAntigravityPreflight();
                            if (pre.ok) {
                              preflightNote = `Code Assist доступен (${pre.latency_ms} мс).`;
                            } else {
                              preflightWarn = true;
                              preflightNote = `Code Assist недоступен (${pre.detail || (pre.status ? `HTTP ${pre.status}` : "ошибка")}) — проверьте маршрут во вкладке «Подключение».`;
                            }
                          } catch {
                            // Never block launch if preflight RPC errors
                          }
                        }
                        const pid = await launchApp(selectedApp.id);
                        setLastReport({
                          tone: "success",
                          text: [
                            preflightNote,
                            `Запущено через локальный мост 127.0.0.1:${route.bridge_port} (PID ${pid}).`,
                          ]
                            .filter(Boolean)
                            .join(" "),
                        });
                        onNotify(
                          preflightWarn ? "warn" : "success",
                          preflightNote
                            ? `${preflightNote} Запущено «${selectedApp.display_name}» (PID ${pid}).`
                            : `Запущено «${selectedApp.display_name}» (PID ${pid}).`,
                        );
                      })
                    }
                  >
                    {busyAction === "launch" ? "Запуск…" : "Запустить через прокси"}
                  </button>

                  <button
                    type="button"
                    className="btn"
                    disabled={busyAction !== null || !selectedApp.configured}
                    onClick={() =>
                      void runSelectedAction("rollback", async () => {
                        const rep = await rollbackApp(selectedApp.id);
                        await onScanApps();
                        setLastReport({
                          tone: "success",
                          text: `Отмена настройки выполнена: восстановлено файлов ${rep.restored_files.length}, удалено обёрток ${rep.removed_files.length}.`,
                        });
                        onNotify("info", `Настройка «${selectedApp.display_name}» отменена.`);
                      })
                    }
                  >
                    {busyAction === "rollback" ? "Отмена…" : "Отменить настройку"}
                  </button>

                  <button
                    type="button"
                    className="btn"
                    disabled={busyAction !== null || !selectedApp.configured}
                    onClick={() =>
                      void runSelectedAction("verify", async () => {
                        const rep = await verifyRepairApp(selectedApp.id, true);
                        await onScanApps();
                        if (rep.ok) {
                          setLastReport({
                            tone: "success",
                            text: rep.repaired
                              ? "Обнаружены отклонения после обновления и успешно восстановлены."
                              : "Проверка пройдена: конфиги, ярлыки и обёртки в порядке.",
                          });
                          onNotify("success", "Проверка и восстановление завершены успешно.");
                        } else {
                          setLastReport({
                            tone: "warn",
                            text: `Найдены проблемы: ${rep.drifted_items.join("; ") || "см. журнал"}`,
                          });
                          onNotify("warn", "Обнаружены несоответствия конфигурации.");
                        }
                      })
                    }
                  >
                    {busyAction === "verify" ? "Проверка…" : "Проверить и восстановить"}
                  </button>

                  <button
                    type="button"
                    className="btn"
                    disabled={busyAction !== null}
                    onClick={() =>
                      void runSelectedAction("probe", async () => {
                        const svc = inferServiceForApp(selectedApp, selectedService);
                        const probe = await runServiceDiagnostics(svc);
                        setLastProbe(probe);
                        if (probe.ok) {
                          onNotify(
                            "success",
                            `Маршрут для ${svc} работает (${formatLatency(probe.latency_ms)}, ${formatCountryBadge(probe.exit_country)}).`,
                          );
                        } else {
                          onNotify("warn", probe.failure || `Маршрут для ${svc} недоступен.`);
                        }
                      })
                    }
                  >
                    {busyAction === "probe" ? "Проверка…" : "Маршрут: проверить"}
                  </button>
                </div>

                {!routeReady && (
                  <div className="notice notice-warn" role="status" style={{ marginTop: 10 }}>
                    {routeNotReadyReason}
                  </div>
                )}

                <div className="field-label-inline">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={blockUpdaters}
                      onChange={async (e) => {
                        const next = e.target.checked;
                        try {
                          await setBlockUpdaters(next);
                          await onRefreshState();
                          onNotify(
                            "info",
                            next
                              ? "Блокировка автообновлений клиентов через локальный мост включена."
                              : "Блокировка автообновлений клиентов выключена.",
                          );
                        } catch (err) {
                          onNotify("error", String(err));
                        }
                      }}
                    />
                    <span>Блокировать обновления приложений через локальный мост</span>
                  </label>
                  <HelpTip
                    label="Зачем блокировать автообновления через мост"
                    text="Блокирует домены автообновления IDE/клиентов через локальный мост, чтобы внезапное обновление не сбросило настроенные ярлыки или флаги прокси."
                  />
                </div>

                {isChromiumDesktopApp(selectedApp) && (
                  <div className="chromium-flag-block">
                    <div className="field-label-inline">
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={selectedApp.chromium_flag_only}
                          disabled={busyAction !== null}
                          onChange={async (e) => {
                            const next = e.target.checked;
                            try {
                              await setAppLaunchOptions(selectedApp.id, next);
                              await onScanApps();
                              onNotify(
                                "info",
                                next
                                  ? `Для «${selectedApp.display_name}» включён запуск только с --proxy-server (без HTTP_PROXY в терминале/песочнице).`
                                  : `Для «${selectedApp.display_name}» восстановлена передача как --proxy-server, так и HTTP_PROXY.`,
                              );
                            } catch (err) {
                              onNotify("error", String(err));
                            }
                          }}
                        />
                        <span>
                          Только флаг Chromium (<span className="mono">--proxy-server</span>, без{" "}
                          <span className="mono">HTTP_PROXY</span> для дочернего git / песочницы)
                        </span>
                      </label>
                      <HelpTip
                        label="Когда включать только --proxy-server"
                        text="Передаёт прокси только в интерфейс программы и не задаёт HTTP_PROXY/HTTPS_PROXY для встроенного терминала — полезно, если команды в терминале должны ходить напрямую."
                      />
                    </div>
                    <div className="inline-alert warn" role="note" style={{ fontSize: 11.5 }}>
                      <strong>Внимание:</strong> Отключает HTTP_PROXY/HTTPS_PROXY/NODE_USE_ENV_PROXY —
                      ломает дочерние процессы (например, {isLinux ? "codex" : "codex.exe"} и список проектов в Codex Desktop).
                    </div>
                  </div>
                )}

                {selectedApp.family === "codex" && (
                  <div className="inline-alert warn" style={{ fontSize: 12 }}>
                    <strong>
                      {isLinux ? "Подсказка для Codex (Sandbox):" : "Подсказка для Codex (Windows Sandbox):"}
                    </strong>{" "}
                    в обычном режиме песочницы (<span className="mono">Workspace-write</span>) дочерние команды{" "}
                    <span className="mono">git</span> не имеют доступа к{" "}
                    <span className="mono">127.0.0.1</span> и пользовательским папкам. Для
                    установки скиллов/пакетов переключите сессию Codex в режим{" "}
                    <strong>Full access</strong> или включите галочку{" "}
                    <span className="mono">--proxy-server</span> без{" "}
                    <span className="mono">HTTP_PROXY</span> / режим{" "}
                    <strong>{isLinux ? "Split-Tunnel TUN" : "Split-Tunnel Wintun"}</strong>.
                  </div>
                )}

                <div className="field">
                  <label htmlFor="selected-app-exe">Исполняемый файл</label>
                  <div className="input-with-btn">
                    <input
                      id="selected-app-exe"
                      className="input mono"
                      disabled={busyAction !== null || selectedApp.configured}
                      placeholder="Не обнаружен на диске — вставьте путь или нажмите «Обзор…»"
                      value={editExePath}
                      onChange={(e) => setEditExePath(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn"
                      disabled={busyAction !== null || selectedApp.configured}
                      onClick={() => void handleBrowseSelected("exe")}
                    >
                      Обзор…
                    </button>
                  </div>
                </div>

                {showConfigPathField && (
                  <div className="field">
                    <label htmlFor="selected-app-cfg">Файл настроек (опционально)</label>
                    <div className="input-with-btn">
                      <input
                        id="selected-app-cfg"
                        className="input mono"
                        disabled={busyAction !== null || selectedApp.configured}
                        placeholder={
                          isLinux
                            ? "Например, ~/.config/Cursor/User/settings.json"
                            : "Например, C:\\Users\\...\\settings.json"
                        }
                        value={editConfigPath}
                        onChange={(e) => setEditConfigPath(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn"
                        disabled={busyAction !== null || selectedApp.configured}
                        onClick={() => void handleBrowseSelected("config")}
                      >
                        Обзор…
                      </button>
                    </div>
                  </div>
                )}

                <div className="toolbar-group">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busyAction !== null || selectedApp.configured || !pathsDirty}
                    onClick={() => void handleSaveSelectedPaths()}
                  >
                    {busyAction === "save_paths" ? "Сохранение…" : "Сохранить пути"}
                  </button>
                  {!selectedApp.custom && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busyAction !== null || selectedApp.configured}
                      onClick={() => void handleResetSelectedPaths()}
                    >
                      {busyAction === "reset_paths" ? "Сброс…" : "Автопоиск"}
                    </button>
                  )}
                </div>

                {selectedApp.configured && (
                  <div className="inline-alert">
                    Чтобы изменить пути или сбросить их на автопоиск, сначала нажмите «Отменить
                    настройку».
                  </div>
                )}

                <div className="inline-alert">
                  {isLinux ? (
                    <>
                      Настройка изменяет только пользовательские ярлыки (
                      <span className="mono">~/.local/share/applications/*.desktop</span>),
                      CLI-обёртки в <span className="mono">~/.local/share/AgentAIProxy/shims</span>{" "}
                      и настройки прокси в конфигах IDE с резервной копией SHA-256. Исполняемые
                      файлы сторонних программ не модифицируются.
                    </>
                  ) : (
                    <>
                      Настройка изменяет только пользовательские ярлыки (`.lnk`), CLI-обёртки в{" "}
                      <span className="mono">%LOCALAPPDATA%\AgentAIProxy\shims</span> и настройки
                      прокси в конфигах IDE с резервной копией SHA-256. Исполняемые файлы сторонних
                      программ не модифицируются.
                    </>
                  )}
                </div>

                {selectedApp.is_msix && (
                  <div className="inline-alert warn">
                    MSIX-приложение: рекомендуется дополнительно включить селективный PAC Windows
                    или Split-Tunnel Wintun на вкладке «Подключение», чтобы дочерние процессы также
                    маршрутизировались корректно.
                  </div>
                )}

                {lastReport && <div className={`inline-alert ${lastReport.tone}`}>{lastReport.text}</div>}

                {lastProbe && (
                  <div className={`inline-alert ${lastProbe.ok ? "success" : "danger"}`}>
                    <div>
                      <strong>
                        {lastProbe.ok ? "Маршрут доступен" : "Проблема с маршрутом"}
                      </strong>{" "}
                      · {formatLatency(lastProbe.latency_ms)} · Выход:{" "}
                      {formatCountryBadge(lastProbe.exit_country)}{" "}
                      {lastProbe.exit_ip ? `(${lastProbe.exit_ip})` : ""}
                    </div>
                    {lastProbe.failure && (
                      <div style={{ marginTop: 4 }}>
                        {humanizeMessage(lastProbe.failure, "error").explanation}
                      </div>
                    )}
                    {lastProbe.details.length > 0 && (
                      <ul style={{ margin: "6px 0 0 18px", padding: 0 }}>
                        {lastProbe.details.map((d) => {
                          const kindLabel = formatProbeFailureKind(d.failure_kind);
                          return (
                            <li key={d.host} className="mono" style={{ fontSize: 12 }}>
                              {d.ok ? "✓" : "✕"} {d.host}
                              {d.required === false ? " (опц.)" : ""}: {d.detail}
                              {!d.ok && kindLabel ? ` [${kindLabel}]` : ""} (
                              {formatLatency(d.latency_ms)})
                            </li>
                          );
                        })}
                      </ul>
                    )}
                  </div>
                )}
              </>
            )}
          </div>
        }
      />

      {onUpdateAutostart && (
        <AutostartStrip
          enabled={autostartEnabled}
          bypassMode={autostartBypassMode}
          minimized={autostartMinimized}
          platform={platform}
          disabled={autostartBusy}
          onUpdate={onUpdateAutostart}
        />
      )}

      {/* Add Custom App Modal */}
      {addModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Добавить приложение"
          onClick={(e) => {
            if (e.target === e.currentTarget && busyAction === null) setAddModalOpen(false);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">Добавить своё приложение</h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Закрыть"
                disabled={busyAction !== null}
                onClick={() => setAddModalOpen(false)}
              >
                ✕
              </button>
            </div>

            <div className="grid-form">
              <div className="field">
                <label htmlFor="custom-app-name">Название</label>
                <input
                  id="custom-app-name"
                  className="input"
                  placeholder="Например, My AI IDE"
                  value={customName}
                  onChange={(e) => setCustomName(e.target.value)}
                />
              </div>

              <div className="field">
                <label htmlFor="custom-app-family">Семейство</label>
                <select
                  id="custom-app-family"
                  className="select"
                  value={customFamily}
                  onChange={(e) => setCustomFamily(e.target.value as AppFamily)}
                >
                  {APP_FAMILIES.map((fam) => (
                    <option key={fam} value={fam}>
                      {formatAppFamily(fam)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="field">
              <label htmlFor="custom-app-exe">
                {isLinux
                  ? "Путь к исполняемому файлу (бинарник / .AppImage / .sh)"
                  : "Путь к исполняемому файлу (.exe / .cmd)"}
              </label>
              <div className="input-with-btn">
                <input
                  id="custom-app-exe"
                  className="input mono"
                  placeholder={isLinux ? "/usr/bin/app или ~/Applications/App.AppImage" : "C:\\Path\\To\\App.exe"}
                  value={customExePath}
                  onChange={(e) => setCustomExePath(e.target.value)}
                />
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void handleBrowseCustom("exe")}
                >
                  Обзор…
                </button>
              </div>
            </div>

            <div className="field">
              <label htmlFor="custom-app-cfg">Путь к файлу конфигурации (опционально)</label>
              <div className="input-with-btn">
                <input
                  id="custom-app-cfg"
                  className="input mono"
                  placeholder={isLinux ? "~/.config/app/settings.json" : "C:\\Users\\...\\settings.json"}
                  value={customConfigPath}
                  onChange={(e) => setCustomConfigPath(e.target.value)}
                />
                <button
                  type="button"
                  className="btn"
                  disabled={busyAction !== null}
                  onClick={() => void handleBrowseCustom("config")}
                >
                  Обзор…
                </button>
              </div>
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={customIsCli}
                onChange={(e) => setCustomIsCli(e.target.checked)}
              />
              <span>Консольное CLI-приложение (сохранять интерактивный терминал через shim)</span>
            </label>

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyAction !== null}
                onClick={() => void handleAddCustomApp()}
              >
                Добавить
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                disabled={busyAction !== null}
                onClick={() => setAddModalOpen(false)}
              >
                Отмена
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Internet Recovery Dry-Run Preview & Confirmation Modal */}
      {recoveryPreview && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Подтверждение восстановления интернета"
          onClick={(e) => {
            if (e.target === e.currentTarget && !recoveryBusy) setRecoveryPreview(null);
          }}
        >
          <div className="modal">
            <div className="modal-header">
              <h3 className="modal-title">Восстановить интернет — предпросмотр</h3>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Закрыть"
                disabled={recoveryBusy}
                onClick={() => setRecoveryPreview(null)}
              >
                ✕
              </button>
            </div>

            <p className="card-subtitle">
              {isLinux
                ? "Операция работает полностью офлайн: отключит системный PAC (GNOME/KDE), очистит переменные прокси (~/.config/environment.d), остановит Split-Tunnel TUN / systemd-resolved и откатит настройки приложений из резервных копий SHA-256."
                : "Операция работает полностью офлайн: отключит селективный PAC Windows, очистит переменные прокси AgentAIProxy, остановит Split-Tunnel Wintun / NRPT и откатит настройки приложений из резервных копий SHA-256."}
            </p>

            {recoveryPreview.actions.length === 0 ? (
              <div className="inline-alert success">
                Активных изменений системы или приложений не обнаружено.
              </div>
            ) : (
              <div className="field">
                <label>Запланированные действия ({recoveryPreview.actions.length}):</label>
                <div className="diag-output" style={{ maxHeight: 200 }}>
                  <pre className="diag-pre">
                    {recoveryPreview.actions.map((a, i) => `${i + 1}. ${a}`).join("\n")}
                  </pre>
                </div>
              </div>
            )}

            {recoveryPreview.errors.length > 0 && (
              <div className="inline-alert danger">{recoveryPreview.errors.join("\n")}</div>
            )}

            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-warn"
                disabled={recoveryBusy}
                onClick={() => void handleConfirmRecovery()}
              >
                {recoveryBusy ? "Восстановление…" : "Выполнить восстановление"}
              </button>
              <button
                type="button"
                className="btn btn-ghost"
                disabled={recoveryBusy}
                onClick={() => setRecoveryPreview(null)}
              >
                Отмена
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

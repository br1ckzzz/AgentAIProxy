import { useEffect, useMemo, useState } from "react";
import {
  autoRouteServiceGroup,
  launchApp,
  recoverInternet,
  setServiceRouteConfig,
  setupApp,
  toggleSplitWintun,
} from "../api/tauri";
import { AppIconSlot } from "../components/AppIconSlot";
import { AutostartStrip } from "../components/AutostartStrip";
import { HelpTip } from "../components/HelpTip";
import { ModelResponseCard } from "../components/ModelResponseCard";
import type {
  AiServiceGroup,
  AppEntry,
  AutostartBypassMode,
  DnsServerConfig,
  DpiStrategy,
  ModelResponseCheckResult,
  ProxyProfileView,
  RecoveryReport,
  RouteStateSnapshot,
  ServiceRouteStatusEntry,
} from "../types/backend";
import { humanizeError } from "../utils/humanizeError";
import {
  appToServiceGroup,
  decodeServiceRouteSelection,
  encodeServiceRouteSelection,
  filterCustomProfiles,
  formatActiveRouteBadgeForApp,
  formatServiceRouteStatusBadge,
  getSmartDnsChoices,
  SERVICE_GROUPS,
  SMART_DNS_PREFIX,
} from "../utils/serviceRoutes";
import { appNeedsSplitTunnel, formatCountryBadge, formatLatency } from "../utils/uiHelpers";

interface SimpleHomePageProps {
  route: RouteStateSnapshot;
  apps: AppEntry[];
  profiles?: ProxyProfileView[];
  dnsServers?: DnsServerConfig[];
  activeDnsId?: string | null;
  serviceRouteOverrides?: Partial<Record<AiServiceGroup, string>>;
  serviceDnsOverrides?: Partial<Record<AiServiceGroup, string>>;
  serviceRouteStatuses?: ServiceRouteStatusEntry[];
  autoRouting: boolean;
  togglingConnection: boolean;
  togglingMode: string | null;
  modelCheckResult: ModelResponseCheckResult | null;
  checkingModels: boolean;
  onCheckModels: () => void;
  onRunAutoRoute: () => void;
  onOpenDeepSweep?: () => void;
  onSimpleStart?: () => void;
  onToggleConnection: (connected: boolean) => void;
  onTogglePin: (pinned: boolean) => void;
  onChangeServiceRoute?: (
    group: AiServiceGroup,
    profileId: string | null,
    dnsServerId: string | null,
    dpiStrategy?: DpiStrategy | null,
  ) => Promise<void>;
  onAutoRouteServiceGroup?: (group: AiServiceGroup) => Promise<void>;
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

const PRIORITY_FAMILIES: Record<string, number> = {
  antigravity: 0,
  codex: 1,
  claude: 2,
  cursor: 3,
  vs_code: 4,
  gemini: 5,
};

function appMonogram(app: AppEntry): string {
  switch (app.family) {
    case "antigravity":
      return "AG";
    case "codex":
      return "CX";
    case "claude":
      return "CL";
    case "cursor":
      return "CU";
    case "vs_code":
      return "VS";
    case "gemini":
      return "GM";
    default:
      return app.display_name.slice(0, 2).toUpperCase();
  }
}

export function SimpleHomePage({
  route,
  apps,
  profiles = [],
  dnsServers = [],
  activeDnsId = null,
  serviceRouteOverrides = {},
  serviceDnsOverrides = {},
  serviceRouteStatuses = [],
  autoRouting,
  togglingConnection,
  togglingMode,
  modelCheckResult,
  checkingModels,
  onCheckModels,
  onRunAutoRoute,
  onOpenDeepSweep,
  onSimpleStart,
  onToggleConnection,
  onTogglePin,
  onChangeServiceRoute,
  onAutoRouteServiceGroup,
  onScanApps,
  onRefreshState,
  onNotify,
  platform,
  autostartEnabled = false,
  autostartBypassMode = "without_bypass",
  autostartMinimized = true,
  autostartBusy = false,
  onUpdateAutostart,
}: SimpleHomePageProps) {
  const isLinux = platform === "linux";
  const [launchingId, setLaunchingId] = useState<string | null>(null);
  const [recoveryPreview, setRecoveryPreview] = useState<RecoveryReport | null>(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [routeCardMode, setRouteCardMode] = useState<"common" | "per_service">("common");
  const [highlightedGroup, setHighlightedGroup] = useState<AiServiceGroup | null>(null);
  const [busyGroup, setBusyGroup] = useState<AiServiceGroup | null>(null);
  const [localStatuses, setLocalStatuses] = useState<
    Partial<Record<AiServiceGroup, ServiceRouteStatusEntry>>
  >({});

  const paused = Boolean(route.bridge_paused);
  const pinned = Boolean(route.route_pinned);
  const killSwitchTripped = Boolean(route.kill_switch_tripped);
  const routeReady =
    route.route_ready ??
    (!paused &&
      !killSwitchTripped &&
      Boolean(route.active_profile_id) &&
      Boolean(route.exit_ip || route.last_latency_ms !== null));

  const ringTone = autoRouting
    ? "warn"
    : paused || killSwitchTripped
      ? "danger"
      : routeReady
        ? "ok"
        : "idle";

  const countryCode = route.exit_country ? route.exit_country.toUpperCase() : paused ? "OFF" : "--";
  const statusTitle = paused
    ? "Пауза"
    : autoRouting
      ? "Подбор маршрута…"
      : killSwitchTripped
        ? "Заблокировано (Kill Switch)"
        : route.exit_country
          ? formatCountryBadge(route.exit_country)
          : route.active_profile_name || "Не подключено";

  const statusSub = paused
    ? "Весь трафик идёт напрямую"
    : route.exit_ip
      ? `${route.target_label} · ${route.exit_ip}`
      : `${route.target_label} · 127.0.0.1:${route.bridge_port}`;

  const installedApps = [...apps]
    .filter((a) => a.installed)
    .sort((a, b) => {
      const ra = PRIORITY_FAMILIES[a.family] ?? 99;
      const rb = PRIORITY_FAMILIES[b.family] ?? 99;
      if (ra !== rb) return ra - rb;
      return a.display_name.localeCompare(b.display_name);
    });

  const visibleServiceGroups = useMemo(() => {
    const installedSet = new Set<AiServiceGroup>();
    for (const app of installedApps) {
      const grp = appToServiceGroup(app);
      if (grp) installedSet.add(grp);
    }
    for (const g of SERVICE_GROUPS) {
      if (serviceRouteOverrides[g.id]) installedSet.add(g.id);
    }
    if (installedSet.size === 0) {
      return [...SERVICE_GROUPS];
    }
    return SERVICE_GROUPS.filter((g) => installedSet.has(g.id));
  }, [installedApps, serviceRouteOverrides]);

  const statusByGroup = useMemo(() => {
    const map = new Map<AiServiceGroup, ServiceRouteStatusEntry>();
    for (const s of serviceRouteStatuses) {
      map.set(s.group, s);
    }
    for (const [k, v] of Object.entries(localStatuses)) {
      if (v) map.set(k as AiServiceGroup, v);
    }
    return map;
  }, [serviceRouteStatuses, localStatuses]);

  const customProfiles = useMemo(() => filterCustomProfiles(profiles), [profiles]);
  const smartDnsChoices = useMemo(() => getSmartDnsChoices(dnsServers), [dnsServers]);

  const needsStart = paused || !routeReady;

  const handleGroupStrategyChange = async (group: AiServiceGroup, rawValue: string) => {
    const { profileId, dnsServerId } = decodeServiceRouteSelection(rawValue);
    setBusyGroup(group);
    try {
      if (onChangeServiceRoute) {
        await onChangeServiceRoute(group, profileId, dnsServerId, null);
      } else {
        const res = await setServiceRouteConfig(group, profileId, dnsServerId, null);
        setLocalStatuses((prev) => ({ ...prev, [group]: res }));
        await onRefreshState();
        onNotify(
          "success",
          profileId
            ? `Отдельный маршрут для сервиса применён (${res.profile_name}).`
            : "Сервис возвращён на основной маршрут.",
        );
      }
    } catch (err) {
      onNotify("error", `Не удалось изменить маршрут сервиса: ${humanizeError(err).explanation}`);
    } finally {
      setBusyGroup(null);
    }
  };

  const handleAutoGroup = async (group: AiServiceGroup) => {
    setBusyGroup(group);
    try {
      if (onAutoRouteServiceGroup) {
        await onAutoRouteServiceGroup(group);
      } else {
        const res = await autoRouteServiceGroup(group);
        setLocalStatuses((prev) => ({ ...prev, [group]: res }));
        await onRefreshState();
        onNotify(
          res.state === "failed" || res.state === "degraded" ? "warn" : "success",
          `Автоподбор для группы завершён: ${res.profile_name}.`,
        );
      }
    } catch (err) {
      onNotify("error", `Автоподбор группы не удался: ${humanizeError(err).explanation}`);
    } finally {
      setBusyGroup(null);
    }
  };

  const handleLaunchSingle = async (app: AppEntry) => {
    if (!routeReady) {
      onNotify(
        "warn",
        paused
          ? "Мост на паузе — сначала нажмите «Старт» или «Автоподбор»."
          : "Маршрут ещё не проверен — нажмите «Старт» или «Автоподбор» перед запуском программы.",
      );
      return;
    }
    setLaunchingId(app.id);
    try {
      let autoConfigured = false;
      if (!app.configured) {
        try {
          await setupApp(app.id);
          autoConfigured = true;
          void onScanApps();
        } catch (setupErr) {
          onNotify(
            "error",
            `Не удалось настроить «${app.display_name}» перед запуском: ${humanizeError(setupErr).explanation}`,
          );
          return;
        }
      }
      let splitTunAutoEnabled = false;
      if (appNeedsSplitTunnel(app) && !route.split_wintun_enabled) {
        try {
          const enabled = await toggleSplitWintun(true);
          splitTunAutoEnabled = Boolean(enabled);
          await onRefreshState();
        } catch (tunErr) {
          onNotify(
            "warn",
            `Для «${app.display_name}» не удалось включить Split-Tunnel TUN: ${humanizeError(tunErr, "warn").explanation} Пробуем запуск через Proxy ENV.`,
          );
        }
      }
      const pid = await launchApp(app.id);
      const extras: string[] = [];
      if (autoConfigured) extras.push("автонастройка выполнена");
      if (splitTunAutoEnabled) extras.push("Split-Tunnel TUN включён");
      onNotify(
        "success",
        extras.length > 0
          ? `Запущено «${app.display_name}» (${extras.join(", ")}, PID ${pid}).`
          : `Запущено «${app.display_name}» через мост (PID ${pid}).`,
      );
    } catch (err) {
      onNotify("error", `Не удалось запустить «${app.display_name}»: ${String(err)}`);
    } finally {
      setLaunchingId(null);
    }
  };

  const handleOpenRecoveryPreview = async () => {
    setRecoveryBusy(true);
    try {
      const preview = await recoverInternet(true);
      setRecoveryPreview(preview);
    } catch (err) {
      onNotify("error", `Не удалось подготовить сброс сети: ${String(err)}`);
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
            ? `Интернет восстановлен (действий: ${report.actions.length}). Программы, открытые при активном Proxy ENV, перезапустите для прямого подключения.`
            : `Интернет восстановлен (действий: ${report.actions.length}): мост остановлен, соединения сброшены, DNS-кэш очищен.`,
        );
      } else {
        onNotify("warn", `Восстановление с предупреждениями: ${report.errors.join("; ")}`);
      }
    } catch (err) {
      onNotify("error", `Ошибка восстановления интернета: ${String(err)}`);
    } finally {
      setRecoveryBusy(false);
    }
  };

  useEffect(() => {
    if (!recoveryPreview) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !recoveryBusy) setRecoveryPreview(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [recoveryPreview, recoveryBusy]);

  return (
    <div className="simple-page">
      <div className="simple-top-grid">
        {/* Card 1: Matte Charcoal Hero Connection Card */}
        <section className="card card-charcoal simple-conn-card" aria-label="Основной маршрут">
          <div className="bento-card-head">
            <span className="bento-card-label field-label-inline">
              <span>1. Основной маршрут</span>
              <HelpTip
                label="Что такое основной маршрут"
                text="Главный канал обхода для всех ИИ-программ по умолчанию. Сайты .ru, банки и локальная сеть всегда идут напрямую мимо прокси."
              />
            </span>
            <span
              className={`pill ${
                paused || killSwitchTripped
                  ? "pill-danger"
                  : pinned
                    ? "pill-accent"
                    : routeReady
                      ? "pill-success"
                      : ""
              }`}
            >
              {paused
                ? "Пауза"
                : killSwitchTripped
                  ? "Блок"
                  : pinned
                    ? "Закреплён"
                    : routeReady
                      ? "Подключено"
                      : "Ожидание"}
            </span>
          </div>

          <div className="simple-route-hero">
            <div className={`country-ring tone-${ringTone}`} aria-hidden="true">
              <span className="country-ring-code">{countryCode}</span>
              <span className="country-ring-ping">
                {!paused && route.last_latency_ms !== null
                  ? formatLatency(route.last_latency_ms)
                  : "—"}
              </span>
            </div>
            <div className="simple-route-info">
              <div className="simple-route-title" title={statusTitle}>
                {statusTitle}
              </div>
              <div className="simple-route-sub" title={statusSub}>
                {statusSub}
              </div>
            </div>
          </div>

          <div className="simple-pin-row">
            <div className="simple-pin-text">
              <span className="simple-pin-title field-label-inline">
                <span>Закрепить сервер</span>
                <HelpTip
                  label="Что делает «Закрепить сервер»"
                  text="Фиксирует текущий рабочий сервер: автоподбор не станет переключать его без вашего согласия."
                />
              </span>
              <span className="simple-pin-desc">Не менять сервер автоматически</span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={pinned}
              aria-label="Закрепить сервер"
              className={`toggle${pinned ? " on" : ""}`}
              disabled={autoRouting || togglingConnection || togglingMode === "pin"}
              onClick={() => onTogglePin(!pinned)}
            />
          </div>

          <div className="simple-conn-actions">
            <div className="simple-btn-with-tip">
              <button
                type="button"
                className="btn btn-sm"
                style={{ flex: 1 }}
                disabled={autoRouting || togglingConnection || pinned}
                title={
                  pinned
                    ? "Сначала снимите «Закрепить сервер»"
                    : "Подобрать другой рабочий маршрут"
                }
                onClick={onRunAutoRoute}
              >
                {autoRouting ? "Подбор…" : "Автоподбор"}
              </button>
              <HelpTip
                label="Как работает автоподбор"
                text="Быстро находит первый рабочий маршрут (личный узел, WARP MASQUE, Smart DNS или публичный пул) и включает локальный мост."
              />
            </div>
            <button
              type="button"
              className={`btn btn-sm ${needsStart ? "btn-primary" : "btn-danger"}`}
              disabled={autoRouting || togglingConnection}
              onClick={() =>
                needsStart
                  ? onSimpleStart
                    ? onSimpleStart()
                    : onToggleConnection(true)
                  : onToggleConnection(false)
              }
            >
              {togglingConnection
                ? needsStart
                  ? "Включение…"
                  : "Пауза…"
                : needsStart
                  ? "Старт"
                  : "Стоп"}
            </button>
          </div>

          {onOpenDeepSweep && (
            <div className="deep-sweep-strip">
              <button
                type="button"
                className="deep-sweep-strip-btn"
                disabled={autoRouting || togglingConnection}
                onClick={onOpenDeepSweep}
              >
                <span>Ничего не работает? → Глубокий подбор</span>
              </button>
              <HelpTip
                align="right"
                label="Что такое глубокий подбор"
                text="Проверяет все 5 этапов обхода (личные узлы → WARP MASQUE → Smart DNS × DPI → автосборка гибрида → публичный пул) и собирает готовую связку под все ваши ИИ-сервисы."
              />
            </div>
          )}
        </section>

        {/* Card 2: Routes & Model Response (Один общий | По сервисам) */}
        <section
          className="card simple-routes-model-card"
          aria-label="Маршруты и ответ моделей"
        >
          <div className="bento-card-head">
            <span className="bento-card-label field-label-inline">
              <span>2. Маршруты и ответ моделей</span>
              <HelpTip
                align="right"
                label="Переключатель «Один общий / По сервисам»"
                text="«Один общий» — все ИИ работают через один маршрут и проверяются вместе. «По сервисам» — можно задать свой маршрут для каждого ИИ (например, Google через WARP MASQUE, а OpenAI через Smart DNS · Lunemi) на одном порту :18080."
              />
            </span>
            <div className="segmented segmented-compact" role="tablist" aria-label="Режим маршрутов">
              <button
                type="button"
                role="tab"
                aria-selected={routeCardMode === "common"}
                className={`segmented-btn${routeCardMode === "common" ? " active" : ""}`}
                onClick={() => setRouteCardMode("common")}
              >
                Один общий
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={routeCardMode === "per_service"}
                className={`segmented-btn${routeCardMode === "per_service" ? " active" : ""}`}
                onClick={() => setRouteCardMode("per_service")}
              >
                По сервисам
              </button>
            </div>
          </div>

          {routeCardMode === "common" ? (
            <div className="simple-embedded-model-check">
              <ModelResponseCard
                result={modelCheckResult}
                checking={checkingModels}
                onCheck={onCheckModels}
                apps={apps}
                variant="simple"
                embedded={true}
                onOpenPerServiceForGroup={(grp) => {
                  setHighlightedGroup(grp);
                  setRouteCardMode("per_service");
                }}
              />
            </div>
          ) : (
            <div className="simple-per-service-body" role="tabpanel" aria-label="Маршруты по сервисам">
              <div className="simple-per-service-hint-row">
                <span className="bento-subtle-tag">
                  Один порт :18080 · независимые маршруты
                </span>
                <span className="field-label-inline" style={{ fontSize: 11, color: "var(--muted)" }}>
                  <span>Кнопка «Авто»</span>
                  <HelpTip
                    align="right"
                    label="Как работает автоподбор для группы"
                    text="Находит лучший рабочий маршрут именно для этой группы ИИ (WARP MASQUE, Smart DNS или ваш личный узел), не меняя маршруты остальных сервисов."
                  />
                </span>
              </div>

              <div className="simple-per-service-list">
                {visibleServiceGroups.map((grp) => {
                  const currentProfile = serviceRouteOverrides[grp.id] ?? null;
                  const currentDns = serviceDnsOverrides[grp.id] ?? null;
                  const currentVal = encodeServiceRouteSelection(currentProfile, currentDns);
                  const entry = statusByGroup.get(grp.id);
                  const isGroupBusy = busyGroup === grp.id;
                  const badge = formatServiceRouteStatusBadge(
                    entry,
                    currentVal,
                    paused,
                    isGroupBusy,
                  );

                  return (
                    <div
                      key={grp.id}
                      className={`simple-svc-row${highlightedGroup === grp.id ? " highlighted" : ""}`}
                    >
                      <div className="simple-svc-row-head">
                        <span className="simple-svc-name">{grp.shortLabel}</span>
                        <span className={badge.pillClass}>{badge.label}</span>
                      </div>
                      <div className="simple-svc-row-controls">
                        <select
                          className="select simple-svc-select"
                          aria-label={`Маршрут для ${grp.shortLabel}`}
                          value={currentVal}
                          disabled={isGroupBusy || autoRouting || togglingConnection}
                          onChange={(e) => void handleGroupStrategyChange(grp.id, e.target.value)}
                        >
                          <option value="">Как основной</option>
                          <option value="builtin-warp">WARP MASQUE (встроенный)</option>
                          <option value="smart-dns-only">Smart DNS (текущий)</option>
                          {smartDnsChoices.map((dns) => (
                            <option key={dns.id} value={`${SMART_DNS_PREFIX}${dns.id}`}>
                              Smart DNS · {dns.shortName}
                            </option>
                          ))}
                          {customProfiles.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name} ({p.kind_label})
                            </option>
                          ))}
                        </select>
                        <button
                          type="button"
                          className="btn btn-sm btn-gold-soft"
                          aria-label={`Авто для ${grp.shortLabel}`}
                          disabled={busyGroup !== null || autoRouting || togglingConnection}
                          onClick={() => void handleAutoGroup(grp.id)}
                        >
                          {isGroupBusy ? "…" : "Авто"}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="model-check-footer">
                <span className="model-overall">
                  Настроено групп:{" "}
                  {visibleServiceGroups.filter((g) => Boolean(serviceRouteOverrides[g.id])).length}{" "}
                  из {visibleServiceGroups.length}
                </span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={checkingModels}
                  onClick={onCheckModels}
                >
                  {checkingModels ? "Проверка…" : "Проверить ответ"}
                </button>
              </div>
            </div>
          )}
        </section>
      </div>

      {/* Quick Launch Apps */}
      <section className="card simple-apps-card" aria-label="Быстрый запуск программ">
        <div className="simple-apps-head">
          <div className="simple-apps-title-group">
            <h2 className="simple-apps-title field-label-inline">
              <span>Быстрый запуск программ</span>
              <HelpTip
                label="Как работает быстрый запуск программ"
                text={
                  isLinux
                    ? "Запускает выбранную ИИ-программу через локальный мост :18080, при необходимости автоматически выполняет настройку ярлыка/конфига и включает Split-Tunnel TUN для CLI-инструментов."
                    : "Запускает выбранную ИИ-программу через локальный мост :18080, при необходимости автоматически выполняет настройку ярлыка/конфига и включает Split-Tunnel TUN для MSIX/CLI-инструментов."
                }
              />
            </h2>
          </div>
        </div>

        {installedApps.length === 0 ? (
          <div className="simple-apps-empty">
            <span>Установленные ИИ-программы пока не найдены.</span>
            <button type="button" className="btn btn-sm" onClick={() => void onScanApps()}>
              Сканировать
            </button>
          </div>
        ) : (
          <div className="simple-apps-grid">
            {installedApps.slice(0, 6).map((app) => {
              const activeRouteBadge = formatActiveRouteBadgeForApp(
                app,
                route,
                serviceRouteOverrides,
                serviceDnsOverrides,
                profiles,
                dnsServers,
                activeDnsId,
              );
              return (
                <div
                  key={app.id}
                  className={`simple-app-tile${app.configured ? " configured" : ""}`}
                >
                  <AppIconSlot
                    iconDataUrl={app.icon_data_url}
                    monogram={appMonogram(app)}
                    className={`simple-app-badge fam-${app.family}`}
                  />
                  <div className="simple-app-meta">
                    <span className="simple-app-name" title={app.display_name}>
                      {app.display_name}
                    </span>
                    <div className="simple-app-sub-row">
                      <span className={`simple-app-status${app.configured ? " ok" : ""}`}>
                        {app.configured ? "Настроено" : "Готово к запуску"}
                        {app.is_msix ? " · MSIX" : app.is_cli ? " · CLI" : ""}
                      </span>
                      <span
                        className="simple-app-route-badge"
                        title={`Активный маршрут: ${activeRouteBadge}`}
                      >
                        {activeRouteBadge}
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    className={`btn btn-sm ${app.configured ? "btn-success" : ""}`}
                    disabled={launchingId !== null || !routeReady}
                    title={
                      !routeReady
                        ? "Сначала нажмите «Старт» или «Автоподбор»"
                        : appNeedsSplitTunnel(app) && !route.split_wintun_enabled
                          ? `Запустить ${app.display_name} (автоматически включит Split-Tunnel TUN)`
                          : `Запустить ${app.display_name}`
                    }
                    onClick={() => void handleLaunchSingle(app)}
                  >
                    {launchingId === app.id ? "Запуск…" : "Запуск"}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Bottom stack: Autostart strip + emergency recovery strip */}
      <div className="simple-bottom-stack">
        <AutostartStrip
          enabled={autostartEnabled}
          bypassMode={autostartBypassMode}
          minimized={autostartMinimized}
          platform={platform}
          disabled={autostartBusy}
          onUpdate={(next) => onUpdateAutostart?.(next)}
        />
        <footer className="simple-footer-strip">
          <div className="simple-footer-text">
            <svg
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="var(--success)"
              strokeWidth="2.3"
              aria-hidden="true"
            >
              <path d="M5 13l4 4L19 7" />
            </svg>
            <span>Kill Switch включается сам · Split-Tunnel TUN — только когда нужен программе</span>
          </div>
          <div className="toolbar-group" style={{ gap: 5 }}>
            <button
              type="button"
              className="btn btn-warn btn-sm"
              disabled={recoveryBusy}
              onClick={() => void handleOpenRecoveryPreview()}
            >
              {recoveryBusy ? "Подготовка…" : "Восстановить интернет"}
            </button>
            <HelpTip
              align="right"
              placement="top"
              label="Когда нажимать «Восстановить интернет»"
              text="Аварийный офлайн-сброс: останавливает мост, отключает PAC, переменные прокси и Split-Tunnel TUN, очищает DNS-кэш и возвращает стандартные сетевые настройки."
            />
          </div>
        </footer>
      </div>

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
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                  <path d="M18 6L6 18" />
                  <path d="M6 6l12 12" />
                </svg>
              </button>
            </div>
            <p className="card-subtitle">
              {isLinux
                ? "Отключит системный прокси (PAC), очистит переменные прокси, остановит Split-Tunnel TUN и вернёт обычные настройки сети Linux."
                : "Отключит системный прокси (PAC), очистит переменные прокси, остановит Split-Tunnel Wintun и вернёт обычные настройки Windows."}
            </p>
            {recoveryPreview.actions.length === 0 ? (
              <div className="inline-alert success">
                Активных изменений системы или приложений не обнаружено.
              </div>
            ) : (
              <div className="diag-output" style={{ maxHeight: 170 }}>
                <pre className="diag-pre">
                  {recoveryPreview.actions.map((a, i) => `${i + 1}. ${a}`).join("\n")}
                </pre>
              </div>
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

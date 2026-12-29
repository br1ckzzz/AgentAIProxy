import { useEffect, useState } from "react";
import { launchApp, recoverInternet, setupApp, toggleSplitWintun } from "../api/tauri";
import { AppIconSlot } from "../components/AppIconSlot";
import { AutostartStrip } from "../components/AutostartStrip";
import { ModelResponseCard } from "../components/ModelResponseCard";
import type {
  AppEntry,
  AutostartBypassMode,
  ModelResponseCheckResult,
  RecoveryReport,
  RouteStateSnapshot,
} from "../types/backend";
import { humanizeError } from "../utils/humanizeError";
import { appNeedsSplitTunnel, formatCountryBadge, formatLatency } from "../utils/uiHelpers";

interface SimpleHomePageProps {
  route: RouteStateSnapshot;
  apps: AppEntry[];
  autoRouting: boolean;
  togglingConnection: boolean;
  togglingMode: string | null;
  modelCheckResult: ModelResponseCheckResult | null;
  checkingModels: boolean;
  onCheckModels: () => void;
  onRunAutoRoute: () => void;
  onSimpleStart?: () => void;
  onToggleConnection: (connected: boolean) => void;
  onTogglePin: (pinned: boolean) => void;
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
  autoRouting,
  togglingConnection,
  togglingMode,
  modelCheckResult,
  checkingModels,
  onCheckModels,
  onRunAutoRoute,
  onSimpleStart,
  onToggleConnection,
  onTogglePin,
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

  const needsStart = paused || !routeReady;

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
        } catch {
          // Proceed with direct proxy launch even if persistent setup is unsupported.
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
        const hadProxyEnv = report.actions.some((a) => a.includes("HKCU\\Environment"));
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
        {/* Card 1: Connection */}
        <section className="card simple-conn-card" aria-label="Подключение">
          <div className="bento-card-head">
            <span className="bento-card-label">1. Подключение</span>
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
              <span className="simple-pin-title">Закрепить сервер</span>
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
            <button
              type="button"
              className="btn btn-sm"
              disabled={autoRouting || togglingConnection || pinned}
              title={pinned ? "Сначала снимите «Закрепить сервер»" : "Подобрать другой рабочий маршрут"}
              onClick={onRunAutoRoute}
            >
              {autoRouting ? "Подбор…" : "Автоподбор"}
            </button>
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
        </section>

        {/* Card 2: Model Response Check */}
        <ModelResponseCard
          result={modelCheckResult}
          checking={checkingModels}
          onCheck={onCheckModels}
          apps={apps}
          variant="simple"
        />
      </div>

      {/* Quick Launch Apps */}
      <section className="card simple-apps-card" aria-label="Быстрый запуск программ">
        <div className="simple-apps-head">
          <div className="simple-apps-title-group">
            <h2 className="simple-apps-title">Быстрый запуск программ</h2>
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
            {installedApps.slice(0, 6).map((app) => (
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
                  <span className={`simple-app-status${app.configured ? " ok" : ""}`}>
                    {app.configured ? "Настроено" : "Готово к запуску"}
                    {app.is_msix ? " · MSIX" : app.is_cli ? " · CLI" : ""}
                  </span>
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
            ))}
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
          <button
            type="button"
            className="btn btn-warn btn-sm"
            disabled={recoveryBusy}
            onClick={() => void handleOpenRecoveryPreview()}
          >
            {recoveryBusy ? "Подготовка…" : "Восстановить интернет"}
          </button>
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

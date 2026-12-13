import type { AiService, AutoRouteProgress, RouteStateSnapshot } from "../types/backend";
import { HelpTip } from "./HelpTip";
import {
  formatCountryBadge,
  formatDpiStrategy,
  formatLatency,
  formatRouteTier,
  formatServiceLabel,
} from "../utils/uiHelpers";

const AI_SERVICES: AiService[] = ["antigravity", "gemini", "codex", "claude", "cursor"];

interface RouteBannerProps {
  route: RouteStateSnapshot;
  selectedService: AiService;
  onSelectService: (service: AiService) => void;
  autoRouting: boolean;
  autoRouteProgress: AutoRouteProgress | null;
  togglingConnection?: boolean;
  togglingMode?: string | null;
  onRunAutoRoute: () => void;
  onVerifyPinnedRoute?: () => void;
  onToggleConnection?: (connected: boolean) => void;
  onTogglePin?: (pinned: boolean) => void;
  onToggleKillSwitch?: (enabled: boolean) => void;
  onToggleProxyAllForeign?: (enabled: boolean) => void;
  onToggleSplitWintun?: (enabled: boolean) => void;
  onTogglePublicPool: (enabled: boolean) => void;
  onOpenSettings: () => void;
}

export function RouteBanner({
  route,
  selectedService,
  onSelectService,
  autoRouting,
  autoRouteProgress,
  togglingConnection = false,
  togglingMode = null,
  onRunAutoRoute,
  onVerifyPinnedRoute,
  onToggleConnection,
  onTogglePin,
  onToggleKillSwitch,
  onToggleProxyAllForeign,
  onToggleSplitWintun,
  onTogglePublicPool,
  onOpenSettings,
}: RouteBannerProps) {
  const paused = Boolean(route.bridge_paused);
  const pinned = Boolean(route.route_pinned);
  const killSwitchEnabled = Boolean(route.kill_switch_enabled);
  const killSwitchTripped = Boolean(route.kill_switch_tripped);
  const proxyAllForeign = Boolean(route.proxy_all_foreign);
  const splitWintun = Boolean(route.split_wintun_enabled);
  const showQuickModes = Boolean(
    onToggleKillSwitch || onToggleProxyAllForeign || onToggleSplitWintun,
  );
  const isHealthy =
    !paused && !killSwitchTripped && Boolean(route.exit_ip || route.last_latency_ms !== null);
  const dotClass = autoRouting ? "warn" : paused || killSwitchTripped ? "danger" : isHealthy ? "ok" : "";

  return (
    <section className="route-banner" aria-label="Текущий маршрут">
      <div className="route-banner-top">
        <div className="route-status-group">
          <span className={`status-dot ${dotClass}`} aria-hidden="true" />
          <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
            <span className="route-title">
              {paused ? `${route.active_profile_name} (отключён)` : route.active_profile_name}
            </span>
            <span style={{ fontSize: "12px", color: "var(--muted)" }}>
              {killSwitchTripped ? (
                <>
                  Kill Switch: связь с обходом потеряна — запросы ИИ-агентов заблокированы (IP
                  защищён) · Мост <span className="mono">127.0.0.1:{route.bridge_port}</span>
                </>
              ) : paused ? (
                <>
                  Обход на паузе — весь трафик идёт напрямую · Мост{" "}
                  <span className="mono">127.0.0.1:{route.bridge_port}</span>
                </>
              ) : (
                <>
                  {route.target_label} · Локальный мост{" "}
                  <span className="mono">127.0.0.1:{route.bridge_port}</span>
                  {route.socks_port ? (
                    <>
                      {" "}
                      / SOCKS5 <span className="mono">:{route.socks_port}</span>
                    </>
                  ) : null}
                </>
              )}
            </span>
          </div>

          {paused ? (
            <span className="pill pill-danger">Отключён</span>
          ) : (
            <span className="pill pill-accent">DPI: {formatDpiStrategy(route.dpi_strategy)}</span>
          )}

          {!paused && !killSwitchTripped && route.exit_country && (
            <span className="pill pill-success">
              Выход: {formatCountryBadge(route.exit_country)}
              {route.exit_ip ? ` (${route.exit_ip})` : ""}
            </span>
          )}

          {!paused && !killSwitchTripped && route.last_latency_ms !== null && (
            <span className="pill">{formatLatency(route.last_latency_ms)}</span>
          )}

          {killSwitchTripped ? (
            <span className="pill pill-danger">Kill Switch: БЛОК</span>
          ) : !showQuickModes && killSwitchEnabled ? (
            <span className="pill pill-success">Kill Switch</span>
          ) : null}

          {route.windows_pac_enabled && <span className="pill pill-success">PAC активен</span>}
          {!showQuickModes && route.proxy_all_foreign && (
            <span className="pill pill-accent">Все зарубежные</span>
          )}
          {route.windows_proxy_env_enabled && <span className="pill pill-success">Proxy ENV</span>}
          {!showQuickModes && route.split_wintun_enabled && (
            <span className="pill pill-success">Split-TUN</span>
          )}
          {route.system_nrpt_enabled && <span className="pill pill-accent">NRPT DNS</span>}
          {pinned && <span className="pill pill-accent">Закреплён</span>}
        </div>

        <div className="route-controls">
          <select
            aria-label="Целевой ИИ-сервис"
            className="select select-inline"
            value={selectedService}
            onChange={(e) => onSelectService(e.target.value as AiService)}
          >
            {AI_SERVICES.map((svc) => (
              <option key={svc} value={svc}>
                {formatServiceLabel(svc)}
              </option>
            ))}
          </select>

          {onToggleConnection && (
            <button
              type="button"
              className={`btn ${paused ? "btn-success" : "btn-danger"}`}
              disabled={autoRouting || togglingConnection}
              onClick={() => onToggleConnection(paused)}
            >
              {togglingConnection
                ? paused
                  ? "Подключение…"
                  : "Отключение…"
                : paused
                  ? "Подключить"
                  : "Отключить"}
            </button>
          )}

          <div className="toolbar-group" style={{ gap: 5 }}>
            {pinned && onVerifyPinnedRoute && (
              <button
                type="button"
                className={`btn ${isHealthy ? "" : "btn-primary"}`}
                disabled={autoRouting || togglingConnection || togglingMode !== null}
                title="Проверить и активировать закреплённый маршрут без смены профиля"
                onClick={onVerifyPinnedRoute}
              >
                {autoRouting ? "Проверка…" : "Проверить маршрут"}
              </button>
            )}
            <button
              type="button"
              className={`btn ${pinned && onVerifyPinnedRoute && !isHealthy ? "" : "btn-primary"}`}
              disabled={autoRouting || togglingConnection || pinned}
              title={
                pinned
                  ? "Маршрут закреплён — нажмите «Проверить маршрут» или снимите «Закрепить» для автоподбора"
                  : undefined
              }
              onClick={onRunAutoRoute}
            >
              {autoRouting ? "Подбор маршрута…" : "Автоподбор маршрута"}
            </button>
            <HelpTip
              label="Подсказка по автоподбору маршрута"
              text="Сам найдёт рабочий обход для выбранного ИИ-сервиса и автоматически включит локальный мост и системный PAC."
            />
          </div>

          {onTogglePin && !showQuickModes && (
            <button
              type="button"
              className={`btn ${pinned ? "btn-accent" : ""}`}
              aria-pressed={pinned}
              disabled={autoRouting || togglingConnection}
              title={
                pinned
                  ? "Снять закрепление маршрута (разрешить автоподбор и автосброс DPI)"
                  : "Закрепить текущий маршрут, чтобы автоподбор не переключал его"
              }
              onClick={() => onTogglePin(!pinned)}
            >
              {pinned ? "Открепить" : "Закрепить"}
            </button>
          )}

          <label className="checkbox-row" title="Использовать многоисточниковый пул публичных туннелей как резерв">
            <input
              type="checkbox"
              checked={route.public_pool_enabled}
              onChange={(e) => onTogglePublicPool(e.target.checked)}
            />
            <span>Публичные туннели</span>
          </label>

          <button type="button" className="btn" onClick={onOpenSettings}>
            Настройки
          </button>
        </div>
      </div>

      {showQuickModes && (
        <div className="quick-modes-grid" role="group" aria-label="Быстрые режимы маршрутизации">
          {onToggleKillSwitch && (
            <div className={`quick-mode-item${killSwitchEnabled ? " on" : ""}`}>
              <button
                type="button"
                className="quick-mode-btn"
                aria-pressed={killSwitchEnabled}
                disabled={autoRouting || togglingMode !== null}
                onClick={() => onToggleKillSwitch(!killSwitchEnabled)}
              >
                <span className="quick-mode-label">Kill Switch</span>
                <span className="quick-switch-mini" aria-hidden="true" />
              </button>
              <HelpTip
                label="Что такое Kill Switch"
                text="Если туннель оборвётся, заблокирует запросы к ИИ вместо выхода через реальный IP. Обычные сайты .ru не затрагиваются."
              />
            </div>
          )}

          {onToggleProxyAllForeign && (
            <div className={`quick-mode-item${proxyAllForeign ? " on" : ""}`}>
              <button
                type="button"
                className="quick-mode-btn"
                aria-pressed={proxyAllForeign}
                disabled={autoRouting || togglingMode !== null}
                onClick={() => onToggleProxyAllForeign(!proxyAllForeign)}
              >
                <span className="quick-mode-label">Все зарубежные</span>
                <span className="quick-switch-mini" aria-hidden="true" />
              </button>
              <HelpTip
                label="Что такое «Все зарубежные»"
                text="Пускает через обход все зарубежные сайты (полезно для входа в аккаунт во встроенном браузере IDE). Сайты .ru и локальная сеть остаются напрямую."
              />
            </div>
          )}

          {onToggleSplitWintun && (
            <div className={`quick-mode-item${splitWintun ? " on" : ""}`}>
              <button
                type="button"
                className="quick-mode-btn"
                aria-pressed={splitWintun}
                disabled={autoRouting || togglingMode !== null}
                onClick={() => onToggleSplitWintun(!splitWintun)}
              >
                <span className="quick-mode-label">Split-Tunnel TUN</span>
                <span className="quick-switch-mini" aria-hidden="true" />
              </button>
              <HelpTip
                label="Что такое Split-Tunnel TUN"
                text="Виртуальный адаптер только для ИИ-доменов: помогает CLI-инструментам (Codex, Claude CLI, Git), которые игнорируют системный PAC."
              />
            </div>
          )}

          {onTogglePin && (
            <div className={`quick-mode-item${pinned ? " on" : ""}`}>
              <button
                type="button"
                className="quick-mode-btn"
                aria-pressed={pinned}
                disabled={autoRouting || togglingConnection || togglingMode !== null}
                onClick={() => onTogglePin(!pinned)}
              >
                <span className="quick-mode-label">Закрепить</span>
                <span className="quick-switch-mini" aria-hidden="true" />
              </button>
              <HelpTip
                label="Что делает «Закрепить»"
                align="right"
                text="Фиксирует выбранный рабочий маршрут: автоподбор и автосброс DPI не переключат его без вашего участия."
              />
            </div>
          )}
        </div>
      )}

      {(autoRouting || autoRouteProgress) && (
        <div className="progress-strip" role="status" aria-live="polite">
          <div className="toolbar" style={{ fontSize: "12px" }}>
            <span>
              <strong>{autoRouteProgress ? formatRouteTier(autoRouteProgress.tier) : "Запуск"}</strong>
              {autoRouteProgress?.candidate_label ? ` — ${autoRouteProgress.candidate_label}` : ""}
            </span>
            <span style={{ color: "var(--muted)" }}>
              {autoRouteProgress?.detail || "Проверка доступности маршрутов…"}
            </span>
          </div>
          <div className="progress-bar-track">
            <div className={`progress-bar-fill${autoRouting ? " indeterminate" : ""}`} style={autoRouting ? undefined : { width: "100%" }} />
          </div>
        </div>
      )}
    </section>
  );
}

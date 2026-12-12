import type { AiService, AutoRouteProgress, RouteStateSnapshot } from "../types/backend";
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
  onRunAutoRoute: () => void;
  onToggleConnection?: (connected: boolean) => void;
  onTogglePin?: (pinned: boolean) => void;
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
  onRunAutoRoute,
  onToggleConnection,
  onTogglePin,
  onTogglePublicPool,
  onOpenSettings,
}: RouteBannerProps) {
  const paused = Boolean(route.bridge_paused);
  const pinned = Boolean(route.route_pinned);
  const killSwitchEnabled = Boolean(route.kill_switch_enabled);
  const killSwitchTripped = Boolean(route.kill_switch_tripped);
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
          ) : killSwitchEnabled ? (
            <span className="pill pill-success">Kill Switch</span>
          ) : null}

          {route.windows_pac_enabled && <span className="pill pill-success">PAC</span>}
          {route.proxy_all_foreign && <span className="pill pill-accent">Все зарубежные</span>}
          {route.windows_proxy_env_enabled && <span className="pill pill-success">Proxy ENV</span>}
          {route.split_wintun_enabled && <span className="pill pill-success">Split-TUN</span>}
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

          <button
            type="button"
            className="btn btn-primary"
            disabled={autoRouting || togglingConnection || pinned}
            title={
              pinned
                ? "Маршрут закреплён — снимите закрепление, чтобы разрешить автоподбор"
                : undefined
            }
            onClick={onRunAutoRoute}
          >
            {autoRouting ? "Подбор маршрута…" : "Автоподбор маршрута"}
          </button>

          {onTogglePin && (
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

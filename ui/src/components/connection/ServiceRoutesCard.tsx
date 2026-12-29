import { HelpTip } from "../HelpTip";
import type {
  AiServiceGroup,
  AppEntry,
  ProxyProfileView,
  ServiceRouteHealthState,
  ServiceRouteStatusEntry,
} from "../../types/backend";
import { humanizeMessage } from "../../utils/humanizeError";
import {
  formatCountryBadge,
  formatLatency,
  isBuiltInWarpProfile,
} from "../../utils/uiHelpers";

const SERVICE_GROUPS: Array<{
  id: AiServiceGroup;
  label: string;
  hint: string;
}> = [
  {
    id: "google",
    label: "Google / Antigravity / Gemini",
    hint: "Antigravity, Gemini, AI Studio, Flow и домены входа Google",
  },
  {
    id: "open_ai",
    label: "OpenAI / ChatGPT / Codex",
    hint: "api.openai.com, chatgpt.com и авторизация OpenAI",
  },
  {
    id: "anthropic",
    label: "Anthropic / Claude",
    hint: "api.anthropic.com и claude.ai",
  },
  {
    id: "cursor",
    label: "Cursor",
    hint: "api2.cursor.sh и cursor.com",
  },
];

function getInstalledAppsForGroup(group: AiServiceGroup, apps?: AppEntry[]): AppEntry[] {
  if (!apps || apps.length === 0) return [];
  return apps.filter((app) => {
    if (!app.installed) return false;
    switch (group) {
      case "google":
        return app.family === "antigravity" || app.family === "gemini";
      case "open_ai":
        return app.family === "codex";
      case "anthropic":
        return app.family === "claude";
      case "cursor":
        return app.family === "cursor";
    }
  });
}

function formatStatusBadge(
  entry: ServiceRouteStatusEntry | undefined,
  currentVal: string,
  bridgePaused: boolean,
  isProbing: boolean,
): {
  state: ServiceRouteHealthState;
  pillClass: string;
  label: string;
  failureReason: string | null;
} {
  if (isProbing) {
    return {
      state: "starting",
      pillClass: "pill pill-accent",
      label: "Проверка…",
      failureReason: null,
    };
  }

  if (entry) {
    switch (entry.state) {
      case "healthy": {
        const parts = [
          "Активен",
          entry.exit_country ? formatCountryBadge(entry.exit_country) : null,
          entry.latency_ms !== null && entry.latency_ms !== undefined
            ? formatLatency(entry.latency_ms)
            : null,
        ].filter(Boolean);
        return {
          state: "healthy",
          pillClass: "pill pill-success",
          label: parts.join(" · "),
          failureReason: null,
        };
      }
      case "following_main":
        return {
          state: "following_main",
          pillClass: "pill",
          label: "Как основной",
          failureReason: null,
        };
      case "smart_dns":
        return {
          state: "smart_dns",
          pillClass: "pill pill-accent",
          label:
            entry.latency_ms !== null && entry.latency_ms !== undefined
              ? `Только Smart DNS (${formatLatency(entry.latency_ms)})`
              : "Только Smart DNS",
          failureReason: null,
        };
      case "paused":
        return {
          state: "paused",
          pillClass: "pill pill-warn",
          label: "Мост на паузе — включится при старте",
          failureReason: null,
        };
      case "starting":
        return {
          state: "starting",
          pillClass: "pill pill-accent",
          label: "Проверка…",
          failureReason: null,
        };
      case "degraded":
      case "failed": {
        const rawDetail = entry.detail?.trim() || "";
        const conciseReason = rawDetail
          ? humanizeMessage(rawDetail, "error").explanation
          : "Узел не отвечает или попал под геоблок.";
        return {
          state: entry.state,
          pillClass: "pill pill-danger",
          label: "Сбой узла / Геоблок",
          failureReason: conciseReason,
        };
      }
    }
  }

  if (bridgePaused) {
    return {
      state: "paused",
      pillClass: "pill pill-warn",
      label: "Мост на паузе — включится при старте",
      failureReason: null,
    };
  }
  if (!currentVal) {
    return {
      state: "following_main",
      pillClass: "pill",
      label: "Как основной",
      failureReason: null,
    };
  }
  if (currentVal === "smart-dns-only") {
    return {
      state: "smart_dns",
      pillClass: "pill pill-accent",
      label: "Только Smart DNS",
      failureReason: null,
    };
  }
  return {
    state: "starting",
    pillClass: "pill pill-accent",
    label: "Отдельный маршрут",
    failureReason: null,
  };
}

interface ServiceRoutesCardProps {
  profiles: ProxyProfileView[];
  overrides: Partial<Record<AiServiceGroup, string>>;
  statuses?: ServiceRouteStatusEntry[];
  apps?: AppEntry[];
  bridgePaused?: boolean;
  isBusy: boolean;
  busyKey: string | null;
  probingGroup?: AiServiceGroup | null;
  onChangeOverride: (group: AiServiceGroup, profileId: string | null) => void;
  onProbeGroup?: (group: AiServiceGroup) => void;
}

export function ServiceRoutesCard({
  profiles,
  overrides,
  statuses,
  apps,
  bridgePaused = false,
  isBusy,
  busyKey,
  probingGroup = null,
  onChangeOverride,
  onProbeGroup,
}: ServiceRoutesCardProps) {
  const customProfiles = profiles.filter(
    (p) =>
      p.id !== "public-pool" &&
      p.id !== "smart-dns-only" &&
      p.id !== "direct" &&
      !isBuiltInWarpProfile(p),
  );
  const activeCount = SERVICE_GROUPS.filter((g) => Boolean(overrides[g.id])).length;
  const statusByGroup = new Map<AiServiceGroup, ServiceRouteStatusEntry>();
  for (const s of statuses ?? []) {
    statusByGroup.set(s.group, s);
  }

  return (
    <section className="card" aria-label="Маршрут по сервисам">
      <div className="card-header">
        <div>
          <h3 className="card-title field-label-inline" style={{ fontSize: 14 }}>
            <span>Маршрут по ИИ-сервисам (один порт моста)</span>
            <HelpTip
              label="Как работают независимые маршруты по сервисам"
              text="Позволяет пустить, например, Google / Antigravity через один сервер, а OpenAI / Codex — через Smart DNS или Cloudflare WARP, не меняя порты в приложениях. Домены входа автоматически привязываются к маршруту своего провайдера."
            />
          </h3>
          <p className="card-subtitle">
            По умолчанию все сервисы идут через основной активный профиль.{" "}
            {activeCount > 0 ? `Задано отдельных маршрутов: ${activeCount}.` : ""}
          </p>
        </div>
      </div>

      <div className="service-routes-grid">
        {SERVICE_GROUPS.map((grp) => {
          const currentVal = overrides[grp.id] ?? "";
          const entry = statusByGroup.get(grp.id);
          const isProbing = probingGroup === grp.id;
          const badge = formatStatusBadge(entry, currentVal, bridgePaused, isProbing);
          const installedGroupApps = getInstalledAppsForGroup(grp.id, apps);
          const isFailure = badge.state === "degraded" || badge.state === "failed";
          const canResetToMain = Boolean(currentVal) || Boolean(entry?.profile_id);
          const selectDisabled = isBusy || busyKey === `svc_route_${grp.id}` || isProbing;

          return (
            <div
              key={grp.id}
              className={`service-route-tile${isFailure ? " is-error" : ""}`}
            >
              <div className="service-route-head">
                <span className="service-route-title">{grp.label}</span>
                <span
                  className={badge.pillClass}
                  title={entry?.exit_ip ? `Выходной IP: ${entry.exit_ip}` : undefined}
                >
                  {badge.label}
                </span>
              </div>

              {installedGroupApps.length > 0 && (
                <div className="service-route-apps" aria-label={`Установленные приложения: ${grp.label}`}>
                  {installedGroupApps.map((app) => (
                    <span key={app.id} className="pill service-route-app-pill">
                      {app.display_name}
                    </span>
                  ))}
                </div>
              )}

              <span className="service-route-hint">{grp.hint}</span>

              <div className="service-route-controls">
                <select
                  className="select"
                  aria-label={`Маршрут для ${grp.label}`}
                  value={currentVal}
                  disabled={selectDisabled}
                  onChange={(e) => onChangeOverride(grp.id, e.target.value || null)}
                >
                  <option value="">Как основной профиль</option>
                  <option value="smart-dns-only">Только Smart DNS (текущий провайдер)</option>
                  <option value="builtin-warp">Cloudflare WARP (встроенный)</option>
                  {customProfiles.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.kind_label})
                    </option>
                  ))}
                </select>
                {onProbeGroup && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Проверить маршрут для ${grp.label}`}
                    disabled={isBusy || probingGroup !== null}
                    onClick={() => onProbeGroup(grp.id)}
                  >
                    {isProbing ? "Проверка…" : "↻ Проверить"}
                  </button>
                )}
              </div>

              {isFailure && (
                <div className="service-route-alert">
                  <span className="service-route-alert-text">{badge.failureReason}</span>
                  {canResetToMain && (
                    <button
                      type="button"
                      className="btn btn-sm btn-warn"
                      disabled={selectDisabled}
                      onClick={() => onChangeOverride(grp.id, null)}
                    >
                      Сбросить на основной
                    </button>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </section>
  );
}

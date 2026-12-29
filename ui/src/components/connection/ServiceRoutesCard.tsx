import { HelpTip } from "../HelpTip";
import type {
  AiServiceGroup,
  AppEntry,
  DnsServerConfig,
  DpiStrategy,
  ProxyProfileView,
  ServiceRouteStatusEntry,
} from "../../types/backend";
import {
  decodeServiceRouteSelection,
  encodeServiceRouteSelection,
  filterCustomProfiles,
  formatServiceRouteStatusBadge,
  getSmartDnsChoices,
  SERVICE_GROUPS,
  SMART_DNS_PREFIX,
} from "../../utils/serviceRoutes";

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

interface ServiceRoutesCardProps {
  profiles: ProxyProfileView[];
  dnsServers?: DnsServerConfig[];
  overrides: Partial<Record<AiServiceGroup, string>>;
  dnsOverrides?: Partial<Record<AiServiceGroup, string>>;
  statuses?: ServiceRouteStatusEntry[];
  apps?: AppEntry[];
  bridgePaused?: boolean;
  isBusy: boolean;
  busyKey: string | null;
  probingGroup?: AiServiceGroup | null;
  autoRoutingGroup?: AiServiceGroup | null;
  onChangeOverride: (group: AiServiceGroup, profileId: string | null) => void;
  onChangeRouteConfig?: (
    group: AiServiceGroup,
    profileId: string | null,
    dnsServerId: string | null,
    dpiStrategy?: DpiStrategy | null,
  ) => void;
  onProbeGroup?: (group: AiServiceGroup) => void;
  onAutoRouteGroup?: (group: AiServiceGroup) => void;
}

export function ServiceRoutesCard({
  profiles,
  dnsServers,
  overrides,
  dnsOverrides = {},
  statuses,
  apps,
  bridgePaused = false,
  isBusy,
  busyKey,
  probingGroup = null,
  autoRoutingGroup = null,
  onChangeOverride,
  onChangeRouteConfig,
  onProbeGroup,
  onAutoRouteGroup,
}: ServiceRoutesCardProps) {
  const customProfiles = filterCustomProfiles(profiles);
  const smartDnsChoices = getSmartDnsChoices(dnsServers);
  const activeCount = SERVICE_GROUPS.filter((g) => Boolean(overrides[g.id])).length;
  const statusByGroup = new Map<AiServiceGroup, ServiceRouteStatusEntry>();
  for (const s of statuses ?? []) {
    statusByGroup.set(s.group, s);
  }

  const handleSelectChange = (group: AiServiceGroup, rawValue: string) => {
    const { profileId, dnsServerId } = decodeServiceRouteSelection(rawValue);
    if (onChangeRouteConfig) {
      onChangeRouteConfig(group, profileId, dnsServerId, null);
    } else {
      onChangeOverride(group, profileId);
    }
  };

  return (
    <section className="card" aria-label="Маршрут по сервисам">
      <div className="card-header">
        <div>
          <h3 className="card-title field-label-inline" style={{ fontSize: 14 }}>
            <span>Раздельные маршруты по ИИ-сервисам (один порт моста)</span>
            <HelpTip
              label="Как работают независимые маршруты по сервисам"
              text="Позволяет пустить, например, Google / Antigravity через встроенный WARP MASQUE, а OpenAI / Codex — через Smart DNS · Lunemi, не меняя порт :18080 в приложениях. Домены входа автоматически привязываются к маршруту своего провайдера."
            />
          </h3>
          <p className="card-subtitle">
            По умолчанию все сервисы идут через основной активный профиль.{" "}
            {activeCount > 0 ? `Задано отдельных маршрутов: ${activeCount}.` : ""}
          </p>
        </div>
        {onAutoRouteGroup && (
          <div className="field-label-inline">
            <span style={{ fontSize: 11.5, color: "var(--muted)" }}>Автоподбор для группы</span>
            <HelpTip
              align="right"
              label="Что делает кнопка «Авто» для группы"
              text="Автоматически подбирает рабочий маршрут (личный узел, WARP MASQUE или Smart DNS × DPI) только для выбранного ИИ-сервиса, не трогая остальные группы."
            />
          </div>
        )}
      </div>

      <div className="service-routes-grid">
        {SERVICE_GROUPS.map((grp) => {
          const currentProfile = overrides[grp.id] ?? null;
          const currentDns = dnsOverrides[grp.id] ?? null;
          const currentVal = encodeServiceRouteSelection(currentProfile, currentDns);
          const entry = statusByGroup.get(grp.id);
          const isProbing = probingGroup === grp.id;
          const isAutoRouting = autoRoutingGroup === grp.id;
          const badge = formatServiceRouteStatusBadge(
            entry,
            currentVal,
            bridgePaused,
            isProbing || isAutoRouting,
          );
          const installedGroupApps = getInstalledAppsForGroup(grp.id, apps);
          const isFailure = badge.state === "degraded" || badge.state === "failed";
          const canResetToMain = Boolean(currentProfile) || Boolean(entry?.profile_id);
          const selectDisabled =
            isBusy || busyKey === `svc_route_${grp.id}` || isProbing || isAutoRouting;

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
                  onChange={(e) => handleSelectChange(grp.id, e.target.value)}
                >
                  <option value="">Как основной профиль</option>
                  <option value="builtin-warp">WARP MASQUE (встроенный)</option>
                  <option value="smart-dns-only">Только Smart DNS (текущий провайдер)</option>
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
                {onAutoRouteGroup && (
                  <button
                    type="button"
                    className="btn btn-sm btn-gold-soft"
                    aria-label={`Автоподбор маршрута для ${grp.label}`}
                    disabled={isBusy || probingGroup !== null || autoRoutingGroup !== null}
                    onClick={() => onAutoRouteGroup(grp.id)}
                  >
                    {isAutoRouting ? "Подбор…" : "Авто"}
                  </button>
                )}
                {onProbeGroup && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    aria-label={`Проверить маршрут для ${grp.label}`}
                    disabled={isBusy || probingGroup !== null || autoRoutingGroup !== null}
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
                      onClick={() =>
                        onChangeRouteConfig
                          ? onChangeRouteConfig(grp.id, null, null, null)
                          : onChangeOverride(grp.id, null)
                      }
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

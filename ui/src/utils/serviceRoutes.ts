import type {
  AiService,
  AiServiceGroup,
  AppEntry,
  DnsServerConfig,
  ProxyProfileView,
  RouteStateSnapshot,
  ServiceRouteHealthState,
  ServiceRouteStatusEntry,
} from "../types/backend";
import { humanizeMessage } from "./humanizeError";
import { formatCountryBadge, formatLatency, isBuiltInWarpProfile } from "./uiHelpers";

export interface ServiceGroupMeta {
  id: AiServiceGroup;
  label: string;
  shortLabel: string;
  hint: string;
}

export const SERVICE_GROUPS: readonly ServiceGroupMeta[] = [
  {
    id: "google",
    label: "Google / Antigravity / Gemini",
    shortLabel: "Google / AG",
    hint: "Antigravity, Gemini, AI Studio, Flow и домены входа Google",
  },
  {
    id: "open_ai",
    label: "OpenAI / ChatGPT / Codex",
    shortLabel: "OpenAI / Codex",
    hint: "api.openai.com, chatgpt.com и авторизация OpenAI",
  },
  {
    id: "anthropic",
    label: "Anthropic / Claude",
    shortLabel: "Claude",
    hint: "api.anthropic.com и claude.ai",
  },
  {
    id: "cursor",
    label: "Cursor",
    shortLabel: "Cursor",
    hint: "api2.cursor.sh и cursor.com",
  },
];

export const BUILTIN_SMART_DNS_PICKS: ReadonlyArray<{ id: string; shortName: string }> = [
  { id: "lunemi-doh", shortName: "Lunemi" },
  { id: "magicdns", shortName: "MagicDNS" },
  { id: "geohide", shortName: "GeoHide" },
  { id: "pereval", shortName: "Pereval" },
  { id: "comss", shortName: "Comss" },
];

export const SMART_DNS_PREFIX = "smart-dns::";

export function serviceToGroup(service: AiService): AiServiceGroup {
  switch (service) {
    case "antigravity":
    case "gemini":
      return "google";
    case "codex":
      return "open_ai";
    case "claude":
      return "anthropic";
    case "cursor":
      return "cursor";
  }
}

export function appToServiceGroup(app: Pick<AppEntry, "family">): AiServiceGroup | null {
  switch (app.family) {
    case "antigravity":
    case "gemini":
      return "google";
    case "codex":
      return "open_ai";
    case "claude":
      return "anthropic";
    case "cursor":
      return "cursor";
    default:
      return null;
  }
}

export function formatServiceGroupShort(group: AiServiceGroup): string {
  return SERVICE_GROUPS.find((g) => g.id === group)?.shortLabel ?? group;
}

export function getSmartDnsChoices(
  dnsServers?: DnsServerConfig[],
): Array<{ id: string; shortName: string }> {
  const byId = new Map<string, string>();
  for (const pick of BUILTIN_SMART_DNS_PICKS) {
    byId.set(pick.id, pick.shortName);
  }
  for (const srv of dnsServers ?? []) {
    if (srv.routing_scope.scope === "fallback_only") continue;
    if (!byId.has(srv.id)) {
      byId.set(srv.id, srv.name.replace(/\s*\(DoH\)$/i, ""));
    }
  }
  return Array.from(byId.entries()).map(([id, shortName]) => ({ id, shortName }));
}

export function encodeServiceRouteSelection(
  profileId: string | null | undefined,
  dnsServerId: string | null | undefined,
): string {
  if (!profileId) return "";
  if (profileId === "smart-dns-only" && dnsServerId) {
    return `${SMART_DNS_PREFIX}${dnsServerId}`;
  }
  return profileId;
}

export function decodeServiceRouteSelection(value: string): {
  profileId: string | null;
  dnsServerId: string | null;
} {
  if (!value) {
    return { profileId: null, dnsServerId: null };
  }
  if (value.startsWith(SMART_DNS_PREFIX)) {
    const dnsId = value.slice(SMART_DNS_PREFIX.length).trim();
    return {
      profileId: "smart-dns-only",
      dnsServerId: dnsId || null,
    };
  }
  return { profileId: value, dnsServerId: null };
}

export function filterCustomProfiles(profiles: ProxyProfileView[]): ProxyProfileView[] {
  return profiles.filter(
    (p) =>
      p.id !== "public-pool" &&
      p.id !== "smart-dns-only" &&
      p.id !== "direct" &&
      !isBuiltInWarpProfile(p),
  );
}

export function resolveDnsShortName(
  dnsId: string | null | undefined,
  dnsServers?: DnsServerConfig[],
): string | null {
  if (!dnsId) return null;
  const builtIn = BUILTIN_SMART_DNS_PICKS.find((p) => p.id === dnsId);
  if (builtIn) return builtIn.shortName;
  const found = dnsServers?.find((d) => d.id === dnsId);
  if (found) return found.name.replace(/\s*\(DoH\)$/i, "");
  return dnsId;
}

export function formatActiveRouteBadgeForApp(
  app: AppEntry,
  route: RouteStateSnapshot,
  overrides: Partial<Record<AiServiceGroup, string>>,
  dnsOverrides: Partial<Record<AiServiceGroup, string>>,
  profiles: ProxyProfileView[],
  dnsServers?: DnsServerConfig[],
  activeDnsId?: string | null,
): string {
  const group = appToServiceGroup(app);
  const overrideProfileId = group ? overrides[group] : undefined;
  const overrideDnsId = group ? dnsOverrides[group] : undefined;

  if (overrideProfileId) {
    return formatRouteIdLabel(overrideProfileId, overrideDnsId ?? activeDnsId, profiles, dnsServers);
  }
  if (route.active_profile_id) {
    return formatRouteIdLabel(
      route.active_profile_id,
      activeDnsId,
      profiles,
      dnsServers,
      route.active_profile_name,
    );
  }
  return route.active_profile_name || route.target_label || "Основной";
}

export function formatRouteIdLabel(
  profileId: string,
  dnsServerId?: string | null,
  profiles?: ProxyProfileView[],
  dnsServers?: DnsServerConfig[],
  fallbackName?: string,
): string {
  if (profileId === "builtin-warp") {
    return "WARP MASQUE";
  }
  if (profileId === "smart-dns-only" || profileId === "smart-dns") {
    const dnsName = resolveDnsShortName(dnsServerId, dnsServers);
    return dnsName ? `Smart DNS · ${dnsName}` : "Smart DNS";
  }
  if (profileId === "direct") {
    return "Direct + DPI";
  }
  if (profileId === "public-pool") {
    return "Публичный пул";
  }
  const found = profiles?.find((p) => p.id === profileId);
  if (found) return found.name;
  return fallbackName || profileId;
}

export function formatServiceRouteStatusBadge(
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
  if (currentVal === "smart-dns-only" || currentVal.startsWith(SMART_DNS_PREFIX)) {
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

import type {
  AiService,
  AppEntry,
  AppFamily,
  DnsBenchRow,
  DnsProtocol,
  DnsRoutingScope,
  DnsServerConfig,
  DnsVerdict,
  DomainRule,
  DpiStrategy,
  LogEntry,
  LogLevel,
  NodeStabilityEntry,
  ProbeFailureKind,
  ProxyProfileView,
  RouteTier,
} from "../types/backend";

export type ValidationResult<T> = { ok: true; value: T } | { ok: false; error: string };

export interface CustomDnsFormInput {
  id?: string;
  existingIds?: string[];
  name: string;
  protocol: DnsProtocol;
  endpoint: string;
  bootstrapIpsText: string;
  portText: string;
  sniOverride: string;
  useDpiDesync?: boolean;
  scopeKind: "global_ai_domains" | "specific_domains" | "fallback_only";
  scopeDomainsText: string;
}

export interface LogFilter {
  level: LogLevel | "ALL";
  subsystem: string;
  query: string;
}

export interface VlessFormInput {
  name: string;
  uuid: string;
  host: string;
  port: number;
  transport: "tcp" | "grpc" | "xhttp" | "ws" | "httpupgrade";
  security: "none" | "tls" | "reality";
  flow: string;
  sni: string;
  fp: string;
  pbk: string;
  sid: string;
  spx: string;
  alpn: string;
  path: string;
  hostHeader: string;
  xhttpMode: "auto" | "packet-up" | "stream-up" | "stream-one";
  grpcServiceName: string;
  grpcMode: "gun" | "multi";
  allowInsecure: boolean;
}

export function parseLinesOrCsv(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of text.split(/[\r\n,;]+/)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
  }
  return true;
}

function stripIpv6Brackets(ip: string): string | null {
  const trimmed = ip.trim();
  if (trimmed.startsWith("[") || trimmed.endsWith("]")) {
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      return trimmed.slice(1, -1);
    }
    return null;
  }
  return trimmed;
}

function parseIpv6Groups(ip: string): number[] | null {
  const raw = stripIpv6Brackets(ip);
  if (!raw || !raw.includes(":") || raw.includes(":::")) return null;

  const doubleParts = raw.split("::");
  if (doubleParts.length > 2) return null;
  const hasCompression = doubleParts.length === 2;

  const leftTokens = doubleParts[0] ? doubleParts[0].split(":") : [];
  const rightTokens = hasCompression && doubleParts[1] ? doubleParts[1].split(":") : [];

  const parseSegmentList = (tokens: string[], allowTrailingIpv4: boolean): number[] | null => {
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;
      if (allowTrailingIpv4 && i === tokens.length - 1 && token.includes(".")) {
        if (!isValidIpv4(token)) return null;
        const octets = token.split(".").map(Number);
        out.push((octets[0] << 8) | octets[1]);
        out.push((octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  const leftNums = parseSegmentList(leftTokens, !hasCompression);
  if (!leftNums) return null;
  const rightNums = parseSegmentList(rightTokens, hasCompression);
  if (!rightNums) return null;

  const total = leftNums.length + rightNums.length;
  if (hasCompression) {
    if (total >= 8) return null;
    const missing = 8 - total;
    return [...leftNums, ...Array<number>(missing).fill(0), ...rightNums];
  }
  if (total !== 8) return null;
  return leftNums;
}

export function isValidIpv6(ip: string): boolean {
  return parseIpv6Groups(ip) !== null;
}

export function isValidIp(ip: string): boolean {
  return isValidIpv4(ip) || isValidIpv6(ip);
}

export function isLoopbackOrUnspecifiedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  if (isValidIpv4(trimmed)) {
    const octets = trimmed.split(".").map(Number);
    return (
      octets[0] === 127 ||
      (octets[0] === 0 && octets[1] === 0 && octets[2] === 0 && octets[3] === 0)
    );
  }
  const groups = parseIpv6Groups(ip);
  if (groups) {
    const allZero = groups.every((g) => g === 0);
    if (allZero) return true;
    const isV6Loopback =
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0 &&
      groups[6] === 0 &&
      groups[7] === 1;
    if (isV6Loopback) return true;

    // IPv4-mapped IPv6: ::ffff:a.b.c.d (0:0:0:0:0:ffff:XXYY:ZZWW)
    const isIpv4Mapped =
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0xffff;
    if (isIpv4Mapped) {
      const o0 = (groups[6] >> 8) & 0xff;
      const o1 = groups[6] & 0xff;
      const o2 = (groups[7] >> 8) & 0xff;
      const o3 = groups[7] & 0xff;
      return o0 === 127 || (o0 === 0 && o1 === 0 && o2 === 0 && o3 === 0);
    }
  }
  return false;
}

let customDnsIdSeq = 0;

function generateUniqueCustomDnsId(slug: string, existingIds?: string[]): string {
  const base = `custom-${slug || "dns"}`;
  const taken = new Set(existingIds ?? []);
  const makeSuffix = (): string => {
    customDnsIdSeq += 1;
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
      return crypto.randomUUID().slice(0, 8);
    }
    return `${Date.now().toString(36)}-${customDnsIdSeq.toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  };
  let candidate = `${base}-${makeSuffix()}`;
  while (taken.has(candidate)) {
    candidate = `${base}-${makeSuffix()}`;
  }
  return candidate;
}

export function validateCustomDnsInput(
  input: CustomDnsFormInput,
): ValidationResult<DnsServerConfig> {
  const name = input.name.trim();
  if (!name) {
    return { ok: false, error: "Укажите название DNS-сервера." };
  }

  const endpoint = input.endpoint.trim();
  if (!endpoint) {
    return { ok: false, error: "Укажите адрес (URL или хост/IP) DNS-сервера." };
  }

  if (input.protocol === "doh") {
    let parsed: URL;
    try {
      parsed = new URL(endpoint);
    } catch {
      return { ok: false, error: "Для DoH требуется корректный HTTPS URL (например, https://dns.example.com/dns-query)." };
    }
    if (parsed.protocol !== "https:") {
      return { ok: false, error: "DoH-адрес должен начинаться с https://." };
    }
    if (!parsed.hostname) {
      return { ok: false, error: "В DoH URL отсутствует имя хоста." };
    }
  } else if (input.protocol === "dot" || input.protocol === "doq") {
    const stripped = endpoint.replace(/^(tls|quic):\/\//i, "");
    if (!stripped || /\s/.test(stripped)) {
      return { ok: false, error: "Укажите корректный хост или URI (tls:// или quic://) без пробелов." };
    }
  } else if (input.protocol === "udp" || input.protocol === "tcp") {
    const stripped = endpoint.replace(/^(udp|tcp):\/\//i, "");
    if (!stripped || /\s/.test(stripped)) {
      return { ok: false, error: "Укажите корректный IP-адрес или хост DNS без пробелов." };
    }
  }

  const rawBootstrapIps = parseLinesOrCsv(input.bootstrapIpsText);
  const bootstrapIps: string[] = [];
  const seenIps = new Set<string>();
  for (const ip of rawBootstrapIps) {
    if (!isValidIp(ip)) {
      return { ok: false, error: `Некорректный Bootstrap IP-адрес: «${ip}». Укажите IPv4 или IPv6.` };
    }
    const normalized = isValidIpv6(ip) ? (stripIpv6Brackets(ip) ?? ip.trim()) : ip.trim();
    if (!seenIps.has(normalized)) {
      seenIps.add(normalized);
      bootstrapIps.push(normalized);
    }
  }

  let port: number | null = null;
  const portRaw = input.portText.trim();
  if (portRaw) {
    if (!/^\d+$/.test(portRaw)) {
      return { ok: false, error: "Порт должен быть целым числом от 1 до 65535." };
    }
    const parsedPort = Number(portRaw);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      return { ok: false, error: "Порт должен быть в диапазоне 1–65535." };
    }
    port = parsedPort;
  }

  let routing_scope: DnsRoutingScope;
  if (input.scopeKind === "specific_domains") {
    const domains = parseLinesOrCsv(input.scopeDomainsText).map((d) => d.toLowerCase());
    if (domains.length === 0) {
      return { ok: false, error: "Для области «Свои домены» укажите хотя бы один домен." };
    }
    routing_scope = { scope: "specific_domains", domains };
  } else if (input.scopeKind === "fallback_only") {
    routing_scope = { scope: "fallback_only" };
  } else {
    routing_scope = { scope: "global_ai_domains" };
  }

  const sniTrimmed = input.sniOverride.trim();
  const slug = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  const id = input.id?.trim() || generateUniqueCustomDnsId(slug, input.existingIds);

  return {
    ok: true,
    value: {
      id,
      name,
      protocol: input.protocol,
      endpoint,
      bootstrap_ips: bootstrapIps,
      port,
      sni_override: sniTrimmed ? sniTrimmed : null,
      use_dpi_desync: Boolean(input.useDpiDesync),
      routing_scope,
      built_in: false,
    },
  };
}

export function validateManualAdapterDnsIps(
  ipv4List: string[],
  ipv6List: string[],
): ValidationResult<{ ipv4: string[]; ipv6: string[] }> {
  const ipv4 = ipv4List.map((s) => s.trim()).filter(Boolean);
  const rawIpv6 = ipv6List.map((s) => s.trim()).filter(Boolean);

  if (ipv4.length === 0 && rawIpv6.length === 0) {
    return {
      ok: false,
      error: "Укажите хотя бы один удалённый IPv4 или IPv6 адрес DNS.",
    };
  }

  for (const ip of ipv4) {
    if (!isValidIpv4(ip)) {
      return { ok: false, error: `Некорректный IPv4 адрес: «${ip}».` };
    }
    if (isLoopbackOrUnspecifiedIp(ip)) {
      return {
        ok: false,
        error: `Адрес «${ip}» запрещён для ручной настройки адаптера (нельзя указывать loopback 127.x.x.x или 0.0.0.0).`,
      };
    }
  }

  const ipv6: string[] = [];
  for (const ip of rawIpv6) {
    if (!isValidIpv6(ip)) {
      return { ok: false, error: `Некорректный IPv6 адрес: «${ip}».` };
    }
    const normalized = stripIpv6Brackets(ip) ?? ip;
    if (isLoopbackOrUnspecifiedIp(normalized)) {
      return {
        ok: false,
        error: `Адрес «${ip}» запрещён для ручной настройки адаптера (нельзя указывать ::1, :: или IPv4-mapped loopback).`,
      };
    }
    ipv6.push(normalized);
  }

  return { ok: true, value: { ipv4, ipv6 } };
}

const VERDICT_RANK: Record<DnsVerdict, number> = {
  good: 0,
  slow: 1,
  flaky: 2,
  bogus: 3,
  dead: 4,
};

export function sortDnsRowsByLatency(rows: DnsBenchRow[]): DnsBenchRow[] {
  return [...rows].sort((a, b) => {
    const rankDiff = VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict];
    if (rankDiff !== 0) return rankDiff;

    const aBogus = a.bogus ? 1 : 0;
    const bBogus = b.bogus ? 1 : 0;
    if (aBogus !== bBogus) return aBogus - bBogus;

    const aRtt = a.rtt_median_ms ?? Number.MAX_SAFE_INTEGER;
    const bRtt = b.rtt_median_ms ?? Number.MAX_SAFE_INTEGER;
    if (aRtt !== bRtt) return aRtt - bRtt;

    return b.availability - a.availability;
  });
}

export function filterLogs(entries: LogEntry[], filter: LogFilter): LogEntry[] {
  const q = filter.query.trim().toLowerCase();
  const sub = filter.subsystem.trim();

  return entries.filter((entry) => {
    if (filter.level !== "ALL" && entry.level !== filter.level) {
      return false;
    }
    if (sub && sub !== "ALL" && entry.subsystem.toLowerCase() !== sub.toLowerCase()) {
      return false;
    }
    if (q) {
      const hay = `${entry.level} ${entry.subsystem} ${entry.message}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function hasVlessConnectionParamsChanged(
  current: VlessFormInput,
  initial: VlessFormInput,
): boolean {
  return (
    current.host.trim() !== initial.host.trim() ||
    Number(current.port) !== Number(initial.port) ||
    current.transport !== initial.transport ||
    current.security !== initial.security ||
    current.sni.trim() !== initial.sni.trim() ||
    current.flow.trim() !== initial.flow.trim() ||
    current.fp.trim() !== initial.fp.trim() ||
    current.pbk.trim() !== initial.pbk.trim() ||
    current.sid.trim() !== initial.sid.trim() ||
    current.spx.trim() !== initial.spx.trim() ||
    current.path.trim() !== initial.path.trim() ||
    current.xhttpMode !== initial.xhttpMode ||
    current.hostHeader.trim() !== initial.hostHeader.trim() ||
    current.grpcServiceName.trim() !== initial.grpcServiceName.trim() ||
    current.grpcMode !== initial.grpcMode ||
    current.alpn.trim() !== initial.alpn.trim() ||
    current.allowInsecure !== initial.allowInsecure
  );
}

export function buildVlessUriFromForm(
  form: VlessFormInput,
): { ok: true; uri: string } | { ok: false; error: string } {
  const uuid = form.uuid.trim();
  const host = form.host.trim();
  const port = Number(form.port);

  if (!uuid) {
    return { ok: false, error: "Укажите UUID для профиля VLESS." };
  }
  if (/\s/.test(uuid)) {
    return { ok: false, error: "UUID не должен содержать пробелы." };
  }
  if (!host || /\s/.test(host)) {
    return { ok: false, error: "Укажите корректный хост или IP сервера." };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: "Порт должен быть в диапазоне 1–65535." };
  }

  if (form.security === "reality" && !form.pbk.trim()) {
    return { ok: false, error: "Для REALITY обязательно укажите публичный ключ (pbk)." };
  }
  if (form.security === "reality" && !form.sni.trim()) {
    return { ok: false, error: "Для REALITY укажите SNI (например, www.microsoft.com)." };
  }

  const params = new URLSearchParams();
  params.set("encryption", "none");
  params.set("type", form.transport);
  params.set("security", form.security);

  if (
    form.transport === "tcp" &&
    (form.security === "tls" || form.security === "reality") &&
    form.flow.trim()
  ) {
    params.set("flow", form.flow.trim());
  }

  if (form.security === "tls" || form.security === "reality") {
    if (form.sni.trim()) params.set("sni", form.sni.trim());
    if (form.fp.trim()) params.set("fp", form.fp.trim());
    const normalizedAlpn = form.alpn
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .join(",");
    if (normalizedAlpn) params.set("alpn", normalizedAlpn);
  }

  if (form.security === "reality") {
    params.set("pbk", form.pbk.trim());
    if (form.sid.trim()) params.set("sid", form.sid.trim());
    if (form.spx.trim()) params.set("spx", form.spx.trim());
  }

  if (form.security === "tls" && form.allowInsecure) {
    params.set("allowInsecure", "1");
  }

  if (form.transport === "grpc") {
    if (form.grpcServiceName.trim()) {
      params.set("serviceName", form.grpcServiceName.trim());
    }
    if (form.grpcMode) {
      params.set("mode", form.grpcMode);
    }
  } else if (form.transport === "xhttp") {
    if (form.path.trim()) params.set("path", form.path.trim());
    if (form.hostHeader.trim()) params.set("host", form.hostHeader.trim());
    if (form.xhttpMode) params.set("mode", form.xhttpMode);
  } else if (form.transport === "ws" || form.transport === "httpupgrade") {
    if (form.path.trim()) params.set("path", form.path.trim());
    if (form.hostHeader.trim()) params.set("host", form.hostHeader.trim());
  }

  const formattedHost =
    host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const remark = form.name.trim() ? `#${encodeURIComponent(form.name.trim())}` : "";
  const uri = `vless://${encodeURIComponent(uuid)}@${formattedHost}:${port}?${params.toString()}${remark}`;
  return { ok: true, uri };
}

const SUPPORTED_URI_PREFIXES = [
  "vpn://",
  "amneziawg://",
  "awg://",
  "wireguard://",
  "wg://",
  "vless://",
  "vmess://",
  "trojan://",
  "ss://",
  "socks4://",
  "socks4a://",
  "socks5://",
  "socks5h://",
  "socks5s://",
  "http://",
  "https://",
];

const SHORTHAND_SCHEME_PREFIX_RE = /^(?:https?|socks4a?|socks5[hs]?):(?![/]{2})/i;

function isValidShorthandHost(host: string): boolean {
  const trimmed = host.trim();
  if (!trimmed || /[\s/?#@]/.test(trimmed)) return false;
  if (isValidIp(trimmed)) return true;
  if (trimmed.toLowerCase() === "localhost") return true;
  if (
    !trimmed.includes(".") ||
    trimmed.startsWith(".") ||
    trimmed.endsWith(".") ||
    trimmed.includes("..")
  ) {
    return false;
  }
  const labels = trimmed.split(".");
  if (labels.some((lbl) => !lbl || lbl.startsWith("-") || lbl.endsWith("-") || !/^[a-zA-Z0-9-]+$/.test(lbl))) {
    return false;
  }
  return /[a-zA-Z]/.test(labels[labels.length - 1] ?? "");
}

function isValidShorthandHostPort(input: string): boolean {
  const trimmed = input.trim();
  if (!trimmed) return false;
  let host = "";
  let portStr = "";
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx <= 1 || trimmed[closeIdx + 1] !== ":") return false;
    host = trimmed.slice(1, closeIdx);
    portStr = trimmed.slice(closeIdx + 2);
    if (!isValidIpv6(host)) return false;
  } else {
    const colonIdx = trimmed.lastIndexOf(":");
    if (colonIdx <= 0) return false;
    host = trimmed.slice(0, colonIdx);
    portStr = trimmed.slice(colonIdx + 1);
    if (host.includes(":") || !isValidShorthandHost(host)) return false;
  }
  if (!/^\d{1,5}$/.test(portStr)) return false;
  const port = Number(portStr);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isShorthandProxyLine(line: string): boolean {
  // Strip optional trailing ` #remark` before checking structure.
  const remarkIdx = line.indexOf(" #");
  const candidate = (remarkIdx >= 0 ? line.slice(0, remarkIdx) : line).trim();
  if (!candidate || /\s/.test(candidate) || candidate.includes("://")) return false;

  const body = candidate.replace(SHORTHAND_SCHEME_PREFIX_RE, "").replace(/\/+$/, "");
  if (!body.includes(":")) return false;

  if (body.includes("@")) {
    const lastAt = body.lastIndexOf("@");
    if (lastAt > 0 && isValidShorthandHostPort(body.slice(lastAt + 1))) {
      return true;
    }
    const firstAt = body.indexOf("@");
    if (firstAt > 0 && firstAt < body.length - 1 && isValidShorthandHostPort(body.slice(0, firstAt))) {
      return true;
    }
  }

  if (isValidShorthandHostPort(body)) return true;

  if (body.startsWith("[")) {
    const closeIdx = body.indexOf("]");
    if (closeIdx <= 1 || body[closeIdx + 1] !== ":") return false;
    const host = body.slice(1, closeIdx);
    if (!isValidIpv6(host)) return false;
    const rest = body.slice(closeIdx + 2);
    const firstColon = rest.indexOf(":");
    if (firstColon <= 0) return false;
    const portStr = rest.slice(0, firstColon);
    const creds = rest.slice(firstColon + 1);
    const credColon = creds.indexOf(":");
    if (credColon <= 0 || !/^\d{1,5}$/.test(portStr)) return false;
    const port = Number(portStr);
    return Number.isInteger(port) && port >= 1 && port <= 65535;
  }

  const firstColon = body.indexOf(":");
  const secondColon = firstColon >= 0 ? body.indexOf(":", firstColon + 1) : -1;
  const thirdColon = secondColon >= 0 ? body.indexOf(":", secondColon + 1) : -1;
  if (firstColon <= 0 || secondColon <= firstColon + 1 || thirdColon <= secondColon + 1) {
    return false;
  }
  const host = body.slice(0, firstColon);
  const portStr = body.slice(firstColon + 1, secondColon);
  if (!isValidShorthandHost(host) || !/^\d{1,5}$/.test(portStr)) return false;
  const port = Number(portStr);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function isSupportedProxyUri(line: string): boolean {
  const lower = line.toLowerCase();
  return SUPPORTED_URI_PREFIXES.some((prefix) => lower.startsWith(prefix)) || isShorthandProxyLine(line);
}

/**
 * Extracts one or more proxy/Xray URIs from plain text, multi-line lists,
 * or base64-encoded subscription payloads.
 */
export function extractUrisFromPaste(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  if (trimmed.includes("[Interface]") && trimmed.includes("[Peer]")) {
    return [trimmed];
  }

  const directLines = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => isSupportedProxyUri(l));
  if (directLines.length > 0) {
    return directLines;
  }

  // Try base64 subscription decode if payload looks like base64 without scheme
  if (/^[A-Za-z0-9+/=_\-\r\n]+$/.test(trimmed)) {
    try {
      const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
      const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
      const binary = atob(normalized + pad);
      const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
      const decoded = new TextDecoder("utf-8").decode(bytes);
      const decodedLines = decoded
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => isSupportedProxyUri(l));
      if (decodedLines.length > 0) {
        return decodedLines;
      }
    } catch {
      // Fall through to returning raw input for backend error reporting
    }
  }

  return [trimmed];
}

export function formatLatency(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || Number.isNaN(ms)) return "—";
  return `${Math.round(ms)} мс`;
}

export function formatCountryBadge(country: string | null | undefined): string {
  if (!country || !country.trim()) return "—";
  return country.trim().toUpperCase();
}

export function formatTimestamp(ms: number): string {
  const d = new Date(ms);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function formatAppFamily(family: AppFamily): string {
  const map: Record<AppFamily, string> = {
    antigravity: "Antigravity",
    vs_code: "VS Code",
    cursor: "Cursor",
    windsurf: "Windsurf",
    vscodium: "VSCodium",
    codex: "Codex",
    claude: "Claude",
    gemini: "Gemini",
    open_code: "OpenCode",
    jet_brains: "JetBrains",
    git: "Git",
    custom: "Своё приложение",
  };
  return map[family] ?? family;
}

export function formatDnsVerdict(verdict: DnsVerdict): string {
  const map: Record<DnsVerdict, string> = {
    good: "Отличный",
    slow: "Медленный",
    flaky: "Нестабильный",
    bogus: "Подмена IP",
    dead: "Недоступен",
  };
  return map[verdict];
}

export function formatDnsScope(scope: DnsRoutingScope): string {
  if (scope.scope === "global_ai_domains") return "Все ИИ-домены";
  if (scope.scope === "fallback_only") return "Резервный";
  const count = scope.domains.length;
  if (count <= 2) return `Свои: ${scope.domains.join(", ")}`;
  return `Свои домены (${count})`;
}

export function formatDpiStrategy(strategy: DpiStrategy): string {
  switch (strategy.mode) {
    case "off":
      return "Выкл";
    case "auto_combo":
      return "AutoCombo";
    case "tls_record_split":
      return "TLS Record Split";
    case "tls_record_multi_chunk":
      return `TLS Multi-Chunk (${strategy.chunk_size} Б)`;
    case "tcp_multi_split":
      return `TCP Multi-Split (${strategy.delay_ms} мс)`;
    case "external_packet_engine":
      return `Внешний WinDivert (${strategy.preset})`;
  }
}

export function formatRouteTier(tier: RouteTier): string {
  const map: Record<RouteTier, string> = {
    current: "Текущий маршрут",
    private_profile: "Приватный профиль",
    direct_dpi: "Напрямую + DPI-обход",
    smart_dns_dpi: "Smart DNS + DPI-обход",
    built_in_warp: "Cloudflare WARP (AmneziaWG)",
    public_pool: "Публичный туннель",
  };
  return map[tier];
}

export function isBuiltInWarpProfile(
  profile: Pick<ProxyProfileView, "id" | "kind_label">,
): boolean {
  const id = profile.id.trim().toLowerCase();
  const kind = profile.kind_label.trim().toLowerCase();
  return (
    id === "builtin-warp" ||
    id === "built-in-warp" ||
    id === "built_in_warp" ||
    kind === "builtinwarp" ||
    kind === "built_in_warp"
  );
}

export function formatNodeStability(
  entry: NodeStabilityEntry | undefined,
): { label: string; tone: "success" | "warn" | "danger"; title: string } | null {
  if (!entry) return null;
  const has24h = entry.samples_24h > 0 && entry.uptime_24h_pct !== null && entry.uptime_24h_pct !== undefined;
  const has1h = entry.samples_1h > 0 && entry.uptime_1h_pct !== null && entry.uptime_1h_pct !== undefined;
  if (!has24h && !has1h) return null;

  const pct = has24h ? Math.round(entry.uptime_24h_pct as number) : Math.round(entry.uptime_1h_pct as number);
  const label = has24h ? `${pct}% · 24ч` : `${pct}% · 1ч`;
  const tone: "success" | "warn" | "danger" =
    pct >= 95 ? "success" : pct >= 75 ? "warn" : "danger";

  const titleParts: string[] = [];
  if (has24h) {
    titleParts.push(`${Math.round(entry.uptime_24h_pct as number)}% за 24ч (${entry.samples_24h} проб)`);
  }
  if (has1h) {
    titleParts.push(`${Math.round(entry.uptime_1h_pct as number)}% за 1ч (${entry.samples_1h} проб)`);
  }

  return {
    label,
    tone,
    title: `Стабильность узла: ${titleParts.join(", ")}`,
  };
}

export function formatServiceLabel(service: AiService): string {
  const map: Record<AiService, string> = {
    antigravity: "Antigravity",
    gemini: "Gemini",
    codex: "Codex / OpenAI",
    claude: "Claude",
    cursor: "Cursor",
  };
  return map[service];
}

export function formatDomainRulesText(rules: DomainRule[]): string {
  return rules
    .map((r) => {
      if (r.kind === "exact") return `exact:${r.pattern}`;
      if (r.kind === "keyword") return `keyword:${r.pattern}`;
      return r.pattern;
    })
    .join("\n");
}

export function parseDomainRulesText(text: string): DomainRule[] {
  const out: DomainRule[] = [];
  for (const raw of parseLinesOrCsv(text)) {
    if (raw.startsWith("exact:")) {
      const pattern = raw.slice("exact:".length).trim();
      if (pattern) out.push({ kind: "exact", pattern });
    } else if (raw.startsWith("keyword:")) {
      const pattern = raw.slice("keyword:".length).trim();
      if (pattern) out.push({ kind: "keyword", pattern });
    } else {
      out.push({ kind: "suffix", pattern: raw });
    }
  }
  return out;
}

export function formatProbeFailureKind(kind?: ProbeFailureKind | null): string | null {
  if (!kind) return null;
  const map: Record<ProbeFailureKind, string> = {
    dns: "DNS",
    tls: "TLS",
    timeout: "Таймаут",
    proxy_tunnel: "Прокси-туннель",
    geo_blocked: "Гео-блок",
    bot_challenge: "Антибот (Cloudflare)",
    policy_or_safety: "Политика / фильтр",
    subscription_or_quota: "Подписка / квота",
    redirect_mismatch: "Редирект",
    http_error: "HTTP / портал",
    unknown: "Неизвестно",
  };
  return map[kind] ?? null;
}

export function appNeedsSplitTunnel(
  app: Pick<AppEntry, "family" | "is_cli" | "is_msix">,
): boolean {
  return Boolean(app.is_cli || app.is_msix || app.family === "codex");
}

export function redactPreviewText(text: string): string {
  return text
    .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^\s/@]+)@/g, "$1[REDACTED]@")
    .replace(/vmess:\/\/[A-Za-z0-9+/=_-]+/g, "vmess://[REDACTED]")
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "[REDACTED_UUID]")
    .replace(/\b(pbk|sid|spx|password|pass|token|secret|auth|api_key)=([^\s&;"']+)/gi, "$1=[REDACTED]")
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED_TOKEN]");
}

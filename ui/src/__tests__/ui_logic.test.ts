import { describe, expect, it } from "vitest";
import type { DnsBenchRow, LogEntry } from "../types/backend";
import {
  buildVlessUriFromForm,
  filterLogs,
  sortDnsRowsByLatency,
  validateCustomDnsInput,
  validateManualAdapterDnsIps,
} from "../utils/uiHelpers";

describe("validateCustomDnsInput", () => {
  it("accepts valid DoH with IPv4 and IPv6 bootstrap IPs", () => {
    const res = validateCustomDnsInput({
      name: "My Custom DoH",
      protocol: "doh",
      endpoint: "https://dns.example.org/dns-query",
      bootstrapIpsText: "1.1.1.1, 2606:4700:4700::1111",
      portText: "443",
      sniOverride: "dns.example.org",
      scopeKind: "specific_domains",
      scopeDomainsText: "openai.com\nclaude.ai",
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.bootstrap_ips).toEqual(["1.1.1.1", "2606:4700:4700::1111"]);
      expect(res.value.port).toBe(443);
      expect(res.value.routing_scope).toEqual({
        scope: "specific_domains",
        domains: ["openai.com", "claude.ai"],
      });
    }
  });

  it("accepts valid DoT, DoQ, UDP, and TCP endpoints", () => {
    expect(
      validateCustomDnsInput({
        name: "DoT",
        protocol: "dot",
        endpoint: "tls://dns.example.org:853",
        bootstrapIpsText: "9.9.9.9",
        portText: "853",
        sniOverride: "",
        scopeKind: "global_ai_domains",
        scopeDomainsText: "",
      }).ok,
    ).toBe(true);

    expect(
      validateCustomDnsInput({
        name: "DoQ",
        protocol: "doq",
        endpoint: "quic://dns.adguard-dns.com:853",
        bootstrapIpsText: "94.140.14.14",
        portText: "",
        sniOverride: "",
        scopeKind: "fallback_only",
        scopeDomainsText: "",
      }).ok,
    ).toBe(true);

    expect(
      validateCustomDnsInput({
        name: "UDP",
        protocol: "udp",
        endpoint: "8.8.8.8",
        bootstrapIpsText: "",
        portText: "53",
        sniOverride: "",
        scopeKind: "global_ai_domains",
        scopeDomainsText: "",
      }).ok,
    ).toBe(true);

    expect(
      validateCustomDnsInput({
        name: "TCP",
        protocol: "tcp",
        endpoint: "2001:4860:4860::8888",
        bootstrapIpsText: "",
        portText: "53",
        sniOverride: "",
        scopeKind: "global_ai_domains",
        scopeDomainsText: "",
      }).ok,
    ).toBe(true);
  });

  it("rejects invalid DoH URL, invalid bootstrap IP, and empty specific_domains", () => {
    const badUrl = validateCustomDnsInput({
      name: "Bad DoH",
      protocol: "doh",
      endpoint: "http://insecure.example.com/dns-query",
      bootstrapIpsText: "",
      portText: "",
      sniOverride: "",
      scopeKind: "global_ai_domains",
      scopeDomainsText: "",
    });
    expect(badUrl.ok).toBe(false);

    const badIp = validateCustomDnsInput({
      name: "Bad IP",
      protocol: "doh",
      endpoint: "https://dns.example.com/dns-query",
      bootstrapIpsText: "999.1.2.3",
      portText: "",
      sniOverride: "",
      scopeKind: "global_ai_domains",
      scopeDomainsText: "",
    });
    expect(badIp.ok).toBe(false);

    const emptyDomains = validateCustomDnsInput({
      name: "Missing Domains",
      protocol: "doh",
      endpoint: "https://dns.example.com/dns-query",
      bootstrapIpsText: "",
      portText: "",
      sniOverride: "",
      scopeKind: "specific_domains",
      scopeDomainsText: "   ",
    });
    expect(emptyDomains.ok).toBe(false);
  });
});

describe("sortDnsRowsByLatency", () => {
  const row = (
    server_id: string,
    verdict: DnsBenchRow["verdict"],
    rtt_median_ms: number | null,
    bogus = false,
  ): DnsBenchRow => ({
    server_id,
    name: server_id,
    rtt_median_ms,
    tls_ms: rtt_median_ms ? rtt_median_ms + 10 : null,
    availability: verdict === "dead" ? 0 : 1,
    bogus,
    api_ok: verdict === "good" ? true : null,
    verdict,
    resolved_sample: [],
    detail: "",
  });

  it("ranks healthy lowest-RTT servers first and bogus/dead last", () => {
    const input: DnsBenchRow[] = [
      row("dead-one", "dead", null),
      row("bogus-fast", "bogus", 5, true),
      row("slow-one", "slow", 680),
      row("good-2", "good", 95),
      row("flaky-1", "flaky", 40),
      row("good-1", "good", 28),
    ];

    const sorted = sortDnsRowsByLatency(input);
    expect(sorted.map((r) => r.server_id)).toEqual([
      "good-1",
      "good-2",
      "slow-one",
      "flaky-1",
      "bogus-fast",
      "dead-one",
    ]);
  });
});

describe("filterLogs", () => {
  const logs: LogEntry[] = [
    {
      id: 1,
      timestamp_ms: 1700000000000,
      level: "INFO",
      subsystem: "Proxy",
      message: "Bridge bound to 127.0.0.1:18080",
    },
    {
      id: 2,
      timestamp_ms: 1700000001000,
      level: "WARN",
      subsystem: "DNS",
      message: "Resolver timeout on Malw.link",
    },
    {
      id: 3,
      timestamp_ms: 1700000002000,
      level: "ERROR",
      subsystem: "Xray",
      message: "VLESS Reality handshake failed",
    },
    {
      id: 4,
      timestamp_ms: 1700000003000,
      level: "DEBUG",
      subsystem: "DNS",
      message: "Cached answer for api.openai.com",
    },
  ];

  it("filters by level, subsystem, and case-insensitive search query", () => {
    expect(filterLogs(logs, { level: "ERROR", subsystem: "ALL", query: "" }).map((l) => l.id)).toEqual([
      3,
    ]);
    expect(filterLogs(logs, { level: "ALL", subsystem: "DNS", query: "" }).map((l) => l.id)).toEqual([
      2, 4,
    ]);
    expect(
      filterLogs(logs, { level: "ALL", subsystem: "ALL", query: "REALITY" }).map((l) => l.id),
    ).toEqual([3]);
    expect(
      filterLogs(logs, { level: "DEBUG", subsystem: "DNS", query: "OPENAI" }).map((l) => l.id),
    ).toEqual([4]);
  });
});

describe("buildVlessUriFromForm", () => {
  it("builds valid VLESS Reality Vision URI", () => {
    const res = buildVlessUriFromForm({
      name: "EU Reality",
      uuid: "11111111-2222-3333-4444-555555555555",
      host: "edge.example.com",
      port: 443,
      transport: "tcp",
      security: "reality",
      flow: "xtls-rprx-vision",
      sni: "www.microsoft.com",
      fp: "chrome",
      pbk: "PublicKeyBase64Value",
      sid: "a1b2c3",
      spx: "/",
      alpn: "h2,http/1.1",
      path: "",
      hostHeader: "",
      xhttpMode: "auto",
      grpcServiceName: "",
      grpcMode: "gun",
      allowInsecure: false,
    });

    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.uri).toContain("vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?");
      expect(res.uri).toContain("security=reality");
      expect(res.uri).toContain("flow=xtls-rprx-vision");
      expect(res.uri).toContain("pbk=PublicKeyBase64Value");
      expect(res.uri).toContain("sid=a1b2c3");
      expect(res.uri).toContain("fp=chrome");
      expect(res.uri).toContain("#EU%20Reality");
    }
  });

  it("builds valid VLESS gRPC and XHTTP/SplitHTTP URIs", () => {
    const grpc = buildVlessUriFromForm({
      name: "gRPC Node",
      uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      host: "grpc.example.com",
      port: 443,
      transport: "grpc",
      security: "tls",
      flow: "",
      sni: "grpc.example.com",
      fp: "firefox",
      pbk: "",
      sid: "",
      spx: "",
      alpn: "h2",
      path: "",
      hostHeader: "",
      xhttpMode: "auto",
      grpcServiceName: "ai-grpc-svc",
      grpcMode: "multi",
      allowInsecure: false,
    });
    expect(grpc.ok).toBe(true);
    if (grpc.ok) {
      expect(grpc.uri).toContain("type=grpc");
      expect(grpc.uri).toContain("serviceName=ai-grpc-svc");
      expect(grpc.uri).toContain("mode=multi");
    }

    const xhttp = buildVlessUriFromForm({
      name: "XHTTP Node",
      uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      host: "xhttp.example.com",
      port: 443,
      transport: "xhttp",
      security: "reality",
      flow: "",
      sni: "www.cloudflare.com",
      fp: "chrome",
      pbk: "XhttpRealityKey",
      sid: "0102",
      spx: "/init",
      alpn: "",
      path: "/xhttp-path",
      hostHeader: "cdn.example.com",
      xhttpMode: "packet-up",
      grpcServiceName: "",
      grpcMode: "gun",
      allowInsecure: false,
    });
    expect(xhttp.ok).toBe(true);
    if (xhttp.ok) {
      expect(xhttp.uri).toContain("type=xhttp");
      expect(xhttp.uri).toContain("path=%2Fxhttp-path");
      expect(xhttp.uri).toContain("host=cdn.example.com");
      expect(xhttp.uri).toContain("mode=packet-up");
      expect(xhttp.uri).toContain("pbk=XhttpRealityKey");
    }
  });

  it("rejects Reality without pbk", () => {
    const res = buildVlessUriFromForm({
      name: "Missing PBK",
      uuid: "11111111-2222-3333-4444-555555555555",
      host: "edge.example.com",
      port: 443,
      transport: "tcp",
      security: "reality",
      flow: "xtls-rprx-vision",
      sni: "www.microsoft.com",
      fp: "chrome",
      pbk: "   ",
      sid: "",
      spx: "",
      alpn: "",
      path: "",
      hostHeader: "",
      xhttpMode: "auto",
      grpcServiceName: "",
      grpcMode: "gun",
      allowInsecure: false,
    });
    expect(res.ok).toBe(false);
  });
});

describe("validateManualAdapterDnsIps", () => {
  it("rejects loopback IPv4 and IPv6 addresses", () => {
    expect(validateManualAdapterDnsIps(["127.0.0.1"], []).ok).toBe(false);
    expect(validateManualAdapterDnsIps(["127.0.0.53"], []).ok).toBe(false);
    expect(validateManualAdapterDnsIps([], ["::1"]).ok).toBe(false);
    expect(validateManualAdapterDnsIps(["0.0.0.0"], []).ok).toBe(false);
    expect(validateManualAdapterDnsIps([], []).ok).toBe(false);
  });

  it("accepts valid remote IPv4 and IPv6 DNS addresses", () => {
    const res = validateManualAdapterDnsIps(["1.1.1.1", "8.8.8.8"], ["2606:4700:4700::1111"]);
    expect(res.ok).toBe(true);
  });
});

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{AiService, DomainRule, DpiStrategy, RoutingConfig};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Certificate, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::bridge::{AsyncDnsCandidateResolver, AsyncDomainLookup, CleanDnsLookupAdapter};

const MAX_PROBE_BODY_BYTES: usize = 64 * 1024;
const CLOUDFLARE_TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
const IPINFO_JSON_URL: &str = "https://ipinfo.io/json";
const CHATGPT_TRACE_URL: &str = "https://chatgpt.com/cdn-cgi/trace";
const CLAUDE_TRACE_URL: &str = "https://claude.ai/cdn-cgi/trace";

const GEO_BLOCK_MARKERS: &[&str] = &[
    "user location is not supported",
    "unsupported_location",
    "unsupported_country",
    "not available in your country",
    "not available in your region",
    "country_not_supported",
    "region is not supported",
    "region not supported",
    "region_not_supported",
    "not supported in your region",
    "location_not_supported",
    "/gems/view",
    "app_unavailable_in_region",
];

/// Geo-attestation mode for route probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeGeoMode {
    /// Full tunnel (`Xray`, `AmneziaWg`, `BuiltInWarp`, `Http`, `Socks`, `PublicPool`, `DirectDpi`):
    /// requires a non-blocked exit country via trace/ipinfo plus clean endpoint responses.
    #[default]
    FullTunnel,
    /// Smart DNS + DPI (`SmartDnsDirect`): `ipinfo.io` / `www.cloudflare.com` go direct and are
    /// NEVER used to reject; requires non-passthrough proxy IP attestation + live HTTPS endpoints
    /// + SmartDNS `cdn-cgi/trace` country verification.
    SmartDns,
}

const GOOGLE_GFE_V4_CIDRS: &[([u8; 4], u8)] = &[
    ([142, 250, 0, 0], 15),
    ([172, 217, 0, 0], 16),
    ([172, 253, 0, 0], 16),
    ([216, 58, 192, 0], 19),
    ([74, 125, 0, 0], 16),
    ([173, 194, 0, 0], 16),
    ([108, 177, 0, 0], 17),
    ([64, 233, 160, 0], 19),
    ([209, 85, 128, 0], 17),
    ([216, 239, 32, 0], 19),
];

const GOOGLE_GFE_V6_CIDRS: &[([u16; 8], u8)] = &[
    ([0x2a00, 0x1450, 0, 0, 0, 0, 0, 0], 32),
    ([0x2607, 0xf8b0, 0, 0, 0, 0, 0, 0], 32),
];

const CLOUDFLARE_EDGE_V4_CIDRS: &[([u8; 4], u8)] = &[
    ([104, 16, 0, 0], 12),
    ([172, 64, 0, 0], 13),
    ([162, 158, 0, 0], 15),
    ([108, 162, 192, 0], 18),
    ([198, 41, 128, 0], 17),
];

const CLOUDFLARE_EDGE_V6_CIDRS: &[([u16; 8], u8)] = &[([0x2606, 0x4700, 0, 0, 0, 0, 0, 0], 32)];

fn ipv4_in_cidr(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: [u16; 8], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    (u128::from(ip) & mask) == (u128::from(Ipv6Addr::from(net)) & mask)
}

/// Returns `true` if `ip` belongs to Google GFE or Cloudflare Edge origin ranges, meaning a Smart
/// DNS resolver passed the origin IP straight through instead of routing via a foreign reverse proxy.
pub fn is_origin_passthrough_ip(_host: &str, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            GOOGLE_GFE_V4_CIDRS
                .iter()
                .any(|&(net, pfx)| ipv4_in_cidr(v4, net, pfx))
                || CLOUDFLARE_EDGE_V4_CIDRS
                    .iter()
                    .any(|&(net, pfx)| ipv4_in_cidr(v4, net, pfx))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_origin_passthrough_ip(_host, IpAddr::V4(v4));
            }
            GOOGLE_GFE_V6_CIDRS
                .iter()
                .any(|&(net, pfx)| ipv6_in_cidr(v6, net, pfx))
                || CLOUDFLARE_EDGE_V6_CIDRS
                    .iter()
                    .any(|&(net, pfx)| ipv6_in_cidr(v6, net, pfx))
        }
    }
}

/// Returns the geo-sensitive AI hosts that must be proxied (not origin-passthrough) for Smart DNS.
pub fn smart_dns_attestation_hosts(service: AiService) -> &'static [&'static str] {
    match service {
        AiService::Antigravity => &["cloudcode-pa.googleapis.com", "aicode.googleapis.com"],
        AiService::Gemini => &["gemini.google.com", "generativelanguage.googleapis.com"],
        AiService::Codex => &["api.openai.com", "chatgpt.com"],
        AiService::Claude => &["api.anthropic.com", "claude.ai"],
        AiService::Cursor => &["api2.cursor.sh"],
    }
}

fn is_country_blocked(country: Option<&str>, blocked_countries: &[String]) -> bool {
    let Some(c) = country.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    blocked_countries
        .iter()
        .any(|b| b.trim().eq_ignore_ascii_case(c))
}

/// Verifies that a Smart DNS candidate returns foreign reverse-proxy IPs (not Google GFE /
/// Cloudflare Edge origin passthrough IPs) for `service` when `direct_country` is blocked or unknown.
pub fn attest_smart_dns_proxy_ips(
    service: AiService,
    resolved: &[(String, Vec<IpAddr>)],
    direct_country: Option<&str>,
    blocked_countries: &[String],
) -> std::result::Result<(), String> {
    if blocked_countries.is_empty() {
        return Ok(());
    }
    let normalized_direct = direct_country.map(str::trim).filter(|s| !s.is_empty());
    if normalized_direct.is_some() && !is_country_blocked(normalized_direct, blocked_countries) {
        return Ok(());
    }

    let check_host = |required_host: &str| -> std::result::Result<(), String> {
        let entry = resolved.iter().find(|(h, _)| {
            h.trim()
                .trim_end_matches('.')
                .eq_ignore_ascii_case(required_host)
        });
        let Some((_, ips)) = entry else {
            return Err(format!(
                "Geo-blocked: Smart DNS did not resolve required host `{required_host}`"
            ));
        };
        if ips.is_empty() {
            return Err(format!(
                "Geo-blocked: Smart DNS returned no IPs for `{required_host}`"
            ));
        }
        if let Some(&passthrough) = ips
            .iter()
            .find(|&&ip| is_origin_passthrough_ip(required_host, ip))
        {
            return Err(format!(
                "Geo-blocked: Smart DNS returned direct origin IP {passthrough} for `{required_host}`"
            ));
        }
        Ok(())
    };

    let hosts = smart_dns_attestation_hosts(service);
    match service {
        AiService::Antigravity | AiService::Gemini | AiService::Cursor => {
            for &host in hosts {
                check_host(host)?;
            }
            Ok(())
        }
        AiService::Codex | AiService::Claude => {
            let mut errors = Vec::new();
            for &host in hosts {
                match check_host(host) {
                    Ok(()) => return Ok(()),
                    Err(e) => errors.push(e),
                }
            }
            Err(errors.into_iter().next().unwrap_or_else(|| {
                "Geo-blocked: Smart DNS proxy IP attestation failed".to_string()
            }))
        }
    }
}

const POLICY_OR_SAFETY_MARKERS: &[&str] = &["prohibited_content", "safety", "recitation"];
const SUBSCRIPTION_OR_QUOTA_MARKERS: &[&str] = &[
    "insufficient_quota",
    "billing_hard_limit",
    "no_active_subscription",
    "subscription_required",
];

fn default_true() -> bool {
    true
}

/// Machine-readable category describing why an endpoint probe failed or was blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFailureKind {
    Dns,
    Tls,
    Timeout,
    ProxyTunnel,
    GeoBlocked,
    BotChallenge,
    PolicyOrSafety,
    SubscriptionOrQuota,
    RedirectMismatch,
    HttpError,
    Unknown,
}

/// Deterministically classifies a free-form probe detail/error string into a `ProbeFailureKind`.
pub fn classify_probe_failure(detail: &str) -> ProbeFailureKind {
    let lower = detail.to_ascii_lowercase();
    if lower.contains("geo-blocked")
        || lower.contains("blocked exit country")
        || GEO_BLOCK_MARKERS.iter().any(|m| lower.contains(m))
    {
        return ProbeFailureKind::GeoBlocked;
    }
    if lower.contains("cf-mitigated")
        || lower.contains("bot challenge")
        || lower.contains("captcha")
    {
        return ProbeFailureKind::BotChallenge;
    }
    if lower.contains("policy/safety") || POLICY_OR_SAFETY_MARKERS.iter().any(|m| lower.contains(m))
    {
        return ProbeFailureKind::PolicyOrSafety;
    }
    if lower.contains("subscription/quota")
        || SUBSCRIPTION_OR_QUOTA_MARKERS
            .iter()
            .any(|m| lower.contains(m))
    {
        return ProbeFailureKind::SubscriptionOrQuota;
    }
    if lower.contains("redirect") {
        return ProbeFailureKind::RedirectMismatch;
    }
    if lower.contains("timed out")
        || lower.contains("таймаут")
        || lower.contains("timeout")
        || lower.contains("deadline elapsed")
    {
        return ProbeFailureKind::Timeout;
    }
    if lower.contains("dns")
        || lower.contains("failed to lookup")
        || lower.contains("no such host")
        || lower.contains("ошибка dns")
    {
        return ProbeFailureKind::Dns;
    }
    if lower.contains("tls")
        || lower.contains("ssl")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("unexpected eof")
    {
        return ProbeFailureKind::Tls;
    }
    if lower.contains("proxy")
        || lower.contains("tunnel")
        || lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("error trying to connect")
        || lower.contains("incomplete response")
        || lower.contains("503")
        || lower.contains("502")
    {
        return ProbeFailureKind::ProxyTunnel;
    }
    if lower.contains("http") || lower.contains("html block") || lower.contains("captive") {
        return ProbeFailureKind::HttpError;
    }
    ProbeFailureKind::Unknown
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointProbeDetail {
    pub host: String,
    pub status: Option<u16>,
    pub ok: bool,
    pub latency_ms: u32,
    pub detail: String,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub failure_kind: Option<ProbeFailureKind>,
}

impl EndpointProbeDetail {
    pub fn ok(host: impl Into<String>, status: u16, latency_ms: u32) -> Self {
        Self {
            host: host.into(),
            status: Some(status),
            ok: true,
            latency_ms,
            detail: format!("HTTP {status}"),
            required: true,
            failure_kind: None,
        }
    }

    pub fn ok_with_detail(
        host: impl Into<String>,
        status: u16,
        latency_ms: u32,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            status: Some(status),
            ok: true,
            latency_ms,
            detail: detail.into(),
            required: true,
            failure_kind: None,
        }
    }

    pub fn failed(
        host: impl Into<String>,
        status: Option<u16>,
        latency_ms: u32,
        detail: impl Into<String>,
    ) -> Self {
        let msg = detail.into();
        let kind = classify_probe_failure(&msg);
        Self {
            host: host.into(),
            status,
            ok: false,
            latency_ms,
            detail: msg,
            required: true,
            failure_kind: Some(kind),
        }
    }

    pub fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    pub fn with_failure_kind(mut self, kind: ProbeFailureKind) -> Self {
        self.failure_kind = Some(kind);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceProbeResult {
    pub ok: bool,
    pub latency_ms: u32,
    pub exit_ip: Option<String>,
    pub exit_country: Option<String>,
    pub details: Vec<EndpointProbeDetail>,
    pub failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareTrace {
    pub ip: String,
    pub country: String,
}

/// Parses `key=value` output from `https://www.cloudflare.com/cdn-cgi/trace`.
pub fn parse_cloudflare_trace(body: &str) -> Option<CloudflareTrace> {
    let mut ip: Option<String> = None;
    let mut country: Option<String> = None;

    for raw_line in body.lines() {
        let line = raw_line.trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let val = value.trim();
        if val.is_empty() {
            continue;
        }
        if key == "ip" {
            ip = Some(val.to_string());
        } else if key == "loc" {
            let upper = val.to_ascii_uppercase();
            if upper != "XX" {
                country = Some(upper);
            }
        }
    }

    match (ip, country) {
        (Some(ip), Some(country)) => Some(CloudflareTrace { ip, country }),
        _ => None,
    }
}

/// Parses `ip` and `country` fields from `https://ipinfo.io/json`.
pub fn parse_ipinfo_json(body: &str) -> Option<CloudflareTrace> {
    #[derive(Deserialize)]
    struct IpInfo {
        ip: Option<String>,
        country: Option<String>,
    }

    let parsed: IpInfo = serde_json::from_str(body).ok()?;
    let ip = parsed.ip?.trim().to_string();
    let country = parsed.country?.trim().to_ascii_uppercase();
    if ip.is_empty() || country.is_empty() || country == "XX" {
        return None;
    }
    Some(CloudflareTrace { ip, country })
}

/// Returns the matched geo-block marker if the response body indicates location restriction.
pub fn contains_geo_block_marker(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    GEO_BLOCK_MARKERS
        .iter()
        .copied()
        .find(|marker| lower.contains(marker))
}

/// Evaluates endpoint probe results and exit country against `blocked_countries`.
pub fn evaluate_probe_verdict(
    details: &[EndpointProbeDetail],
    exit_country: Option<&str>,
    blocked_countries: &[String],
) -> ServiceProbeResult {
    let normalized_country = exit_country
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_uppercase());

    let avg_latency = if details.is_empty() {
        0
    } else {
        let sum: u64 = details.iter().map(|d| u64::from(d.latency_ms)).sum();
        u32::try_from(sum / details.len() as u64).unwrap_or(u32::MAX)
    };

    if let Some(country) = &normalized_country
        && blocked_countries
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(country))
    {
        let failure = Some(format!("Blocked exit country: {country}"));
        return ServiceProbeResult {
            ok: false,
            latency_ms: avg_latency,
            exit_ip: None,
            exit_country: normalized_country,
            details: details.to_vec(),
            failure,
        };
    }

    if details.is_empty() {
        return ServiceProbeResult {
            ok: false,
            latency_ms: 0,
            exit_ip: None,
            exit_country: normalized_country,
            details: Vec::new(),
            failure: Some("No service endpoints probed".to_string()),
        };
    }

    // Check required endpoint failures BEFORE missing exit-country so transport/TLS/DNS/geo
    // endpoint failures aren't masked by "Exit-country verification failed".
    if let Some(failed) = details.iter().find(|d| !d.ok && d.required) {
        return ServiceProbeResult {
            ok: false,
            latency_ms: avg_latency,
            exit_ip: None,
            exit_country: normalized_country,
            details: details.to_vec(),
            failure: Some(format!("{}: {}", failed.host, failed.detail)),
        };
    }

    if normalized_country.is_none() && !blocked_countries.is_empty() {
        return ServiceProbeResult {
            ok: false,
            latency_ms: avg_latency,
            exit_ip: None,
            exit_country: None,
            details: details.to_vec(),
            failure: Some("Exit-country verification failed (no country returned)".to_string()),
        };
    }

    ServiceProbeResult {
        ok: true,
        latency_ms: avg_latency,
        exit_ip: None,
        exit_country: normalized_country,
        details: details.to_vec(),
        failure: None,
    }
}

/// Returns a `RoutingConfig` clone that also routes geo-check hosts through the proxy.
pub fn probe_routing_config(base: &RoutingConfig) -> RoutingConfig {
    let mut cfg = base.clone();
    cfg.custom_proxy_domains
        .push(DomainRule::exact("www.cloudflare.com"));
    cfg.custom_proxy_domains
        .push(DomainRule::exact("ipinfo.io"));
    cfg
}

/// Returns the primary TLS host:443 target used for Stage 2 proxy handshake verification.
pub fn primary_target_host(service: AiService) -> &'static str {
    match service {
        AiService::Antigravity => "cloudcode-pa.googleapis.com",
        AiService::Gemini => "gemini.google.com",
        AiService::Codex => "api.openai.com",
        AiService::Claude => "api.anthropic.com",
        AiService::Cursor => "api2.cursor.sh",
    }
}

#[derive(Debug, Clone)]
pub struct ServiceEndpointSpec {
    pub host: String,
    pub url: String,
    pub method: Method,
    pub body: Option<&'static str>,
    pub extra_headers: Vec<(&'static str, &'static str)>,
    pub allow_2xx: bool,
    pub allowed_statuses: Vec<u16>,
    pub allowed_redirect_host: Option<&'static str>,
    pub required: bool,
}

impl ServiceProbeResult {
    /// Classifies the overall probe failure reason from failed required details or `failure` text.
    pub fn classify_failure(&self) -> Option<ProbeFailureKind> {
        if self.ok {
            return None;
        }
        if let Some(kind) = self
            .details
            .iter()
            .find(|d| !d.ok && d.required)
            .and_then(|d| d.failure_kind)
        {
            return Some(kind);
        }
        self.failure.as_deref().map(classify_probe_failure)
    }
}

pub fn endpoint_specs_for_service(service: AiService) -> Vec<ServiceEndpointSpec> {
    match service {
        AiService::Antigravity => vec![
            ServiceEndpointSpec {
                host: "accounts.google.com".to_string(),
                url: "https://accounts.google.com/o/oauth2/v2/auth?client_id=agent-proxy-check.invalid&response_type=code".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: false,
                allowed_statuses: vec![400],
                allowed_redirect_host: Some("accounts.google.com"),
                required: true,
            },
            ServiceEndpointSpec {
                host: "oauth2.googleapis.com".to_string(),
                url: "https://oauth2.googleapis.com/token".to_string(),
                method: Method::POST,
                body: Some("{}"),
                extra_headers: vec![("content-type", "application/json")],
                allow_2xx: false,
                allowed_statuses: vec![400, 401],
                allowed_redirect_host: None,
                required: true,
            },
            ServiceEndpointSpec {
                host: "www.googleapis.com".to_string(),
                url: "https://www.googleapis.com/oauth2/v2/userinfo".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: false,
                allowed_statuses: vec![401],
                allowed_redirect_host: None,
                required: true,
            },
            ServiceEndpointSpec {
                host: "cloudcode-pa.googleapis.com".to_string(),
                url: "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist".to_string(),
                method: Method::POST,
                body: Some("{}"),
                extra_headers: vec![("content-type", "application/json")],
                allow_2xx: false,
                allowed_statuses: vec![401],
                allowed_redirect_host: None,
                required: true,
            },
            ServiceEndpointSpec {
                host: "daily-cloudcode-pa.googleapis.com".to_string(),
                url: "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist".to_string(),
                method: Method::POST,
                body: Some("{}"),
                extra_headers: vec![("content-type", "application/json")],
                allow_2xx: false,
                allowed_statuses: vec![401],
                allowed_redirect_host: None,
                required: false,
            },
            ServiceEndpointSpec {
                host: "aicode.googleapis.com".to_string(),
                url: "https://aicode.googleapis.com/".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: true,
                allowed_statuses: vec![401, 404],
                allowed_redirect_host: None,
                required: false,
            },
        ],
        AiService::Gemini => vec![
            ServiceEndpointSpec {
                host: "gemini.google.com".to_string(),
                url: "https://gemini.google.com/app".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: true,
                allowed_statuses: Vec::new(),
                allowed_redirect_host: Some("accounts.google.com"),
                required: true,
            },
            ServiceEndpointSpec {
                host: "geminiweb-pa.clients6.google.com".to_string(),
                url: "https://geminiweb-pa.clients6.google.com/".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: true,
                allowed_statuses: vec![400, 401, 404, 405],
                allowed_redirect_host: None,
                required: false,
            },
        ],
        AiService::Codex => vec![
            ServiceEndpointSpec {
                host: "api.openai.com".to_string(),
                url: "https://api.openai.com/v1/models".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: false,
                allowed_statuses: vec![401],
                allowed_redirect_host: None,
                required: true,
            },
            ServiceEndpointSpec {
                host: "chatgpt.com".to_string(),
                url: "https://chatgpt.com/".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: true,
                allowed_statuses: vec![401],
                allowed_redirect_host: Some("chatgpt.com"),
                required: false,
            },
        ],
        AiService::Claude => vec![
            ServiceEndpointSpec {
                host: "api.anthropic.com".to_string(),
                url: "https://api.anthropic.com/v1/models".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: vec![("anthropic-version", "2023-06-01")],
                allow_2xx: false,
                allowed_statuses: vec![401],
                allowed_redirect_host: None,
                required: true,
            },
            ServiceEndpointSpec {
                host: "claude.ai".to_string(),
                url: "https://claude.ai/".to_string(),
                method: Method::GET,
                body: None,
                extra_headers: Vec::new(),
                allow_2xx: true,
                allowed_statuses: vec![401],
                allowed_redirect_host: Some("claude.ai"),
                required: false,
            },
        ],
        AiService::Cursor => vec![ServiceEndpointSpec {
            host: "api2.cursor.sh".to_string(),
            url: "https://api2.cursor.sh/".to_string(),
            method: Method::GET,
            body: None,
            extra_headers: Vec::new(),
            allow_2xx: true,
            allowed_statuses: vec![400, 401, 404, 405],
            allowed_redirect_host: None,
            required: true,
        }],
    }
}

/// Probes all endpoints for `service` plus exit-IP country through `http://127.0.0.1:<bridge_port>`
/// in `ProbeGeoMode::FullTunnel` mode.
pub async fn verify_service_via_proxy(
    bridge_port: u16,
    service: AiService,
    blocked_countries: &[String],
    timeout: Duration,
) -> ServiceProbeResult {
    verify_service_via_proxy_with_mode(
        bridge_port,
        service,
        blocked_countries,
        timeout,
        ProbeGeoMode::FullTunnel,
        None,
    )
    .await
}

/// Probes all endpoints for `service` through `http://127.0.0.1:<bridge_port>` using the specified
/// `geo_mode` (`FullTunnel` or `SmartDns`).
pub async fn verify_service_via_proxy_with_mode(
    bridge_port: u16,
    service: AiService,
    blocked_countries: &[String],
    timeout: Duration,
    geo_mode: ProbeGeoMode,
    smart_dns_resolved: Option<&[(String, Vec<IpAddr>)]>,
) -> ServiceProbeResult {
    let specs = endpoint_specs_for_service(service);
    let smart_trace_url = match service {
        AiService::Claude => CLAUDE_TRACE_URL,
        _ => CHATGPT_TRACE_URL,
    };
    let mut verdict = verify_service_endpoints_via_proxy_with_mode(
        bridge_port,
        service,
        &specs,
        CLOUDFLARE_TRACE_URL,
        IPINFO_JSON_URL,
        Some(smart_trace_url),
        blocked_countries,
        timeout,
        None,
        geo_mode,
        smart_dns_resolved,
    )
    .await;
    if service == AiService::Codex {
        apply_codex_chatgpt_fallback(&mut verdict, blocked_countries);
    }
    verdict
}

/// Aligns Codex Desktop reachability across auto-route, profile activation, and live model checks:
/// if `api.openai.com` fails with a transport timeout/tunnel error (no HTTP status, no geo-block)
/// while `chatgpt.com` responds cleanly and the exit country is allowed, mark Codex reachable.
pub fn apply_codex_chatgpt_fallback(
    verdict: &mut ServiceProbeResult,
    blocked_countries: &[String],
) {
    if verdict.ok {
        return;
    }
    let country_blocked = verdict.exit_country.as_deref().is_some_and(|c| {
        blocked_countries
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(c))
    });
    if country_blocked
        || (verdict.exit_country.is_none() && !blocked_countries.is_empty())
        || verdict
            .details
            .iter()
            .any(|d| d.failure_kind == Some(ProbeFailureKind::GeoBlocked))
    {
        return;
    }
    let api_transport_fail = verdict.details.iter().any(|d| {
        !d.ok
            && d.required
            && d.host.eq_ignore_ascii_case("api.openai.com")
            && d.status.is_none()
            && matches!(
                d.failure_kind,
                Some(ProbeFailureKind::Timeout | ProbeFailureKind::ProxyTunnel)
            )
    });
    if !api_transport_fail {
        return;
    }
    if let Some(chatgpt) = verdict
        .details
        .iter()
        .find(|d| d.host.eq_ignore_ascii_case("chatgpt.com") && d.ok)
    {
        verdict.ok = true;
        verdict.latency_ms = chatgpt.latency_ms;
        verdict.failure = None;
    }
}

/// Configurable variant of `verify_service_via_proxy` allowing test servers and custom root CAs.
pub async fn verify_service_endpoints_via_proxy(
    bridge_port: u16,
    specs: &[ServiceEndpointSpec],
    cloudflare_trace_url: &str,
    ipinfo_url: &str,
    blocked_countries: &[String],
    timeout: Duration,
    extra_root_cert: Option<Certificate>,
) -> ServiceProbeResult {
    verify_service_endpoints_via_proxy_with_mode(
        bridge_port,
        AiService::Antigravity,
        specs,
        cloudflare_trace_url,
        ipinfo_url,
        None,
        blocked_countries,
        timeout,
        extra_root_cert,
        ProbeGeoMode::FullTunnel,
        None,
    )
    .await
}

/// Configurable two-mode (`FullTunnel` vs `SmartDns`) variant of `verify_service_endpoints_via_proxy`.
#[allow(clippy::too_many_arguments)]
pub async fn verify_service_endpoints_via_proxy_with_mode(
    bridge_port: u16,
    service: AiService,
    specs: &[ServiceEndpointSpec],
    cloudflare_trace_url: &str,
    ipinfo_url: &str,
    smart_trace_url: Option<&str>,
    blocked_countries: &[String],
    timeout: Duration,
    extra_root_cert: Option<Certificate>,
    geo_mode: ProbeGeoMode,
    smart_dns_resolved: Option<&[(String, Vec<IpAddr>)]>,
) -> ServiceProbeResult {
    if bridge_port == 0 {
        return ServiceProbeResult {
            ok: false,
            latency_ms: 0,
            exit_ip: None,
            exit_country: None,
            details: Vec::new(),
            failure: Some("invalid bridge port 0".to_string()),
        };
    }

    let client = match build_proxy_probe_client(bridge_port, timeout, extra_root_cert) {
        Ok(c) => c,
        Err(err) => {
            return ServiceProbeResult {
                ok: false,
                latency_ms: 0,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: Some(format!("failed to construct probe HTTP client: {err}")),
            };
        }
    };

    let cf_url = cloudflare_trace_url.to_string();
    let ip_url = ipinfo_url.to_string();
    let third_trace_url = smart_trace_url.map(str::to_string);
    let specs_owned = specs.to_vec();

    let run = async {
        let mut set = JoinSet::new();
        for (idx, spec) in specs_owned.into_iter().enumerate() {
            let c = client.clone();
            let host = spec.host.clone();
            let required = spec.required;
            set.spawn(async move {
                let detail = probe_single_endpoint(&c, &spec).await;
                (idx, host, required, detail)
            });
        }

        let geo_fut = async {
            match geo_mode {
                ProbeGeoMode::FullTunnel => {
                    let trace = tokio::time::timeout(
                        timeout,
                        fetch_exit_country(&client, &cf_url, &ip_url, third_trace_url.as_deref()),
                    )
                    .await
                    .ok()
                    .flatten();
                    (trace, None)
                }
                ProbeGeoMode::SmartDns => {
                    let direct_fut = tokio::time::timeout(
                        timeout,
                        fetch_exit_country(&client, &cf_url, &ip_url, None),
                    );
                    let smart_fut = async {
                        if let Some(url) = third_trace_url.as_deref() {
                            tokio::time::timeout(timeout, fetch_cf_country(&client, url))
                                .await
                                .ok()
                                .flatten()
                        } else {
                            None
                        }
                    };
                    let (direct_res, smart_trace) = tokio::join!(direct_fut, smart_fut);
                    (direct_res.ok().flatten(), smart_trace)
                }
            }
        };

        let endpoints_fut = async move {
            let mut indexed = Vec::new();
            while let Some(joined) = set.join_next().await {
                if let Ok((idx, _host, _req, detail)) = joined {
                    indexed.push((idx, detail));
                } else {
                    indexed.push((
                        usize::MAX,
                        EndpointProbeDetail::failed("probe-task", None, 0, "probe task aborted"),
                    ));
                }
            }
            indexed.sort_by_key(|(idx, _)| *idx);
            indexed
                .into_iter()
                .map(|(_, d)| d)
                .collect::<Vec<EndpointProbeDetail>>()
        };

        let (details, (primary_trace, smart_trace)) = tokio::join!(endpoints_fut, geo_fut);
        (details, primary_trace, smart_trace)
    };

    let outer_timeout = timeout.saturating_add(Duration::from_millis(400));
    match tokio::time::timeout(outer_timeout, run).await {
        Ok((details, primary_trace, smart_trace)) => match geo_mode {
            ProbeGeoMode::FullTunnel => {
                let exit_ip = primary_trace.as_ref().map(|g| g.ip.clone());
                let exit_country = primary_trace.as_ref().map(|g| g.country.clone());
                let mut verdict =
                    evaluate_probe_verdict(&details, exit_country.as_deref(), blocked_countries);
                verdict.exit_ip = exit_ip;
                verdict
            }
            ProbeGeoMode::SmartDns => evaluate_smart_dns_verdict(
                service,
                &details,
                smart_dns_resolved,
                primary_trace.as_ref(),
                smart_trace.as_ref(),
                blocked_countries,
            ),
        },
        Err(_) => ServiceProbeResult {
            ok: false,
            latency_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
            exit_ip: None,
            exit_country: None,
            details: Vec::new(),
            failure: Some("Service verification timed out".to_string()),
        },
    }
}

/// Evaluates `ProbeGeoMode::SmartDns` results without falsely rejecting because direct
/// `ipinfo.io`/`www.cloudflare.com` returned a blocked country (`RU`).
pub fn evaluate_smart_dns_verdict(
    service: AiService,
    details: &[EndpointProbeDetail],
    smart_dns_resolved: Option<&[(String, Vec<IpAddr>)]>,
    direct_trace: Option<&CloudflareTrace>,
    smart_trace: Option<&CloudflareTrace>,
    blocked_countries: &[String],
) -> ServiceProbeResult {
    let avg_latency = if details.is_empty() {
        0
    } else {
        let sum: u64 = details.iter().map(|d| u64::from(d.latency_ms)).sum();
        u32::try_from(sum / details.len() as u64).unwrap_or(u32::MAX)
    };

    let direct_country = direct_trace.map(|t| t.country.as_str());
    let direct_is_blocked_or_unknown = !blocked_countries.is_empty()
        && (direct_country.is_none() || is_country_blocked(direct_country, blocked_countries));

    let smart_country = smart_trace
        .map(|t| t.country.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let smart_ip = smart_trace.map(|t| t.ip.clone());

    // Layer 1: Smart DNS reverse-proxy IP attestation (reject origin passthrough IPs).
    if let Some(resolved) = smart_dns_resolved
        && let Err(reason) =
            attest_smart_dns_proxy_ips(service, resolved, direct_country, blocked_countries)
    {
        let mut all_details = details.to_vec();
        all_details.push(
            EndpointProbeDetail::failed("smart-dns-attest", None, 0, reason.clone())
                .with_failure_kind(ProbeFailureKind::GeoBlocked),
        );
        return ServiceProbeResult {
            ok: false,
            latency_ms: avg_latency,
            exit_ip: smart_ip,
            exit_country: smart_country,
            details: all_details,
            failure: Some(reason),
        };
    }

    if details.is_empty() {
        return ServiceProbeResult {
            ok: false,
            latency_ms: 0,
            exit_ip: smart_ip,
            exit_country: smart_country,
            details: Vec::new(),
            failure: Some("No service endpoints probed".to_string()),
        };
    }

    // Layer 2a: Required HTTPS endpoints must succeed without geo-block markers.
    if let Some(failed) = details.iter().find(|d| !d.ok && d.required) {
        return ServiceProbeResult {
            ok: false,
            latency_ms: avg_latency,
            exit_ip: smart_ip,
            exit_country: smart_country,
            details: details.to_vec(),
            failure: Some(format!("{}: {}", failed.host, failed.detail)),
        };
    }

    // Layer 2b: Check Smart DNS cdn-cgi/trace exit country (chatgpt.com / claude.ai).
    if let Some(country) = &smart_country {
        if is_country_blocked(Some(country.as_str()), blocked_countries) {
            return ServiceProbeResult {
                ok: false,
                latency_ms: avg_latency,
                exit_ip: smart_ip,
                exit_country: Some(country.clone()),
                details: details.to_vec(),
                failure: Some(format!("Blocked exit country: {country}")),
            };
        }
        return ServiceProbeResult {
            ok: true,
            latency_ms: avg_latency,
            exit_ip: smart_ip,
            exit_country: Some(country.clone()),
            details: details.to_vec(),
            failure: None,
        };
    }

    // smart_trace did not return a country.
    if direct_is_blocked_or_unknown {
        let trace_mandatory =
            matches!(service, AiService::Codex | AiService::Claude) || smart_dns_resolved.is_none();
        if trace_mandatory {
            return ServiceProbeResult {
                ok: false,
                latency_ms: avg_latency,
                exit_ip: None,
                exit_country: None,
                details: details.to_vec(),
                failure: Some(
                    "Geo-blocked: Smart DNS exit-country verification failed (no country returned)"
                        .to_string(),
                ),
            };
        }
    }

    // If direct country is allowed (user outside blocked region), preserve direct trace metadata.
    let (exit_ip, exit_country) = if !direct_is_blocked_or_unknown {
        (
            direct_trace.map(|t| t.ip.clone()),
            direct_trace.map(|t| t.country.clone()),
        )
    } else {
        (None, None)
    };

    ServiceProbeResult {
        ok: true,
        latency_ms: avg_latency,
        exit_ip,
        exit_country,
        details: details.to_vec(),
        failure: None,
    }
}

/// Runs a fast HTTPS preflight check against Antigravity's Cloud Code Assist endpoint through the local bridge.
pub async fn probe_antigravity_code_assist_via_proxy(
    bridge_port: u16,
    timeout: Duration,
) -> EndpointProbeDetail {
    let specs = endpoint_specs_for_service(AiService::Antigravity);
    let spec = specs
        .into_iter()
        .find(|s| s.host == "cloudcode-pa.googleapis.com")
        .unwrap_or(ServiceEndpointSpec {
            host: "cloudcode-pa.googleapis.com".to_string(),
            url: "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist".to_string(),
            method: Method::POST,
            body: Some("{}"),
            extra_headers: vec![("content-type", "application/json")],
            allow_2xx: false,
            allowed_statuses: vec![401],
            allowed_redirect_host: None,
            required: true,
        });
    probe_single_endpoint_via_proxy(bridge_port, &spec, timeout, None).await
}

/// Probes a single endpoint specification through `127.0.0.1:<bridge_port>` within `timeout`.
pub async fn probe_single_endpoint_via_proxy(
    bridge_port: u16,
    spec: &ServiceEndpointSpec,
    timeout: Duration,
    extra_root_cert: Option<Certificate>,
) -> EndpointProbeDetail {
    if bridge_port == 0 {
        return EndpointProbeDetail::failed(spec.host.clone(), None, 0, "invalid bridge port 0")
            .with_required(spec.required);
    }
    let client = match build_proxy_probe_client(bridge_port, timeout, extra_root_cert) {
        Ok(c) => c,
        Err(err) => {
            return EndpointProbeDetail::failed(
                spec.host.clone(),
                None,
                0,
                format!("failed to construct probe HTTP client: {err}"),
            )
            .with_required(spec.required);
        }
    };
    let outer_timeout = timeout.saturating_add(Duration::from_millis(250));
    match tokio::time::timeout(outer_timeout, probe_single_endpoint(&client, spec)).await {
        Ok(detail) => detail,
        Err(_) => EndpointProbeDetail::failed(
            spec.host.clone(),
            None,
            u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
            format!("{} probe timed out", spec.host),
        )
        .with_required(spec.required),
    }
}

fn build_proxy_probe_client(
    bridge_port: u16,
    timeout: Duration,
    extra_root_cert: Option<Certificate>,
) -> std::result::Result<reqwest::Client, reqwest::Error> {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("x-agentaiproxy-probe"),
        HeaderValue::from_static("geo"),
    );
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{bridge_port}"))?.headers(headers);

    let mut builder = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout)
        .user_agent("AgentAIProxy/0.1");

    if let Some(cert) = extra_root_cert {
        builder = builder.add_root_certificate(cert);
    }

    builder.build()
}

async fn fetch_cf_country(client: &reqwest::Client, url: &str) -> Option<CloudflareTrace> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = read_capped_body(resp, MAX_PROBE_BODY_BYTES).await.ok()?;
    parse_cloudflare_trace(&body)
}

async fn fetch_ipinfo_country(client: &reqwest::Client, url: &str) -> Option<CloudflareTrace> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = read_capped_body(resp, MAX_PROBE_BODY_BYTES).await.ok()?;
    parse_ipinfo_json(&body)
}

async fn fetch_exit_country(
    client: &reqwest::Client,
    cf_url: &str,
    ipinfo_url: &str,
    fallback_trace_url: Option<&str>,
) -> Option<CloudflareTrace> {
    let mut cf_fut = std::pin::pin!(fetch_cf_country(client, cf_url));
    let mut ip_fut = std::pin::pin!(fetch_ipinfo_country(client, ipinfo_url));

    let primary = tokio::select! {
        res = &mut cf_fut => {
            if let Some(trace) = res {
                Some(trace)
            } else {
                ip_fut.await
            }
        }
        res = &mut ip_fut => {
            if let Some(trace) = res {
                Some(trace)
            } else {
                cf_fut.await
            }
        }
    };

    if primary.is_some() {
        return primary;
    }

    if let Some(third_url) = fallback_trace_url {
        return fetch_cf_country(client, third_url).await;
    }

    None
}

/// Checks direct TCP reachability to `host:port` within `timeout`, returning elapsed milliseconds.
pub async fn probe_tcp_endpoint(
    host: &str,
    port: u16,
    timeout: Duration,
) -> std::result::Result<u32, String> {
    probe_tcp_endpoint_with_dns(host, port, timeout, None).await
}

/// Checks direct TCP reachability to `host:port` within `timeout`, resolving hostnames via clean
/// DoH+DPI (`AsyncDnsCandidateResolver::resolve_clean`) first before OS `lookup_host`.
pub async fn probe_tcp_endpoint_with_clean_dns(
    host: &str,
    port: u16,
    timeout: Duration,
    resolver: Option<std::sync::Arc<dyn AsyncDnsCandidateResolver>>,
    dpi: &DpiStrategy,
) -> std::result::Result<u32, String> {
    let adapter = resolver.map(|r| CleanDnsLookupAdapter::new(r, dpi.clone()));
    probe_tcp_endpoint_with_dns(
        host,
        port,
        timeout,
        adapter.as_ref().map(|a| a as &dyn AsyncDomainLookup),
    )
    .await
}

/// Checks direct TCP reachability to `host:port` within `timeout`, resolving hostnames via
/// `dns_lookup` (e.g. clean DoH+DPI) first before falling back to OS `lookup_host`.
pub async fn probe_tcp_endpoint_with_dns(
    host: &str,
    port: u16,
    timeout: Duration,
    dns_lookup: Option<&dyn AsyncDomainLookup>,
) -> std::result::Result<u32, String> {
    let trimmed = host.trim();
    if trimmed.is_empty() || port == 0 {
        return Err("некорректный адрес или порт узла".to_string());
    }
    let normalized = if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if normalized.is_empty() {
        return Err("некорректный адрес или порт узла".to_string());
    }

    let start = Instant::now();
    if let Ok(ip) = normalized.parse::<std::net::IpAddr>() {
        let addr = std::net::SocketAddr::new(ip, port);
        return match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                Ok(u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX))
            }
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err(format!("таймаут TCP > {} мс", timeout.as_millis())),
        };
    }

    let res = tokio::time::timeout(timeout, async {
        let mut addrs: Vec<std::net::SocketAddr> = Vec::new();
        if let Some(lookup) = dns_lookup
            && let Ok(ips) = lookup.resolve(normalized).await
        {
            for ip in ips.into_iter().take(8) {
                addrs.push(std::net::SocketAddr::new(ip, port));
            }
        }
        if addrs.is_empty() {
            addrs = tokio::net::lookup_host((normalized, port))
                .await
                .map_err(|e| format!("ошибка DNS для `{trimmed}`: {e}"))?
                .take(8)
                .collect();
        }
        if addrs.is_empty() {
            return Err(format!("нет IP-адресов для `{trimmed}`"));
        }

        // Race resolved addresses concurrently so a single blackholed family (e.g. AAAA)
        // never starves a reachable address before `timeout` elapses.
        let mut set = tokio::task::JoinSet::new();
        for addr in addrs {
            set.spawn(async move { tokio::net::TcpStream::connect(addr).await });
        }
        let mut last_err: Option<std::io::Error> = None;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(stream)) => {
                    drop(stream);
                    set.abort_all();
                    return Ok(());
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {}
            }
        }
        match last_err {
            Some(e) => Err(e.to_string()),
            None => Err(format!("не удалось подключиться к `{trimmed}:{port}`")),
        }
    })
    .await;

    match res {
        Ok(Ok(())) => Ok(u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX)),
        Ok(Err(err)) => Err(err),
        Err(_) => Err(format!("таймаут TCP > {} мс", timeout.as_millis())),
    }
}

async fn probe_single_endpoint(
    client: &reqwest::Client,
    spec: &ServiceEndpointSpec,
) -> EndpointProbeDetail {
    let start = Instant::now();
    let mut req = client.request(spec.method.clone(), &spec.url);
    for (k, v) in &spec.extra_headers {
        req = req.header(*k, *v);
    }
    if let Some(body) = spec.body {
        req = req.body(body);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            let latency_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
            let (msg, forced_kind) = format_reqwest_transport_error(&err);
            let mut detail = EndpointProbeDetail::failed(&spec.host, None, latency_ms, msg)
                .with_required(spec.required);
            if let Some(kind) = forced_kind {
                detail = detail.with_failure_kind(kind);
            }
            return detail;
        }
    };

    let status = resp.status();
    let status_u16 = status.as_u16();
    let cf_mitigated = resp
        .headers()
        .get("cf-mitigated")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("challenge"));
    let content_type_is_html = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/html"));
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let body = match read_capped_body(resp, MAX_PROBE_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            let latency_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
            return EndpointProbeDetail::failed(
                &spec.host,
                Some(status_u16),
                latency_ms,
                format!("Incomplete response body: {err}"),
            )
            .with_required(spec.required);
        }
    };
    let latency_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);

    if cf_mitigated {
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Cloudflare bot challenge (cf-mitigated, HTTP {status_u16})"),
        )
        .with_required(spec.required)
        .with_failure_kind(ProbeFailureKind::BotChallenge);
    }

    if let Some(marker) = contains_geo_block_marker(&body) {
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Geo-blocked response ({marker})"),
        )
        .with_required(spec.required)
        .with_failure_kind(ProbeFailureKind::GeoBlocked);
    }

    if let Some(marker) = contains_marker(&body, POLICY_OR_SAFETY_MARKERS) {
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("API policy/safety block ({marker})"),
        )
        .with_required(spec.required)
        .with_failure_kind(ProbeFailureKind::PolicyOrSafety);
    }

    if let Some(marker) = contains_marker(&body, SUBSCRIPTION_OR_QUOTA_MARKERS) {
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Account subscription/quota limit ({marker})"),
        )
        .with_required(spec.required)
        .with_failure_kind(ProbeFailureKind::SubscriptionOrQuota);
    }

    if is_api_only_host(&spec.host) && (content_type_is_html || looks_like_html(&body)) {
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("HTML block/captive-portal page instead of API response (HTTP {status_u16})"),
        )
        .with_required(spec.required)
        .with_failure_kind(ProbeFailureKind::HttpError);
    }

    if is_redirect_status(status) {
        if let Some(expected_host) = spec.allowed_redirect_host {
            if let Some(loc) = &location {
                if let Some(marker) = contains_geo_block_marker(loc) {
                    return EndpointProbeDetail::failed(
                        &spec.host,
                        Some(status_u16),
                        latency_ms,
                        format!("Geo-blocked redirect ({marker})"),
                    )
                    .with_required(spec.required)
                    .with_failure_kind(ProbeFailureKind::GeoBlocked);
                }
                if redirect_matches_allowed(loc, &spec.url, expected_host) {
                    return EndpointProbeDetail::ok_with_detail(
                        &spec.host,
                        status_u16,
                        latency_ms,
                        format!("HTTP {status_u16} -> {loc}"),
                    )
                    .with_required(spec.required);
                }
                return EndpointProbeDetail::failed(
                    &spec.host,
                    Some(status_u16),
                    latency_ms,
                    format!("Unexpected redirect target `{loc}`"),
                )
                .with_required(spec.required)
                .with_failure_kind(ProbeFailureKind::RedirectMismatch);
            }
            return EndpointProbeDetail::failed(
                &spec.host,
                Some(status_u16),
                latency_ms,
                format!("HTTP {status_u16} missing Location header"),
            )
            .with_required(spec.required)
            .with_failure_kind(ProbeFailureKind::RedirectMismatch);
        }
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Unexpected redirect HTTP {status_u16}"),
        )
        .with_required(spec.required)
        .with_failure_kind(ProbeFailureKind::RedirectMismatch);
    }

    let status_ok =
        (spec.allow_2xx && status.is_success()) || spec.allowed_statuses.contains(&status_u16);
    if status_ok {
        EndpointProbeDetail::ok(&spec.host, status_u16, latency_ms).with_required(spec.required)
    } else {
        EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Unexpected HTTP status {status_u16}"),
        )
        .with_required(spec.required)
    }
}

fn contains_marker<'a>(body: &str, markers: &'a [&'a str]) -> Option<&'a str> {
    let lower = body.to_ascii_lowercase();
    markers.iter().copied().find(|m| lower.contains(m))
}

fn is_api_only_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "api.openai.com"
            | "api.anthropic.com"
            | "api2.cursor.sh"
            | "cloudcode-pa.googleapis.com"
            | "daily-cloudcode-pa.googleapis.com"
            | "oauth2.googleapis.com"
            | "www.googleapis.com"
            | "geminiweb-pa.clients6.google.com"
    )
}

fn looks_like_html(body: &str) -> bool {
    let trimmed = body.trim_start().to_ascii_lowercase();
    trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html")
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn redirect_matches_allowed(location: &str, request_url: &str, expected_host: &str) -> bool {
    let extra_hosts: &[&str] = match expected_host.to_ascii_lowercase().as_str() {
        "accounts.google.com" => &["consent.google.com", "gemini.google.com"],
        "chatgpt.com" => &["auth.openai.com", "auth0.openai.com"],
        _ => &[],
    };
    let matches_any = |host: &str| {
        host.eq_ignore_ascii_case(expected_host)
            || extra_hosts.iter().any(|eh| host.eq_ignore_ascii_case(eh))
    };

    if let Ok(parsed) = reqwest::Url::parse(location) {
        return parsed.host_str().is_some_and(matches_any);
    }
    if location.starts_with('/')
        && let Ok(base) = reqwest::Url::parse(request_url)
    {
        return base.host_str().is_some_and(matches_any);
    }
    false
}

async fn read_capped_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<String, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        let (msg, _) = format_reqwest_transport_error(&e);
        msg
    })? {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn format_reqwest_transport_error(err: &reqwest::Error) -> (String, Option<ProbeFailureKind>) {
    let mut parts = vec![err.to_string()];
    let mut src = std::error::Error::source(err);
    while let Some(cause) = src {
        let text = cause.to_string();
        if !text.is_empty() && !parts.iter().any(|p| p.contains(&text)) {
            parts.push(text);
        }
        src = cause.source();
    }
    let joined = parts.join(": ");
    if err.is_timeout() {
        let msg = if joined.to_ascii_lowercase().contains("timed out")
            || joined.to_ascii_lowercase().contains("timeout")
        {
            joined
        } else {
            format!("request timed out: {joined}")
        };
        return (msg, Some(ProbeFailureKind::Timeout));
    }
    (joined, None)
}

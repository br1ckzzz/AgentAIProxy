use std::time::{Duration, Instant};

use agent_ai_proxy_core::{AiService, DomainRule, RoutingConfig};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Certificate, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

const MAX_PROBE_BODY_BYTES: usize = 64 * 1024;
const CLOUDFLARE_TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
const IPINFO_JSON_URL: &str = "https://ipinfo.io/json";

const GEO_BLOCK_MARKERS: &[&str] = &[
    "user location is not supported",
    "unsupported_location",
    "unsupported_country",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointProbeDetail {
    pub host: String,
    pub status: Option<u16>,
    pub ok: bool,
    pub latency_ms: u32,
    pub detail: String,
}

impl EndpointProbeDetail {
    pub fn ok(host: impl Into<String>, status: u16, latency_ms: u32) -> Self {
        Self {
            host: host.into(),
            status: Some(status),
            ok: true,
            latency_ms,
            detail: format!("HTTP {status}"),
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
        }
    }

    pub fn failed(
        host: impl Into<String>,
        status: Option<u16>,
        latency_ms: u32,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            status,
            ok: false,
            latency_ms,
            detail: detail.into(),
        }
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

    if let Some(failed) = details.iter().find(|d| !d.ok) {
        return ServiceProbeResult {
            ok: false,
            latency_ms: avg_latency,
            exit_ip: None,
            exit_country: normalized_country,
            details: details.to_vec(),
            failure: Some(format!("{}: {}", failed.host, failed.detail)),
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
            },
        ],
        AiService::Codex => vec![ServiceEndpointSpec {
            host: "api.openai.com".to_string(),
            url: "https://api.openai.com/v1/models".to_string(),
            method: Method::GET,
            body: None,
            extra_headers: Vec::new(),
            allow_2xx: false,
            allowed_statuses: vec![401],
            allowed_redirect_host: None,
        }],
        AiService::Claude => vec![ServiceEndpointSpec {
            host: "api.anthropic.com".to_string(),
            url: "https://api.anthropic.com/v1/models".to_string(),
            method: Method::GET,
            body: None,
            extra_headers: vec![("anthropic-version", "2023-06-01")],
            allow_2xx: false,
            allowed_statuses: vec![401],
            allowed_redirect_host: None,
        }],
        AiService::Cursor => vec![ServiceEndpointSpec {
            host: "api2.cursor.sh".to_string(),
            url: "https://api2.cursor.sh/".to_string(),
            method: Method::GET,
            body: None,
            extra_headers: Vec::new(),
            allow_2xx: true,
            allowed_statuses: vec![400, 401, 404, 405],
            allowed_redirect_host: None,
        }],
    }
}

/// Probes all endpoints for `service` plus exit-IP country through `http://127.0.0.1:<bridge_port>`.
pub async fn verify_service_via_proxy(
    bridge_port: u16,
    service: AiService,
    blocked_countries: &[String],
    timeout: Duration,
) -> ServiceProbeResult {
    let specs = endpoint_specs_for_service(service);
    verify_service_endpoints_via_proxy(
        bridge_port,
        &specs,
        CLOUDFLARE_TRACE_URL,
        IPINFO_JSON_URL,
        blocked_countries,
        timeout,
        None,
    )
    .await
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
    let specs_owned = specs.to_vec();

    let run = async {
        let mut set = JoinSet::new();
        for (idx, spec) in specs_owned.into_iter().enumerate() {
            let c = client.clone();
            set.spawn(async move {
                let detail = probe_single_endpoint(&c, &spec).await;
                (idx, detail)
            });
        }

        let geo_fut = fetch_exit_country(&client, &cf_url, &ip_url);

        let endpoints_fut = async move {
            let mut indexed = Vec::new();
            while let Some(joined) = set.join_next().await {
                if let Ok(item) = joined {
                    indexed.push(item);
                }
            }
            indexed.sort_by_key(|(idx, _)| *idx);
            indexed
                .into_iter()
                .map(|(_, d)| d)
                .collect::<Vec<EndpointProbeDetail>>()
        };

        tokio::join!(endpoints_fut, geo_fut)
    };

    let outer_timeout = timeout.saturating_add(Duration::from_millis(250));
    match tokio::time::timeout(outer_timeout, run).await {
        Ok((details, geo_trace)) => {
            let exit_ip = geo_trace.as_ref().map(|g| g.ip.clone());
            let exit_country = geo_trace.as_ref().map(|g| g.country.clone());
            let mut verdict =
                evaluate_probe_verdict(&details, exit_country.as_deref(), blocked_countries);
            verdict.exit_ip = exit_ip;
            verdict
        }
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
        return EndpointProbeDetail::failed(spec.host.clone(), None, 0, "invalid bridge port 0");
    }
    let client = match build_proxy_probe_client(bridge_port, timeout, extra_root_cert) {
        Ok(c) => c,
        Err(err) => {
            return EndpointProbeDetail::failed(
                spec.host.clone(),
                None,
                0,
                format!("failed to construct probe HTTP client: {err}"),
            );
        }
    };
    let outer_timeout = timeout.saturating_add(Duration::from_millis(250));
    match tokio::time::timeout(outer_timeout, probe_single_endpoint(&client, spec)).await {
        Ok(detail) => detail,
        Err(_) => EndpointProbeDetail::failed(
            spec.host.clone(),
            None,
            u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
            "Code Assist preflight timed out",
        ),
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
    let body = read_capped_body(resp, MAX_PROBE_BODY_BYTES).await;
    parse_cloudflare_trace(&body)
}

async fn fetch_ipinfo_country(client: &reqwest::Client, url: &str) -> Option<CloudflareTrace> {
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = read_capped_body(resp, MAX_PROBE_BODY_BYTES).await;
    parse_ipinfo_json(&body)
}

async fn fetch_exit_country(
    client: &reqwest::Client,
    cf_url: &str,
    ipinfo_url: &str,
) -> Option<CloudflareTrace> {
    let mut cf_fut = std::pin::pin!(fetch_cf_country(client, cf_url));
    let mut ip_fut = std::pin::pin!(fetch_ipinfo_country(client, ipinfo_url));

    tokio::select! {
        res = &mut cf_fut => {
            if let Some(trace) = res {
                return Some(trace);
            }
            ip_fut.await
        }
        res = &mut ip_fut => {
            if let Some(trace) = res {
                return Some(trace);
            }
            cf_fut.await
        }
    }
}

/// Checks direct TCP reachability to `host:port` within `timeout`, returning elapsed milliseconds.
pub async fn probe_tcp_endpoint(
    host: &str,
    port: u16,
    timeout: Duration,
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
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((normalized, port))
            .await
            .map_err(|e| format!("ошибка DNS для `{trimmed}`: {e}"))?
            .take(8)
            .collect();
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
            return EndpointProbeDetail::failed(&spec.host, None, latency_ms, err.to_string());
        }
    };

    let status = resp.status();
    let status_u16 = status.as_u16();
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let body = read_capped_body(resp, MAX_PROBE_BODY_BYTES).await;
    let latency_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);

    if let Some(marker) = contains_geo_block_marker(&body) {
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Geo-blocked response ({marker})"),
        );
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
                    );
                }
                if redirect_matches_host(loc, &spec.url, expected_host) {
                    return EndpointProbeDetail::ok_with_detail(
                        &spec.host,
                        status_u16,
                        latency_ms,
                        format!("HTTP {status_u16} -> {expected_host}"),
                    );
                }
                return EndpointProbeDetail::failed(
                    &spec.host,
                    Some(status_u16),
                    latency_ms,
                    format!("Unexpected redirect target `{loc}`"),
                );
            }
            return EndpointProbeDetail::failed(
                &spec.host,
                Some(status_u16),
                latency_ms,
                format!("HTTP {status_u16} missing Location header"),
            );
        }
        return EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Unexpected redirect HTTP {status_u16}"),
        );
    }

    let status_ok =
        (spec.allow_2xx && status.is_success()) || spec.allowed_statuses.contains(&status_u16);
    if status_ok {
        EndpointProbeDetail::ok(&spec.host, status_u16, latency_ms)
    } else {
        EndpointProbeDetail::failed(
            &spec.host,
            Some(status_u16),
            latency_ms,
            format!("Unexpected HTTP status {status_u16}"),
        )
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn redirect_matches_host(location: &str, request_url: &str, expected_host: &str) -> bool {
    if let Ok(parsed) = reqwest::Url::parse(location) {
        return parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(expected_host));
    }
    if location.starts_with('/')
        && let Ok(base) = reqwest::Url::parse(request_url)
    {
        return base
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case(expected_host));
    }
    false
}

async fn read_capped_body(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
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
    String::from_utf8_lossy(&buf).into_owned()
}

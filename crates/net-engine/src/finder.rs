use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_core::{AiService, DpiStrategy, RoutingConfig, redact_secrets};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::bridge::{AsyncDnsCandidateResolver, LocalProxyBridge};
use crate::probe::{
    ProbeFailureKind, ServiceProbeResult, classify_probe_failure, primary_target_host,
    probe_routing_config, verify_service_via_proxy,
};
use crate::upstream::{ProxyCredentials, UpstreamTarget, dial_upstream};
use crate::{NetError, Result};

const FEED_BOOTSTRAP_IPS: &[(&str, &[&str])] = &[
    (
        "raw.githubusercontent.com",
        &[
            "185.199.108.133",
            "185.199.109.133",
            "185.199.110.133",
            "185.199.111.133",
        ],
    ),
    (
        "cdn.jsdelivr.net",
        &[
            "104.16.85.20",
            "104.16.86.20",
            "104.16.87.20",
            "104.16.88.20",
        ],
    ),
];

const TUNNEL_CACHE_VERSION: u32 = 1;
const MAX_CACHED_TUNNELS: usize = 20;
const DEFAULT_CACHE_MAX_AGE_SECS: i64 = 1800;
const MAX_FEED_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_CANDIDATES_PER_SCAN: usize = 1200;
const MAX_STAGE3_CANDIDATES: usize = 64;

const STAGE1_CONCURRENCY: usize = 96;
const STAGE1_TIMEOUT: Duration = Duration::from_millis(1500);
const STAGE2_CONCURRENCY: usize = 32;
const STAGE2_TIMEOUT: Duration = Duration::from_millis(2500);
const STAGE3_CONCURRENCY: usize = 16;
const STAGE3_TIMEOUT: Duration = Duration::from_millis(4000);
const FEED_FETCH_CONCURRENCY: usize = 8;
const FEED_FETCH_TIMEOUT: Duration = Duration::from_secs(8);

static CACHE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTunnel {
    pub uri: String,
    pub protocol: String,
    pub latency_ms: u32,
    pub country: Option<String>,
    pub verified_at_unix: i64,
}

impl fmt::Debug for VerifiedTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedTunnel")
            .field("uri", &redact_secrets(&self.uri))
            .field("protocol", &self.protocol)
            .field("latency_ms", &self.latency_ms)
            .field("country", &self.country)
            .field("verified_at_unix", &self.verified_at_unix)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TunnelCacheFile {
    version: u32,
    tunnels: Vec<VerifiedTunnel>,
}

#[derive(Debug, Clone, Default)]
pub struct TunnelCache {
    tunnels: Vec<VerifiedTunnel>,
}

impl TunnelCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(err) => return Err(NetError::Io(err)),
        };

        let parsed: TunnelCacheFile = serde_json::from_str(&raw)?;
        if parsed.version != TUNNEL_CACHE_VERSION {
            return Err(NetError::InvalidTarget(format!(
                "unsupported tunnel cache version {}",
                parsed.version
            )));
        }

        let mut cache = Self::new();
        cache.upsert(parsed.tunnels);
        Ok(cache)
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let parent = path.parent().ok_or_else(|| {
            NetError::InvalidTarget(format!("cache path has no parent: {}", path.display()))
        })?;
        std::fs::create_dir_all(parent)?;

        let mut sorted = self.tunnels.clone();
        sorted.sort_by_key(|t| t.latency_ms);
        sorted.truncate(MAX_CACHED_TUNNELS);

        let payload = TunnelCacheFile {
            version: TUNNEL_CACHE_VERSION,
            tunnels: sorted,
        };
        let bytes = serde_json::to_vec_pretty(&payload)?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("tunnel-cache.json");
        let pid = std::process::id();
        let seq = CACHE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }

        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(NetError::Io(err));
        }

        Ok(())
    }

    pub fn ranked_fresh(&self, max_age_secs: i64) -> Vec<VerifiedTunnel> {
        let now = unix_now_secs();
        let min_ts = now.saturating_sub(max_age_secs.max(0));
        let mut out: Vec<VerifiedTunnel> = self
            .tunnels
            .iter()
            .filter(|t| t.verified_at_unix >= min_ts)
            .cloned()
            .collect();
        out.sort_by_key(|t| t.latency_ms);
        out
    }

    pub fn upsert(&mut self, tunnels: Vec<VerifiedTunnel>) {
        let mut by_uri: HashMap<String, VerifiedTunnel> =
            self.tunnels.drain(..).map(|t| (t.uri.clone(), t)).collect();

        for item in tunnels {
            if item.uri.trim().is_empty() {
                continue;
            }
            match by_uri.get(&item.uri) {
                Some(existing)
                    if existing.verified_at_unix > item.verified_at_unix
                        || (existing.verified_at_unix == item.verified_at_unix
                            && existing.latency_ms <= item.latency_ms) => {}
                _ => {
                    by_uri.insert(item.uri.clone(), item);
                }
            }
        }

        let mut merged: Vec<VerifiedTunnel> = by_uri.into_values().collect();
        merged.sort_by(|a, b| {
            a.latency_ms
                .cmp(&b.latency_ms)
                .then_with(|| b.verified_at_unix.cmp(&a.verified_at_unix))
        });
        merged.truncate(MAX_CACHED_TUNNELS);
        self.tunnels = merged;
    }

    pub fn entries(&self) -> &[VerifiedTunnel] {
        &self.tunnels
    }

    pub fn remove_uris(&mut self, uris: &[String]) {
        if uris.is_empty() {
            return;
        }
        let drop_set: HashSet<&str> = uris.iter().map(String::as_str).collect();
        self.tunnels.retain(|t| !drop_set.contains(t.uri.as_str()));
    }
}

/// Default multi-source public HTTP/HTTPS/SOCKS4/SOCKS5 proxy feeds.
pub fn default_public_proxy_sources() -> Vec<String> {
    agent_ai_proxy_core::default_public_proxy_sources()
}

/// Parses, normalizes, deduplicates, and filters non-public/bogon/loopback proxy lines.
pub fn parse_proxy_feed(raw: &str, default_scheme: &str) -> Vec<String> {
    let fallback_scheme = normalize_supported_scheme(default_scheme).unwrap_or("http");
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for raw_line in raw.lines() {
        let without_comment = raw_line.split('#').next().unwrap_or("");
        let token = without_comment
            .trim()
            .trim_matches(|c: char| c == '"' || c == '\'' || c == ',' || c == ';')
            .trim_end_matches('/');
        if token.is_empty()
            || token.contains('<')
            || token.contains('>')
            || token.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            continue;
        }

        let (scheme, authority_part) = if let Some((s, rest)) = token.split_once("://") {
            let Some(norm) = normalize_supported_scheme(s) else {
                continue;
            };
            let rest_clean = rest.trim_end_matches('/');
            (norm, rest_clean)
        } else {
            (fallback_scheme, token)
        };

        // Public feeds should not smuggle credentials; strip or validate if `@` appears.
        let host_port = match authority_part.rsplit_once('@') {
            Some((_, hp)) => hp,
            None => authority_part,
        };

        let Some((host, port)) = parse_public_host_port(host_port) else {
            continue;
        };

        let normalized_uri = if host.contains(':') {
            format!("{scheme}://[{host}]:{port}")
        } else {
            format!("{scheme}://{host}:{port}")
        };

        if seen.insert(normalized_uri.clone()) {
            out.push(normalized_uri);
        }
    }

    out
}

/// Parses a normalized proxy URI into `(UpstreamTarget, host, port, protocol)`.
pub fn parse_proxy_uri_to_upstream(uri: &str) -> Result<(UpstreamTarget, String, u16, String)> {
    let trimmed = uri.trim();
    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| NetError::InvalidTarget("proxy URI missing `scheme://`".to_string()))?;
    let scheme = normalize_supported_scheme(scheme_raw).ok_or_else(|| {
        NetError::InvalidTarget(format!("unsupported proxy scheme `{scheme_raw}`"))
    })?;

    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(NetError::InvalidTarget(
            "proxy URI contains whitespace or control characters".to_string(),
        ));
    }

    let authority_raw = rest.trim_end_matches('/');
    let (auth, host_port) = match authority_raw.rsplit_once('@') {
        Some((creds, hp)) => {
            let (u, p) = creds.split_once(':').unwrap_or((creds, ""));
            (
                Some(ProxyCredentials {
                    username: u.to_string(),
                    password: p.to_string(),
                }),
                hp,
            )
        }
        None => (None, authority_raw),
    };

    let (host, port) = split_host_port_unchecked(host_port).ok_or_else(|| {
        NetError::InvalidTarget(format!(
            "invalid proxy host:port in `{}`",
            redact_secrets(uri)
        ))
    })?;

    build_upstream_from_parts(scheme, host, port, auth)
}

/// Parses a user-supplied proxy string into `(UpstreamTarget, host, port, protocol)`.
///
/// Accepts standard proxy URIs (`http://user:pass@host:port`, `socks5://host:port`, etc.)
/// as well as popular proxy-cabinet shorthand formats:
/// - `ip:port:user:pass` / `host:port:user:pass` / `[ipv6]:port:user:pass` (defaults to HTTP)
/// - `user:pass@host:port` / `host:port@user:pass` (defaults to HTTP)
/// - `host:port` / `[ipv6]:port` (defaults to HTTP)
/// - `scheme://host:port:user:pass` or `scheme:host:port:user:pass` (e.g. `socks5://1.2.3.4:1080:user:pass`)
pub fn parse_user_proxy_input(input: &str) -> Result<(UpstreamTarget, String, u16, String)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidTarget(
            "proxy input must not be empty".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(NetError::InvalidTarget(
            "proxy URI contains whitespace or control characters".to_string(),
        ));
    }

    if let Some((scheme_raw, rest)) = trimmed.split_once("://") {
        let scheme = normalize_supported_scheme(scheme_raw).ok_or_else(|| {
            NetError::InvalidTarget(format!("unsupported proxy scheme `{scheme_raw}`"))
        })?;
        if let Ok(parsed) = parse_proxy_uri_to_upstream(trimmed) {
            return Ok(parsed);
        }
        let authority_raw = rest.trim_end_matches('/');
        if let Some((host, port, auth)) = parse_shorthand_host_port_creds(authority_raw) {
            return build_upstream_from_parts(scheme, host, port, Some(auth));
        }
        return parse_proxy_uri_to_upstream(trimmed);
    }

    let (scheme, authority_raw) = match trimmed.split_once(':') {
        Some((maybe_scheme, rest))
            if !rest.starts_with("//") && normalize_supported_scheme(maybe_scheme).is_some() =>
        {
            (
                normalize_supported_scheme(maybe_scheme).unwrap_or("http"),
                rest.trim_end_matches('/'),
            )
        }
        _ => ("http", trimmed.trim_end_matches('/')),
    };

    if let Some((host, port, auth)) = parse_shorthand_authority(authority_raw) {
        return build_upstream_from_parts(scheme, host, port, auth);
    }

    Err(NetError::InvalidTarget(format!(
        "unsupported or invalid proxy format `{}` (expected scheme://..., ip:port:user:pass, user:pass@ip:port, or ip:port)",
        redact_secrets(trimmed)
    )))
}

fn build_upstream_from_parts(
    scheme: &str,
    host: String,
    port: u16,
    auth: Option<ProxyCredentials>,
) -> Result<(UpstreamTarget, String, u16, String)> {
    let target = match scheme {
        "http" => UpstreamTarget::Http {
            host: host.clone(),
            port,
            auth,
        },
        "https" => UpstreamTarget::Https {
            host: host.clone(),
            port,
            sni: None,
            auth,
            allow_insecure: false,
        },
        "socks4" => UpstreamTarget::Socks4 {
            host: host.clone(),
            port,
            user_id: auth.map(|a| a.username),
        },
        "socks4a" => UpstreamTarget::Socks4a {
            host: host.clone(),
            port,
            user_id: auth.map(|a| a.username),
        },
        "socks5" => UpstreamTarget::Socks5 {
            host: host.clone(),
            port,
            auth,
        },
        "socks5h" => UpstreamTarget::Socks5h {
            host: host.clone(),
            port,
            auth,
        },
        "socks5s" => UpstreamTarget::Socks5s {
            host: host.clone(),
            port,
            sni: None,
            auth,
            allow_insecure: false,
        },
        _ => {
            return Err(NetError::InvalidTarget(format!(
                "unsupported proxy scheme `{scheme}`"
            )));
        }
    };

    Ok((target, host, port, scheme.to_string()))
}

fn parse_shorthand_authority(authority: &str) -> Option<(String, u16, Option<ProxyCredentials>)> {
    if authority.is_empty() {
        return None;
    }

    if authority.contains('@') {
        if let Some((creds, hp)) = authority.rsplit_once('@')
            && !creds.is_empty()
            && let Some((host, port)) = split_valid_shorthand_host_port(hp)
        {
            let (u, p) = creds.split_once(':').unwrap_or((creds, ""));
            return Some((
                host,
                port,
                Some(ProxyCredentials {
                    username: u.to_string(),
                    password: p.to_string(),
                }),
            ));
        }

        if let Some((hp, creds)) = authority.split_once('@')
            && !creds.is_empty()
            && let Some((host, port)) = split_valid_shorthand_host_port(hp)
        {
            let (u, p) = creds.split_once(':').unwrap_or((creds, ""));
            return Some((
                host,
                port,
                Some(ProxyCredentials {
                    username: u.to_string(),
                    password: p.to_string(),
                }),
            ));
        }
    }

    if let Some((host, port)) = split_valid_shorthand_host_port(authority) {
        return Some((host, port, None));
    }

    let (host, port, auth) = parse_shorthand_host_port_creds(authority)?;
    Some((host, port, Some(auth)))
}

fn parse_shorthand_host_port_creds(input: &str) -> Option<(String, u16, ProxyCredentials)> {
    if let Some(rest) = input.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        h.parse::<Ipv6Addr>().ok()?;
        let after_colon = after.strip_prefix(':')?;
        let (port_str, creds) = after_colon.split_once(':')?;
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        let (u, p) = creds.split_once(':')?;
        if u.is_empty() {
            return None;
        }
        return Some((
            h.to_ascii_lowercase(),
            port,
            ProxyCredentials {
                username: u.to_string(),
                password: p.to_string(),
            },
        ));
    }

    let mut parts = input.splitn(4, ':');
    let host_raw = parts.next()?;
    let port_str = parts.next()?;
    let user = parts.next()?;
    let pass = parts.next()?;

    if !is_valid_shorthand_host(host_raw) || user.is_empty() {
        return None;
    }
    let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;

    Some((
        host_raw.to_ascii_lowercase(),
        port,
        ProxyCredentials {
            username: user.to_string(),
            password: pass.to_string(),
        },
    ))
}

fn split_valid_shorthand_host_port(input: &str) -> Option<(String, u16)> {
    let (host, port) = split_host_port_unchecked(input)?;
    if !is_valid_shorthand_host(&host) {
        return None;
    }
    Some((host, port))
}

fn is_valid_shorthand_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return false;
    }
    if trimmed.parse::<Ipv4Addr>().is_ok() || trimmed.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if !trimmed.contains('.')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return false;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.iter().any(|lbl| {
        lbl.is_empty()
            || lbl.starts_with('-')
            || lbl.ends_with('-')
            || !lbl.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return false;
    }
    // Reject all-numeric last label (catches malformed IPv4 like `1.2.3.999` or `1.2.3`).
    labels
        .last()
        .is_some_and(|tld| tld.chars().any(|c| c.is_ascii_alphabetic()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanProgress {
    pub stage: String,
    pub fetched: usize,
    pub tcp_alive: usize,
    pub verified: usize,
    pub best_ms: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TunnelFinder;

impl TunnelFinder {
    /// Runs the 3-stage proxy discovery & verification pipeline, prioritizing fresh cached tunnels.
    pub async fn scan(
        sources: &[String],
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        on_progress: impl Fn(ScanProgress) + Send + Sync,
    ) -> Result<Vec<VerifiedTunnel>> {
        Self::scan_with_options(
            sources,
            service,
            cache,
            blocked_countries,
            false,
            None,
            &DpiStrategy::AutoCombo,
            on_progress,
        )
        .await
    }

    /// Runs the 3-stage proxy discovery & verification pipeline, skipping Stage 0 cache re-check
    /// so fresh sources are always fetched and verified.
    pub async fn scan_fresh(
        sources: &[String],
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        on_progress: impl Fn(ScanProgress) + Send + Sync,
    ) -> Result<Vec<VerifiedTunnel>> {
        Self::scan_with_options(
            sources,
            service,
            cache,
            blocked_countries,
            true,
            None,
            &DpiStrategy::AutoCombo,
            on_progress,
        )
        .await
    }

    /// Runs a fresh scan resolving feed hostnames via `dns_resolver.resolve_clean` (plus hardcoded
    /// bootstrap IPs) so feeds stay reachable even when ISP blocks `UDP:53`.
    pub async fn scan_fresh_with_dns(
        sources: &[String],
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        dns_resolver: Option<&dyn AsyncDnsCandidateResolver>,
        dpi: &DpiStrategy,
        on_progress: impl Fn(ScanProgress) + Send + Sync,
    ) -> Result<Vec<VerifiedTunnel>> {
        Self::scan_with_options(
            sources,
            service,
            cache,
            blocked_countries,
            true,
            dns_resolver,
            dpi,
            on_progress,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn scan_with_options(
        sources: &[String],
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        skip_cache: bool,
        dns_resolver: Option<&dyn AsyncDnsCandidateResolver>,
        dpi: &DpiStrategy,
        on_progress: impl Fn(ScanProgress) + Send + Sync,
    ) -> Result<Vec<VerifiedTunnel>> {
        let routing = Arc::new(RwLock::new(probe_routing_config(&RoutingConfig::default())));
        let blocked_owned = blocked_countries.to_vec();

        Self::scan_with_verifier_options(
            sources,
            service,
            cache,
            blocked_countries,
            skip_cache,
            dns_resolver,
            dpi,
            &on_progress,
            move |target, _uri, _proto| {
                let routing = routing.clone();
                let blocked = blocked_owned.clone();
                async move {
                    let bridge = match LocalProxyBridge::start(
                        0,
                        None,
                        target,
                        routing,
                        DpiStrategy::Off,
                        None,
                        None,
                    )
                    .await
                    {
                        Ok(b) => b,
                        Err(err) => {
                            return ServiceProbeResult {
                                ok: false,
                                latency_ms: 0,
                                exit_ip: None,
                                exit_country: None,
                                details: Vec::new(),
                                failure: Some(err.to_string()),
                            };
                        }
                    };

                    let res = verify_service_via_proxy(
                        bridge.bound_port(),
                        service,
                        &blocked,
                        STAGE3_TIMEOUT,
                    )
                    .await;
                    bridge.shutdown();
                    res
                }
            },
        )
        .await
    }

    /// Testable 3-stage pipeline allowing deterministic local verification without public internet.
    pub async fn scan_with_verifier<V, VFut>(
        sources: &[String],
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        on_progress: &(impl Fn(ScanProgress) + Send + Sync),
        verifier: V,
    ) -> Result<Vec<VerifiedTunnel>>
    where
        V: Fn(UpstreamTarget, String, String) -> VFut + Send + Sync + Clone + 'static,
        VFut: Future<Output = ServiceProbeResult> + Send + 'static,
    {
        Self::scan_with_verifier_options(
            sources,
            service,
            cache,
            blocked_countries,
            false,
            None,
            &DpiStrategy::AutoCombo,
            on_progress,
            verifier,
        )
        .await
    }

    /// Testable 3-stage pipeline that skips Stage 0 cache re-verification and always fetches `sources`.
    pub async fn scan_fresh_with_verifier<V, VFut>(
        sources: &[String],
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        on_progress: &(impl Fn(ScanProgress) + Send + Sync),
        verifier: V,
    ) -> Result<Vec<VerifiedTunnel>>
    where
        V: Fn(UpstreamTarget, String, String) -> VFut + Send + Sync + Clone + 'static,
        VFut: Future<Output = ServiceProbeResult> + Send + 'static,
    {
        Self::scan_with_verifier_options(
            sources,
            service,
            cache,
            blocked_countries,
            true,
            None,
            &DpiStrategy::AutoCombo,
            on_progress,
            verifier,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn scan_with_verifier_options<V, VFut>(
        sources: &[String],
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        skip_cache: bool,
        dns_resolver: Option<&dyn AsyncDnsCandidateResolver>,
        dpi: &DpiStrategy,
        on_progress: &(impl Fn(ScanProgress) + Send + Sync),
        verifier: V,
    ) -> Result<Vec<VerifiedTunnel>>
    where
        V: Fn(UpstreamTarget, String, String) -> VFut + Send + Sync + Clone + 'static,
        VFut: Future<Output = ServiceProbeResult> + Send + 'static,
    {
        // Stage 0: Re-verify fresh cached tunnels first on subsequent runs, evicting dead/blocked ones.
        if !skip_cache {
            let cached_fresh = cache.ranked_fresh(DEFAULT_CACHE_MAX_AGE_SECS);
            if !cached_fresh.is_empty() {
                let cached_uris: Vec<String> = cached_fresh.into_iter().map(|t| t.uri).collect();
                let cached_verified = Self::run_pipeline_on_uris(
                    cached_uris.clone(),
                    service,
                    blocked_countries,
                    on_progress,
                    verifier.clone(),
                )
                .await;

                let surviving: HashSet<&str> =
                    cached_verified.iter().map(|t| t.uri.as_str()).collect();
                let dead_uris: Vec<String> = cached_uris
                    .into_iter()
                    .filter(|u| !surviving.contains(u.as_str()))
                    .collect();
                cache.remove_uris(&dead_uris);

                if !cached_verified.is_empty() {
                    cache.upsert(cached_verified.clone());
                    return Ok(cached_verified);
                }
            }
        }

        if sources.is_empty() {
            return Ok(Vec::new());
        }

        on_progress(ScanProgress {
            stage: "fetch".to_string(),
            fetched: 0,
            tcp_alive: 0,
            verified: 0,
            best_ms: None,
        });

        let candidate_uris = fetch_all_sources_with_dns(sources, dns_resolver, dpi).await;
        on_progress(ScanProgress {
            stage: "fetch".to_string(),
            fetched: candidate_uris.len(),
            tcp_alive: 0,
            verified: 0,
            best_ms: None,
        });

        if candidate_uris.is_empty() {
            return Ok(Vec::new());
        }

        let verified = Self::run_pipeline_on_uris(
            candidate_uris,
            service,
            blocked_countries,
            on_progress,
            verifier,
        )
        .await;

        if !verified.is_empty() {
            cache.upsert(verified.clone());
        }
        Ok(verified)
    }

    /// Runs Stage 1 (TCP) -> Stage 2 (protocol CONNECT/SOCKS) -> Stage 3 (service+geo) on `uris`.
    pub async fn scan_uris_with_verifier<V, VFut>(
        uris: Vec<String>,
        service: AiService,
        cache: &mut TunnelCache,
        blocked_countries: &[String],
        on_progress: &(impl Fn(ScanProgress) + Send + Sync),
        verifier: V,
    ) -> Vec<VerifiedTunnel>
    where
        V: Fn(UpstreamTarget, String, String) -> VFut + Send + Sync + Clone + 'static,
        VFut: Future<Output = ServiceProbeResult> + Send + 'static,
    {
        let verified =
            Self::run_pipeline_on_uris(uris, service, blocked_countries, on_progress, verifier)
                .await;
        if !verified.is_empty() {
            cache.upsert(verified.clone());
        }
        verified
    }

    async fn run_pipeline_on_uris<V, VFut>(
        uris: Vec<String>,
        service: AiService,
        blocked_countries: &[String],
        on_progress: &(impl Fn(ScanProgress) + Send + Sync),
        verifier: V,
    ) -> Vec<VerifiedTunnel>
    where
        V: Fn(UpstreamTarget, String, String) -> VFut + Send + Sync + Clone + 'static,
        VFut: Future<Output = ServiceProbeResult> + Send + 'static,
    {
        let mut parsed_candidates = Vec::with_capacity(uris.len().min(MAX_CANDIDATES_PER_SCAN));
        for uri in uris.into_iter().take(MAX_CANDIDATES_PER_SCAN) {
            if let Ok(parsed) = parse_proxy_uri_to_upstream(&uri) {
                parsed_candidates.push((uri, parsed.0, parsed.1, parsed.2, parsed.3));
            }
        }
        let fetched_count = parsed_candidates.len();
        if fetched_count == 0 {
            return Vec::new();
        }

        // Stage 1: TCP dial (concurrency 96, timeout 1500ms)
        let tcp_sem = Arc::new(Semaphore::new(STAGE1_CONCURRENCY));
        let tcp_alive_count = Arc::new(AtomicUsize::new(0));
        let mut stage1_set = JoinSet::new();

        for (uri, target, host, port, proto) in parsed_candidates {
            let sem = tcp_sem.clone();
            stage1_set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return None;
                };
                if tcp_dial_alive(&host, port, STAGE1_TIMEOUT).await {
                    Some((uri, target, proto))
                } else {
                    None
                }
            });
        }

        let mut stage1_survivors = Vec::new();
        while let Some(joined) = stage1_set.join_next().await {
            if let Ok(Some(item)) = joined {
                let alive = tcp_alive_count.fetch_add(1, Ordering::Relaxed) + 1;
                stage1_survivors.push(item);
                if alive.is_multiple_of(16) {
                    on_progress(ScanProgress {
                        stage: "tcp".to_string(),
                        fetched: fetched_count,
                        tcp_alive: alive,
                        verified: 0,
                        best_ms: None,
                    });
                }
            }
        }
        let tcp_alive = stage1_survivors.len();
        on_progress(ScanProgress {
            stage: "tcp".to_string(),
            fetched: fetched_count,
            tcp_alive,
            verified: 0,
            best_ms: None,
        });
        if stage1_survivors.is_empty() {
            return Vec::new();
        }

        // Stage 2: HTTP CONNECT / SOCKS4 / SOCKS5 handshake to target host:443 (concurrency 32, timeout 2500ms)
        let target_host = primary_target_host(service);
        let stage2_sem = Arc::new(Semaphore::new(STAGE2_CONCURRENCY));
        let mut stage2_set = JoinSet::new();

        for (uri, target, proto) in stage1_survivors {
            let sem = stage2_sem.clone();
            stage2_set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return None;
                };
                let start = Instant::now();
                match dial_upstream(&target, target_host, 443, &DpiStrategy::Off, STAGE2_TIMEOUT)
                    .await
                {
                    Ok(stream) => {
                        drop(stream);
                        let ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                        Some((ms, uri, target, proto))
                    }
                    Err(_) => None,
                }
            });
        }

        let mut stage2_survivors = Vec::new();
        while let Some(joined) = stage2_set.join_next().await {
            if let Ok(Some(item)) = joined {
                stage2_survivors.push(item);
            }
        }
        stage2_survivors.sort_by_key(|(ms, _, _, _)| *ms);
        stage2_survivors.truncate(MAX_STAGE3_CANDIDATES);

        on_progress(ScanProgress {
            stage: "handshake".to_string(),
            fetched: fetched_count,
            tcp_alive,
            verified: 0,
            best_ms: None,
        });
        if stage2_survivors.is_empty() {
            return Vec::new();
        }

        // Stage 3: Target AI Service + Exit-Country Geo check (concurrency 16, timeout 4000ms)
        let stage3_sem = Arc::new(Semaphore::new(STAGE3_CONCURRENCY));
        let mut stage3_set = JoinSet::new();
        let blocked = blocked_countries.to_vec();

        for (hs_ms, uri, target, proto) in stage2_survivors {
            let sem = stage3_sem.clone();
            let v = verifier.clone();
            let blocked_ref = blocked.clone();
            stage3_set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return None;
                };
                let probe = tokio::time::timeout(
                    STAGE3_TIMEOUT.saturating_add(Duration::from_millis(250)),
                    v(target, uri.clone(), proto.clone()),
                )
                .await
                .ok()?;

                if !probe.ok {
                    return None;
                }
                if probe
                    .details
                    .iter()
                    .any(|d| d.failure_kind == Some(ProbeFailureKind::GeoBlocked))
                    || probe
                        .failure
                        .as_deref()
                        .is_some_and(|f| classify_probe_failure(f) == ProbeFailureKind::GeoBlocked)
                {
                    return None;
                }
                if let Some(country) = &probe.exit_country
                    && blocked_ref
                        .iter()
                        .any(|b| b.trim().eq_ignore_ascii_case(country))
                {
                    return None;
                }
                if probe.exit_country.is_none() && !blocked_ref.is_empty() {
                    return None;
                }

                let latency_ms = if probe.latency_ms > 0 {
                    probe.latency_ms
                } else {
                    hs_ms.max(1)
                };
                Some(VerifiedTunnel {
                    uri,
                    protocol: proto,
                    latency_ms,
                    country: probe.exit_country,
                    verified_at_unix: unix_now_secs(),
                })
            });
        }

        let mut verified = Vec::new();
        let mut best_ms: Option<u32> = None;
        while let Some(joined) = stage3_set.join_next().await {
            if let Ok(Some(tunnel)) = joined {
                best_ms = Some(best_ms.map_or(tunnel.latency_ms, |b| b.min(tunnel.latency_ms)));
                verified.push(tunnel);
                on_progress(ScanProgress {
                    stage: "verify".to_string(),
                    fetched: fetched_count,
                    tcp_alive,
                    verified: verified.len(),
                    best_ms,
                });
            }
        }

        verified.sort_by_key(|t| t.latency_ms);
        verified.truncate(MAX_CACHED_TUNNELS);
        verified
    }
}

/// Fetches proxy lists from `sources`, resolving feed hostnames via `dns_resolver.resolve_clean`
/// plus hardcoded bootstrap IPs for `raw.githubusercontent.com` / `cdn.jsdelivr.net` so feed
/// fetching survives ISP `UDP:53` DNS blocking.
pub async fn fetch_all_sources_with_dns(
    sources: &[String],
    dns_resolver: Option<&dyn AsyncDnsCandidateResolver>,
    dpi: &DpiStrategy,
) -> Vec<String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(FEED_FETCH_TIMEOUT)
        .connect_timeout(FEED_FETCH_TIMEOUT)
        .user_agent("AgentAIProxy/0.1");

    // Pre-resolve unique feed hostnames via clean DoH+DPI and/or hardcoded bootstrap IPs.
    let mut unique_hosts: HashSet<String> = HashSet::new();
    for src in sources {
        if let Ok(parsed) = reqwest::Url::parse(src.trim())
            && let Some(host) = parsed.host_str()
            && host.parse::<IpAddr>().is_err()
            && !host.eq_ignore_ascii_case("localhost")
        {
            unique_hosts.insert(host.to_ascii_lowercase());
        }
    }

    let effective_dpi = if matches!(dpi, DpiStrategy::Off) {
        DpiStrategy::AutoCombo
    } else {
        dpi.clone()
    };

    for host in unique_hosts {
        let mut resolved_addrs: Vec<SocketAddr> = Vec::new();
        if let Some(resolver) = dns_resolver
            && let Ok(Ok(ips)) = tokio::time::timeout(
                Duration::from_secs(3),
                resolver.resolve_clean(&host, &effective_dpi),
            )
            .await
        {
            for ip in ips {
                resolved_addrs.push(SocketAddr::new(ip, 0));
            }
        }
        if let Some(bootstrap) = feed_bootstrap_ips_for_host(&host) {
            for ip_str in bootstrap {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    let sa = SocketAddr::new(ip, 0);
                    if !resolved_addrs.contains(&sa) {
                        resolved_addrs.push(sa);
                    }
                }
            }
        }
        if !resolved_addrs.is_empty() {
            builder = builder.resolve_to_addrs(&host, &resolved_addrs);
        }
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };

    let sem = Arc::new(Semaphore::new(FEED_FETCH_CONCURRENCY));
    let mut set = JoinSet::new();

    for src in sources {
        let trimmed = src.trim();
        if !is_valid_feed_url(trimmed) {
            continue;
        }
        let url = trimmed.to_string();
        let c = client.clone();
        let sem_ref = sem.clone();
        set.spawn(async move {
            let Ok(_permit) = sem_ref.acquire_owned().await else {
                return Vec::new();
            };
            let default_scheme = infer_scheme_from_feed_url(&url);
            let Ok(resp) = c.get(&url).send().await else {
                return Vec::new();
            };
            if !resp.status().is_success() {
                return Vec::new();
            }
            let body = read_capped_feed_body(resp, MAX_FEED_BODY_BYTES).await;
            parse_proxy_feed(&body, default_scheme)
        });
    }

    let mut seen = HashSet::new();
    let mut combined = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(items) = joined {
            for uri in items {
                if seen.insert(uri.clone()) {
                    combined.push(uri);
                    if combined.len() >= MAX_CANDIDATES_PER_SCAN {
                        return combined;
                    }
                }
            }
        }
    }
    combined
}

/// Returns hardcoded bootstrap IPs for well-known public proxy feed hosts.
pub fn feed_bootstrap_ips_for_host(host: &str) -> Option<&'static [&'static str]> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    FEED_BOOTSTRAP_IPS
        .iter()
        .find(|(h, _)| *h == lower)
        .map(|(_, ips)| *ips)
}

async fn read_capped_feed_body(mut resp: reqwest::Response, max_bytes: usize) -> String {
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

fn is_valid_feed_url(url: &str) -> bool {
    if url.is_empty() || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()
}

fn infer_scheme_from_feed_url(url: &str) -> &'static str {
    let lower = url.to_ascii_lowercase();
    if lower.contains("socks5") {
        "socks5"
    } else if lower.contains("socks4") {
        "socks4"
    } else if lower.contains("protocol=https")
        || lower.contains("/https/")
        || lower.ends_with("/https.txt")
    {
        "https"
    } else {
        "http"
    }
}

async fn tcp_dial_alive(host: &str, port: u16, timeout: Duration) -> bool {
    let fut = async {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return TcpStream::connect(SocketAddr::new(ip, port)).await.is_ok();
        }
        let Ok(mut addrs) = lookup_host((host, port)).await else {
            return false;
        };
        if let Some(addr) = addrs.next() {
            TcpStream::connect(addr).await.is_ok()
        } else {
            false
        }
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(true))
}

fn normalize_supported_scheme(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "http" => Some("http"),
        "https" => Some("https"),
        "socks4" => Some("socks4"),
        "socks4a" => Some("socks4a"),
        "socks5" => Some("socks5"),
        "socks5h" => Some("socks5h"),
        "socks5s" => Some("socks5s"),
        _ => None,
    }
}

fn parse_public_host_port(input: &str) -> Option<(String, u16)> {
    let (host, port) = split_host_port_unchecked(input)?;
    if is_non_public_host(&host) {
        return None;
    }
    Some((host, port))
}

fn split_host_port_unchecked(input: &str) -> Option<(String, u16)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (host_raw, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let p = after.strip_prefix(':')?;
        h.parse::<Ipv6Addr>().ok()?;
        (h.to_ascii_lowercase(), p)
    } else {
        let (h, p) = trimmed.rsplit_once(':')?;
        if h.contains(':') || h.is_empty() {
            return None;
        }
        (h.to_ascii_lowercase(), p)
    };

    let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
    if host_raw.is_empty()
        || host_raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    Some((host_raw, port))
}

fn is_non_public_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || lower.ends_with(".internal")
    {
        return true;
    }

    if let Ok(ip) = lower.parse::<IpAddr>() {
        return is_bogon_or_private_ip(ip);
    }

    false
}

fn is_bogon_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_bogon_or_private_v4(v4),
        IpAddr::V6(v6) => is_bogon_or_private_v6(v6),
    }
}

fn is_bogon_or_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || a == 0
        // CGNAT 100.64.0.0/10
        || (a == 100 && (64..=127).contains(&b))
        // Future/reserved 240.0.0.0/4
        || a >= 240
}

fn is_bogon_or_private_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_bogon_or_private_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

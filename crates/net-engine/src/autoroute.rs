use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{
    AiService, AiServiceGroup, DnsRoutingScope, DnsServerConfig, DpiStrategy, ProfileKind,
    ProxyProfile, RoutingConfig, SecretStore, SocksVersion, redact_secrets,
};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::amnezia::{ImportedAmneziaPayload, parse_amnezia_or_wireguard};
pub use crate::bridge::AsyncDnsCandidateResolver;
use crate::bridge::{
    AsyncDomainLookup, LocalProxyBridge, ServerPinnedDnsLookup, effective_smart_dns_dpi,
};
use crate::finder::{
    TunnelCache, TunnelFinder, VerifiedTunnel, default_public_proxy_sources,
    parse_proxy_uri_to_upstream,
};
use crate::probe::{
    ProbeGeoMode, ServiceProbeResult, attest_smart_dns_proxy_ips, probe_routing_config,
    probe_tcp_endpoint_with_clean_dns, smart_dns_attestation_hosts,
    verify_service_via_proxy_with_mode,
};
use crate::upstream::{ProxyCredentials, UpstreamTarget};
use crate::warp::{WarpHopMode, WarpStartConfig, start_and_verify_builtin_warp};
use crate::xray_supervisor::XraySupervisor;
use crate::xray_uri::parse_share_uri;
use crate::{NetError, Result};

const DEFAULT_CACHE_MAX_AGE_SECS: i64 = 1800;
const NODE_COOLDOWN_SECS: u64 = 90;
const SMART_DNS_RACE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);
const SMART_DNS_RACE_TOP_K: usize = 3;

fn cooldown_map() -> &'static Mutex<HashMap<String, Instant>> {
    static MAP: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Marks a profile or tunnel URI as recently failed so AutoRoute deprioritizes it for 90s.
pub fn record_node_cooldown(key: &str) {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut guard) = cooldown_map().lock() {
        guard.insert(
            trimmed.to_string(),
            Instant::now() + Duration::from_secs(NODE_COOLDOWN_SECS),
        );
    }
}

/// Clears any active cooldown for `key` (called when a profile/tunnel passes live verification).
pub fn clear_node_cooldown(key: &str) {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut guard) = cooldown_map().lock() {
        guard.remove(trimmed);
    }
}

/// Returns `true` if `key` is currently within its 90-second post-failure cooldown window.
pub fn is_node_in_cooldown(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    let now = Instant::now();
    if let Ok(mut guard) = cooldown_map().lock()
        && let Some(&until) = guard.get(trimmed)
    {
        if now < until {
            return true;
        }
        guard.remove(trimmed);
    }
    false
}

/// Clears all recorded node cooldowns (intended for tests).
pub fn clear_all_node_cooldowns() {
    if let Ok(mut guard) = cooldown_map().lock() {
        guard.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteTier {
    Current,
    PrivateProfile,
    BuiltInWarp,
    DirectDpi,
    SmartDnsDpi,
    PublicPool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbePhase {
    Candidate,
    PostStart,
}

pub struct AutoRouteRequest {
    pub service: AiService,
    pub current_profile_id: Option<String>,
    pub profiles: Vec<ProxyProfile>,
    pub dpi_strategy: DpiStrategy,
    pub blocked_countries: Vec<String>,
    pub public_pool_enabled: bool,
    pub public_sources: Vec<String>,
    pub cache_path: Option<PathBuf>,
    pub cache_max_age_secs: i64,
    pub probe_timeout: Duration,
    pub xray_bin: Option<PathBuf>,
    pub wireproxy_bin: Option<PathBuf>,
    pub allow_unpinned_xray: bool,
    pub secrets: Option<Arc<SecretStore>>,
    pub routing: Arc<RwLock<RoutingConfig>>,
    pub dns_lookup: Option<Arc<dyn AsyncDomainLookup>>,
    pub bridge: Option<Arc<LocalProxyBridge>>,
    pub xray_slot: Option<Arc<Mutex<Option<XraySupervisor>>>>,
    /// When `true`, probes `SmartDNS+DPI` before private profiles / `BuiltInWarp` / public pool,
    /// keeping `Direct+DPI` strictly last so geo-blocked users never pick direct first.
    pub prefer_dpi_first: bool,
    /// When `true` (Kill Switch mode), disallows `Direct+DPI` and `SmartDNS+DPI` so auto-route
    /// never falls back to a real-IP direct connection. (`BuiltInWarp` remains allowed.)
    pub strict_proxy_only: bool,
    /// Configured DNS resolvers available for Multi-SmartDNS Geo-Race (`GlobalAiDomains`).
    pub dns_servers: Vec<DnsServerConfig>,
    /// Preferred DNS server ID (e.g. from network route memory or current `active_dns_id`).
    pub preferred_dns_id: Option<String>,
    /// Decoupled resolver trait for per-server SmartDNS racing & clean DoH+DPI bootstrap.
    pub dns_candidate_resolver: Option<Arc<dyn AsyncDnsCandidateResolver>>,
    /// Rolling stability scores (`0..=100`) per `profile.id` (from 24h/1h stats).
    pub node_stability_scores: HashMap<String, u8>,
}

impl fmt::Debug for AutoRouteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutoRouteRequest")
            .field("service", &self.service)
            .field("current_profile_id", &self.current_profile_id)
            .field("profiles_count", &self.profiles.len())
            .field("dpi_strategy", &self.dpi_strategy)
            .field("blocked_countries", &self.blocked_countries)
            .field("public_pool_enabled", &self.public_pool_enabled)
            .field("public_sources_count", &self.public_sources.len())
            .field("cache_path", &self.cache_path)
            .field("probe_timeout", &self.probe_timeout)
            .field("has_dns_lookup", &self.dns_lookup.is_some())
            .field("has_bridge", &self.bridge.is_some())
            .field("dns_servers_count", &self.dns_servers.len())
            .field("preferred_dns_id", &self.preferred_dns_id)
            .field(
                "has_dns_candidate_resolver",
                &self.dns_candidate_resolver.is_some(),
            )
            .field("stability_scores_count", &self.node_stability_scores.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRouteProgress {
    pub stage: String,
    pub tier: RouteTier,
    pub candidate_label: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRouteAttempt {
    pub tier: RouteTier,
    pub candidate_label: String,
    pub ok: bool,
    pub rolled_back: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRouteResult {
    pub selected_profile_id: Option<String>,
    pub tier: RouteTier,
    pub target_label: String,
    pub probe: ServiceProbeResult,
    pub selected_tunnel: Option<VerifiedTunnel>,
    #[serde(default)]
    pub selected_dns_id: Option<String>,
    pub rolled_back: bool,
    pub attempts: Vec<AutoRouteAttempt>,
}

enum CandidateUpstream {
    Ready(UpstreamTarget),
    LazyXray { raw_uri_secret_ref: String },
    LazyAmneziaWg { raw_config_secret_ref: String },
    LazyBuiltInWarp,
}

struct PlannedCandidate {
    tier: RouteTier,
    profile_id: Option<String>,
    label: String,
    target_label: String,
    remote_endpoint: Option<(String, u16)>,
    remote_is_udp: bool,
    cooldown_key: Option<String>,
    upstream: CandidateUpstream,
    dpi: DpiStrategy,
    tunnel: Option<VerifiedTunnel>,
    selected_dns_id: Option<String>,
}

fn is_builtin_warp_profile(p: &ProxyProfile) -> bool {
    matches!(p.kind, ProfileKind::BuiltInWarp)
}

/// Stability tier bucket for sorting private profiles:
/// `0` = high stability (>= 90%), `1` = untested/unknown, `2` = medium (70..90%), `3` = flaky (< 70%).
fn stability_bucket(score: Option<u8>) -> u8 {
    match score {
        Some(s) if s >= 90 => 0,
        None => 1,
        Some(s) if s >= 70 => 2,
        Some(_) => 3,
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AutoRouter;

impl AutoRouter {
    /// Selects, activates, and live-verifies the best working route in strict geo-unblock priority order:
    /// `Current -> PrivateProfile -> BuiltInWarp -> SmartDnsDpi (Multi-SmartDNS Race) -> PublicPool -> DirectDpi`
    /// (or `SmartDnsDpi -> PrivateProfile -> BuiltInWarp -> PublicPool -> DirectDpi` when
    /// `prefer_dpi_first` is set). Returns `Err(AutoRouteFailed)` if all candidates fail.
    pub async fn select_and_verify(
        req: AutoRouteRequest,
        on_progress: impl Fn(AutoRouteProgress) + Send + Sync,
    ) -> Result<AutoRouteResult> {
        let outcome = Self::select_and_verify_outcome(req, on_progress).await?;
        if outcome.probe.ok {
            Ok(outcome)
        } else {
            let summary = outcome
                .attempts
                .last()
                .map(|a| a.detail.clone())
                .unwrap_or_else(|| "no enabled route candidates".to_string());
            Err(NetError::AutoRouteFailed(format!(
                "all {} candidate route(s) failed ({summary})",
                outcome.attempts.len()
            )))
        }
    }

    /// Runs the full auto-route scan and returns the structured outcome (including per-candidate
    /// `attempts`) even when every candidate failed, without raising `AutoRouteFailed`.
    pub async fn select_and_verify_outcome(
        req: AutoRouteRequest,
        on_progress: impl Fn(AutoRouteProgress) + Send + Sync,
    ) -> Result<AutoRouteResult> {
        let routing_snapshot = req
            .routing
            .read()
            .map(|r| probe_routing_config(&r))
            .unwrap_or_else(|_| probe_routing_config(&RoutingConfig::default()));
        let probe_routing = Arc::new(RwLock::new(routing_snapshot));

        let service = req.service;
        let blocked = req.blocked_countries.clone();
        let timeout = req.probe_timeout;
        let bridge_ref = req.bridge.clone();
        let dns_lookup = req.dns_lookup.clone();
        let probe_routing_for_closure = probe_routing.clone();

        Self::select_and_verify_inner(
            req,
            true,
            Some(probe_routing),
            &on_progress,
            move |phase, _tier, _label, target, dpi| {
                let probe_routing = probe_routing_for_closure.clone();
                let blocked = blocked.clone();
                let bridge_ref = bridge_ref.clone();
                let dns_lookup = dns_lookup.clone();
                async move {
                    let is_smart_dns = matches!(target, UpstreamTarget::SmartDnsDirect { .. });
                    let geo_mode = if is_smart_dns {
                        ProbeGeoMode::SmartDns
                    } else {
                        ProbeGeoMode::FullTunnel
                    };
                    let effective_dpi = if is_smart_dns {
                        effective_smart_dns_dpi(&dpi)
                    } else {
                        dpi
                    };
                    let smart_resolved = if is_smart_dns {
                        if let Some(lookup) = dns_lookup.as_deref() {
                            Some(resolve_attestation_hosts_via_lookup(lookup, service).await)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    match phase {
                        ProbePhase::PostStart => {
                            if let Some(bridge) = bridge_ref {
                                return verify_service_via_proxy_with_mode(
                                    bridge.bound_port(),
                                    service,
                                    &blocked,
                                    timeout,
                                    geo_mode,
                                    smart_resolved.as_deref(),
                                )
                                .await;
                            }
                        }
                        ProbePhase::Candidate => {}
                    }

                    let tmp_bridge = match LocalProxyBridge::start(
                        0,
                        None,
                        target,
                        probe_routing,
                        effective_dpi,
                        dns_lookup,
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
                    let res = verify_service_via_proxy_with_mode(
                        tmp_bridge.bound_port(),
                        service,
                        &blocked,
                        timeout,
                        geo_mode,
                        smart_resolved.as_deref(),
                    )
                    .await;
                    tmp_bridge.shutdown();
                    res
                }
            },
        )
        .await
    }

    /// Testable entry point using an injectable probe closure for candidate & post-start verification.
    pub async fn select_and_verify_with_probe<F, Fut>(
        req: AutoRouteRequest,
        on_progress: impl Fn(AutoRouteProgress) + Send + Sync,
        probe_fn: F,
    ) -> Result<AutoRouteResult>
    where
        F: FnMut(ProbePhase, RouteTier, String, UpstreamTarget, DpiStrategy) -> Fut,
        Fut: Future<Output = ServiceProbeResult>,
    {
        let outcome =
            Self::select_and_verify_with_probe_outcome(req, on_progress, probe_fn).await?;
        if outcome.probe.ok {
            Ok(outcome)
        } else {
            let summary = outcome
                .attempts
                .last()
                .map(|a| a.detail.clone())
                .unwrap_or_else(|| "no enabled route candidates".to_string());
            Err(NetError::AutoRouteFailed(format!(
                "all {} candidate route(s) failed ({summary})",
                outcome.attempts.len()
            )))
        }
    }

    /// Testable entry point returning the full `AutoRouteResult` (including `attempts` and rollback
    /// flags) even when every candidate fails.
    pub async fn select_and_verify_with_probe_outcome<F, Fut>(
        req: AutoRouteRequest,
        on_progress: impl Fn(AutoRouteProgress) + Send + Sync,
        probe_fn: F,
    ) -> Result<AutoRouteResult>
    where
        F: FnMut(ProbePhase, RouteTier, String, UpstreamTarget, DpiStrategy) -> Fut,
        Fut: Future<Output = ServiceProbeResult>,
    {
        Self::select_and_verify_inner(req, false, None, &on_progress, probe_fn).await
    }

    async fn select_and_verify_inner<F, Fut>(
        req: AutoRouteRequest,
        allow_live_scan: bool,
        probe_routing: Option<Arc<RwLock<RoutingConfig>>>,
        on_progress: &(impl Fn(AutoRouteProgress) + Send + Sync),
        mut probe_fn: F,
    ) -> Result<AutoRouteResult>
    where
        F: FnMut(ProbePhase, RouteTier, String, UpstreamTarget, DpiStrategy) -> Fut,
        Fut: Future<Output = ServiceProbeResult>,
    {
        struct BridgeProbingGuard(Option<Arc<LocalProxyBridge>>);
        impl Drop for BridgeProbingGuard {
            fn drop(&mut self) {
                if let Some(b) = &self.0 {
                    b.set_probing(false);
                }
            }
        }
        if let Some(b) = &req.bridge {
            b.set_probing(true);
        }
        let _probing_guard = BridgeProbingGuard(req.bridge.clone());

        let prev_state = req
            .bridge
            .as_ref()
            .map(|b| (b.current_upstream(), b.current_dpi()));
        let current_target_label = req
            .current_profile_id
            .as_deref()
            .map(|id| {
                req.profiles
                    .iter()
                    .find(|p| p.id == id)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| id.to_string())
            })
            .unwrap_or_else(|| "direct".to_string());

        let mut attempts = Vec::new();
        let mut cache = load_cache_or_empty(req.cache_path.as_deref());
        let mut seen_profile_ids = HashSet::new();
        let mut failed_cached_uris = Vec::new();

        // Build tiered candidate lists strictly respecting geo-unblock priority:
        // Default: Current -> PrivateProfile -> BuiltInWarp -> SmartDnsDpi -> PublicPool -> DirectDpi
        // prefer_dpi_first: SmartDnsDpi -> PrivateProfile -> BuiltInWarp -> PublicPool -> DirectDpi
        let smart_dns_race_enabled = allow_live_scan
            && !req.strict_proxy_only
            && req.dns_candidate_resolver.is_some()
            && req
                .dns_servers
                .iter()
                .any(|s| s.routing_scope == DnsRoutingScope::GlobalAiDomains);

        // Phase A (prefer_dpi_first only): SmartDnsDpi BEFORE PrivateProfile & BuiltInWarp
        if req.prefer_dpi_first
            && !req.strict_proxy_only
            && let Some(res) = run_smart_dns_tier(
                &req,
                allow_live_scan,
                smart_dns_race_enabled,
                probe_routing.as_ref(),
                &prev_state,
                &mut seen_profile_ids,
                &mut attempts,
                on_progress,
                &mut probe_fn,
            )
            .await
        {
            return Ok(res);
        }

        // Phase B (default only): Tier 0 Current active profile
        if !req.prefer_dpi_first {
            let mut current_candidates = Vec::new();
            push_current_profile(
                &req,
                &mut current_candidates,
                &mut seen_profile_ids,
                &mut attempts,
            );
            for candidate in current_candidates {
                if let Some(res) = try_candidate(
                    &req,
                    candidate,
                    allow_live_scan,
                    &prev_state,
                    &mut attempts,
                    on_progress,
                    &mut probe_fn,
                )
                .await
                {
                    return Ok(res);
                }
            }
        }

        // Phase C: Tier 1 Private Profiles (sorted by cooldown, stability, latency)
        let mut private_candidates = Vec::new();
        push_private_profiles(
            &req,
            &mut private_candidates,
            &mut seen_profile_ids,
            &mut attempts,
        );
        for candidate in private_candidates {
            if let Some(res) = try_candidate(
                &req,
                candidate,
                allow_live_scan,
                &prev_state,
                &mut attempts,
                on_progress,
                &mut probe_fn,
            )
            .await
            {
                return Ok(res);
            }
        }

        // Phase D: Tier 2 Built-in Cloudflare WARP (AmneziaWG 1-hop / auto 2-hop)
        let mut warp_candidates = Vec::new();
        push_builtin_warp_profile(&req, &mut warp_candidates, &mut seen_profile_ids);
        for candidate in warp_candidates {
            if let Some(res) = try_candidate(
                &req,
                candidate,
                allow_live_scan,
                &prev_state,
                &mut attempts,
                on_progress,
                &mut probe_fn,
            )
            .await
            {
                return Ok(res);
            }
        }

        // Phase E (default only): Tier 3 SmartDNS + DPI (parallel Multi-SmartDNS Geo-Race)
        if !req.prefer_dpi_first
            && !req.strict_proxy_only
            && let Some(res) = run_smart_dns_tier(
                &req,
                allow_live_scan,
                smart_dns_race_enabled,
                probe_routing.as_ref(),
                &prev_state,
                &mut seen_profile_ids,
                &mut attempts,
                on_progress,
                &mut probe_fn,
            )
            .await
        {
            return Ok(res);
        }

        // Phase F: Tier 4 Public Pool (Stage 0 cached -> Fresh scan via clean DoH+DPI)
        let mut cached_pool_candidates = Vec::new();
        push_cached_public_pool(
            &req,
            &cache,
            req.cache_max_age_secs,
            &mut cached_pool_candidates,
        );
        for candidate in cached_pool_candidates {
            let cached_uri = candidate.tunnel.as_ref().map(|t| t.uri.clone());
            if let Some(res) = try_candidate(
                &req,
                candidate,
                allow_live_scan,
                &prev_state,
                &mut attempts,
                on_progress,
                &mut probe_fn,
            )
            .await
            {
                if !failed_cached_uris.is_empty() {
                    cache.remove_uris(&failed_cached_uris);
                    if let Some(cache_path) = &req.cache_path {
                        let _ = cache.save_atomic(cache_path);
                    }
                }
                return Ok(res);
            }
            if let Some(uri) = cached_uri {
                failed_cached_uris.push(uri);
            }
        }

        if !failed_cached_uris.is_empty() {
            cache.remove_uris(&failed_cached_uris);
            if let Some(cache_path) = &req.cache_path {
                let _ = cache.save_atomic(cache_path);
            }
        }

        if req.public_pool_enabled && allow_live_scan {
            let sources = if req.public_sources.is_empty() {
                default_public_proxy_sources()
            } else {
                req.public_sources.clone()
            };

            on_progress(AutoRouteProgress {
                stage: "scanning_public_pool".to_string(),
                tier: RouteTier::PublicPool,
                candidate_label: "Public Pool Scan".to_string(),
                detail: format!("Scanning {} proxy sources", sources.len()),
            });

            let scan_progress_cb = Arc::new(Mutex::new(on_progress));
            let scan_result = TunnelFinder::scan_fresh_with_dns(
                &sources,
                req.service,
                &mut cache,
                &req.blocked_countries,
                req.dns_candidate_resolver.as_deref(),
                &req.dpi_strategy,
                |sp| {
                    if let Ok(cb) = scan_progress_cb.lock() {
                        cb(AutoRouteProgress {
                            stage: format!("scan:{}", sp.stage),
                            tier: RouteTier::PublicPool,
                            candidate_label: "Public Pool".to_string(),
                            detail: format!(
                                "fetched={} tcp={} verified={}",
                                sp.fetched, sp.tcp_alive, sp.verified
                            ),
                        });
                    }
                },
            )
            .await;

            let scanned = match scan_result {
                Ok(list) => list,
                Err(err) => {
                    if let (Some(bridge), Some((prev_up, prev_dpi))) = (&req.bridge, &prev_state) {
                        bridge.swap_upstream(prev_up.clone());
                        bridge.swap_dpi(prev_dpi.clone());
                    }
                    return Err(err);
                }
            };

            if let Some(cache_path) = &req.cache_path
                && let Err(e) = cache.save_atomic(cache_path)
            {
                tracing::warn!("Failed to persist scanned tunnel cache: {e}");
            }

            if scanned.is_empty() {
                attempts.push(AutoRouteAttempt {
                    tier: RouteTier::PublicPool,
                    candidate_label: "Публичные туннели".to_string(),
                    ok: false,
                    rolled_back: false,
                    detail: "рабочих публичных туннелей не найдено".to_string(),
                });
            }

            let mut failed_scanned_uris = Vec::new();
            for tunnel in scanned {
                if failed_cached_uris.iter().any(|u| u == &tunnel.uri) {
                    continue;
                }
                if let Ok((upstream, host, port, _)) = parse_proxy_uri_to_upstream(&tunnel.uri) {
                    let safe_label = redact_secrets(&tunnel.uri);
                    let tunnel_uri = tunnel.uri.clone();
                    let candidate = PlannedCandidate {
                        tier: RouteTier::PublicPool,
                        profile_id: Some("public-pool".to_string()),
                        label: safe_label.clone(),
                        target_label: safe_label,
                        remote_endpoint: Some((host, port)),
                        remote_is_udp: false,
                        cooldown_key: Some(tunnel_uri.clone()),
                        upstream: CandidateUpstream::Ready(upstream),
                        dpi: DpiStrategy::Off,
                        tunnel: Some(tunnel),
                        selected_dns_id: None,
                    };
                    if let Some(res) = try_candidate(
                        &req,
                        candidate,
                        allow_live_scan,
                        &prev_state,
                        &mut attempts,
                        on_progress,
                        &mut probe_fn,
                    )
                    .await
                    {
                        if !failed_scanned_uris.is_empty() {
                            cache.remove_uris(&failed_scanned_uris);
                            if let Some(cache_path) = &req.cache_path {
                                let _ = cache.save_atomic(cache_path);
                            }
                        }
                        return Ok(res);
                    }
                    failed_scanned_uris.push(tunnel_uri);
                }
            }
            if !failed_scanned_uris.is_empty() {
                cache.remove_uris(&failed_scanned_uris);
                if let Some(cache_path) = &req.cache_path {
                    let _ = cache.save_atomic(cache_path);
                }
            }
        }

        // Phase G: Tier 5 Direct + DPI (LAST resort — only succeeds for users outside blocked_countries)
        if !req.strict_proxy_only {
            let mut direct_candidates = Vec::new();
            push_direct_dpi_tier(&req, &mut direct_candidates, &mut seen_profile_ids);
            for candidate in direct_candidates {
                if let Some(res) = try_candidate(
                    &req,
                    candidate,
                    allow_live_scan,
                    &prev_state,
                    &mut attempts,
                    on_progress,
                    &mut probe_fn,
                )
                .await
                {
                    return Ok(res);
                }
            }
        }

        // Ensure previous bridge state is intact if all candidates failed.
        if let (Some(bridge), Some((prev_up, prev_dpi))) = (&req.bridge, &prev_state) {
            bridge.swap_upstream(prev_up.clone());
            bridge.swap_dpi(prev_dpi.clone());
        }

        let any_rolled_back = attempts.iter().any(|a| a.rolled_back);
        let summary = attempts
            .last()
            .map(|a| a.detail.clone())
            .unwrap_or_else(|| "no enabled route candidates".to_string());
        Ok(AutoRouteResult {
            selected_profile_id: req.current_profile_id,
            tier: RouteTier::Current,
            target_label: current_target_label,
            probe: ServiceProbeResult {
                ok: false,
                latency_ms: 0,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: Some(format!("Ни один маршрут не прошёл проверку ({summary})")),
            },
            selected_tunnel: None,
            selected_dns_id: None,
            rolled_back: any_rolled_back,
            attempts,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_smart_dns_tier<F, Fut>(
    req: &AutoRouteRequest,
    allow_live_scan: bool,
    smart_dns_race_enabled: bool,
    probe_routing: Option<&Arc<RwLock<RoutingConfig>>>,
    prev_state: &Option<(UpstreamTarget, DpiStrategy)>,
    seen_profile_ids: &mut HashSet<String>,
    attempts: &mut Vec<AutoRouteAttempt>,
    on_progress: &(impl Fn(AutoRouteProgress) + Send + Sync),
    probe_fn: &mut F,
) -> Option<AutoRouteResult>
where
    F: FnMut(ProbePhase, RouteTier, String, UpstreamTarget, DpiStrategy) -> Fut,
    Fut: Future<Output = ServiceProbeResult>,
{
    let smart_profile = req
        .profiles
        .iter()
        .find(|p| p.enabled && p.kind == ProfileKind::SmartDnsOnly);

    let profile = smart_profile?;
    if !seen_profile_ids.insert(profile.id.clone()) {
        return None;
    }

    if smart_dns_race_enabled
        && let Some(resolver) = req.dns_candidate_resolver.as_ref()
        && let Some(routing) = probe_routing
    {
        return race_smart_dns_candidates(
            req,
            profile,
            resolver,
            routing,
            prev_state,
            attempts,
            on_progress,
        )
        .await;
    }

    if let Ok(candidate) = resolve_profile_candidate(profile, RouteTier::SmartDnsDpi, req) {
        return try_candidate(
            req,
            candidate,
            allow_live_scan,
            prev_state,
            attempts,
            on_progress,
            probe_fn,
        )
        .await;
    }
    None
}

/// Parallel Multi-SmartDNS Geo-Race: queries all `GlobalAiDomains` servers in parallel, filters out
/// dead/bogus/origin-passthrough resolvers via `attest_smart_dns_proxy_ips`, and live-verifies
/// up to the top 3 fastest survivors via isolated `LocalProxyBridge` + `ProbeGeoMode::SmartDns`.
async fn race_smart_dns_candidates(
    req: &AutoRouteRequest,
    profile: &ProxyProfile,
    resolver: &Arc<dyn AsyncDnsCandidateResolver>,
    probe_routing: &Arc<RwLock<RoutingConfig>>,
    prev_state: &Option<(UpstreamTarget, DpiStrategy)>,
    attempts: &mut Vec<AutoRouteAttempt>,
    on_progress: &(impl Fn(AutoRouteProgress) + Send + Sync),
) -> Option<AutoRouteResult> {
    let global_servers: Vec<DnsServerConfig> = req
        .dns_servers
        .iter()
        .filter(|s| s.routing_scope == DnsRoutingScope::GlobalAiDomains)
        .cloned()
        .collect();
    if global_servers.is_empty() {
        return None;
    }

    on_progress(AutoRouteProgress {
        stage: "racing_smart_dns".to_string(),
        tier: RouteTier::SmartDnsDpi,
        candidate_label: profile.name.clone(),
        detail: format!("Проверка {} Smart DNS серверов...", global_servers.len()),
    });

    let effective_dpi = effective_smart_dns_dpi(&req.dpi_strategy);
    let hosts = smart_dns_attestation_hosts(req.service);
    let blocked = req.blocked_countries.clone();
    let service = req.service;

    struct SmartDnsSurvivor {
        server: DnsServerConfig,
        avg_rtt_ms: u32,
        resolved: Vec<(String, Vec<IpAddr>)>,
    }

    let mut set = JoinSet::new();
    for server in global_servers {
        let resolver_clone = resolver.clone();
        let dpi_clone = effective_dpi.clone();
        let blocked_clone = blocked.clone();
        set.spawn(async move {
            let mut resolved = Vec::with_capacity(hosts.len());
            let mut total_ms = 0u64;
            let mut count = 0u64;

            for &host in hosts {
                let start = Instant::now();
                let res = tokio::time::timeout(
                    SMART_DNS_RACE_RESOLVE_TIMEOUT,
                    resolver_clone.resolve_with_server(&server, host, &dpi_clone),
                )
                .await;
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                match res {
                    Ok(Ok(ips)) if !ips.is_empty() => {
                        total_ms = total_ms.saturating_add(elapsed);
                        count += 1;
                        resolved.push((host.to_string(), ips));
                    }
                    _ => {
                        resolved.push((host.to_string(), Vec::new()));
                    }
                }
            }

            match attest_smart_dns_proxy_ips(service, &resolved, None, &blocked_clone) {
                Ok(()) => {
                    let avg_rtt_ms = total_ms
                        .checked_div(count)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(u32::MAX);
                    Ok(SmartDnsSurvivor {
                        server,
                        avg_rtt_ms,
                        resolved,
                    })
                }
                Err(reason) => Err((server.name, reason)),
            }
        });
    }

    let mut survivors = Vec::new();
    let mut reject_reasons = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(s)) => survivors.push(s),
            Ok(Err((name, reason))) => reject_reasons.push(format!("{name}: {reason}")),
            Err(_) => {}
        }
    }

    if survivors.is_empty() {
        let summary = reject_reasons
            .first()
            .cloned()
            .unwrap_or_else(|| "ни один Smart DNS не прошёл гео-аттестацию".to_string());
        attempts.push(AutoRouteAttempt {
            tier: RouteTier::SmartDnsDpi,
            candidate_label: profile.name.clone(),
            ok: false,
            rolled_back: false,
            detail: summary,
        });
        return None;
    }

    let preferred_id = req.preferred_dns_id.as_deref();
    survivors.sort_by_key(|s| {
        let is_preferred = preferred_id.is_some_and(|pid| s.server.id == pid);
        (!is_preferred, s.avg_rtt_ms)
    });
    survivors.truncate(SMART_DNS_RACE_TOP_K);

    for survivor in survivors {
        let label = format!("Smart DNS: {}", survivor.server.name);
        on_progress(AutoRouteProgress {
            stage: "probing".to_string(),
            tier: RouteTier::SmartDnsDpi,
            candidate_label: label.clone(),
            detail: format!(
                "Проверка {} ({} мс DNS)",
                survivor.server.name, survivor.avg_rtt_ms
            ),
        });

        let pinned_lookup: Arc<dyn AsyncDomainLookup> = Arc::new(ServerPinnedDnsLookup::new(
            resolver.clone(),
            survivor.server.clone(),
            effective_dpi.clone(),
        ));

        let tmp_bridge = match LocalProxyBridge::start(
            0,
            None,
            UpstreamTarget::SmartDnsDirect {
                resolved_ips: Vec::new(),
            },
            probe_routing.clone(),
            effective_dpi.clone(),
            Some(pinned_lookup.clone()),
            None,
        )
        .await
        {
            Ok(b) => b,
            Err(err) => {
                attempts.push(AutoRouteAttempt {
                    tier: RouteTier::SmartDnsDpi,
                    candidate_label: label,
                    ok: false,
                    rolled_back: false,
                    detail: err.to_string(),
                });
                continue;
            }
        };

        let probe = verify_service_via_proxy_with_mode(
            tmp_bridge.bound_port(),
            req.service,
            &req.blocked_countries,
            req.probe_timeout,
            ProbeGeoMode::SmartDns,
            Some(&survivor.resolved),
        )
        .await;
        tmp_bridge.shutdown();

        if !probe.ok {
            let reason = probe
                .failure
                .unwrap_or_else(|| "Smart DNS live probe failed".to_string());
            attempts.push(AutoRouteAttempt {
                tier: RouteTier::SmartDnsDpi,
                candidate_label: label,
                ok: false,
                rolled_back: false,
                detail: reason,
            });
            continue;
        }

        // Winning Smart DNS candidate verified! Activate on bridge and notify resolver hook.
        resolver.activate_server(&survivor.server.id);
        if let Some(bridge) = &req.bridge {
            bridge.swap_upstream(UpstreamTarget::SmartDnsDirect {
                resolved_ips: Vec::new(),
            });
            bridge.swap_dpi(effective_dpi.clone());
        }

        // Displace any previously running Xray/wireproxy sidecar cleanly.
        let displaced = if let Some(slot) = &req.xray_slot
            && let Ok(mut guard) = slot.lock()
        {
            guard.take()
        } else {
            None
        };
        stop_xray_blocking(displaced).await;

        let target_label = format!("smart-dns:{}", survivor.server.id);
        attempts.push(AutoRouteAttempt {
            tier: RouteTier::SmartDnsDpi,
            candidate_label: label,
            ok: true,
            rolled_back: false,
            detail: format!("Verified ({} ms)", probe.latency_ms),
        });
        return Some(AutoRouteResult {
            selected_profile_id: Some(profile.id.clone()),
            tier: RouteTier::SmartDnsDpi,
            target_label,
            probe,
            selected_tunnel: None,
            selected_dns_id: Some(survivor.server.id),
            rolled_back: false,
            attempts: attempts.clone(),
        });
    }

    // Restore previous bridge state if all top-K SmartDNS candidates failed live verification.
    if let (Some(bridge), Some((prev_up, prev_dpi))) = (&req.bridge, prev_state) {
        bridge.swap_upstream(prev_up.clone());
        bridge.swap_dpi(prev_dpi.clone());
    }
    None
}

async fn resolve_attestation_hosts_via_lookup(
    lookup: &dyn AsyncDomainLookup,
    service: AiService,
) -> Vec<(String, Vec<IpAddr>)> {
    let hosts = smart_dns_attestation_hosts(service);
    let mut out = Vec::with_capacity(hosts.len());
    for &host in hosts {
        let ips = tokio::time::timeout(SMART_DNS_RACE_RESOLVE_TIMEOUT, lookup.resolve(host))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        out.push((host.to_string(), ips));
    }
    out
}

async fn try_candidate<F, Fut>(
    req: &AutoRouteRequest,
    candidate: PlannedCandidate,
    allow_live_scan: bool,
    prev_state: &Option<(UpstreamTarget, DpiStrategy)>,
    attempts: &mut Vec<AutoRouteAttempt>,
    on_progress: &(impl Fn(AutoRouteProgress) + Send + Sync),
    probe_fn: &mut F,
) -> Option<AutoRouteResult>
where
    F: FnMut(ProbePhase, RouteTier, String, UpstreamTarget, DpiStrategy) -> Fut,
    Fut: Future<Output = ServiceProbeResult>,
{
    let tier = candidate.tier;
    let label = candidate.label;
    let cooldown_key = candidate.cooldown_key;
    let mut target_label = candidate.target_label;

    on_progress(AutoRouteProgress {
        stage: "probing".to_string(),
        tier,
        candidate_label: label.clone(),
        detail: format!("Проверка {target_label}"),
    });

    if allow_live_scan
        && !candidate.remote_is_udp
        && let Some((host, port)) = &candidate.remote_endpoint
        && !host.is_empty()
        && *port > 0
        && let Err(tcp_err) = probe_tcp_endpoint_with_clean_dns(
            host,
            *port,
            Duration::from_millis(2500),
            req.dns_candidate_resolver.clone(),
            &req.dpi_strategy,
        )
        .await
    {
        if let Some(key) = &cooldown_key {
            record_node_cooldown(key);
        }
        attempts.push(AutoRouteAttempt {
            tier,
            candidate_label: label,
            ok: false,
            rolled_back: false,
            detail: format!("сервер {host}:{port} недоступен ({tcp_err})"),
        });
        return None;
    }

    // Resolve and start sidecars lazily ONLY when this candidate is reached.
    let (upstream, mut xray_guard, pre_verified_probe) = match candidate.upstream {
        CandidateUpstream::Ready(u) => (u, None, None),
        CandidateUpstream::LazyBuiltInWarp => {
            if !allow_live_scan {
                // Deterministic unit-test path: delegate directly to injectable `probe_fn`.
                (UpstreamTarget::Xray { socks_port: 1 }, None, None)
            } else {
                let Some(wireproxy_bin) = req.wireproxy_bin.as_deref() else {
                    attempts.push(AutoRouteAttempt {
                        tier,
                        candidate_label: label,
                        ok: false,
                        rolled_back: false,
                        detail: "wireproxy binary path not configured for BuiltInWarp".to_string(),
                    });
                    return None;
                };
                let Some(secrets) = req.secrets.as_deref() else {
                    attempts.push(AutoRouteAttempt {
                        tier,
                        candidate_label: label,
                        ok: false,
                        rolled_back: false,
                        detail: "SecretStore required for BuiltInWarp".to_string(),
                    });
                    return None;
                };

                let warp_cfg = WarpStartConfig {
                    wireproxy_bin,
                    xray_bin: req.xray_bin.as_deref(),
                    allow_unpinned: req.allow_unpinned_xray,
                    secrets,
                    service: req.service,
                    blocked_countries: &req.blocked_countries,
                    routing: req.routing.clone(),
                    dpi: &req.dpi_strategy,
                    probe_timeout: req.probe_timeout,
                    dns_resolver: req.dns_candidate_resolver.clone(),
                    logger: None,
                };

                match start_and_verify_builtin_warp(&warp_cfg).await {
                    Ok(outcome) => {
                        let socks_port = outcome.supervisor.socks_port();
                        target_label = match outcome.hop_mode {
                            WarpHopMode::OneHop => format!("warp-1hop://{}", outcome.endpoint),
                            WarpHopMode::TwoHop => format!("warp-2hop://{}", outcome.endpoint),
                        };
                        (
                            UpstreamTarget::Xray { socks_port },
                            Some(outcome.supervisor),
                            Some(outcome.probe),
                        )
                    }
                    Err(err) => {
                        if let Some(key) = &cooldown_key {
                            record_node_cooldown(key);
                        }
                        attempts.push(AutoRouteAttempt {
                            tier,
                            candidate_label: label,
                            ok: false,
                            rolled_back: false,
                            detail: err.to_string(),
                        });
                        return None;
                    }
                }
            }
        }
        CandidateUpstream::LazyXray { raw_uri_secret_ref } => {
            let secrets = req.secrets.clone();
            let xray_bin = req.xray_bin.clone();
            let allow_unpinned = req.allow_unpinned_xray;

            let started =
                tokio::task::spawn_blocking(move || -> Result<(UpstreamTarget, XraySupervisor)> {
                    let store = secrets.as_deref().ok_or_else(|| {
                        NetError::AutoRouteFailed(
                            "SecretStore required for Xray profile".to_string(),
                        )
                    })?;
                    let raw_uri = store.get(&raw_uri_secret_ref)?.ok_or_else(|| {
                        NetError::AutoRouteFailed("missing Xray URI secret".to_string())
                    })?;
                    let outbound = parse_share_uri(&raw_uri)?;
                    let bin = xray_bin.as_deref().ok_or_else(|| {
                        NetError::Xray("xray binary path not configured for Xray profile".into())
                    })?;
                    let supervisor = XraySupervisor::start(bin, &outbound, allow_unpinned, None)?;
                    let socks_port = supervisor.socks_port();
                    Ok((UpstreamTarget::Xray { socks_port }, supervisor))
                })
                .await;

            match started {
                Ok(Ok((u, sup))) => (u, Some(sup), None),
                Ok(Err(err)) => {
                    attempts.push(AutoRouteAttempt {
                        tier,
                        candidate_label: label,
                        ok: false,
                        rolled_back: false,
                        detail: err.to_string(),
                    });
                    return None;
                }
                Err(join_err) => {
                    attempts.push(AutoRouteAttempt {
                        tier,
                        candidate_label: label,
                        ok: false,
                        rolled_back: false,
                        detail: format!("Xray startup task failed: {join_err}"),
                    });
                    return None;
                }
            }
        }
        CandidateUpstream::LazyAmneziaWg {
            raw_config_secret_ref,
        } => {
            let secrets = req.secrets.clone();
            let wireproxy_bin = req.wireproxy_bin.clone();
            let allow_unpinned = req.allow_unpinned_xray;

            let started =
                tokio::task::spawn_blocking(move || -> Result<(UpstreamTarget, XraySupervisor)> {
                    let store = secrets.as_deref().ok_or_else(|| {
                        NetError::AutoRouteFailed(
                            "SecretStore required for AmneziaWG profile".to_string(),
                        )
                    })?;
                    let raw_cfg = store.get(&raw_config_secret_ref)?.ok_or_else(|| {
                        NetError::AutoRouteFailed("missing AmneziaWG config secret".to_string())
                    })?;
                    let ImportedAmneziaPayload::AmneziaWg(parsed) =
                        parse_amnezia_or_wireguard(&raw_cfg)?
                    else {
                        return Err(NetError::InvalidTarget(
                            "expected WireGuard/AmneziaWG config in secret".to_string(),
                        ));
                    };
                    let bin = wireproxy_bin.as_deref().ok_or_else(|| {
                        NetError::Xray(
                            "wireproxy binary path not configured for AmneziaWG profile".into(),
                        )
                    })?;
                    let supervisor = XraySupervisor::start_wireproxy(
                        bin,
                        |port| parsed.to_wireproxy_ini(port),
                        allow_unpinned,
                        None,
                    )?;
                    let socks_port = supervisor.socks_port();
                    Ok((UpstreamTarget::Xray { socks_port }, supervisor))
                })
                .await;

            match started {
                Ok(Ok((u, sup))) => (u, Some(sup), None),
                Ok(Err(err)) => {
                    attempts.push(AutoRouteAttempt {
                        tier,
                        candidate_label: label,
                        ok: false,
                        rolled_back: false,
                        detail: err.to_string(),
                    });
                    return None;
                }
                Err(join_err) => {
                    attempts.push(AutoRouteAttempt {
                        tier,
                        candidate_label: label,
                        ok: false,
                        rolled_back: false,
                        detail: format!("AmneziaWG startup task failed: {join_err}"),
                    });
                    return None;
                }
            }
        }
    };

    let candidate_probe = match pre_verified_probe {
        Some(p) => p,
        None => {
            probe_fn(
                ProbePhase::Candidate,
                tier,
                label.clone(),
                upstream.clone(),
                candidate.dpi.clone(),
            )
            .await
        }
    };

    if !candidate_probe.ok {
        stop_xray_blocking(xray_guard).await;
        if let Some(key) = &cooldown_key {
            record_node_cooldown(key);
        }
        let reason = candidate_probe
            .failure
            .unwrap_or_else(|| "candidate probe failed".to_string());
        attempts.push(AutoRouteAttempt {
            tier,
            candidate_label: label,
            ok: false,
            rolled_back: false,
            detail: reason,
        });
        return None;
    }

    let prev_tripped = req.bridge.as_ref().map(|b| b.kill_switch_tripped());
    let candidate_is_tunnel = !matches!(
        upstream,
        UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
    );
    if let Some(bridge) = &req.bridge {
        on_progress(AutoRouteProgress {
            stage: "activating".to_string(),
            tier,
            candidate_label: label.clone(),
            detail: "Applying candidate route to local bridge".to_string(),
        });
        bridge.swap_upstream(upstream.clone());
        bridge.swap_dpi(candidate.dpi.clone());
        if candidate_is_tunnel {
            bridge.set_kill_switch_tripped(false);
        }
    }

    on_progress(AutoRouteProgress {
        stage: "verifying".to_string(),
        tier,
        candidate_label: label.clone(),
        detail: "Running post-start live verification".to_string(),
    });

    let post_probe = probe_fn(
        ProbePhase::PostStart,
        tier,
        label.clone(),
        upstream,
        candidate.dpi,
    )
    .await;

    if post_probe.ok {
        if let Some(key) = &cooldown_key {
            clear_node_cooldown(key);
        }
        let displaced = if let Some(slot) = &req.xray_slot
            && let Ok(mut guard) = slot.lock()
        {
            std::mem::replace(&mut *guard, xray_guard.take())
        } else {
            xray_guard.take()
        };
        stop_xray_blocking(displaced).await;
        attempts.push(AutoRouteAttempt {
            tier,
            candidate_label: label,
            ok: true,
            rolled_back: false,
            detail: format!("Verified ({} ms)", post_probe.latency_ms),
        });
        return Some(AutoRouteResult {
            selected_profile_id: candidate.profile_id,
            tier,
            target_label,
            probe: post_probe,
            selected_tunnel: candidate.tunnel,
            selected_dns_id: candidate.selected_dns_id,
            rolled_back: false,
            attempts: attempts.clone(),
        });
    }

    // Post-start verification failed: immediately roll back bridge to previous working route.
    if let (Some(bridge), Some((prev_up, prev_dpi))) = (&req.bridge, prev_state) {
        bridge.swap_upstream(prev_up.clone());
        bridge.swap_dpi(prev_dpi.clone());
        if let Some(was_tripped) = prev_tripped {
            bridge.set_kill_switch_tripped(was_tripped);
        }
    }
    if let Some(key) = &cooldown_key {
        record_node_cooldown(key);
    }
    stop_xray_blocking(xray_guard).await;

    let reason = post_probe
        .failure
        .unwrap_or_else(|| "post-start verification failed".to_string());
    on_progress(AutoRouteProgress {
        stage: "rolled_back".to_string(),
        tier,
        candidate_label: label.clone(),
        detail: format!("Rolled back previous route: {reason}"),
    });
    attempts.push(AutoRouteAttempt {
        tier,
        candidate_label: label,
        ok: false,
        rolled_back: true,
        detail: format!("Post-verify failed (rolled back): {reason}"),
    });

    None
}

async fn stop_xray_blocking(xray_guard: Option<XraySupervisor>) {
    if let Some(mut sup) = xray_guard {
        let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
    }
}

fn push_current_profile(
    req: &AutoRouteRequest,
    candidates: &mut Vec<PlannedCandidate>,
    seen_profile_ids: &mut HashSet<String>,
    attempts: &mut Vec<AutoRouteAttempt>,
) {
    if let Some(current_id) = &req.current_profile_id
        && let Some(profile) = req.profiles.iter().find(|p| {
            p.id == *current_id
                && p.enabled
                && p.kind != ProfileKind::PublicPool
                && (!req.strict_proxy_only
                    || !matches!(p.kind, ProfileKind::Direct | ProfileKind::SmartDnsOnly))
        })
    {
        seen_profile_ids.insert(profile.id.clone());
        match resolve_profile_candidate(profile, RouteTier::Current, req) {
            Ok(c) => candidates.push(c),
            Err(err) => attempts.push(AutoRouteAttempt {
                tier: RouteTier::Current,
                candidate_label: profile.name.clone(),
                ok: false,
                rolled_back: false,
                detail: err.to_string(),
            }),
        }
    }
}

fn push_private_profiles(
    req: &AutoRouteRequest,
    candidates: &mut Vec<PlannedCandidate>,
    seen_profile_ids: &mut HashSet<String>,
    attempts: &mut Vec<AutoRouteAttempt>,
) {
    let mut private_profiles: Vec<&ProxyProfile> = req
        .profiles
        .iter()
        .filter(|p| {
            p.enabled
                && !seen_profile_ids.contains(&p.id)
                && !is_builtin_warp_profile(p)
                && matches!(
                    p.kind,
                    ProfileKind::Http { .. }
                        | ProfileKind::Socks { .. }
                        | ProfileKind::Xray { .. }
                        | ProfileKind::AmneziaWg { .. }
                )
        })
        .collect();
    private_profiles.sort_by_key(|p| {
        let score = req.node_stability_scores.get(&p.id).copied();
        (
            is_node_in_cooldown(&p.id),
            stability_bucket(score),
            p.last_latency_ms.unwrap_or(u32::MAX),
            Reverse(score.unwrap_or(85)),
        )
    });

    for profile in private_profiles {
        seen_profile_ids.insert(profile.id.clone());
        match resolve_profile_candidate(profile, RouteTier::PrivateProfile, req) {
            Ok(c) => candidates.push(c),
            Err(err) => attempts.push(AutoRouteAttempt {
                tier: RouteTier::PrivateProfile,
                candidate_label: profile.name.clone(),
                ok: false,
                rolled_back: false,
                detail: err.to_string(),
            }),
        }
    }
}

fn push_builtin_warp_profile(
    req: &AutoRouteRequest,
    candidates: &mut Vec<PlannedCandidate>,
    seen_profile_ids: &mut HashSet<String>,
) {
    if let Some(p) = req
        .profiles
        .iter()
        .find(|p| p.enabled && is_builtin_warp_profile(p))
        && seen_profile_ids.insert(p.id.clone())
        && let Ok(c) = resolve_profile_candidate(p, RouteTier::BuiltInWarp, req)
    {
        candidates.push(c);
    }
}

fn push_direct_dpi_tier(
    req: &AutoRouteRequest,
    candidates: &mut Vec<PlannedCandidate>,
    seen_profile_ids: &mut HashSet<String>,
) {
    if req.strict_proxy_only {
        return;
    }
    let direct_profile = req
        .profiles
        .iter()
        .find(|p| p.enabled && p.kind == ProfileKind::Direct);
    if let Some(p) = direct_profile {
        if seen_profile_ids.insert(p.id.clone())
            && let Ok(c) = resolve_profile_candidate(p, RouteTier::DirectDpi, req)
        {
            candidates.push(c);
        }
    } else if req.profiles.iter().all(|p| p.kind != ProfileKind::Direct) {
        candidates.push(PlannedCandidate {
            tier: RouteTier::DirectDpi,
            profile_id: Some("direct".to_string()),
            label: "Direct + DPI Desync".to_string(),
            target_label: "direct".to_string(),
            remote_endpoint: None,
            remote_is_udp: false,
            cooldown_key: None,
            upstream: CandidateUpstream::Ready(UpstreamTarget::Direct),
            dpi: req.dpi_strategy.clone(),
            tunnel: None,
            selected_dns_id: None,
        });
    }
}

fn push_cached_public_pool(
    req: &AutoRouteRequest,
    cache: &TunnelCache,
    cache_max_age_secs: i64,
    candidates: &mut Vec<PlannedCandidate>,
) {
    if !req.public_pool_enabled {
        return;
    }
    let max_age = if cache_max_age_secs > 0 {
        cache_max_age_secs
    } else {
        DEFAULT_CACHE_MAX_AGE_SECS
    };
    let mut cached_tunnels = cache.ranked_fresh(max_age);
    cached_tunnels.sort_by_key(|t| is_node_in_cooldown(&t.uri));
    for tunnel in cached_tunnels {
        if let Ok((upstream, host, port, _)) = parse_proxy_uri_to_upstream(&tunnel.uri) {
            let safe_label = redact_secrets(&tunnel.uri);
            let tunnel_uri = tunnel.uri.clone();
            candidates.push(PlannedCandidate {
                tier: RouteTier::PublicPool,
                profile_id: Some("public-pool".to_string()),
                label: safe_label.clone(),
                target_label: safe_label,
                remote_endpoint: Some((host, port)),
                remote_is_udp: false,
                cooldown_key: Some(tunnel_uri),
                upstream: CandidateUpstream::Ready(upstream),
                dpi: DpiStrategy::Off,
                tunnel: Some(tunnel),
                selected_dns_id: None,
            });
        }
    }
}

fn resolve_profile_candidate(
    profile: &ProxyProfile,
    tier: RouteTier,
    req: &AutoRouteRequest,
) -> Result<PlannedCandidate> {
    match &profile.kind {
        ProfileKind::BuiltInWarp => Ok(PlannedCandidate {
            tier,
            profile_id: Some(profile.id.clone()),
            label: profile.name.clone(),
            target_label: "warp://cloudflare".to_string(),
            remote_endpoint: None,
            remote_is_udp: true,
            cooldown_key: Some(profile.id.clone()),
            upstream: CandidateUpstream::LazyBuiltInWarp,
            dpi: DpiStrategy::Off,
            tunnel: None,
            selected_dns_id: None,
        }),
        ProfileKind::Direct => Ok(PlannedCandidate {
            tier,
            profile_id: Some(profile.id.clone()),
            label: profile.name.clone(),
            target_label: "direct".to_string(),
            remote_endpoint: None,
            remote_is_udp: false,
            cooldown_key: None,
            upstream: CandidateUpstream::Ready(UpstreamTarget::Direct),
            dpi: req.dpi_strategy.clone(),
            tunnel: None,
            selected_dns_id: None,
        }),
        ProfileKind::SmartDnsOnly => Ok(PlannedCandidate {
            tier,
            profile_id: Some(profile.id.clone()),
            label: profile.name.clone(),
            target_label: "smart-dns".to_string(),
            remote_endpoint: None,
            remote_is_udp: false,
            cooldown_key: None,
            upstream: CandidateUpstream::Ready(UpstreamTarget::SmartDnsDirect {
                resolved_ips: Vec::new(),
            }),
            dpi: effective_smart_dns_dpi(&req.dpi_strategy),
            tunnel: None,
            selected_dns_id: req.preferred_dns_id.clone(),
        }),
        ProfileKind::Http {
            host,
            port,
            tls,
            secret_ref,
        } => {
            let auth = load_credentials(req.secrets.as_deref(), secret_ref.as_deref())?;
            let scheme = if *tls { "https" } else { "http" };
            let upstream = if *tls {
                UpstreamTarget::Https {
                    host: host.clone(),
                    port: *port,
                    sni: None,
                    auth,
                    allow_insecure: false,
                }
            } else {
                UpstreamTarget::Http {
                    host: host.clone(),
                    port: *port,
                    auth,
                }
            };
            Ok(PlannedCandidate {
                tier,
                profile_id: Some(profile.id.clone()),
                label: profile.name.clone(),
                target_label: format!("{scheme}://{host}:{port}"),
                remote_endpoint: Some((host.clone(), *port)),
                remote_is_udp: false,
                cooldown_key: Some(profile.id.clone()),
                upstream: CandidateUpstream::Ready(upstream),
                dpi: DpiStrategy::Off,
                tunnel: None,
                selected_dns_id: None,
            })
        }
        ProfileKind::Socks {
            version,
            host,
            port,
            secret_ref,
        } => {
            let auth = load_credentials(req.secrets.as_deref(), secret_ref.as_deref())?;
            let (scheme, upstream) = match version {
                SocksVersion::V4 => (
                    "socks4",
                    UpstreamTarget::Socks4 {
                        host: host.clone(),
                        port: *port,
                        user_id: auth.map(|a| a.username),
                    },
                ),
                SocksVersion::V4a => (
                    "socks4a",
                    UpstreamTarget::Socks4a {
                        host: host.clone(),
                        port: *port,
                        user_id: auth.map(|a| a.username),
                    },
                ),
                SocksVersion::V5 => (
                    "socks5",
                    UpstreamTarget::Socks5 {
                        host: host.clone(),
                        port: *port,
                        auth,
                    },
                ),
                SocksVersion::V5h => (
                    "socks5h",
                    UpstreamTarget::Socks5h {
                        host: host.clone(),
                        port: *port,
                        auth,
                    },
                ),
                SocksVersion::V5s => (
                    "socks5s",
                    UpstreamTarget::Socks5s {
                        host: host.clone(),
                        port: *port,
                        sni: None,
                        auth,
                        allow_insecure: false,
                    },
                ),
            };
            Ok(PlannedCandidate {
                tier,
                profile_id: Some(profile.id.clone()),
                label: profile.name.clone(),
                target_label: format!("{scheme}://{host}:{port}"),
                remote_endpoint: Some((host.clone(), *port)),
                remote_is_udp: false,
                cooldown_key: Some(profile.id.clone()),
                upstream: CandidateUpstream::Ready(upstream),
                dpi: DpiStrategy::Off,
                tunnel: None,
                selected_dns_id: None,
            })
        }
        ProfileKind::Xray {
            raw_uri_secret_ref,
            summary,
            ..
        } => {
            let endpoint = if summary.host.trim().is_empty() || summary.port == 0 {
                None
            } else {
                Some((summary.host.clone(), summary.port))
            };
            Ok(PlannedCandidate {
                tier,
                profile_id: Some(profile.id.clone()),
                label: profile.name.clone(),
                target_label: format!("xray://{}:{}", summary.host, summary.port),
                remote_endpoint: endpoint,
                remote_is_udp: false,
                cooldown_key: Some(profile.id.clone()),
                upstream: CandidateUpstream::LazyXray {
                    raw_uri_secret_ref: raw_uri_secret_ref.clone(),
                },
                dpi: DpiStrategy::Off,
                tunnel: None,
                selected_dns_id: None,
            })
        }
        ProfileKind::AmneziaWg {
            raw_config_secret_ref,
            summary,
        } => {
            let endpoint = if summary.host.trim().is_empty() || summary.port == 0 {
                None
            } else {
                Some((summary.host.clone(), summary.port))
            };
            Ok(PlannedCandidate {
                tier,
                profile_id: Some(profile.id.clone()),
                label: profile.name.clone(),
                target_label: format!("awg://{}:{}", summary.host, summary.port),
                remote_endpoint: endpoint,
                remote_is_udp: true,
                cooldown_key: Some(profile.id.clone()),
                upstream: CandidateUpstream::LazyAmneziaWg {
                    raw_config_secret_ref: raw_config_secret_ref.clone(),
                },
                dpi: DpiStrategy::Off,
                tunnel: None,
                selected_dns_id: None,
            })
        }
        ProfileKind::PublicPool => Err(NetError::InvalidTarget(
            "PublicPool is resolved via TunnelCache/TunnelFinder".to_string(),
        )),
    }
}

fn load_credentials(
    secrets: Option<&SecretStore>,
    secret_ref: Option<&str>,
) -> Result<Option<ProxyCredentials>> {
    let Some(key) = secret_ref else {
        return Ok(None);
    };
    let store = secrets.ok_or_else(|| {
        NetError::AutoRouteFailed("SecretStore required to resolve proxy credentials".to_string())
    })?;
    let Some(raw) = store.get(key)? else {
        return Ok(None);
    };
    let (username, password) = match raw.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (String::new(), raw),
    };
    Ok(Some(ProxyCredentials { username, password }))
}

fn load_cache_or_empty(path: Option<&std::path::Path>) -> TunnelCache {
    match path {
        Some(p) => TunnelCache::load(p).unwrap_or_default(),
        None => TunnelCache::new(),
    }
}

// ============================================================================
// Deep Strategy Sweep Contracts & Hybrid Recommendation Composition
// ============================================================================

/// Execution status of an individual stage in a Deep Strategy Sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeepSweepStepStatus {
    Pending,
    Running,
    Succeeded,
    Partial,
    Skipped,
    Failed,
}

/// Summary of one completed or in-progress stage of a Deep Strategy Sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepSweepStepResult {
    pub id: String,
    pub title: String,
    pub status: DeepSweepStepStatus,
    pub detail: String,
    #[serde(default)]
    pub unblocked_groups: Vec<AiServiceGroup>,
}

/// Live progress payload streamed to the UI (`deep-sweep-progress`) during a Deep Sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepSweepProgress {
    pub stage_index: usize,
    pub total_stages: usize,
    pub elapsed_ms: u64,
    pub summary: String,
    pub steps: Vec<DeepSweepStepResult>,
}

/// Recommendation topology composed at the end of a Deep Strategy Sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeepSweepMode {
    Single,
    Hybrid,
    None,
}

/// Concrete routing configuration recommended by a Deep Strategy Sweep (single or hybrid split).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepSweepRecommendation {
    pub mode: DeepSweepMode,
    pub summary: String,
    #[serde(default)]
    pub main_profile_id: Option<String>,
    #[serde(default)]
    pub main_dns_server_id: Option<String>,
    #[serde(default)]
    pub main_dpi_strategy: Option<DpiStrategy>,
    #[serde(default)]
    pub service_profile_overrides: BTreeMap<AiServiceGroup, String>,
    #[serde(default)]
    pub service_dns_overrides: BTreeMap<AiServiceGroup, String>,
    #[serde(default)]
    pub service_dpi_overrides: BTreeMap<AiServiceGroup, DpiStrategy>,
    #[serde(default)]
    pub covered_groups: Vec<AiServiceGroup>,
    #[serde(default)]
    pub missing_groups: Vec<AiServiceGroup>,
}

/// Final structured result returned by a Deep Strategy Sweep run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepSweepResult {
    pub ok: bool,
    pub elapsed_ms: u64,
    pub steps: Vec<DeepSweepStepResult>,
    pub recommendation: DeepSweepRecommendation,
}

/// Verified candidate route evaluated during a Deep Strategy Sweep, carrying per-group latencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepSweepCandidate {
    pub profile_id: String,
    pub label: String,
    #[serde(default)]
    pub dns_server_id: Option<String>,
    #[serde(default)]
    pub dpi_strategy: Option<DpiStrategy>,
    /// Lower priority wins ties (e.g. 0 = Personal node, 1 = WARP MASQUE, 2 = SmartDNS, 3 = PublicPool).
    #[serde(default)]
    pub priority: u8,
    #[serde(default)]
    pub unblocked_latencies_ms: BTreeMap<AiServiceGroup, u32>,
}

fn candidate_identity(c: &DeepSweepCandidate) -> (&str, Option<&str>, Option<&DpiStrategy>) {
    (
        c.profile_id.as_str(),
        c.dns_server_id.as_deref(),
        c.dpi_strategy.as_ref(),
    )
}

/// Composes the optimal single or hybrid per-service routing recommendation from verified
/// `candidates` across `target_groups`.
///
/// - If any single candidate unblocks every target group, selects the highest-priority / lowest
///   total-latency candidate as `DeepSweepMode::Single`.
/// - Otherwise selects the best verified candidate independently for each target group:
///   - If 0 groups are covered -> `DeepSweepMode::None`.
///   - If only 1 unique candidate covers all covered groups -> `DeepSweepMode::Single` (with
///     remaining groups listed in `missing_groups`).
///   - If 2+ distinct candidates are required across covered groups -> `DeepSweepMode::Hybrid`,
///     promoting the most-used / highest-priority candidate to `main_*` and emitting per-group
///     overrides in `service_profile_overrides`, `service_dns_overrides`, and
///     `service_dpi_overrides`.
pub fn compose_deep_sweep_recommendation(
    target_groups: &[AiServiceGroup],
    candidates: &[DeepSweepCandidate],
) -> DeepSweepRecommendation {
    let mut targets = Vec::with_capacity(target_groups.len());
    for &g in target_groups {
        if !targets.contains(&g) {
            targets.push(g);
        }
    }

    if targets.is_empty() {
        return DeepSweepRecommendation {
            mode: DeepSweepMode::None,
            summary: "Целевые ИИ-сервисы не выбраны".to_string(),
            main_profile_id: None,
            main_dns_server_id: None,
            main_dpi_strategy: None,
            service_profile_overrides: BTreeMap::new(),
            service_dns_overrides: BTreeMap::new(),
            service_dpi_overrides: BTreeMap::new(),
            covered_groups: Vec::new(),
            missing_groups: Vec::new(),
        };
    }

    // 1. Check if a single candidate covers all target groups.
    let best_single = candidates
        .iter()
        .filter(|c| {
            targets
                .iter()
                .all(|g| c.unblocked_latencies_ms.contains_key(g))
        })
        .min_by_key(|c| {
            let total_ms: u64 = targets
                .iter()
                .filter_map(|g| c.unblocked_latencies_ms.get(g).copied())
                .map(u64::from)
                .sum();
            (c.priority, total_ms, c.profile_id.as_str())
        });

    if let Some(winner) = best_single {
        return DeepSweepRecommendation {
            mode: DeepSweepMode::Single,
            summary: format!(
                "Единый маршрут: {} (разблокировано {}/{})",
                winner.label,
                targets.len(),
                targets.len()
            ),
            main_profile_id: Some(winner.profile_id.clone()),
            main_dns_server_id: winner.dns_server_id.clone(),
            main_dpi_strategy: winner.dpi_strategy.clone(),
            service_profile_overrides: BTreeMap::new(),
            service_dns_overrides: BTreeMap::new(),
            service_dpi_overrides: BTreeMap::new(),
            covered_groups: targets,
            missing_groups: Vec::new(),
        };
    }

    // 2. Pick the best verified candidate independently per target group.
    let mut winners: Vec<(AiServiceGroup, &DeepSweepCandidate, u32)> = Vec::new();
    let mut covered_groups = Vec::new();
    let mut missing_groups = Vec::new();

    for &group in &targets {
        let best_for_group = candidates
            .iter()
            .filter_map(|c| {
                c.unblocked_latencies_ms
                    .get(&group)
                    .copied()
                    .map(|lat| (c, lat))
            })
            .min_by_key(|(c, lat)| (c.priority, *lat, c.profile_id.as_str()));

        match best_for_group {
            Some((cand, lat)) => {
                covered_groups.push(group);
                winners.push((group, cand, lat));
            }
            None => missing_groups.push(group),
        }
    }

    if winners.is_empty() {
        return DeepSweepRecommendation {
            mode: DeepSweepMode::None,
            summary: "Ни один автоматический маршрут не разблокировал выбранные сервисы"
                .to_string(),
            main_profile_id: None,
            main_dns_server_id: None,
            main_dpi_strategy: None,
            service_profile_overrides: BTreeMap::new(),
            service_dns_overrides: BTreeMap::new(),
            service_dpi_overrides: BTreeMap::new(),
            covered_groups,
            missing_groups,
        };
    }

    // Select main candidate = the winner covering the most groups (tie-break by priority, latency, id).
    let mut unique_winners: Vec<(&DeepSweepCandidate, usize, u32)> = Vec::new();
    for &(_group, cand, lat) in &winners {
        let ident = candidate_identity(cand);
        if let Some(entry) = unique_winners
            .iter_mut()
            .find(|(existing, _, _)| candidate_identity(existing) == ident)
        {
            entry.1 += 1;
            entry.2 = entry.2.min(lat);
        } else {
            unique_winners.push((cand, 1, lat));
        }
    }

    unique_winners.sort_by_key(|(cand, count, min_lat)| {
        (
            Reverse(*count),
            cand.priority,
            *min_lat,
            cand.profile_id.as_str(),
        )
    });

    let main_cand = unique_winners[0].0;
    let main_ident = candidate_identity(main_cand);

    // Only one distinct candidate won across all covered groups -> Single (partial coverage).
    if unique_winners.len() == 1 {
        return DeepSweepRecommendation {
            mode: DeepSweepMode::Single,
            summary: format!(
                "Частичное покрытие: {} (разблокировано {}/{})",
                main_cand.label,
                covered_groups.len(),
                targets.len()
            ),
            main_profile_id: Some(main_cand.profile_id.clone()),
            main_dns_server_id: main_cand.dns_server_id.clone(),
            main_dpi_strategy: main_cand.dpi_strategy.clone(),
            service_profile_overrides: BTreeMap::new(),
            service_dns_overrides: BTreeMap::new(),
            service_dpi_overrides: BTreeMap::new(),
            covered_groups,
            missing_groups,
        };
    }

    // 3. Multiple distinct candidates needed -> compose Hybrid split recommendation.
    let mut service_profile_overrides = BTreeMap::new();
    let mut service_dns_overrides = BTreeMap::new();
    let mut service_dpi_overrides = BTreeMap::new();

    for &(group, cand, _lat) in &winners {
        if candidate_identity(cand) == main_ident {
            continue;
        }
        service_profile_overrides.insert(group, cand.profile_id.clone());
        if let Some(dns_id) = &cand.dns_server_id {
            service_dns_overrides.insert(group, dns_id.clone());
        }
        if let Some(dpi) = &cand.dpi_strategy {
            service_dpi_overrides.insert(group, dpi.clone());
        }
    }

    let summary = format!(
        "Гибридная связка: {} + {} отд. маршрутов (разблокировано {}/{})",
        main_cand.label,
        service_profile_overrides.len(),
        covered_groups.len(),
        targets.len()
    );

    DeepSweepRecommendation {
        mode: DeepSweepMode::Hybrid,
        summary,
        main_profile_id: Some(main_cand.profile_id.clone()),
        main_dns_server_id: main_cand.dns_server_id.clone(),
        main_dpi_strategy: main_cand.dpi_strategy.clone(),
        service_profile_overrides,
        service_dns_overrides,
        service_dpi_overrides,
        covered_groups,
        missing_groups,
    }
}

#[cfg(test)]
mod deep_sweep_tests {
    use super::*;

    #[test]
    fn deep_sweep_serde_contracts_match_ui_schema() {
        assert_eq!(
            serde_json::to_string(&DeepSweepStepStatus::Pending).unwrap(),
            "\"pending\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepStepStatus::Running).unwrap(),
            "\"running\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepStepStatus::Succeeded).unwrap(),
            "\"succeeded\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepStepStatus::Partial).unwrap(),
            "\"partial\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepStepStatus::Skipped).unwrap(),
            "\"skipped\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepStepStatus::Failed).unwrap(),
            "\"failed\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepMode::Single).unwrap(),
            "\"single\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepMode::Hybrid).unwrap(),
            "\"hybrid\""
        );
        assert_eq!(
            serde_json::to_string(&DeepSweepMode::None).unwrap(),
            "\"none\""
        );

        let result = DeepSweepResult {
            ok: true,
            elapsed_ms: 1234,
            steps: vec![DeepSweepStepResult {
                id: "warp-masque".to_string(),
                title: "WARP MASQUE".to_string(),
                status: DeepSweepStepStatus::Succeeded,
                detail: "133 ms".to_string(),
                unblocked_groups: vec![AiServiceGroup::Google],
            }],
            recommendation: DeepSweepRecommendation {
                mode: DeepSweepMode::Single,
                summary: "OK".to_string(),
                main_profile_id: Some("builtin-warp".to_string()),
                main_dns_server_id: None,
                main_dpi_strategy: None,
                service_profile_overrides: BTreeMap::new(),
                service_dns_overrides: BTreeMap::new(),
                service_dpi_overrides: BTreeMap::new(),
                covered_groups: vec![AiServiceGroup::Google],
                missing_groups: Vec::new(),
            },
        };
        let json = serde_json::to_string(&result).unwrap();
        let parsed: DeepSweepResult = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, result);
    }

    #[test]
    fn compose_single_recommendation_when_one_candidate_covers_all() {
        let targets = [AiServiceGroup::Google, AiServiceGroup::OpenAi];
        let candidates = vec![
            DeepSweepCandidate {
                profile_id: "smart-dns-only".to_string(),
                label: "Smart DNS · Lunemi".to_string(),
                dns_server_id: Some("lunemi-doh".to_string()),
                dpi_strategy: Some(DpiStrategy::TlsRecordSplit),
                priority: 2,
                unblocked_latencies_ms: BTreeMap::from([(AiServiceGroup::OpenAi, 120)]),
            },
            DeepSweepCandidate {
                profile_id: "my-vless".to_string(),
                label: "NL-VLESS".to_string(),
                dns_server_id: None,
                dpi_strategy: None,
                priority: 0,
                unblocked_latencies_ms: BTreeMap::from([
                    (AiServiceGroup::Google, 85),
                    (AiServiceGroup::OpenAi, 92),
                ]),
            },
        ];

        let rec = compose_deep_sweep_recommendation(&targets, &candidates);
        assert_eq!(rec.mode, DeepSweepMode::Single);
        assert_eq!(rec.main_profile_id.as_deref(), Some("my-vless"));
        assert!(rec.service_profile_overrides.is_empty());
        assert!(rec.service_dns_overrides.is_empty());
        assert!(rec.service_dpi_overrides.is_empty());
        assert_eq!(
            rec.covered_groups,
            vec![AiServiceGroup::Google, AiServiceGroup::OpenAi]
        );
        assert!(rec.missing_groups.is_empty());
    }

    #[test]
    fn compose_hybrid_recommendation_google_warp_and_openai_smart_dns() {
        let targets = [AiServiceGroup::Google, AiServiceGroup::OpenAi];
        let candidates = vec![
            DeepSweepCandidate {
                profile_id: "builtin-warp".to_string(),
                label: "WARP MASQUE".to_string(),
                dns_server_id: None,
                dpi_strategy: None,
                priority: 1,
                unblocked_latencies_ms: BTreeMap::from([(AiServiceGroup::Google, 133)]),
            },
            DeepSweepCandidate {
                profile_id: "smart-dns-only".to_string(),
                label: "Smart DNS · Lunemi".to_string(),
                dns_server_id: Some("lunemi-doh".to_string()),
                dpi_strategy: Some(DpiStrategy::TlsRecordSplit),
                priority: 2,
                unblocked_latencies_ms: BTreeMap::from([(AiServiceGroup::OpenAi, 180)]),
            },
        ];

        let rec = compose_deep_sweep_recommendation(&targets, &candidates);
        assert_eq!(rec.mode, DeepSweepMode::Hybrid);
        assert_eq!(rec.main_profile_id.as_deref(), Some("builtin-warp"));
        assert_eq!(rec.main_dns_server_id, None);
        assert_eq!(rec.main_dpi_strategy, None);
        assert_eq!(
            rec.service_profile_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("smart-dns-only")
        );
        assert_eq!(
            rec.service_dns_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("lunemi-doh")
        );
        assert_eq!(
            rec.service_dpi_overrides.get(&AiServiceGroup::OpenAi),
            Some(&DpiStrategy::TlsRecordSplit)
        );
        assert_eq!(
            rec.covered_groups,
            vec![AiServiceGroup::Google, AiServiceGroup::OpenAi]
        );
        assert!(rec.missing_groups.is_empty());
    }

    #[test]
    fn compose_none_recommendation_when_no_candidate_succeeds() {
        let targets = [AiServiceGroup::Google, AiServiceGroup::OpenAi];
        let candidates = vec![DeepSweepCandidate {
            profile_id: "builtin-warp".to_string(),
            label: "WARP MASQUE".to_string(),
            dns_server_id: None,
            dpi_strategy: None,
            priority: 1,
            unblocked_latencies_ms: BTreeMap::new(),
        }];

        let rec = compose_deep_sweep_recommendation(&targets, &candidates);
        assert_eq!(rec.mode, DeepSweepMode::None);
        assert_eq!(rec.main_profile_id, None);
        assert!(rec.service_profile_overrides.is_empty());
        assert!(rec.covered_groups.is_empty());
        assert_eq!(
            rec.missing_groups,
            vec![AiServiceGroup::Google, AiServiceGroup::OpenAi]
        );
    }
}

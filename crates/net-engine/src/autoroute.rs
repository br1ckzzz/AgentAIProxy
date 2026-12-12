use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{
    AiService, DpiStrategy, ProfileKind, ProxyProfile, RoutingConfig, SecretStore, SocksVersion,
    redact_secrets,
};
use serde::{Deserialize, Serialize};

use crate::amnezia::{ImportedAmneziaPayload, parse_amnezia_or_wireguard};
use crate::bridge::{AsyncDomainLookup, LocalProxyBridge};
use crate::finder::{
    TunnelCache, TunnelFinder, VerifiedTunnel, default_public_proxy_sources,
    parse_proxy_uri_to_upstream,
};
use crate::probe::{
    ServiceProbeResult, probe_routing_config, probe_tcp_endpoint, verify_service_via_proxy,
};
use crate::upstream::{ProxyCredentials, UpstreamTarget};
use crate::xray_supervisor::XraySupervisor;
use crate::xray_uri::parse_share_uri;
use crate::{NetError, Result};

const DEFAULT_CACHE_MAX_AGE_SECS: i64 = 1800;
const NODE_COOLDOWN_SECS: u64 = 90;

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
    /// When `true`, probes `Direct+DPI -> SmartDNS+DPI` with `dpi_strategy` before falling back
    /// to private profiles and the public tunnel pool.
    pub prefer_dpi_first: bool,
    /// When `true` (Kill Switch mode), disallows `Direct+DPI` and `SmartDNS+DPI` so auto-route
    /// never falls back to a real-IP direct connection.
    pub strict_proxy_only: bool,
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
    pub rolled_back: bool,
    pub attempts: Vec<AutoRouteAttempt>,
}

enum CandidateUpstream {
    Ready(UpstreamTarget),
    LazyXray { raw_uri_secret_ref: String },
    LazyAmneziaWg { raw_config_secret_ref: String },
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
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AutoRouter;

impl AutoRouter {
    /// Selects, activates, and live-verifies the best working route in strict priority order:
    /// `Current -> Private Profiles -> Direct+DPI -> SmartDNS+DPI -> Cached/Fresh Public Pool`
    /// (or `Direct+DPI -> SmartDNS+DPI -> Private Profiles -> Public Pool` when `prefer_dpi_first`
    /// is set). Returns `Err(AutoRouteFailed)` if all candidates fail.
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

        Self::select_and_verify_inner(
            req,
            true,
            &on_progress,
            move |phase, _tier, _label, target, dpi| {
                let probe_routing = probe_routing.clone();
                let blocked = blocked.clone();
                let bridge_ref = bridge_ref.clone();
                let dns_lookup = dns_lookup.clone();
                async move {
                    match phase {
                        ProbePhase::PostStart => {
                            if let Some(bridge) = bridge_ref {
                                return verify_service_via_proxy(
                                    bridge.bound_port(),
                                    service,
                                    &blocked,
                                    timeout,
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
                        dpi,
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
                    let res = verify_service_via_proxy(
                        tmp_bridge.bound_port(),
                        service,
                        &blocked,
                        timeout,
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
        Self::select_and_verify_inner(req, false, &on_progress, probe_fn).await
    }

    async fn select_and_verify_inner<F, Fut>(
        req: AutoRouteRequest,
        allow_live_scan: bool,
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

        let candidates =
            build_priority_candidates(&req, &cache, req.cache_max_age_secs, &mut attempts);

        let mut failed_cached_uris = Vec::new();
        for candidate in candidates {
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

        // Tier 5 (fallback): Fresh multi-source Public Pool scan (skipping already-failed Stage 0 cache).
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
            let scan_result = TunnelFinder::scan_fresh(
                &sources,
                req.service,
                &mut cache,
                &req.blocked_countries,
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
            rolled_back: any_rolled_back,
            attempts,
        })
    }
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

    on_progress(AutoRouteProgress {
        stage: "probing".to_string(),
        tier,
        candidate_label: label.clone(),
        detail: format!("Проверка {}", candidate.target_label),
    });

    if allow_live_scan
        && !candidate.remote_is_udp
        && let Some((host, port)) = &candidate.remote_endpoint
        && !host.is_empty()
        && *port > 0
        && let Err(tcp_err) = probe_tcp_endpoint(host, *port, Duration::from_millis(2500)).await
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

    // Resolve and start Xray lazily on a blocking thread ONLY when this candidate is reached.
    let (upstream, mut xray_guard) = match candidate.upstream {
        CandidateUpstream::Ready(u) => (u, None),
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
                Ok(Ok((u, sup))) => (u, Some(sup)),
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
                Ok(Ok((u, sup))) => (u, Some(sup)),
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

    let candidate_probe = probe_fn(
        ProbePhase::Candidate,
        tier,
        label.clone(),
        upstream.clone(),
        candidate.dpi.clone(),
    )
    .await;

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
        // Clear tripped Kill Switch during PostStart verification of a proxy/tunnel candidate
        // so live probes don't get immediately rejected with 503; restored below on rollback.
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
        // Always update `xray_slot`, moving any displaced supervisor out of the mutex before stopping it.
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
            target_label: candidate.target_label,
            probe: post_probe,
            selected_tunnel: candidate.tunnel,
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

fn build_priority_candidates(
    req: &AutoRouteRequest,
    cache: &TunnelCache,
    cache_max_age_secs: i64,
    attempts: &mut Vec<AutoRouteAttempt>,
) -> Vec<PlannedCandidate> {
    let mut candidates = Vec::new();
    let mut seen_profile_ids = std::collections::HashSet::new();

    if req.prefer_dpi_first {
        push_dpi_tiers(req, &mut candidates, &mut seen_profile_ids);
        push_private_profiles(req, &mut candidates, &mut seen_profile_ids, attempts);
        push_cached_public_pool(req, cache, cache_max_age_secs, &mut candidates);
        return candidates;
    }

    // Tier 1: Current active profile (only if concrete non-PublicPool profile so Private Profiles always beat Public Pool).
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

    push_private_profiles(req, &mut candidates, &mut seen_profile_ids, attempts);
    push_dpi_tiers(req, &mut candidates, &mut seen_profile_ids);
    push_cached_public_pool(req, cache, cache_max_age_secs, &mut candidates);

    candidates
}

fn push_private_profiles(
    req: &AutoRouteRequest,
    candidates: &mut Vec<PlannedCandidate>,
    seen_profile_ids: &mut std::collections::HashSet<String>,
    attempts: &mut Vec<AutoRouteAttempt>,
) {
    let mut private_profiles: Vec<&ProxyProfile> = req
        .profiles
        .iter()
        .filter(|p| {
            p.enabled
                && !seen_profile_ids.contains(&p.id)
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
        (
            is_node_in_cooldown(&p.id),
            p.last_latency_ms.unwrap_or(u32::MAX),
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

fn push_dpi_tiers(
    req: &AutoRouteRequest,
    candidates: &mut Vec<PlannedCandidate>,
    seen_profile_ids: &mut std::collections::HashSet<String>,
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
        });
    }

    if let Some(p) = req
        .profiles
        .iter()
        .find(|p| p.enabled && p.kind == ProfileKind::SmartDnsOnly)
        && seen_profile_ids.insert(p.id.clone())
        && let Ok(c) = resolve_profile_candidate(p, RouteTier::SmartDnsDpi, req)
    {
        candidates.push(c);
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
            dpi: req.dpi_strategy.clone(),
            tunnel: None,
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

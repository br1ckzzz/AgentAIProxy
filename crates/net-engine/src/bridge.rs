use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_core::{
    AiServiceGroup, DnsServerConfig, DpiStrategy, LogLevel, LogRingBuffer, RouteAction,
    RoutingConfig, is_local_or_private_host, normalize_host, redact_secrets,
    service_group_for_host,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};

use crate::pac::generate_pac_with_options;
use crate::upstream::{BoxedStream, PrefixedStream, UpstreamTarget, dial_upstream_with_dns};
use crate::{NetError, Result};

const MAX_HTTP_REQ_HEADER_BYTES: usize = 64 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_TRAFFIC_RING: usize = 200;
const TRAFFIC_BROADCAST_CAP: usize = 256;
const FULL_PROXY_TTL_MS: u64 = 15 * 60 * 1000;
const KILL_SWITCH_AMBIGUOUS_FAILURE_THRESHOLD: u32 = 3;

/// Live connection routing event recorded by `LocalProxyBridge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficEvent {
    pub id: u64,
    pub timestamp_ms: u64,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub action: RouteAction,
    pub ok: bool,
    pub latency_ms: u32,
    pub detail: Option<String>,
}

/// Optional async domain resolver (used for Smart DNS routing).
pub trait AsyncDomainLookup: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;
}

/// Decoupled trait boundary between `net-engine` and `dns-engine` enabling per-server Smart DNS
/// racing and clean DoH+DPI resolution without a direct crate dependency on `dns-engine`.
pub trait AsyncDnsCandidateResolver: Send + Sync {
    /// Queries a specific `DnsServerConfig` directly (bypassing active-server caches).
    fn resolve_with_server<'a>(
        &'a self,
        server: &'a DnsServerConfig,
        host: &'a str,
        dpi: &'a DpiStrategy,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;

    /// Resolves `host` via clean `FallbackOnly` DoH (`1.1.1.1`/`8.8.8.8`/`9.9.9.9`/`94.140.14.14`)
    /// with DPI desync, without SmartDNS IP substitution.
    fn resolve_clean<'a>(
        &'a self,
        host: &'a str,
        dpi: &'a DpiStrategy,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;

    /// Optional hook allowing an adapter backed by `DomainDnsRouter` to switch the active server
    /// immediately before `PostStart` verification.
    fn activate_server(&self, _server_id: &str) {}
}

/// Adapter exposing `AsyncDnsCandidateResolver::resolve_clean` as an `AsyncDomainLookup`.
pub struct CleanDnsLookupAdapter {
    resolver: Arc<dyn AsyncDnsCandidateResolver>,
    dpi: DpiStrategy,
}

impl CleanDnsLookupAdapter {
    pub fn new(resolver: Arc<dyn AsyncDnsCandidateResolver>, dpi: DpiStrategy) -> Self {
        Self { resolver, dpi }
    }
}

impl AsyncDomainLookup for CleanDnsLookupAdapter {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>> {
        self.resolver.resolve_clean(host, &self.dpi)
    }
}

/// Adapter pinning an `AsyncDomainLookup` to one specific `DnsServerConfig` for SmartDNS racing.
pub struct ServerPinnedDnsLookup {
    resolver: Arc<dyn AsyncDnsCandidateResolver>,
    server: DnsServerConfig,
    dpi: DpiStrategy,
}

impl ServerPinnedDnsLookup {
    pub fn new(
        resolver: Arc<dyn AsyncDnsCandidateResolver>,
        server: DnsServerConfig,
        dpi: DpiStrategy,
    ) -> Self {
        Self {
            resolver,
            server,
            dpi,
        }
    }
}

impl AsyncDomainLookup for ServerPinnedDnsLookup {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>> {
        self.resolver
            .resolve_with_server(&self.server, host, &self.dpi)
    }
}

/// Per-service isolated health & Kill Switch snapshot for secondary `service_upstreams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceUpstreamHealth {
    pub group: AiServiceGroup,
    pub kill_switch_tripped: bool,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub last_ok_ms: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct ServiceHealthRecord {
    consecutive_failures: u32,
    last_error: Option<String>,
    last_ok_ms: Option<u64>,
}

/// Returns effective DPI strategy for `SmartDnsDirect` connections: when global DPI is `Off`,
/// automatically engages `DpiStrategy::AutoCombo` because TSPU inspects TLS SNI even toward
/// SmartDNS reverse-proxy IPs.
pub(crate) fn effective_smart_dns_dpi(dpi: &DpiStrategy) -> DpiStrategy {
    if matches!(dpi, DpiStrategy::Off) {
        DpiStrategy::AutoCombo
    } else {
        dpi.clone()
    }
}

struct BridgeState {
    bound_port: u16,
    socks_port: Option<u16>,
    upstream: RwLock<UpstreamTarget>,
    service_upstreams: RwLock<HashMap<AiServiceGroup, UpstreamTarget>>,
    service_dpis: RwLock<HashMap<AiServiceGroup, DpiStrategy>>,
    service_dns_lookups: RwLock<HashMap<AiServiceGroup, Arc<dyn AsyncDomainLookup>>>,
    service_kill_switch_tripped: RwLock<HashMap<AiServiceGroup, bool>>,
    service_health: Mutex<HashMap<AiServiceGroup, ServiceHealthRecord>>,
    routing: Arc<RwLock<RoutingConfig>>,
    dpi: RwLock<DpiStrategy>,
    dns_lookup: Option<Arc<dyn AsyncDomainLookup>>,
    clean_dns_lookup: RwLock<Option<Arc<dyn AsyncDomainLookup>>>,
    logger: Option<Arc<LogRingBuffer>>,
    active: AtomicUsize,
    started_at: Instant,
    full_proxy_until_offset_ms: AtomicU64,
    paused: AtomicBool,
    kill_switch: AtomicBool,
    kill_switch_tripped: AtomicBool,
    consecutive_upstream_failures: AtomicU32,
    probing: AtomicBool,
    traffic: Mutex<VecDeque<TrafficEvent>>,
    traffic_tx: broadcast::Sender<TrafficEvent>,
    traffic_seq: AtomicU64,
    disconnect_tx: watch::Sender<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientActionDecision {
    Allow(RouteAction),
    BlockUpdater,
    BlockKillSwitch(RouteAction),
}

impl BridgeState {
    fn log(&self, level: LogLevel, message: impl AsRef<str>) {
        if let Some(logger) = &self.logger {
            logger.push(level, "Proxy", message);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_traffic(
        &self,
        protocol: &str,
        host: &str,
        port: u16,
        action: RouteAction,
        ok: bool,
        latency_ms: u32,
        detail: Option<String>,
    ) {
        let id = self.traffic_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let event = TrafficEvent {
            id,
            timestamp_ms,
            protocol: protocol.to_string(),
            host: host.to_string(),
            port,
            action,
            ok,
            latency_ms,
            detail: detail.map(|d| redact_secrets(&d)),
        };

        {
            let mut ring = self.traffic.lock().unwrap_or_else(|p| p.into_inner());
            if ring.len() >= MAX_TRAFFIC_RING {
                let _ = ring.pop_front();
            }
            ring.push_back(event.clone());
        }
        let _ = self.traffic_tx.send(event);
    }

    fn current_upstream(&self) -> UpstreamTarget {
        self.upstream
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn upstream_for_host(&self, host: &str) -> (UpstreamTarget, Option<AiServiceGroup>) {
        let normalized = normalize_host(host);
        if let Some(group) = service_group_for_host(&normalized)
            && let Some(override_target) = self
                .service_upstreams
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&group)
                .cloned()
        {
            return (override_target, Some(group));
        }
        (self.current_upstream(), None)
    }

    fn dpi_for_host(&self, host: &str) -> DpiStrategy {
        let normalized = normalize_host(host);
        if let Some(group) = service_group_for_host(&normalized)
            && let Some(override_dpi) = self
                .service_dpis
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&group)
                .cloned()
        {
            return override_dpi;
        }
        self.current_dpi()
    }

    fn dns_lookup_for_host(&self, host: &str) -> Option<Arc<dyn AsyncDomainLookup>> {
        let normalized = normalize_host(host);
        if let Some(group) = service_group_for_host(&normalized)
            && let Some(override_lookup) = self
                .service_dns_lookups
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&group)
                .cloned()
        {
            return Some(override_lookup);
        }
        self.dns_lookup.clone()
    }

    fn current_clean_dns(&self) -> Option<Arc<dyn AsyncDomainLookup>> {
        self.clean_dns_lookup
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn is_service_kill_switch_tripped(&self, group: AiServiceGroup) -> bool {
        self.kill_switch_enabled()
            && self
                .service_kill_switch_tripped
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&group)
                .copied()
                .unwrap_or(false)
    }

    fn trip_service_kill_switch_if_enabled(&self, group: AiServiceGroup) {
        if !self.kill_switch_enabled() {
            return;
        }
        let mut guard = self
            .service_kill_switch_tripped
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let prev = guard.insert(group, true).unwrap_or(false);
        if !prev {
            self.log(
                LogLevel::Warn,
                format!(
                    "Service Kill Switch tripped for {group:?}: secondary upstream connection failed (main route unaffected)"
                ),
            );
        }
    }

    fn clear_service_kill_switch(&self, group: AiServiceGroup) {
        self.service_kill_switch_tripped
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&group);
        if let Some(rec) = self
            .service_health
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&group)
        {
            rec.consecutive_failures = 0;
            rec.last_error = None;
        }
    }

    fn record_service_ok(&self, group: AiServiceGroup) {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let mut map = self
            .service_health
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let rec = map.entry(group).or_default();
        rec.consecutive_failures = 0;
        rec.last_error = None;
        rec.last_ok_ms = Some(now_ms);
    }

    fn record_service_failure(&self, group: AiServiceGroup, err: &NetError) {
        let err_text = redact_secrets(&err.to_string());
        match err {
            NetError::DestinationUnreachable(_) | NetError::InvalidTarget(_) => {}
            NetError::Io(_)
            | NetError::TlsError(_)
            | NetError::DnsFailed(_)
            | NetError::Xray(_)
            | NetError::ProxyRejected { status: 407, .. } => {
                {
                    let mut map = self
                        .service_health
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    let rec = map.entry(group).or_default();
                    rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
                    rec.last_error = Some(err_text);
                }
                self.trip_service_kill_switch_if_enabled(group);
            }
            _ => {
                let count = {
                    let mut map = self
                        .service_health
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    let rec = map.entry(group).or_default();
                    rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
                    rec.last_error = Some(err_text);
                    rec.consecutive_failures
                };
                if count >= KILL_SWITCH_AMBIGUOUS_FAILURE_THRESHOLD {
                    self.trip_service_kill_switch_if_enabled(group);
                }
            }
        }
    }

    fn service_health_snapshot(&self) -> HashMap<AiServiceGroup, ServiceUpstreamHealth> {
        let groups: Vec<AiServiceGroup> = self
            .service_upstreams
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .copied()
            .collect();
        let tripped_map = self
            .service_kill_switch_tripped
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let health_map = self
            .service_health
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let ks_enabled = self.kill_switch_enabled();

        let mut out = HashMap::with_capacity(groups.len());
        for group in groups {
            let rec = health_map.get(&group).cloned().unwrap_or_default();
            let tripped = ks_enabled && tripped_map.get(&group).copied().unwrap_or(false);
            out.insert(
                group,
                ServiceUpstreamHealth {
                    group,
                    kill_switch_tripped: tripped,
                    consecutive_failures: rec.consecutive_failures,
                    last_error: rec.last_error,
                    last_ok_ms: rec.last_ok_ms,
                },
            );
        }
        out
    }

    fn current_dpi(&self) -> DpiStrategy {
        self.dpi.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn classify(&self, host: &str) -> RouteAction {
        self.routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .classify(host)
    }

    fn is_tspu_assist_host(&self, host: &str) -> bool {
        self.routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_tspu_assist_host(host)
    }

    fn is_direct_bypass(&self, normalized_host: &str) -> bool {
        self.routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .direct_bypass_domains
            .iter()
            .any(|r| r.matches(normalized_host))
    }

    fn monotonic_now_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    fn set_full_proxy_mode(&self, enabled: bool) -> bool {
        let now = self.monotonic_now_ms();
        let was_active = self.full_proxy_until_offset_ms.load(Ordering::Acquire) > now;
        if enabled {
            let until = now.saturating_add(FULL_PROXY_TTL_MS);
            self.full_proxy_until_offset_ms
                .store(until, Ordering::Release);
            !was_active
        } else {
            let prev = self.full_proxy_until_offset_ms.swap(0, Ordering::AcqRel);
            prev > now
        }
    }

    fn full_proxy_remaining_ms(&self) -> u64 {
        let until = self.full_proxy_until_offset_ms.load(Ordering::Acquire);
        if until == 0 {
            return 0;
        }
        let now = self.monotonic_now_ms();
        if until > now {
            until - now
        } else {
            if self
                .full_proxy_until_offset_ms
                .compare_exchange(until, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.log(
                    LogLevel::Info,
                    "Temporary full-browser proxy mode expired (15 min TTL); restored selective AI-domain routing",
                );
            }
            0
        }
    }

    fn full_proxy_mode(&self) -> bool {
        self.full_proxy_remaining_ms() > 0
    }

    fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    fn set_kill_switch(&self, enabled: bool) {
        self.kill_switch.store(enabled, Ordering::Release);
        if !enabled {
            self.kill_switch_tripped.store(false, Ordering::Release);
            self.service_kill_switch_tripped
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
        }
    }

    fn kill_switch_enabled(&self) -> bool {
        self.kill_switch.load(Ordering::Acquire)
    }

    fn set_kill_switch_tripped(&self, tripped: bool) {
        self.kill_switch_tripped
            .store(tripped && self.kill_switch_enabled(), Ordering::Release);
    }

    fn kill_switch_tripped(&self) -> bool {
        self.kill_switch_enabled() && self.kill_switch_tripped.load(Ordering::Acquire)
    }

    fn set_probing(&self, probing: bool) {
        self.probing.store(probing, Ordering::Release);
    }

    fn is_probing(&self) -> bool {
        self.probing.load(Ordering::Acquire)
    }

    fn is_direct_upstream(&self) -> bool {
        matches!(
            self.current_upstream(),
            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
        )
    }

    fn upstream_kind_label(&self) -> &'static str {
        match self.current_upstream() {
            UpstreamTarget::Direct => "direct",
            UpstreamTarget::SmartDnsDirect { .. } => "smart_dns",
            UpstreamTarget::Xray { .. } => "xray",
            _ => "proxy",
        }
    }

    fn proxy_all_foreign_enabled(&self) -> bool {
        self.routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .proxy_all_foreign
    }

    fn trip_kill_switch_if_enabled(&self) {
        if self.kill_switch_enabled() && !self.kill_switch_tripped.swap(true, Ordering::AcqRel) {
            self.log(
                LogLevel::Warn,
                "Kill Switch tripped: upstream proxy connection failed — AI/foreign traffic blocked",
            );
        }
    }

    /// Evaluates routing for a live request, enforcing fail-closed Kill Switch blocking for
    /// proxied/SmartDNS hosts when active without a verified upstream tunnel.
    fn resolve_client_decision(
        &self,
        host: &str,
        connect_headers: Option<&[&str]>,
    ) -> ClientActionDecision {
        let mut action = self.classify(host);
        if action == RouteAction::Direct && self.full_proxy_mode() {
            let normalized = normalize_host(host);
            if !normalized.is_empty()
                && !is_local_or_private_host(&normalized)
                && !self.is_direct_bypass(&normalized)
            {
                action = RouteAction::Proxy;
            }
        }

        if let Some(header_lines) = connect_headers
            && !self.is_paused()
            && !self.kill_switch_tripped()
            && matches!(action, RouteAction::Direct | RouteAction::SmartDns)
            && ((has_geo_probe_header(header_lines) && is_geo_probe_host(host))
                || (has_sidecar_fetch_header(header_lines)
                    && is_pinned_sidecar_download_host(host)))
        {
            action = RouteAction::Proxy;
        }

        if self.kill_switch_enabled() {
            match action {
                RouteAction::Direct => return ClientActionDecision::Allow(RouteAction::Direct),
                RouteAction::BlockUpdater => return ClientActionDecision::BlockUpdater,
                RouteAction::SmartDns => {
                    let (target, override_group) = self.upstream_for_host(host);
                    if override_group.is_some()
                        && matches!(
                            target,
                            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
                        )
                    {
                        return ClientActionDecision::Allow(RouteAction::Proxy);
                    }
                    return ClientActionDecision::BlockKillSwitch(RouteAction::SmartDns);
                }
                RouteAction::Proxy => {
                    let (target, override_group) = self.upstream_for_host(host);
                    if let Some(group) = override_group {
                        // Explicit per-service Direct / SmartDnsDirect override MUST NOT be
                        // blocked with 503 by global kill_switch_enabled.
                        if matches!(
                            target,
                            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
                        ) {
                            if self.is_paused() {
                                return ClientActionDecision::Allow(RouteAction::Direct);
                            }
                            return ClientActionDecision::Allow(RouteAction::Proxy);
                        }
                        if self.is_paused() || self.is_service_kill_switch_tripped(group) {
                            return ClientActionDecision::BlockKillSwitch(RouteAction::Proxy);
                        }
                        return ClientActionDecision::Allow(RouteAction::Proxy);
                    }
                    let eff_direct = matches!(
                        target,
                        UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
                    );
                    if self.is_paused() || self.kill_switch_tripped() || eff_direct {
                        return ClientActionDecision::BlockKillSwitch(RouteAction::Proxy);
                    }
                    return ClientActionDecision::Allow(RouteAction::Proxy);
                }
            }
        }

        if self.is_paused() {
            return ClientActionDecision::Allow(RouteAction::Direct);
        }
        if action == RouteAction::BlockUpdater {
            return ClientActionDecision::BlockUpdater;
        }
        ClientActionDecision::Allow(action)
    }

    fn subscribe_disconnect(&self) -> watch::Receiver<u64> {
        self.disconnect_tx.subscribe()
    }

    fn disconnect_active_connections(&self) {
        self.disconnect_tx.send_modify(|epoch| {
            *epoch = epoch.wrapping_add(1);
        });
    }

    fn pac_script(&self, browser_fallback: bool) -> String {
        let kill_switch = self.kill_switch_enabled();
        if self.is_paused() && !kill_switch {
            return "function FindProxyForURL(url, host) {\n  return \"DIRECT\";\n}\n".to_string();
        }
        let routing = self.routing.read().unwrap_or_else(|p| p.into_inner());
        // System `/proxy.pac` must NEVER be flipped into full-proxy mode by a single browser
        // extension's local `full_proxy_mode` toggle — otherwise Firefox, Edge, Windows Update,
        // and OCSP checks across the whole OS get pulled into the tunnel.
        generate_pac_with_options(
            &routing,
            self.bound_port,
            browser_fallback && !kill_switch,
            false,
        )
    }
}

struct ActiveConnGuard {
    state: Arc<BridgeState>,
}

impl ActiveConnGuard {
    fn enter(state: Arc<BridgeState>) -> Self {
        state.active.fetch_add(1, Ordering::Relaxed);
        Self { state }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.state.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Localhost-only (`127.0.0.1`) HTTP CONNECT + `/proxy.pac` + optional SOCKS5 split-tunnel bridge.
pub struct LocalProxyBridge {
    state: Arc<BridgeState>,
    shutdown_tx: watch::Sender<bool>,
}

impl LocalProxyBridge {
    pub async fn start(
        bind_port: u16,
        socks_port: Option<u16>,
        upstream: UpstreamTarget,
        routing: Arc<RwLock<RoutingConfig>>,
        dpi: DpiStrategy,
        dns_lookup: Option<Arc<dyn AsyncDomainLookup>>,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Result<Self> {
        // Strictly bind to 127.0.0.1 ONLY; never 0.0.0.0.
        let http_listener =
            TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, bind_port))).await?;

        let socks_listener = match socks_port {
            Some(sp) => Some(TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, sp))).await?),
            None => None,
        };
        Self::start_from_listeners(
            http_listener,
            socks_listener,
            upstream,
            routing,
            dpi,
            dns_lookup,
            logger,
        )
    }

    /// Starts the local bridge trying `preferred_http` (+1..=+9 fallback ports) and independently
    /// binding SOCKS5 (`preferred_socks` +1..=+9 fallback ports, skipping `bound_http_port`).
    /// Falls back to an ephemeral port only if every port in the preferred window is busy.
    pub async fn start_with_fallback(
        preferred_http: u16,
        preferred_socks: Option<u16>,
        upstream: UpstreamTarget,
        routing: Arc<RwLock<RoutingConfig>>,
        dpi: DpiStrategy,
        dns_lookup: Option<Arc<dyn AsyncDomainLookup>>,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Result<Self> {
        let http_listener = bind_localhost_with_fallback(preferred_http, None).await?;
        let bound_http = http_listener.local_addr()?.port();
        let socks_listener = match preferred_socks {
            Some(sp) => Some(bind_localhost_with_fallback(sp, Some(bound_http)).await?),
            None => None,
        };
        Self::start_from_listeners(
            http_listener,
            socks_listener,
            upstream,
            routing,
            dpi,
            dns_lookup,
            logger,
        )
    }

    fn start_from_listeners(
        http_listener: TcpListener,
        socks_listener: Option<TcpListener>,
        upstream: UpstreamTarget,
        routing: Arc<RwLock<RoutingConfig>>,
        dpi: DpiStrategy,
        dns_lookup: Option<Arc<dyn AsyncDomainLookup>>,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Result<Self> {
        let bound_port = http_listener.local_addr()?.port();
        let actual_socks_port = match &socks_listener {
            Some(l) => Some(l.local_addr()?.port()),
            None => None,
        };
        let (traffic_tx, _) = broadcast::channel(TRAFFIC_BROADCAST_CAP);
        let (disconnect_tx, _) = watch::channel(0u64);

        let state = Arc::new(BridgeState {
            bound_port,
            socks_port: actual_socks_port,
            upstream: RwLock::new(upstream),
            service_upstreams: RwLock::new(HashMap::new()),
            service_dpis: RwLock::new(HashMap::new()),
            service_dns_lookups: RwLock::new(HashMap::new()),
            service_kill_switch_tripped: RwLock::new(HashMap::new()),
            service_health: Mutex::new(HashMap::new()),
            routing,
            dpi: RwLock::new(dpi),
            dns_lookup,
            clean_dns_lookup: RwLock::new(None),
            logger,
            active: AtomicUsize::new(0),
            started_at: Instant::now(),
            full_proxy_until_offset_ms: AtomicU64::new(0),
            paused: AtomicBool::new(false),
            kill_switch: AtomicBool::new(false),
            kill_switch_tripped: AtomicBool::new(false),
            consecutive_upstream_failures: AtomicU32::new(0),
            probing: AtomicBool::new(false),
            traffic: Mutex::new(VecDeque::with_capacity(MAX_TRAFFIC_RING)),
            traffic_tx,
            traffic_seq: AtomicU64::new(0),
            disconnect_tx,
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        spawn_http_accept_loop(http_listener, state.clone(), shutdown_rx.clone());
        if let Some(s_listener) = socks_listener {
            spawn_socks_accept_loop(s_listener, state.clone(), shutdown_rx);
        }

        state.log(
            LogLevel::Info,
            format!(
                "LocalProxyBridge listening on 127.0.0.1:{bound_port}{}",
                actual_socks_port
                    .map(|p| format!(" (SOCKS5 on 127.0.0.1:{p})"))
                    .unwrap_or_default()
            ),
        );

        Ok(Self { state, shutdown_tx })
    }

    pub fn recent_traffic(&self) -> Vec<TrafficEvent> {
        self.state
            .traffic
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn clear_traffic(&self) {
        self.state
            .traffic
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    pub fn subscribe_traffic(&self) -> broadcast::Receiver<TrafficEvent> {
        self.state.traffic_tx.subscribe()
    }

    pub fn bound_port(&self) -> u16 {
        self.state.bound_port
    }

    pub fn socks_port(&self) -> Option<u16> {
        self.state.socks_port
    }

    pub fn swap_upstream(&self, target: UpstreamTarget) {
        *self
            .state
            .upstream
            .write()
            .unwrap_or_else(|p| p.into_inner()) = target;
        self.state
            .consecutive_upstream_failures
            .store(0, Ordering::Release);
        self.state
            .log(LogLevel::Info, "Updated active bridge upstream target");
    }

    /// Replaces the per-provider service route override map on the single local bridge port.
    pub fn set_service_upstreams(&self, map: HashMap<AiServiceGroup, UpstreamTarget>) {
        let count = map.len();
        *self
            .state
            .service_upstreams
            .write()
            .unwrap_or_else(|p| p.into_inner()) = map;
        self.state
            .service_kill_switch_tripped
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.state
            .service_health
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        self.state.log(
            LogLevel::Info,
            format!("Updated per-service route overrides (active={count})"),
        );
    }

    /// Clears all per-service route overrides so every AI host uses the main upstream target.
    pub fn clear_service_upstreams(&self) {
        let mut guard = self
            .state
            .service_upstreams
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if !guard.is_empty() {
            guard.clear();
            self.state
                .service_kill_switch_tripped
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            self.state
                .service_health
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            self.state
                .log(LogLevel::Info, "Cleared per-service route overrides");
        }
    }

    /// Replaces the per-provider DPI strategy override map on the single local bridge port.
    pub fn set_service_dpis(&self, map: HashMap<AiServiceGroup, DpiStrategy>) {
        let count = map.len();
        *self
            .state
            .service_dpis
            .write()
            .unwrap_or_else(|p| p.into_inner()) = map;
        self.state.log(
            LogLevel::Info,
            format!("Updated per-service DPI overrides (active={count})"),
        );
    }

    /// Clears all per-service DPI overrides so every AI host falls back to the global DPI strategy.
    pub fn clear_service_dpis(&self) {
        let mut guard = self
            .state
            .service_dpis
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if !guard.is_empty() {
            guard.clear();
            self.state
                .log(LogLevel::Info, "Cleared per-service DPI overrides");
        }
    }

    /// Replaces the per-provider Smart DNS lookup override map on the single local bridge port.
    pub fn set_service_dns_lookups(
        &self,
        map: HashMap<AiServiceGroup, Arc<dyn AsyncDomainLookup>>,
    ) {
        let count = map.len();
        *self
            .state
            .service_dns_lookups
            .write()
            .unwrap_or_else(|p| p.into_inner()) = map;
        self.state.log(
            LogLevel::Info,
            format!("Updated per-service DNS lookup overrides (active={count})"),
        );
    }

    /// Clears all per-service Smart DNS lookup overrides so every AI host falls back to global DNS.
    pub fn clear_service_dns_lookups(&self) {
        let mut guard = self
            .state
            .service_dns_lookups
            .write()
            .unwrap_or_else(|p| p.into_inner());
        if !guard.is_empty() {
            guard.clear();
            self.state
                .log(LogLevel::Info, "Cleared per-service DNS lookup overrides");
        }
    }

    /// Returns isolated per-service health & Kill Switch state for all configured overrides.
    pub fn service_health_snapshot(&self) -> HashMap<AiServiceGroup, ServiceUpstreamHealth> {
        self.state.service_health_snapshot()
    }

    /// Returns `true` if a secondary override's isolated Kill Switch is tripped for `group`.
    pub fn is_service_kill_switch_tripped(&self, group: AiServiceGroup) -> bool {
        self.state.is_service_kill_switch_tripped(group)
    }

    /// Clears the isolated Kill Switch tripped state and failure counter for `group`.
    pub fn clear_service_kill_switch(&self, group: AiServiceGroup) {
        self.state.clear_service_kill_switch(group);
    }

    /// Attaches an optional clean DoH+DPI lookup used for resolving hostname-based upstream proxies
    /// and TSPU-assist hosts without relying on poisoned OS `UDP:53`.
    pub fn set_clean_dns_lookup(&self, lookup: Option<Arc<dyn AsyncDomainLookup>>) {
        *self
            .state
            .clean_dns_lookup
            .write()
            .unwrap_or_else(|p| p.into_inner()) = lookup;
    }

    pub fn swap_dpi(&self, dpi: DpiStrategy) {
        *self.state.dpi.write().unwrap_or_else(|p| p.into_inner()) = dpi;
        self.state
            .log(LogLevel::Info, "Updated active bridge DPI strategy");
    }

    pub fn current_upstream(&self) -> UpstreamTarget {
        self.state.current_upstream()
    }

    pub fn current_dpi(&self) -> DpiStrategy {
        self.state.current_dpi()
    }

    pub fn active_connections(&self) -> usize {
        self.state.active.load(Ordering::Relaxed)
    }

    pub fn set_full_proxy_mode(&self, enabled: bool) {
        self.state.set_full_proxy_mode(enabled);
    }

    pub fn full_proxy_mode(&self) -> bool {
        self.state.full_proxy_mode()
    }

    pub fn set_paused(&self, paused: bool) {
        self.state.set_paused(paused);
        self.state.log(
            LogLevel::Info,
            if paused {
                "Local bridge paused (routing all traffic direct)"
            } else {
                "Local bridge resumed active routing"
            },
        );
    }

    pub fn is_paused(&self) -> bool {
        self.state.is_paused()
    }

    pub fn set_kill_switch(&self, enabled: bool) {
        self.state.set_kill_switch(enabled);
        self.state.log(
            LogLevel::Info,
            if enabled {
                "Enabled strict Kill Switch (fail-closed for AI/foreign traffic)"
            } else {
                "Disabled strict Kill Switch"
            },
        );
    }

    pub fn kill_switch_enabled(&self) -> bool {
        self.state.kill_switch_enabled()
    }

    pub fn set_kill_switch_tripped(&self, tripped: bool) {
        self.state.set_kill_switch_tripped(tripped);
    }

    pub fn kill_switch_tripped(&self) -> bool {
        self.state.kill_switch_tripped()
    }

    pub fn set_probing(&self, probing: bool) {
        self.state.set_probing(probing);
    }

    /// Aborts all currently active proxied/relayed tunnels so clients drop stale keep-alive
    /// connections and immediately reopen sockets on the new route or directly on the normal NIC.
    pub fn disconnect_active_connections(&self) {
        let active = self.active_connections();
        self.state.disconnect_active_connections();
        self.state.log(
            LogLevel::Info,
            format!("Disconnected active bridge relay connections (active={active})"),
        );
    }

    pub fn shutdown(&self) {
        self.state.disconnect_active_connections();
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for LocalProxyBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn spawn_http_accept_loop(
    listener: TcpListener,
    state: Arc<BridgeState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let _ = stream.set_nodelay(true);
                            let st = state.clone();
                            tokio::spawn(async move {
                                let _guard = ActiveConnGuard::enter(st.clone());
                                if let Err(err) = handle_http_client(stream, &st).await {
                                    st.log(LogLevel::Debug, format!("HTTP client closed: {err}"));
                                }
                            });
                        }
                        Err(err) => {
                            state.log(
                                LogLevel::Warn,
                                format!("HTTP accept error (retrying): {err}"),
                            );
                            tokio::select! {
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                            continue;
                        }
                    }
                }
            }
        }
    });
}

fn spawn_socks_accept_loop(
    listener: TcpListener,
    state: Arc<BridgeState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let _ = stream.set_nodelay(true);
                            let st = state.clone();
                            tokio::spawn(async move {
                                let _guard = ActiveConnGuard::enter(st.clone());
                                if let Err(err) = handle_socks5_client(stream, &st).await {
                                    st.log(LogLevel::Debug, format!("SOCKS5 client closed: {err}"));
                                }
                            });
                        }
                        Err(err) => {
                            state.log(
                                LogLevel::Warn,
                                format!("SOCKS5 accept error (retrying): {err}"),
                            );
                            tokio::select! {
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                            }
                            continue;
                        }
                    }
                }
            }
        }
    });
}

async fn handle_http_client(mut client: TcpStream, state: &BridgeState) -> Result<()> {
    let (head_bytes, leftover) =
        tokio::time::timeout(HEADER_READ_TIMEOUT, read_http_head(&mut client))
            .await
            .map_err(|_| NetError::Timeout)??;

    let head = String::from_utf8_lossy(&head_bytes);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let header_lines: Vec<&str> = lines.collect();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let _version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("GET")
        && (target == "/proxy.pac" || target.starts_with("/proxy.pac?"))
    {
        let fallback = target.contains("fallback=1");
        let body = state.pac_script(fallback);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(resp.as_bytes()).await?;
        client.flush().await?;
        return Ok(());
    }

    if target == "/extension-mode" || target.starts_with("/extension-mode?") {
        if method.eq_ignore_ascii_case("GET") {
            let tripped = state.kill_switch_tripped();
            let paused = state.is_paused();
            let upstream_kind = state.upstream_kind_label();
            let upstream_ok = !tripped && !paused && !state.is_direct_upstream();
            let full_rem_ms = state.full_proxy_remaining_ms();
            let full_active = full_rem_ms > 0;
            let full_rem_sec = full_rem_ms.div_ceil(1000);
            let body = format!(
                "{{\"bridge_id\":\"agentaiproxy\",\"full_proxy\":{full_active},\"full_proxy_remaining_sec\":{full_rem_sec},\"proxy_all_foreign\":{},\"kill_switch\":{},\"paused\":{paused},\"tripped\":{tripped},\"upstream_kind\":\"{upstream_kind}\",\"upstream_ok\":{upstream_ok}}}",
                state.proxy_all_foreign_enabled(),
                state.kill_switch_enabled(),
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            client.write_all(resp.as_bytes()).await?;
            client.flush().await?;
            return Ok(());
        }
        if method.eq_ignore_ascii_case("POST") {
            if !has_extension_control_header(&header_lines) {
                send_http_error(&mut client, 403, "Forbidden").await;
                return Ok(());
            }
            let Some(requested_enabled) = parse_extension_full_query(target) else {
                send_http_error(&mut client, 400, "Bad Request").await;
                return Ok(());
            };
            // Never allow a background browser extension to activate full-browser proxy mode
            // while the bridge is paused (e.g. after autostart-without-bypass or Recover Internet).
            let effective_enabled = requested_enabled && !state.is_paused();
            let changed = state.set_full_proxy_mode(effective_enabled);
            if changed {
                let caller = header_lines
                    .iter()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("user-agent")
                            .then(|| v.trim())
                    })
                    .unwrap_or("unknown");
                let origin = header_lines
                    .iter()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.trim().eq_ignore_ascii_case("origin").then(|| v.trim())
                    })
                    .unwrap_or("-");
                state.log(
                    LogLevel::Info,
                    if effective_enabled {
                        format!(
                            "Browser extension enabled temporary full-browser proxy mode (15 min TTL, origin={origin}, ua={caller})"
                        )
                    } else {
                        format!(
                            "Browser extension restored selective AI-domain routing mode (origin={origin})"
                        )
                    },
                );
            }
            let full_rem_sec = state.full_proxy_remaining_ms().div_ceil(1000);
            let body = format!(
                "{{\"ok\":true,\"full_proxy\":{effective_enabled},\"full_proxy_remaining_sec\":{full_rem_sec},\"paused\":{}}}",
                state.is_paused()
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            client.write_all(resp.as_bytes()).await?;
            client.flush().await?;
            return Ok(());
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((dest_host, dest_port)) = parse_host_port(target, 443) else {
            send_http_error(&mut client, 400, "Bad Request").await;
            return Ok(());
        };
        if is_self_loop_target(state, &dest_host, dest_port) {
            state.log(
                LogLevel::Warn,
                format!("Rejected self-loop CONNECT target {dest_host}:{dest_port}"),
            );
            send_http_error(&mut client, 400, "Bad Request").await;
            return Ok(());
        }
        let action = match enforce_client_decision(
            state,
            "CONNECT",
            &dest_host,
            dest_port,
            Some(&header_lines),
        ) {
            Ok(a) => a,
            Err((status, reason)) => {
                send_http_error(&mut client, status, reason).await;
                return Ok(());
            }
        };

        let mut disconnect_rx = state.subscribe_disconnect();
        let dial_start = Instant::now();
        let mut upstream = match dial_for_action(state, action, &dest_host, dest_port).await {
            Ok(s) => {
                let elapsed = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                state.record_traffic(
                    "CONNECT", &dest_host, dest_port, action, true, elapsed, None,
                );
                s
            }
            Err(err) => {
                let elapsed = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                state.log(
                    LogLevel::Warn,
                    format!("CONNECT dial failed for {dest_host}:{dest_port}: {err}"),
                );
                state.record_traffic(
                    "CONNECT",
                    &dest_host,
                    dest_port,
                    action,
                    false,
                    elapsed,
                    Some(err.to_string()),
                );
                send_http_error(&mut client, 502, "Bad Gateway").await;
                return Ok(());
            }
        };

        if disconnect_rx.has_changed().unwrap_or(false) {
            return Ok(());
        }

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;

        let mut inbound = PrefixedStream::new(leftover, client);
        tokio::select! {
            _ = disconnect_rx.changed() => {}
            _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream) => {}
        }
        return Ok(());
    }

    // Plain HTTP proxy request (GET/POST/etc.)
    let Some((dest_host, dest_port, path_and_query)) =
        parse_http_proxy_target(target, &header_lines)
    else {
        send_http_error(&mut client, 400, "Bad Request").await;
        return Ok(());
    };
    if is_self_loop_target(state, &dest_host, dest_port) {
        state.log(
            LogLevel::Warn,
            format!("Rejected self-loop HTTP proxy target {dest_host}:{dest_port}"),
        );
        send_http_error(&mut client, 400, "Bad Request").await;
        return Ok(());
    }

    let action = match enforce_client_decision(state, "HTTP", &dest_host, dest_port, None) {
        Ok(a) => a,
        Err((status, reason)) => {
            send_http_error(&mut client, status, reason).await;
            return Ok(());
        }
    };

    let mut disconnect_rx = state.subscribe_disconnect();
    let dial_start = Instant::now();
    let mut upstream = match dial_for_action(state, action, &dest_host, dest_port).await {
        Ok(s) => {
            let elapsed = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
            state.record_traffic("HTTP", &dest_host, dest_port, action, true, elapsed, None);
            s
        }
        Err(err) => {
            let elapsed = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
            state.log(
                LogLevel::Warn,
                format!("HTTP dial failed for {dest_host}:{dest_port}: {err}"),
            );
            state.record_traffic(
                "HTTP",
                &dest_host,
                dest_port,
                action,
                false,
                elapsed,
                Some(err.to_string()),
            );
            send_http_error(&mut client, 502, "Bad Gateway").await;
            return Ok(());
        }
    };

    if disconnect_rx.has_changed().unwrap_or(false) {
        return Ok(());
    }

    let rewritten = rewrite_http_request(
        method,
        &path_and_query,
        &dest_host,
        dest_port,
        &header_lines,
    );
    upstream.write_all(rewritten.as_bytes()).await?;
    upstream.flush().await?;

    let mut inbound = PrefixedStream::new(leftover, client);
    tokio::select! {
        _ = disconnect_rx.changed() => {}
        _ = tokio::io::copy_bidirectional(&mut inbound, &mut upstream) => {}
    }
    Ok(())
}

async fn read_socks5_handshake(client: &mut TcpStream) -> Result<(u8, String, u16)> {
    let mut greet = [0u8; 2];
    client.read_exact(&mut greet).await?;
    if greet[0] != 0x05 {
        return Err(NetError::SocksError("expected SOCKS5 greeting".to_string()));
    }
    let nmethods = greet[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xff]).await;
        return Err(NetError::SocksError(
            "client did not offer NoAuth".to_string(),
        ));
    }
    client.write_all(&[0x05, 0x00]).await?;

    let mut req_head = [0u8; 4];
    client.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 {
        return Err(NetError::SocksError(
            "invalid SOCKS5 request version".to_string(),
        ));
    }
    let cmd = req_head[1];
    let atyp = req_head[3];

    let dest_host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8(domain)
                .map_err(|_| NetError::SocksError("invalid UTF-8 domain".to_string()))?
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(NetError::SocksError(format!(
                "unsupported ATYP 0x{atyp:02x}"
            )));
        }
    };

    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let dest_port = u16::from_be_bytes(port_buf);
    Ok((cmd, dest_host, dest_port))
}

async fn handle_socks5_client(mut client: TcpStream, state: &BridgeState) -> Result<()> {
    let (cmd, dest_host, dest_port) =
        tokio::time::timeout(HEADER_READ_TIMEOUT, read_socks5_handshake(&mut client))
            .await
            .map_err(|_| NetError::Timeout)??;

    if cmd != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(NetError::SocksError(format!("unsupported CMD 0x{cmd:02x}")));
    }
    if is_self_loop_target(state, &dest_host, dest_port) {
        state.log(
            LogLevel::Warn,
            format!("Rejected self-loop SOCKS5 target {dest_host}:{dest_port}"),
        );
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let action = match enforce_client_decision(state, "SOCKS5", &dest_host, dest_port, None) {
        Ok(a) => a,
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    let mut disconnect_rx = state.subscribe_disconnect();
    let dial_start = Instant::now();
    let mut upstream = match dial_for_action(state, action, &dest_host, dest_port).await {
        Ok(s) => {
            let elapsed = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
            state.record_traffic("SOCKS5", &dest_host, dest_port, action, true, elapsed, None);
            s
        }
        Err(err) => {
            let elapsed = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
            state.log(
                LogLevel::Warn,
                format!("SOCKS5 dial failed for {dest_host}:{dest_port}: {err}"),
            );
            state.record_traffic(
                "SOCKS5",
                &dest_host,
                dest_port,
                action,
                false,
                elapsed,
                Some(err.to_string()),
            );
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    if disconnect_rx.has_changed().unwrap_or(false) {
        return Ok(());
    }

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    client.flush().await?;

    tokio::select! {
        _ = disconnect_rx.changed() => {}
        _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
    }
    Ok(())
}

fn enforce_client_decision(
    state: &BridgeState,
    proto: &str,
    host: &str,
    port: u16,
    connect_headers: Option<&[&str]>,
) -> std::result::Result<RouteAction, (u16, &'static str)> {
    match state.resolve_client_decision(host, connect_headers) {
        ClientActionDecision::Allow(a) => Ok(a),
        ClientActionDecision::BlockUpdater => {
            state.log(
                LogLevel::Info,
                format!("Blocked updater {proto} {host}:{port}"),
            );
            state.record_traffic(
                proto,
                host,
                port,
                RouteAction::BlockUpdater,
                false,
                0,
                Some("Blocked updater".to_string()),
            );
            Err((403, "Forbidden"))
        }
        ClientActionDecision::BlockKillSwitch(act) => {
            state.log(
                LogLevel::Warn,
                format!("Kill Switch blocked {proto} {host}:{port} (no verified tunnel)"),
            );
            state.record_traffic(
                proto,
                host,
                port,
                act,
                false,
                0,
                Some("Blocked by Kill Switch (no verified tunnel)".to_string()),
            );
            Err((503, "Service Unavailable"))
        }
    }
}

async fn dial_for_action(
    state: &BridgeState,
    action: RouteAction,
    dest_host: &str,
    dest_port: u16,
) -> Result<BoxedStream> {
    let clean_dns_arc = state.current_clean_dns();
    let clean_dns = clean_dns_arc.as_deref();

    match action {
        RouteAction::Direct => {
            dial_upstream_with_dns(
                &UpstreamTarget::Direct,
                dest_host,
                dest_port,
                &DpiStrategy::Off,
                UPSTREAM_DIAL_TIMEOUT,
                None,
            )
            .await
        }
        RouteAction::SmartDns => {
            let dpi = effective_smart_dns_dpi(&state.dpi_for_host(dest_host));
            let resolved_ips = resolve_smart_dns(state, dest_host).await?;
            dial_upstream_with_dns(
                &UpstreamTarget::SmartDnsDirect { resolved_ips },
                dest_host,
                dest_port,
                &dpi,
                UPSTREAM_DIAL_TIMEOUT,
                clean_dns,
            )
            .await
        }
        RouteAction::Proxy => {
            let (mut upstream, override_group) = state.upstream_for_host(dest_host);
            let is_explicit_direct_override = override_group.is_some()
                && matches!(
                    upstream,
                    UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
                );
            let mut dpi = state.dpi_for_host(dest_host);
            if let UpstreamTarget::SmartDnsDirect { resolved_ips } = &upstream {
                dpi = effective_smart_dns_dpi(&dpi);
                if resolved_ips.is_empty() {
                    match resolve_smart_dns(state, dest_host).await {
                        Ok(ips) => {
                            upstream = UpstreamTarget::SmartDnsDirect { resolved_ips: ips };
                        }
                        Err(err) if state.is_tspu_assist_host(dest_host) => {
                            // TSPU-assist hosts (play.googleapis.com, pki.goog, gstatic, etc.)
                            // do not require SmartDNS IP substitution — fall back to clean DoH+DPI.
                            state.log(
                                LogLevel::Debug,
                                format!(
                                    "Smart DNS unavailable for TSPU-assist host {dest_host} ({err}); using clean DNS + DPI"
                                ),
                            );
                            upstream = UpstreamTarget::Direct;
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            let res = dial_upstream_with_dns(
                &upstream,
                dest_host,
                dest_port,
                &dpi,
                UPSTREAM_DIAL_TIMEOUT,
                clean_dns,
            )
            .await;
            match &res {
                Ok(_) => {
                    if let Some(group) = override_group {
                        state.record_service_ok(group);
                    } else {
                        state
                            .consecutive_upstream_failures
                            .store(0, Ordering::Release);
                    }
                }
                Err(err) if !state.is_probing() => {
                    if let Some(group) = override_group {
                        if !is_explicit_direct_override {
                            state.record_service_failure(group, err);
                        }
                    } else {
                        match err {
                            // Target-level rejection / invalid target: upstream proxy itself is healthy.
                            NetError::DestinationUnreachable(_) | NetError::InvalidTarget(_) => {}
                            // Direct upstream transport/TLS/DNS/auth failure: trip Kill Switch immediately.
                            NetError::Io(_)
                            | NetError::TlsError(_)
                            | NetError::DnsFailed(_)
                            | NetError::Xray(_)
                            | NetError::ProxyRejected { status: 407, .. } => {
                                state.trip_kill_switch_if_enabled();
                            }
                            // Ambiguous errors (single-host timeout, SOCKS 0x01, proxy 502/504):
                            // require consecutive failures without any successful dial so one broken
                            // destination host does not trip global Kill Switch.
                            _ => {
                                let count = state
                                    .consecutive_upstream_failures
                                    .fetch_add(1, Ordering::AcqRel)
                                    + 1;
                                if count >= KILL_SWITCH_AMBIGUOUS_FAILURE_THRESHOLD {
                                    state.trip_kill_switch_if_enabled();
                                }
                            }
                        }
                    }
                }
                Err(_) => {}
            }
            res
        }
        RouteAction::BlockUpdater => Err(NetError::ProxyRejected {
            status: 403,
            reason: "Blocked updater host".to_string(),
        }),
    }
}

async fn resolve_smart_dns(state: &BridgeState, host: &str) -> Result<Vec<IpAddr>> {
    let Some(lookup) = state.dns_lookup_for_host(host) else {
        return Err(NetError::InvalidTarget(format!(
            "Smart DNS resolver is not configured for {host}"
        )));
    };
    match lookup.resolve(host).await {
        Ok(ips) if !ips.is_empty() => Ok(ips),
        Ok(_) => {
            let msg = format!("Smart DNS returned no IP addresses for {host}");
            state.log(LogLevel::Warn, &msg);
            Err(NetError::InvalidTarget(msg))
        }
        Err(err) => {
            state.log(
                LogLevel::Warn,
                format!("Smart DNS lookup failed for {host}: {err}"),
            );
            Err(err)
        }
    }
}

async fn send_http_error(client: &mut TcpStream, status: u16, reason: &str) {
    let resp =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.flush().await;
}

async fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let leftover = buf[head_end..].to_vec();
            buf.truncate(head_end);
            return Ok((buf, leftover));
        }
        if buf.len() >= MAX_HTTP_REQ_HEADER_BYTES {
            return Err(NetError::InvalidTarget(
                "HTTP request headers exceeded limit".to_string(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(NetError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before end of HTTP headers",
            )));
        }
        let take = n.min(MAX_HTTP_REQ_HEADER_BYTES - buf.len());
        buf.extend_from_slice(&tmp[..take]);
        if take < n {
            return Err(NetError::InvalidTarget(
                "HTTP request headers exceeded limit".to_string(),
            ));
        }
    }
}

fn parse_host_port(input: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if let Some(port_str) = after.strip_prefix(':') {
            let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
            return Some((host.to_string(), port));
        }
        if after.is_empty() {
            return Some((host.to_string(), default_port));
        }
        return None;
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), port));
    }

    Some((trimmed.to_string(), default_port))
}

fn parse_http_proxy_target(target: &str, headers: &[&str]) -> Option<(String, u16, String)> {
    if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = parse_host_port(authority, 80)?;
        return Some((host, port, path.to_string()));
    }
    if target.starts_with('/') {
        let host_hdr = headers.iter().find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("host") {
                Some(val.trim())
            } else {
                None
            }
        })?;
        let (host, port) = parse_host_port(host_hdr, 80)?;
        return Some((host, port, target.to_string()));
    }
    None
}

fn rewrite_http_request(
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    headers: &[&str],
) -> String {
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    let mut has_host = false;
    for line in headers {
        if line.is_empty() {
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let key = name.trim();
            if key.eq_ignore_ascii_case("proxy-connection")
                || key.eq_ignore_ascii_case("proxy-authorization")
                || key.eq_ignore_ascii_case("connection")
            {
                continue;
            }
            if key.eq_ignore_ascii_case("host") {
                has_host = true;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !has_host {
        if port == 80 {
            out.push_str(&format!("Host: {host}\r\n"));
        } else {
            out.push_str(&format!("Host: {host}:{port}\r\n"));
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    out
}

fn is_self_loop_target(state: &BridgeState, dest_host: &str, dest_port: u16) -> bool {
    if dest_port != state.bound_port && state.socks_port != Some(dest_port) {
        return false;
    }
    let clean = dest_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean == "localhost" || clean.ends_with(".localhost") {
        return true;
    }
    match clean.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

fn has_extension_control_header(headers: &[&str]) -> bool {
    headers.iter().any(|line| {
        if let Some((name, val)) = line.split_once(':') {
            name.trim().eq_ignore_ascii_case("x-agentaiproxy-extension") && val.trim() == "1"
        } else {
            false
        }
    })
}

fn parse_extension_full_query(target: &str) -> Option<bool> {
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k.eq_ignore_ascii_case("full") {
            return match v {
                "1" | "true" => Some(true),
                "0" | "false" => Some(false),
                _ => None,
            };
        }
    }
    None
}

fn has_geo_probe_header(headers: &[&str]) -> bool {
    headers.iter().any(|line| {
        if let Some((name, val)) = line.split_once(':') {
            name.trim().eq_ignore_ascii_case("x-agentaiproxy-probe")
                && val.trim().eq_ignore_ascii_case("geo")
        } else {
            false
        }
    })
}

fn is_geo_probe_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower == "www.cloudflare.com" || lower == "ipinfo.io"
}

fn has_sidecar_fetch_header(headers: &[&str]) -> bool {
    headers.iter().any(|line| {
        if let Some((name, val)) = line.split_once(':') {
            name.trim().eq_ignore_ascii_case("x-agentaiproxy-sidecar") && val.trim() == "1"
        } else {
            false
        }
    })
}

fn is_pinned_sidecar_download_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
            | "www.wintun.net"
            | "wintun.net"
    )
}

async fn bind_localhost_with_fallback(
    preferred: u16,
    skip_port: Option<u16>,
) -> Result<TcpListener> {
    if preferred > 0 {
        for offset in 0u16..10 {
            let Some(candidate) = preferred.checked_add(offset) else {
                break;
            };
            if skip_port == Some(candidate) {
                continue;
            }
            if let Ok(listener) =
                TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, candidate))).await
            {
                return Ok(listener);
            }
        }
    }
    Ok(TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_ai_proxy_core::dpi::TlsClientHelloInspector;

    struct CountingLoopbackLookup {
        hits: Arc<AtomicUsize>,
    }

    impl AsyncDomainLookup for CountingLoopbackLookup {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
        }
    }

    fn build_minimal_tls_client_hello(host: &str) -> Vec<u8> {
        let host_bytes = host.as_bytes();
        // Server Name Indication extension (type 0x0000)
        let mut sni_ext = Vec::new();
        let entry_len = 1 + 2 + host_bytes.len();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host_bytes);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0x00); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let hs_len = body.len();
        handshake.push(((hs_len >> 16) & 0xff) as u8);
        handshake.push(((hs_len >> 8) & 0xff) as u8);
        handshake.push((hs_len & 0xff) as u8);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        assert!(TlsClientHelloInspector::find_sni(&record).is_some());
        record
    }

    fn count_tls_handshake_records(buf: &[u8]) -> usize {
        let mut count = 0;
        let mut pos = 0;
        while pos + 5 <= buf.len() && buf[pos] == 0x16 {
            let rlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if pos + 5 + rlen > buf.len() {
                break;
            }
            count += 1;
            pos += 5 + rlen;
        }
        count
    }

    async fn connect_via_bridge(bridge_port: u16, host: &str, dest_port: u16) -> TcpStream {
        let mut conn = TcpStream::connect((Ipv4Addr::LOCALHOST, bridge_port))
            .await
            .unwrap();
        let req =
            format!("CONNECT {host}:{dest_port} HTTP/1.1\r\nHost: {host}:{dest_port}\r\n\r\n");
        conn.write_all(req.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            conn.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
            "unexpected CONNECT response: {}",
            String::from_utf8_lossy(&head)
        );
        conn
    }

    #[tokio::test]
    async fn per_group_dns_and_dpi_isolation_work_independently_on_one_bridge() {
        // Echo/recorder server that captures the raw bytes received per connection and echoes 2 bytes ("OK").
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dest_port = listener.local_addr().unwrap().port();
        let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = captured.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let cap = captured_srv.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(120), sock.read(&mut tmp)).await
                    {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    cap.lock().unwrap().push(buf);
                    let _ = sock.write_all(b"OK").await;
                });
            }
        });

        let global_dns_hits = Arc::new(AtomicUsize::new(0));
        let openai_dns_hits = Arc::new(AtomicUsize::new(0));
        let google_dns_hits = Arc::new(AtomicUsize::new(0));

        let global_lookup: Arc<dyn AsyncDomainLookup> = Arc::new(CountingLoopbackLookup {
            hits: global_dns_hits.clone(),
        });
        let openai_lookup: Arc<dyn AsyncDomainLookup> = Arc::new(CountingLoopbackLookup {
            hits: openai_dns_hits.clone(),
        });
        let google_lookup: Arc<dyn AsyncDomainLookup> = Arc::new(CountingLoopbackLookup {
            hits: google_dns_hits.clone(),
        });

        let routing = Arc::new(RwLock::new(RoutingConfig::default()));
        // Global upstream = SmartDnsDirect (empty resolved_ips -> resolves via DNS), global DPI = TlsRecordMultiChunk(12).
        let bridge = LocalProxyBridge::start(
            0,
            None,
            UpstreamTarget::SmartDnsDirect {
                resolved_ips: Vec::new(),
            },
            routing,
            DpiStrategy::TlsRecordMultiChunk { chunk_size: 12 },
            Some(global_lookup),
            None,
        )
        .await
        .unwrap();

        // Assign distinct per-group DNS lookups for OpenAi and Google, leaving Anthropic on global fallback.
        let mut dns_map = HashMap::new();
        dns_map.insert(AiServiceGroup::OpenAi, openai_lookup);
        dns_map.insert(AiServiceGroup::Google, google_lookup);
        bridge.set_service_dns_lookups(dns_map);

        // Assign OpenAi -> TlsRecordSplit (2 TLS records), while Google uses global TlsRecordMultiChunk(12) (>2 records).
        let mut dpi_map = HashMap::new();
        dpi_map.insert(AiServiceGroup::OpenAi, DpiStrategy::TlsRecordSplit);
        bridge.set_service_dpis(dpi_map);

        let port = bridge.bound_port();

        // 1. OpenAi host hits ONLY openai_dns_hits and splits ClientHello into exactly 2 TLS records.
        let mut c1 = connect_via_bridge(port, "api.openai.com", dest_port).await;
        c1.write_all(&build_minimal_tls_client_hello("api.openai.com"))
            .await
            .unwrap();
        let mut ack = [0u8; 2];
        c1.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK");

        // 2. Google host hits ONLY google_dns_hits and splits via global TlsRecordMultiChunk(12) (>2 TLS records).
        let mut c2 = connect_via_bridge(port, "cloudcode-pa.googleapis.com", dest_port).await;
        c2.write_all(&build_minimal_tls_client_hello(
            "cloudcode-pa.googleapis.com",
        ))
        .await
        .unwrap();
        c2.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK");

        // 3. Anthropic host (no DNS override) falls back to global_dns_hits.
        let mut c3 = connect_via_bridge(port, "api.anthropic.com", dest_port).await;
        c3.write_all(&build_minimal_tls_client_hello("api.anthropic.com"))
            .await
            .unwrap();
        c3.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK");

        assert_eq!(openai_dns_hits.load(Ordering::SeqCst), 1);
        assert_eq!(google_dns_hits.load(Ordering::SeqCst), 1);
        assert_eq!(global_dns_hits.load(Ordering::SeqCst), 1);

        {
            let recs = captured.lock().unwrap();
            assert_eq!(recs.len(), 3);
            assert_eq!(
                count_tls_handshake_records(&recs[0]),
                2,
                "OpenAi override TlsRecordSplit must produce exactly 2 TLS records"
            );
            assert!(
                count_tls_handshake_records(&recs[1]) > 2,
                "Google fallback TlsRecordMultiChunk(12) must produce >2 TLS records, got {}",
                count_tls_handshake_records(&recs[1])
            );
        }

        // Verify clearing overrides restores global fallback cleanly.
        bridge.clear_service_dns_lookups();
        bridge.clear_service_dpis();
        let mut c4 = connect_via_bridge(port, "api.openai.com", dest_port).await;
        c4.write_all(&build_minimal_tls_client_hello("api.openai.com"))
            .await
            .unwrap();
        c4.read_exact(&mut ack).await.unwrap();
        assert_eq!(openai_dns_hits.load(Ordering::SeqCst), 1);
        assert_eq!(global_dns_hits.load(Ordering::SeqCst), 2);

        bridge.shutdown();
    }
}

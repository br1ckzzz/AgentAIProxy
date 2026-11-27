use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{
    DnsProtocol, DnsRoutingScope, DnsServerConfig, DpiStrategy, LogLevel, LogRingBuffer,
    RouteAction, RoutingConfig,
};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use tokio::net::lookup_host;

use crate::client::{
    build_query, exchange_dns, extract_question_name_and_type, parse_a_aaaa_answers,
    parse_response_details, synthesize_a_response, synthesize_ips_response,
    synthesize_status_response,
};
use crate::fakeip::FakeIpTable;
use crate::sanity::is_bogus_answer;
use crate::{DnsError, Result};

const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_CACHE_TTL_SECS: u64 = 10;
const MAX_CACHE_TTL_SECS: u64 = 3600;
const MAX_CACHE_ENTRIES: usize = 2048;
const FAKE_IP_TTL_SECS: u32 = 60;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    domain: String,
    qtype: u16,
    bucket: String,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    wire_response: Vec<u8>,
    expires_at: Instant,
}

struct RouterState {
    servers: Vec<DnsServerConfig>,
    active_id: Option<String>,
    bypass_servers: Vec<DnsServerConfig>,
}

/// Domain-aware DNS router evaluating `SpecificDomains` > `RouteAction::Direct` bypass >
/// `GlobalAiDomains` with `FallbackOnly` chain, TTL caching, bogus-answer filtering, and optional Fake-IP.
pub struct DomainDnsRouter {
    routing: Arc<RwLock<RoutingConfig>>,
    state: RwLock<RouterState>,
    dpi: RwLock<DpiStrategy>,
    logger: Option<Arc<LogRingBuffer>>,
    fake_ip: RwLock<Option<Arc<FakeIpTable>>>,
    cache: RwLock<HashMap<CacheKey, CacheEntry>>,
}

impl DomainDnsRouter {
    pub fn new(
        routing: Arc<RwLock<RoutingConfig>>,
        servers: Vec<DnsServerConfig>,
        active_id: Option<String>,
        dpi: DpiStrategy,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Self {
        Self {
            routing,
            state: RwLock::new(RouterState {
                servers,
                active_id,
                bypass_servers: Vec::new(),
            }),
            dpi: RwLock::new(dpi),
            logger,
            fake_ip: RwLock::new(None),
            cache: RwLock::new(HashMap::new()),
        }
    }

    pub fn update_servers(&self, servers: Vec<DnsServerConfig>, active_id: Option<String>) {
        {
            let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
            guard.servers = servers;
            guard.active_id = active_id;
        }
        self.clear_cache();
    }

    /// Clears all cached DNS responses so subsequent queries reflect updated routing rules.
    pub fn clear_cache(&self) {
        self.cache
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    pub fn update_dpi(&self, dpi: DpiStrategy) {
        *self.dpi.write().unwrap_or_else(|p| p.into_inner()) = dpi;
    }

    /// Configures explicit bypass DNS servers for `RouteAction::Direct` domains (e.g. system DNS or test mock).
    pub fn set_bypass_servers(&self, servers: Vec<DnsServerConfig>) {
        self.state
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .bypass_servers = servers;
        self.clear_cache();
    }

    pub fn set_fake_ip_table(&self, table: Option<Arc<FakeIpTable>>) {
        *self.fake_ip.write().unwrap_or_else(|p| p.into_inner()) = table;
    }

    pub fn fake_ip_table(&self) -> Option<Arc<FakeIpTable>> {
        self.fake_ip
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Resolves `host` to IPv4/IPv6 addresses according to domain routing rules.
    pub async fn resolve_a(&self, host: &str) -> Result<Vec<IpAddr>> {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let query = build_query(&normalized, RecordType::A)?;
        let resp = self.forward_raw(&query).await?;
        let (ips, _) = parse_a_aaaa_answers(&resp)?;
        if ips.is_empty() {
            return Err(DnsError::UpstreamFailed(format!(
                "no A records returned for `{normalized}`"
            )));
        }
        Ok(ips)
    }

    /// Routes a raw DNS wire-format query and returns a wire-format DNS response with matching ID.
    pub async fn forward_raw(&self, wire_query: &[u8]) -> Result<Vec<u8>> {
        if wire_query.len() < 12 {
            return Err(DnsError::Protocol("DNS query shorter than 12 bytes".into()));
        }
        let query_id = [wire_query[0], wire_query[1]];
        let (qname, qtype) = extract_question_name_and_type(wire_query)?;

        // 1. SpecificDomains custom matches take highest precedence.
        if let Some(specific_server) = self.find_specific_server(&qname) {
            return self
                .query_with_cache(
                    wire_query,
                    query_id,
                    &qname,
                    qtype,
                    &format!("specific:{}", specific_server.id),
                    &[specific_server],
                )
                .await;
        }

        // 2. Check split-tunnel routing classification.
        let action = self
            .routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .classify(&qname);

        match action {
            RouteAction::BlockUpdater => {
                self.log(
                    LogLevel::Info,
                    format!("Blocked updater DNS query: {qname}"),
                );
                synthesize_status_response(wire_query, ResponseCode::NXDomain)
                    .ok_or_else(|| DnsError::Protocol("failed to encode NXDOMAIN response".into()))
            }
            RouteAction::Direct => {
                // Direct bypass: forward to bypass/system DNS, never Smart DNS or Fake-IP.
                let bypass = self
                    .state
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .bypass_servers
                    .clone();
                if !bypass.is_empty() {
                    return self
                        .query_with_cache(wire_query, query_id, &qname, qtype, "bypass", &bypass)
                        .await;
                }
                self.resolve_direct_via_os(wire_query, &qname, qtype).await
            }
            RouteAction::Proxy | RouteAction::SmartDns => {
                // Fake-IP synthesis applies ONLY to RouteAction::Proxy (Wintun TUN interception).
                // RouteAction::SmartDns resolves via Smart DNS without Fake-IP assignment.
                if action == RouteAction::Proxy
                    && let Some(table) = self.fake_ip_table()
                {
                    match qtype {
                        RecordType::A => {
                            let fake_v4: Ipv4Addr = table.assign(&qname);
                            return synthesize_a_response(wire_query, fake_v4, FAKE_IP_TTL_SECS);
                        }
                        RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB => {
                            return synthesize_status_response(wire_query, ResponseCode::NoError)
                                .ok_or_else(|| {
                                    DnsError::Protocol("failed to encode NODATA response".into())
                                });
                        }
                        _ => {}
                    }
                }

                let chain = self.build_global_and_fallback_chain();
                if chain.is_empty() {
                    return Err(DnsError::UpstreamFailed(
                        "no GlobalAiDomains or FallbackOnly DNS servers configured".into(),
                    ));
                }

                self.query_with_cache(wire_query, query_id, &qname, qtype, "smart", &chain)
                    .await
            }
        }
    }

    fn find_specific_server(&self, qname: &str) -> Option<DnsServerConfig> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        for srv in &guard.servers {
            if let DnsRoutingScope::SpecificDomains(domains) = &srv.routing_scope
                && domains.iter().any(|pat| domain_matches_suffix(qname, pat))
            {
                return Some(srv.clone());
            }
        }
        None
    }

    fn build_global_and_fallback_chain(&self) -> Vec<DnsServerConfig> {
        let guard = self.state.read().unwrap_or_else(|p| p.into_inner());
        let mut chain = Vec::new();

        if let Some(active_id) = &guard.active_id
            && let Some(active) = guard.servers.iter().find(|s| &s.id == active_id)
        {
            chain.push(active.clone());
        } else if let Some(first_global) = guard
            .servers
            .iter()
            .find(|s| matches!(s.routing_scope, DnsRoutingScope::GlobalAiDomains))
        {
            chain.push(first_global.clone());
        }

        for srv in &guard.servers {
            if matches!(srv.routing_scope, DnsRoutingScope::FallbackOnly)
                && !chain.iter().any(|c| c.id == srv.id)
            {
                chain.push(srv.clone());
            }
        }
        chain
    }

    async fn query_with_cache(
        &self,
        wire_query: &[u8],
        query_id: [u8; 2],
        qname: &str,
        qtype: RecordType,
        bucket: &str,
        candidates: &[DnsServerConfig],
    ) -> Result<Vec<u8>> {
        let key = CacheKey {
            domain: qname.to_string(),
            qtype: u16::from(qtype),
            bucket: bucket.to_string(),
        };

        if let Some(hit) = self
            .cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .filter(|e| e.expires_at > Instant::now())
            .cloned()
        {
            let mut resp = hit.wire_response;
            if resp.len() >= 2 {
                resp[0] = query_id[0];
                resp[1] = query_id[1];
            }
            return Ok(resp);
        }

        let dpi = self.dpi.read().unwrap_or_else(|p| p.into_inner()).clone();
        let mut last_err = None;

        for server in candidates {
            match exchange_dns(server, wire_query, &dpi, DEFAULT_QUERY_TIMEOUT).await {
                Ok(resp) => {
                    let (rcode, ips, ttl) = match parse_response_details(&resp) {
                        Ok(parsed) => parsed,
                        Err(err) => {
                            self.log(
                                LogLevel::Warn,
                                format!(
                                    "Unparseable DNS response from {} for {qname}: {err}",
                                    server.id
                                ),
                            );
                            last_err = Some(err);
                            continue;
                        }
                    };
                    if !matches!(rcode, ResponseCode::NoError | ResponseCode::NXDomain) {
                        self.log(
                            LogLevel::Warn,
                            format!(
                                "Upstream DNS server {} returned {rcode:?} for {qname}; failing over",
                                server.id
                            ),
                        );
                        last_err = Some(DnsError::UpstreamFailed(format!(
                            "server `{}` returned {rcode:?} for `{qname}`",
                            server.id
                        )));
                        continue;
                    }
                    if bucket != "bypass" && is_bogus_answer(qname, &ips) {
                        self.log(
                            LogLevel::Warn,
                            format!(
                                "Discarded bogus DNS answer from {} for {qname}: {ips:?}",
                                server.id
                            ),
                        );
                        last_err = Some(DnsError::UpstreamFailed(format!(
                            "server `{}` returned bogus/sinkhole answer for `{qname}`",
                            server.id
                        )));
                        continue;
                    }

                    let clamped_ttl = u64::from(ttl).clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
                    let now = Instant::now();
                    let mut cache_guard = self.cache.write().unwrap_or_else(|p| p.into_inner());
                    if cache_guard.len() >= MAX_CACHE_ENTRIES {
                        cache_guard.retain(|_, entry| entry.expires_at > now);
                        if cache_guard.len() >= MAX_CACHE_ENTRIES {
                            cache_guard.clear();
                        }
                    }
                    cache_guard.insert(
                        key,
                        CacheEntry {
                            wire_response: resp.clone(),
                            expires_at: now + Duration::from_secs(clamped_ttl),
                        },
                    );
                    return Ok(resp);
                }
                Err(err) => {
                    self.log(
                        LogLevel::Warn,
                        format!("DNS server {} failed for {qname}: {err}", server.id),
                    );
                    last_err = Some(err);
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            DnsError::UpstreamFailed(format!("all DNS servers failed for `{qname}`"))
        }))
    }

    async fn resolve_direct_via_os(
        &self,
        wire_query: &[u8],
        qname: &str,
        qtype: RecordType,
    ) -> Result<Vec<u8>> {
        if matches!(qtype, RecordType::A | RecordType::AAAA) {
            let addrs: Vec<SocketAddr> =
                tokio::time::timeout(DEFAULT_QUERY_TIMEOUT, lookup_host((qname, 0)))
                    .await
                    .map_err(|_| DnsError::Timeout)?
                    .map_err(|e| {
                        DnsError::UpstreamFailed(format!("OS DNS lookup failed for `{qname}`: {e}"))
                    })?
                    .collect();

            let ips: Vec<IpAddr> = addrs
                .into_iter()
                .map(|a| a.ip())
                .filter(|ip| match qtype {
                    RecordType::A => ip.is_ipv4(),
                    RecordType::AAAA => ip.is_ipv6(),
                    _ => false,
                })
                .collect();

            return synthesize_ips_response(wire_query, &ips, 60);
        }

        // For non-A/AAAA direct queries with no explicit bypass server, use Cloudflare/Google fallback if present
        let fallback: Vec<DnsServerConfig> = self
            .state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .servers
            .iter()
            .filter(|s| matches!(s.routing_scope, DnsRoutingScope::FallbackOnly))
            .cloned()
            .collect();
        if !fallback.is_empty() {
            let dpi = self.dpi.read().unwrap_or_else(|p| p.into_inner()).clone();
            for srv in &fallback {
                if let Ok(resp) = exchange_dns(srv, wire_query, &dpi, DEFAULT_QUERY_TIMEOUT).await {
                    return Ok(resp);
                }
            }
        }

        // Ultimate fallback: public UDP 1.1.1.1:53
        let fallback_udp = DnsServerConfig {
            id: "direct-fallback".to_string(),
            name: "Direct Fallback".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: "1.1.1.1:53".to_string(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            port: Some(53),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        };
        exchange_dns(
            &fallback_udp,
            wire_query,
            &DpiStrategy::Off,
            DEFAULT_QUERY_TIMEOUT,
        )
        .await
    }

    fn log(&self, level: LogLevel, msg: impl AsRef<str>) {
        if let Some(logger) = &self.logger {
            logger.push(level, "DNS", msg);
        }
    }
}

fn domain_matches_suffix(host: &str, pattern: &str) -> bool {
    let pat = pattern
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if pat.is_empty() || host.is_empty() {
        return false;
    }
    host == pat
        || (host.len() > pat.len()
            && host.ends_with(&pat)
            && host.as_bytes()[host.len() - pat.len() - 1] == b'.')
}

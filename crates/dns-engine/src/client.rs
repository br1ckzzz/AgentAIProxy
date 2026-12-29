use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::dpi::{DpiDesyncStream, pad_dns_edns0};
use agent_ai_proxy_core::{DnsProtocol, DnsServerConfig, DpiStrategy};
use bytes::Bytes;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use http::header::{ACCEPT, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::sanity::is_bogus_answer;
use crate::{DnsError, Result};

const MAX_DNS_TCP_MSG_BYTES: usize = 65535;
const MAX_DNS_UDP_MSG_BYTES: usize = 4096;
const EDNS0_PAD_BLOCK_SIZE: usize = 128;
const BOOTSTRAP_CACHE_TTL: Duration = Duration::from_secs(300);
const CLEAN_BOOTSTRAP_DOH_RESOLVERS: &[(&str, &str)] = &[
    ("1.1.1.1", "cloudflare-dns.com"),
    ("8.8.8.8", "dns.google"),
    ("9.9.9.9", "dns.quad9.net"),
    ("94.140.14.14", "dns.adguard-dns.com"),
];

#[derive(Debug, Clone)]
pub struct DnsExchangeResult {
    pub wire_response: Vec<u8>,
    pub rtt: Duration,
    pub handshake_time: Option<Duration>,
}

#[derive(Debug, Clone)]
struct BootstrapCacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

static BOOTSTRAP_CACHE: OnceLock<RwLock<HashMap<String, BootstrapCacheEntry>>> = OnceLock::new();

fn bootstrap_cache() -> &'static RwLock<HashMap<String, BootstrapCacheEntry>> {
    BOOTSTRAP_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Builds a wire-format DNS query packet for `domain` and `record_type`.
pub fn build_query(domain: &str, record_type: RecordType) -> Result<Vec<u8>> {
    let name = Name::from_utf8(domain.trim().trim_end_matches('.'))
        .map_err(|e| DnsError::InvalidInput(format!("invalid DNS domain `{domain}`: {e}")))?;
    let mut msg = Message::new();
    let id = generate_tx_id();
    msg.set_id(id);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(name, record_type));
    msg.to_bytes()
        .map_err(|e| DnsError::Protocol(format!("failed to serialize DNS query: {e}")))
}

/// Extracts the primary question `(normalized_name, RecordType)` from a raw DNS wire query.
pub fn extract_question_name_and_type(wire_query: &[u8]) -> Result<(String, RecordType)> {
    let msg = Message::from_bytes(wire_query)
        .map_err(|e| DnsError::Protocol(format!("invalid DNS message: {e}")))?;
    let q = msg
        .queries()
        .first()
        .ok_or_else(|| DnsError::Protocol("DNS message has no question".to_string()))?;
    let host = q
        .name()
        .to_utf8()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    Ok((host, q.query_type()))
}

/// Parses response code, `A`/`AAAA` answer IPs, and minimum TTL from a DNS wire response.
pub fn parse_response_details(wire_response: &[u8]) -> Result<(ResponseCode, Vec<IpAddr>, u32)> {
    let msg = Message::from_bytes(wire_response)
        .map_err(|e| DnsError::Protocol(format!("invalid DNS response: {e}")))?;

    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    for rr in msg.answers() {
        let ip = match rr.data() {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        };
        if let Some(addr) = ip {
            ips.push(addr);
            min_ttl = Some(min_ttl.map_or(rr.ttl(), |prev| prev.min(rr.ttl())));
        }
    }

    Ok((msg.response_code(), ips, min_ttl.unwrap_or(60)))
}

/// Parses `A` and `AAAA` answer records from a DNS wire response and returns `(ips, min_ttl_secs)`.
pub fn parse_a_aaaa_answers(wire_response: &[u8]) -> Result<(Vec<IpAddr>, u32)> {
    let (_, ips, ttl) = parse_response_details(wire_response)?;
    Ok((ips, ttl))
}

/// Synthesizes a valid DNS response carrying a single `A` record matching `wire_query`.
pub fn synthesize_a_response(wire_query: &[u8], ip: Ipv4Addr, ttl: u32) -> Result<Vec<u8>> {
    let query_msg = Message::from_bytes(wire_query)
        .map_err(|e| DnsError::Protocol(format!("invalid DNS query: {e}")))?;
    let q = query_msg
        .queries()
        .first()
        .ok_or_else(|| DnsError::Protocol("DNS query has no question".to_string()))?;

    let mut resp = Message::new();
    resp.set_id(query_msg.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query_msg.op_code());
    resp.set_recursion_desired(query_msg.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NoError);
    resp.add_query(q.clone());
    resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(ip))));

    resp.to_bytes()
        .map_err(|e| DnsError::Protocol(format!("failed to encode A response: {e}")))
}

/// Synthesizes a valid DNS response carrying `ips` (matching query type when possible).
pub fn synthesize_ips_response(wire_query: &[u8], ips: &[IpAddr], ttl: u32) -> Result<Vec<u8>> {
    let query_msg = Message::from_bytes(wire_query)
        .map_err(|e| DnsError::Protocol(format!("invalid DNS query: {e}")))?;
    let q = query_msg
        .queries()
        .first()
        .ok_or_else(|| DnsError::Protocol("DNS query has no question".to_string()))?;

    let mut resp = Message::new();
    resp.set_id(query_msg.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query_msg.op_code());
    resp.set_recursion_desired(query_msg.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::NoError);
    resp.add_query(q.clone());

    for &ip in ips {
        match (q.query_type(), ip) {
            (RecordType::A, IpAddr::V4(v4)) => {
                resp.add_answer(Record::from_rdata(q.name().clone(), ttl, RData::A(A(v4))));
            }
            (RecordType::AAAA, IpAddr::V6(v6)) => {
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    ttl,
                    RData::AAAA(AAAA(v6)),
                ));
            }
            _ => {}
        }
    }

    resp.to_bytes()
        .map_err(|e| DnsError::Protocol(format!("failed to encode IP response: {e}")))
}

/// Synthesizes an empty `ResponseCode` (e.g. `NoError` NODATA, `NXDomain`, `ServFail`, `FormErr`) response.
pub fn synthesize_status_response(wire_query: &[u8], rcode: ResponseCode) -> Option<Vec<u8>> {
    let query_msg = Message::from_bytes(wire_query).ok()?;
    let mut resp = Message::new();
    resp.set_id(query_msg.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query_msg.op_code());
    resp.set_recursion_desired(query_msg.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(rcode);
    for q in query_msg.queries() {
        resp.add_query(q.clone());
    }
    resp.to_bytes().ok()
}

/// Sends a wire-format DNS query to `server` using its configured transport (`DoH`/`DoT`/`DoQ`/`UDP`/`TCP`),
/// custom `bootstrap_ips`, optional `sni_override`, and optional userspace `DpiDesyncStream` + EDNS0 padding.
pub async fn exchange_dns(
    server: &DnsServerConfig,
    wire_query: &[u8],
    dpi: &DpiStrategy,
    request_timeout: Duration,
) -> Result<Vec<u8>> {
    let res = exchange_dns_with_metrics(server, wire_query, dpi, request_timeout).await?;
    Ok(res.wire_response)
}

/// Same as `exchange_dns`, returning RTT and TLS/QUIC handshake timings for benchmarking.
pub async fn exchange_dns_with_metrics(
    server: &DnsServerConfig,
    wire_query: &[u8],
    dpi: &DpiStrategy,
    request_timeout: Duration,
) -> Result<DnsExchangeResult> {
    exchange_dns_internal(server, wire_query, dpi, request_timeout, None).await
}

pub(crate) async fn exchange_dns_internal(
    server: &DnsServerConfig,
    wire_query: &[u8],
    dpi: &DpiStrategy,
    request_timeout: Duration,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<DnsExchangeResult> {
    if wire_query.len() < 12 {
        return Err(DnsError::Protocol("DNS query shorter than 12 bytes".into()));
    }
    let query_id = u16::from_be_bytes([wire_query[0], wire_query[1]]);

    let endpoint = parse_endpoint(server)?;
    let target_ips = resolve_bootstrap_ips(
        server,
        &endpoint.host,
        endpoint.port,
        request_timeout,
        custom_roots.clone(),
    )
    .await?;

    let effective_dpi = if server.use_dpi_desync {
        dpi.clone()
    } else {
        DpiStrategy::Off
    };

    let wire_payload = if matches!(
        server.protocol,
        DnsProtocol::Doh | DnsProtocol::Dot | DnsProtocol::Doq
    ) && (server.use_dpi_desync || !matches!(dpi, DpiStrategy::Off))
    {
        pad_dns_edns0(wire_query, EDNS0_PAD_BLOCK_SIZE)
    } else {
        wire_query.to_vec()
    };

    let start = Instant::now();
    let result = timeout(request_timeout, async {
        match server.protocol {
            DnsProtocol::Doh => {
                exchange_doh(
                    &target_ips,
                    endpoint.port,
                    &endpoint.host,
                    &endpoint.path_and_query,
                    server.sni_override.as_deref().unwrap_or(&endpoint.host),
                    &wire_payload,
                    &effective_dpi,
                    custom_roots,
                )
                .await
            }
            DnsProtocol::Dot => {
                exchange_dot(
                    &target_ips,
                    endpoint.port,
                    server.sni_override.as_deref().unwrap_or(&endpoint.host),
                    &wire_payload,
                    &effective_dpi,
                    custom_roots,
                )
                .await
            }
            DnsProtocol::Doq => {
                exchange_doq(
                    &target_ips,
                    endpoint.port,
                    server.sni_override.as_deref().unwrap_or(&endpoint.host),
                    &wire_payload,
                    custom_roots,
                )
                .await
            }
            DnsProtocol::Udp => {
                exchange_udp_with_tc_fallback(&target_ips, endpoint.port, &wire_payload).await
            }
            DnsProtocol::Tcp => exchange_tcp(&target_ips, endpoint.port, &wire_payload).await,
        }
    })
    .await
    .map_err(|_| DnsError::Timeout)??;

    let (resp_bytes, handshake_time) = result;
    if resp_bytes.len() < 12 {
        return Err(DnsError::Protocol(
            "DNS response shorter than 12 bytes".into(),
        ));
    }
    let resp_id = u16::from_be_bytes([resp_bytes[0], resp_bytes[1]]);
    if resp_id != query_id && server.protocol != DnsProtocol::Doq {
        return Err(DnsError::Protocol(format!(
            "DNS transaction ID mismatch: expected {query_id}, got {resp_id}"
        )));
    }

    Ok(DnsExchangeResult {
        wire_response: resp_bytes,
        rtt: start.elapsed(),
        handshake_time,
    })
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_endpoint(server: &DnsServerConfig) -> Result<ParsedEndpoint> {
    let raw = server.endpoint.trim();
    if raw.is_empty() {
        return Err(DnsError::InvalidInput("empty DNS endpoint".to_string()));
    }

    match server.protocol {
        DnsProtocol::Doh => {
            let normalized = if raw.starts_with("https://") || raw.starts_with("http://") {
                raw.to_string()
            } else {
                format!("https://{raw}")
            };
            let url = Url::parse(&normalized).map_err(|e| {
                DnsError::InvalidInput(format!("invalid DoH endpoint `{raw}`: {e}"))
            })?;
            let host = url
                .host_str()
                .ok_or_else(|| {
                    DnsError::InvalidInput(format!("DoH endpoint missing host: `{raw}`"))
                })?
                .trim_matches(['[', ']'])
                .to_string();
            let port = server
                .port
                .or_else(|| url.port_or_known_default())
                .unwrap_or(443);
            let mut pq = url.path().to_string();
            if pq.is_empty() {
                pq = "/dns-query".to_string();
            }
            if let Some(q) = url.query() {
                pq.push('?');
                pq.push_str(q);
            }
            Ok(ParsedEndpoint {
                host,
                port,
                path_and_query: pq,
            })
        }
        DnsProtocol::Dot | DnsProtocol::Doq => {
            let stripped = raw
                .strip_prefix("tls://")
                .or_else(|| raw.strip_prefix("quic://"))
                .unwrap_or(raw);
            let (host, port) = split_host_port(stripped, server.port.unwrap_or(853))?;
            Ok(ParsedEndpoint {
                host,
                port,
                path_and_query: String::new(),
            })
        }
        DnsProtocol::Udp | DnsProtocol::Tcp => {
            let stripped = raw
                .strip_prefix("udp://")
                .or_else(|| raw.strip_prefix("tcp://"))
                .unwrap_or(raw);
            let (host, port) = split_host_port(stripped, server.port.unwrap_or(53))?;
            Ok(ParsedEndpoint {
                host,
                port,
                path_and_query: String::new(),
            })
        }
    }
}

fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(DnsError::InvalidInput("empty host".to_string()));
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Ok((sock.ip().to_string(), sock.port()));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok((ip.to_string(), default_port));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return Err(DnsError::InvalidInput(format!(
                "malformed IPv6 host `{input}`"
            )));
        };
        if let Some(port_str) = after.strip_prefix(':') {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| DnsError::InvalidInput(format!("invalid port in `{input}`")))?;
            return Ok((inside.to_string(), port));
        }
        return Ok((inside.to_string(), default_port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| DnsError::InvalidInput(format!("invalid port in `{input}`")))?;
        return Ok((host.to_string(), port));
    }
    Ok((trimmed.to_string(), default_port))
}

fn bootstrap_dpi_for_server(server: &DnsServerConfig) -> DpiStrategy {
    if server.use_dpi_desync {
        DpiStrategy::AutoCombo
    } else {
        DpiStrategy::Off
    }
}

fn filter_bootstrap_ips(host: &str, ips: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut filtered = Vec::new();
    for ip in ips {
        if !is_bogus_answer(host, &[ip]) && !filtered.contains(&ip) {
            filtered.push(ip);
        }
    }
    filtered
}

fn resolve_bootstrap_ips<'a>(
    server: &'a DnsServerConfig,
    host: &'a str,
    port: u16,
    request_timeout: Duration,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>> {
    Box::pin(async move {
        if !server.bootstrap_ips.is_empty() {
            return Ok(server.bootstrap_ips.clone());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        if let Some(entry) = bootstrap_cache()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(host)
            .filter(|e| e.expires_at > Instant::now())
            .cloned()
        {
            return Ok(entry.ips);
        }

        // Local/internal hostnames skip external bootstrap DoH
        let lower = host.to_ascii_lowercase();
        let mut resolved = Vec::new();

        if lower != "localhost" && !lower.ends_with(".local") && !lower.ends_with(".test") {
            let bootstrap_timeout = request_timeout.min(Duration::from_secs(2));
            let bootstrap_dpi = bootstrap_dpi_for_server(server);
            for &(ip_str, sni) in CLEAN_BOOTSTRAP_DOH_RESOLVERS {
                if let Ok(ip) = ip_str.parse::<IpAddr>()
                    && let Ok(q) = build_query(host, RecordType::A)
                    && let Ok(Ok((resp, _))) = timeout(
                        bootstrap_timeout,
                        exchange_doh(
                            &[ip],
                            443,
                            sni,
                            "/dns-query",
                            sni,
                            &q,
                            &bootstrap_dpi,
                            custom_roots.clone(),
                        ),
                    )
                    .await
                    && let Ok((ips, _)) = parse_a_aaaa_answers(&resp)
                {
                    let valid = filter_bootstrap_ips(host, ips);
                    if !valid.is_empty() {
                        resolved = valid;
                        break;
                    }
                }
            }
        }

        if resolved.is_empty() {
            let addrs: Vec<SocketAddr> = timeout(request_timeout, lookup_host((host, port)))
                .await
                .map_err(|_| DnsError::Timeout)?
                .map_err(|e| {
                    DnsError::UpstreamFailed(format!("bootstrap lookup failed for `{host}`: {e}"))
                })?
                .collect();
            resolved = filter_bootstrap_ips(host, addrs.into_iter().map(|a| a.ip()));
        }

        if resolved.is_empty() {
            return Err(DnsError::UpstreamFailed(format!(
                "no IP addresses resolved for DNS host `{host}`"
            )));
        }

        bootstrap_cache()
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                host.to_string(),
                BootstrapCacheEntry {
                    ips: resolved.clone(),
                    expires_at: Instant::now() + BOOTSTRAP_CACHE_TTL,
                },
            );

        Ok(resolved)
    })
}

type TlsConfigCacheMap = HashMap<Vec<Vec<u8>>, Arc<ClientConfig>>;
static TLS_CONFIG_CACHE: OnceLock<Mutex<TlsConfigCacheMap>> = OnceLock::new();

type H2Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;
type DohH2PoolKey = (String, u16, String);
static DOH_H2_POOL: OnceLock<tokio::sync::Mutex<HashMap<DohH2PoolKey, H2Sender>>> = OnceLock::new();

fn doh_h2_pool() -> &'static tokio::sync::Mutex<HashMap<DohH2PoolKey, H2Sender>> {
    DOH_H2_POOL.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

pub(crate) fn build_tls_config_arc(
    alpn_protocols: Vec<Vec<u8>>,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<Arc<ClientConfig>> {
    if custom_roots.is_none() {
        let cache = TLS_CONFIG_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Some(existing) = cache
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&alpn_protocols)
            .cloned()
        {
            return Ok(existing);
        }
        let cfg = Arc::new(build_tls_config(alpn_protocols.clone(), None)?);
        let mut guard = cache.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() < 16 {
            guard.insert(alpn_protocols, Arc::clone(&cfg));
        }
        return Ok(cfg);
    }
    Ok(Arc::new(build_tls_config(alpn_protocols, custom_roots)?))
}

pub(crate) fn build_tls_config(
    alpn_protocols: Vec<Vec<u8>>,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DnsError::Tls(e.to_string()))?;

    let mut cfg = if let Some(roots) = custom_roots {
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder.with_platform_verifier().with_no_client_auth()
    };
    cfg.alpn_protocols = alpn_protocols;
    Ok(cfg)
}

async fn connect_tcp_ips(ips: &[IpAddr], port: u16) -> Result<TcpStream> {
    let mut last_err = None;
    for &ip in ips {
        match TcpStream::connect(SocketAddr::new(ip, port)).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(DnsError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "no reachable bootstrap IP",
        )
    })))
}

async fn connect_tls_with_dpi(
    ips: &[IpAddr],
    port: u16,
    sni_host: &str,
    alpn_protocols: Vec<Vec<u8>>,
    dpi: &DpiStrategy,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<(
    tokio_rustls::client::TlsStream<DpiDesyncStream<TcpStream>>,
    Duration,
)> {
    let tcp = connect_tcp_ips(ips, port).await?;
    let desync = DpiDesyncStream::new(tcp, dpi.clone());
    let tls_cfg = build_tls_config_arc(alpn_protocols, custom_roots)?;
    let server_name = ServerName::try_from(sni_host.trim_matches(['[', ']']).to_string())
        .map_err(|e| DnsError::Tls(format!("invalid TLS SNI `{sni_host}`: {e}")))?;
    let connector = TlsConnector::from(tls_cfg);

    let hs_start = Instant::now();
    let tls_stream = connector
        .connect(server_name, desync)
        .await
        .map_err(|e| DnsError::Tls(format!("TLS handshake failed for `{sni_host}`: {e}")))?;
    Ok((tls_stream, hs_start.elapsed()))
}

#[allow(clippy::too_many_arguments)]
async fn exchange_doh(
    ips: &[IpAddr],
    port: u16,
    host_header: &str,
    path_and_query: &str,
    sni_host: &str,
    wire_payload: &[u8],
    dpi: &DpiStrategy,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<(Vec<u8>, Option<Duration>)> {
    let host_hdr = if (host_header.contains(':') && !host_header.starts_with('[')) && port == 443 {
        format!("[{host_header}]")
    } else if port == 443 {
        host_header.to_string()
    } else if host_header.contains(':') && !host_header.starts_with('[') {
        format!("[{host_header}]:{port}")
    } else {
        format!("{host_header}:{port}")
    };

    let build_h2_req = || {
        let uri = format!("https://{host_hdr}{path_and_query}");
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .header(USER_AGENT, "AgentAIProxy")
            .body(Full::new(Bytes::copy_from_slice(wire_payload)))
            .map_err(|e| DnsError::Http(format!("failed to build DoH request: {e}")))
    };

    // Reuse pooled HTTP/2 connection for standard DoH endpoints (avoiding TCP+TLS handshake on
    // every cache miss). If the pooled connection closed cleanly, transparently dial a fresh one.
    let pool_key = custom_roots
        .is_none()
        .then(|| (sni_host.to_ascii_lowercase(), port, format!("{dpi:?}")));
    if let Some(ref key) = pool_key {
        let cached_sender = {
            let mut pool = doh_h2_pool().lock().await;
            pool.get(key)
                .cloned()
                .filter(|s| !s.is_closed())
                .or_else(|| {
                    pool.remove(key);
                    None
                })
        };
        if let Some(mut sender) = cached_sender
            && sender.ready().await.is_ok()
            && let Ok(req) = build_h2_req()
            && let Ok(resp) = sender.send_request(req).await
        {
            if resp.status() == StatusCode::OK {
                let collected = Limited::new(resp.into_body(), MAX_DNS_TCP_MSG_BYTES)
                    .collect()
                    .await
                    .map_err(|e| {
                        DnsError::Http(format!("failed to read DoH response body: {e}"))
                    })?;
                return Ok((collected.to_bytes().to_vec(), None));
            }
            return Err(DnsError::Http(format!(
                "DoH endpoint returned HTTP {}",
                resp.status()
            )));
        }
    }

    let (tls_stream, hs_dur) = connect_tls_with_dpi(
        ips,
        port,
        sni_host,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        dpi,
        custom_roots,
    )
    .await?;

    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

    let resp = if is_h2 {
        let req = build_h2_req()?;
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
                .await
                .map_err(|e| DnsError::Http(format!("HTTP/2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        if let Some(key) = pool_key {
            let mut pool = doh_h2_pool().lock().await;
            if pool.len() >= 32 {
                pool.retain(|_, s| !s.is_closed());
            }
            if pool.len() < 32 {
                pool.insert(key, sender.clone());
            }
        }
        sender
            .send_request(req)
            .await
            .map_err(|e| DnsError::Http(format!("DoH HTTP/2 request failed: {e}")))?
    } else {
        let req = Request::builder()
            .method("POST")
            .uri(path_and_query)
            .header(HOST, host_hdr)
            .header(CONTENT_TYPE, "application/dns-message")
            .header(ACCEPT, "application/dns-message")
            .header(USER_AGENT, "AgentAIProxy")
            .body(Full::new(Bytes::copy_from_slice(wire_payload)))
            .map_err(|e| DnsError::Http(format!("failed to build DoH request: {e}")))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| DnsError::Http(format!("HTTP/1.1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| DnsError::Http(format!("DoH HTTP/1.1 request failed: {e}")))?
    };

    let status = resp.status();
    if status != StatusCode::OK {
        return Err(DnsError::Http(format!(
            "DoH endpoint returned HTTP {status}"
        )));
    }

    let collected = Limited::new(resp.into_body(), MAX_DNS_TCP_MSG_BYTES)
        .collect()
        .await
        .map_err(|e| DnsError::Http(format!("failed to read DoH response body: {e}")))?;

    Ok((collected.to_bytes().to_vec(), Some(hs_dur)))
}

async fn exchange_dot(
    ips: &[IpAddr],
    port: u16,
    sni_host: &str,
    wire_payload: &[u8],
    dpi: &DpiStrategy,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<(Vec<u8>, Option<Duration>)> {
    let (mut tls_stream, hs_dur) = connect_tls_with_dpi(
        ips,
        port,
        sni_host,
        vec![b"dot".to_vec()],
        dpi,
        custom_roots,
    )
    .await?;

    let resp = send_recv_tcp_framed(&mut tls_stream, wire_payload).await?;
    let _ = tls_stream.shutdown().await;
    Ok((resp, Some(hs_dur)))
}

async fn exchange_doq(
    ips: &[IpAddr],
    port: u16,
    sni_host: &str,
    wire_payload: &[u8],
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> Result<(Vec<u8>, Option<Duration>)> {
    if wire_payload.len() < 12 {
        return Err(DnsError::Protocol("DNS query too short for DoQ".into()));
    }
    let tls_cfg = build_tls_config(vec![b"doq".to_vec()], custom_roots)?;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| DnsError::Tls(format!("QUIC TLS config error: {e}")))?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

    let clean_sni = sni_host.trim_matches(['[', ']']);
    let mut last_err = None;

    for &ip in ips {
        let bind_addr: SocketAddr = match ip {
            IpAddr::V4(_) => "0.0.0.0:0"
                .parse()
                .map_err(|e| DnsError::InvalidInput(format!("{e}")))?,
            IpAddr::V6(_) => "[::]:0"
                .parse()
                .map_err(|e| DnsError::InvalidInput(format!("{e}")))?,
        };
        let mut endpoint = match quinn::Endpoint::client(bind_addr) {
            Ok(ep) => ep,
            Err(e) => {
                last_err = Some(DnsError::Io(e));
                continue;
            }
        };
        endpoint.set_default_client_config(client_cfg.clone());

        let hs_start = Instant::now();
        let connecting = match endpoint.connect(SocketAddr::new(ip, port), clean_sni) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(DnsError::Tls(format!("DoQ connect setup failed: {e}")));
                continue;
            }
        };
        let conn = match connecting.await {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(DnsError::Tls(format!("DoQ handshake failed: {e}")));
                continue;
            }
        };
        let hs_dur = hs_start.elapsed();

        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| DnsError::UpstreamFailed(format!("DoQ open stream failed: {e}")))?;

        // RFC 9250 Section 4.2.1: Message ID MUST be set to 0 on DoQ wire queries.
        let orig_id = [wire_payload[0], wire_payload[1]];
        let mut doq_query = wire_payload.to_vec();
        doq_query[0] = 0;
        doq_query[1] = 0;

        let qlen = u16::try_from(doq_query.len())
            .map_err(|_| DnsError::InvalidInput("DNS query exceeds 64 KiB".into()))?;
        send.write_all(&qlen.to_be_bytes())
            .await
            .map_err(|e| DnsError::UpstreamFailed(format!("DoQ write len failed: {e}")))?;
        send.write_all(&doq_query)
            .await
            .map_err(|e| DnsError::UpstreamFailed(format!("DoQ write payload failed: {e}")))?;
        send.finish()
            .map_err(|e| DnsError::UpstreamFailed(format!("DoQ finish stream failed: {e}")))?;

        let mut rlen_buf = [0u8; 2];
        recv.read_exact(&mut rlen_buf)
            .await
            .map_err(|e| DnsError::UpstreamFailed(format!("DoQ read len failed: {e}")))?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if !(12..=MAX_DNS_TCP_MSG_BYTES).contains(&rlen) {
            return Err(DnsError::Protocol(format!(
                "invalid DoQ response length {rlen}"
            )));
        }
        let mut resp = vec![0u8; rlen];
        recv.read_exact(&mut resp)
            .await
            .map_err(|e| DnsError::UpstreamFailed(format!("DoQ read body failed: {e}")))?;

        resp[0] = orig_id[0];
        resp[1] = orig_id[1];
        conn.close(0u32.into(), b"done");
        return Ok((resp, Some(hs_dur)));
    }

    Err(last_err.unwrap_or_else(|| DnsError::UpstreamFailed("DoQ connection failed".into())))
}

async fn exchange_udp_with_tc_fallback(
    ips: &[IpAddr],
    port: u16,
    wire_payload: &[u8],
) -> Result<(Vec<u8>, Option<Duration>)> {
    let mut last_err = None;
    for &ip in ips {
        let bind_addr: SocketAddr = match ip {
            IpAddr::V4(_) => "0.0.0.0:0"
                .parse()
                .map_err(|e| DnsError::InvalidInput(format!("{e}")))?,
            IpAddr::V6(_) => "[::]:0"
                .parse()
                .map_err(|e| DnsError::InvalidInput(format!("{e}")))?,
        };
        let sock = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(DnsError::Io(e));
                continue;
            }
        };
        let target = SocketAddr::new(ip, port);
        if let Err(e) = sock.connect(target).await {
            last_err = Some(DnsError::Io(e));
            continue;
        }
        if let Err(e) = sock.send(wire_payload).await {
            last_err = Some(DnsError::Io(e));
            continue;
        }
        let mut buf = vec![0u8; MAX_DNS_UDP_MSG_BYTES];
        match sock.recv(&mut buf).await {
            Ok(len) => {
                buf.truncate(len);
                // Check DNS TC (truncation) bit in byte 2 (0x02): automatically retry over TCP
                if buf.len() >= 12 && (buf[2] & 0x02) != 0 {
                    return exchange_tcp(&[ip], port, wire_payload).await;
                }
                return Ok((buf, None));
            }
            Err(e) => last_err = Some(DnsError::Io(e)),
        }
    }
    Err(last_err.unwrap_or_else(|| DnsError::UpstreamFailed("UDP DNS query failed".into())))
}

async fn exchange_tcp(
    ips: &[IpAddr],
    port: u16,
    wire_payload: &[u8],
) -> Result<(Vec<u8>, Option<Duration>)> {
    let mut stream = connect_tcp_ips(ips, port).await?;
    let resp = send_recv_tcp_framed(&mut stream, wire_payload).await?;
    let _ = stream.shutdown().await;
    Ok((resp, None))
}

async fn send_recv_tcp_framed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire_payload: &[u8],
) -> Result<Vec<u8>> {
    let qlen = u16::try_from(wire_payload.len())
        .map_err(|_| DnsError::InvalidInput("DNS query exceeds 65535 bytes".into()))?;
    stream.write_all(&qlen.to_be_bytes()).await?;
    stream.write_all(wire_payload).await?;
    stream.flush().await?;

    let mut rlen_buf = [0u8; 2];
    stream.read_exact(&mut rlen_buf).await?;
    let rlen = u16::from_be_bytes(rlen_buf) as usize;
    if !(12..=MAX_DNS_TCP_MSG_BYTES).contains(&rlen) {
        return Err(DnsError::Protocol(format!(
            "invalid TCP DNS response length {rlen}"
        )));
    }
    let mut resp = vec![0u8; rlen];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

fn generate_tx_id() -> u16 {
    static TX_COUNTER: AtomicU16 = AtomicU16::new(1);
    let seq = TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0x5A5A);
    ((nanos ^ (nanos >> 16)) as u16) ^ seq
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_ai_proxy_core::DnsRoutingScope;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_self_signed_cert(
        san: &str,
    ) -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        Arc<rustls::RootCertStore>,
    ) {
        let cert = rcgen::generate_simple_self_signed(vec![san.to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        (vec![cert_der], key_der, Arc::new(roots))
    }

    #[tokio::test]
    async fn dot_client_connects_to_bootstrap_ip_with_sni_override() {
        let (certs, key, roots) = make_self_signed_cert("dot.local.test");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"dot".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut len_buf = [0u8; 2];
            tls.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; qlen];
            tls.read_exact(&mut q).await.unwrap();
            let resp = synthesize_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 120).unwrap();
            tls.write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            tls.write_all(&resp).await.unwrap();
            tls.flush().await.unwrap();
        });

        let server = DnsServerConfig {
            id: "test-dot".to_string(),
            name: "Test DoT".to_string(),
            protocol: DnsProtocol::Dot,
            endpoint: format!("tls://wrong-host.invalid:{}", addr.port()),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: Some(addr.port()),
            sni_override: Some("dot.local.test".to_string()),
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        };

        let query = build_query("api.openai.com", RecordType::A).unwrap();
        let res = exchange_dns_internal(
            &server,
            &query,
            &DpiStrategy::TlsRecordSplit,
            Duration::from_secs(3),
            Some(roots),
        )
        .await
        .unwrap();
        let (ips, ttl) = parse_a_aaaa_answers(&res.wire_response).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
        assert_eq!(ttl, 120);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_automatically_retries_over_tcp_when_tc_bit_set() {
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp_sock.local_addr().unwrap().port();
        let tcp_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
                .await
                .unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, peer) = udp_sock.recv_from(&mut buf).await.unwrap();
            let mut trunc =
                synthesize_a_response(&buf[..len], Ipv4Addr::new(9, 9, 9, 9), 30).unwrap();
            trunc[2] |= 0x02; // Set TC bit
            udp_sock.send_to(&trunc, peer).await.unwrap();
        });

        let tcp_task = tokio::spawn(async move {
            let (mut stream, _) = tcp_listener.accept().await.unwrap();
            let mut len_buf = [0u8; 2];
            stream.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; qlen];
            stream.read_exact(&mut q).await.unwrap();
            let resp = synthesize_a_response(&q, Ipv4Addr::new(4, 3, 2, 1), 90).unwrap();
            stream
                .write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&resp).await.unwrap();
        });

        let server = DnsServerConfig {
            id: "test-udp-tc".to_string(),
            name: "UDP TC".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: format!("127.0.0.1:{port}"),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: Some(port),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: false,
        };

        let q = build_query("example.com", RecordType::A).unwrap();
        let resp = exchange_dns(&server, &q, &DpiStrategy::Off, Duration::from_secs(2))
            .await
            .unwrap();
        let (ips, _) = parse_a_aaaa_answers(&resp).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(4, 3, 2, 1))]);

        udp_task.await.unwrap();
        tcp_task.await.unwrap();
    }

    #[tokio::test]
    async fn doh_http2_client_sends_post_to_bootstrap_ip_with_sni_and_host() {
        use hyper::Response;
        use hyper::service::service_fn;

        let (certs, key, roots) = make_self_signed_cert("doh.local.test");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_authority = format!("doh.local.test:{}", addr.port());

        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let expected_auth = expected_authority.clone();
            let service = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let expected_auth = expected_auth.clone();
                async move {
                    assert_eq!(req.method(), http::Method::POST);
                    assert_eq!(req.uri().scheme_str(), Some("https"));
                    assert_eq!(
                        req.uri().authority().map(|a| a.as_str()),
                        Some(expected_auth.as_str())
                    );
                    assert_eq!(req.uri().path(), "/dns-query");
                    assert!(req.headers().get(HOST).is_none());
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let resp_wire =
                        synthesize_a_response(&body, Ipv4Addr::new(8, 8, 4, 4), 180).unwrap();
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/dns-message")
                            .body(Full::new(Bytes::from(resp_wire)))
                            .unwrap(),
                    )
                }
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });

        let server = DnsServerConfig {
            id: "test-doh".to_string(),
            name: "Test DoH".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: format!("https://doh.local.test:{}/dns-query", addr.port()),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: Some(addr.port()),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        };

        let q = build_query("api.openai.com", RecordType::A).unwrap();
        let res = exchange_dns_internal(
            &server,
            &q,
            &DpiStrategy::AutoCombo,
            Duration::from_secs(3),
            Some(roots),
        )
        .await
        .unwrap();
        let (ips, ttl) = parse_a_aaaa_answers(&res.wire_response).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4))]);
        assert_eq!(ttl, 180);
        task.abort();
    }

    #[tokio::test]
    async fn doq_client_connects_and_zeros_and_restores_message_id() {
        let (certs, key, roots) = make_self_signed_cert("doq.local.test");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_srv = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        tls_srv.alpn_protocols = vec![b"doq".to_vec()];

        let quic_srv_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_srv).unwrap();
        let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_srv_crypto));
        let endpoint = quinn::Endpoint::server(srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();

        let task = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut len_buf = [0u8; 2];
            recv.read_exact(&mut len_buf).await.unwrap();
            let qlen = u16::from_be_bytes(len_buf) as usize;
            let mut q = vec![0u8; qlen];
            recv.read_exact(&mut q).await.unwrap();
            // Verify RFC 9250 zeroed message ID on wire
            assert_eq!(&q[0..2], &[0, 0]);
            let resp = synthesize_a_response(&q, Ipv4Addr::new(9, 9, 9, 10), 75).unwrap();
            send.write_all(&(resp.len() as u16).to_be_bytes())
                .await
                .unwrap();
            send.write_all(&resp).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        });

        let server = DnsServerConfig {
            id: "test-doq".to_string(),
            name: "Test DoQ".to_string(),
            protocol: DnsProtocol::Doq,
            endpoint: format!("quic://doq.local.test:{}", addr.port()),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: Some(addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        };

        let q = build_query("gemini.google.com", RecordType::A).unwrap();
        let orig_id = [q[0], q[1]];
        let res = exchange_dns_internal(
            &server,
            &q,
            &DpiStrategy::Off,
            Duration::from_secs(3),
            Some(roots),
        )
        .await
        .unwrap();
        assert_eq!(&res.wire_response[0..2], &orig_id);
        let (ips, ttl) = parse_a_aaaa_answers(&res.wire_response).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 10))]);
        assert_eq!(ttl, 75);
        task.await.unwrap();
    }

    #[test]
    fn bootstrap_uses_four_clean_doh_resolvers_and_respects_use_dpi_desync() {
        assert_eq!(
            CLEAN_BOOTSTRAP_DOH_RESOLVERS,
            &[
                ("1.1.1.1", "cloudflare-dns.com"),
                ("8.8.8.8", "dns.google"),
                ("9.9.9.9", "dns.quad9.net"),
                ("94.140.14.14", "dns.adguard-dns.com"),
            ]
        );

        let mut server = DnsServerConfig {
            id: "test".to_string(),
            name: "Test".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.example.com/dns-query".to_string(),
            bootstrap_ips: Vec::new(),
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        };
        assert_eq!(bootstrap_dpi_for_server(&server), DpiStrategy::AutoCombo);

        server.use_dpi_desync = false;
        assert_eq!(bootstrap_dpi_for_server(&server), DpiStrategy::Off);
    }

    #[test]
    fn bootstrap_ip_filter_discards_bogus_ips_for_public_hosts_and_keeps_local() {
        let public = filter_bootstrap_ips(
            "dns.example.com",
            [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(10, 10, 34, 35)),
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(2, 26, 229, 27)),
                IpAddr::V4(Ipv4Addr::new(2, 26, 229, 27)),
            ],
        );
        assert_eq!(public, vec![IpAddr::V4(Ipv4Addr::new(2, 26, 229, 27))]);

        let local = filter_bootstrap_ips("localhost", [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert_eq!(local, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        let lan = filter_bootstrap_ips("dns.local", [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))]);
        assert_eq!(lan, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))]);
    }
}

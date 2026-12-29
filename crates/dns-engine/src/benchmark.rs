use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use agent_ai_proxy_core::dpi::DpiDesyncStream;
use agent_ai_proxy_core::{DnsServerConfig, DpiStrategy};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::client::{
    build_query, build_tls_config, exchange_dns_with_metrics, parse_response_details,
};
use crate::sanity::is_bogus_answer;

const BENCH_PROBE_DOMAINS: &[&str] = &[
    "api.openai.com",
    "cloudcode-pa.googleapis.com",
    "api.anthropic.com",
];
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const SLOW_RTT_THRESHOLD_MS: u32 = 600;
const BENCH_CONCURRENCY: usize = 8;

/// Overall health & quality verdict for a DNS server in the inline benchmark.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsVerdict {
    Good,
    Slow,
    Flaky,
    Bogus,
    Dead,
}

/// Per-server benchmark measurement row streamed to the UI as each probe completes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsBenchRow {
    pub server_id: String,
    pub name: String,
    pub rtt_median_ms: Option<u32>,
    pub tls_ms: Option<u32>,
    pub availability: f32,
    pub bogus: bool,
    pub api_ok: Option<bool>,
    pub verdict: DnsVerdict,
    pub resolved_sample: Vec<String>,
    pub detail: String,
}

/// Concurrently probes all configured `servers`, invoking `on_progress` as each server finishes.
pub async fn run_dns_benchmark(
    servers: &[DnsServerConfig],
    dpi: &DpiStrategy,
    verify_api: bool,
    on_progress: impl Fn(DnsBenchRow) + Send + Sync,
) -> Vec<DnsBenchRow> {
    let sem = Arc::new(Semaphore::new(BENCH_CONCURRENCY));
    let mut futures = FuturesUnordered::new();

    for (idx, server) in servers.iter().enumerate() {
        let sem = sem.clone();
        futures.push(async move {
            let _permit = sem.acquire().await;
            let row = probe_single_server(server, dpi, verify_api).await;
            (idx, row)
        });
    }

    let mut indexed_rows = Vec::with_capacity(servers.len());
    while let Some((idx, row)) = futures.next().await {
        on_progress(row.clone());
        indexed_rows.push((idx, row));
    }

    indexed_rows.sort_by_key(|(idx, _)| *idx);
    indexed_rows.into_iter().map(|(_, row)| row).collect()
}

async fn probe_single_server(
    server: &DnsServerConfig,
    dpi: &DpiStrategy,
    verify_api: bool,
) -> DnsBenchRow {
    let mut rtts_ms: Vec<u32> = Vec::new();
    let mut tls_times_ms: Vec<u32> = Vec::new();
    let mut sample_ips: Vec<IpAddr> = Vec::new();
    let mut openai_ips: Vec<IpAddr> = Vec::new();
    let mut bogus_detected = false;
    let mut last_error: Option<String> = None;

    let mut tls_failed = false;

    for &domain in BENCH_PROBE_DOMAINS {
        let query = match build_query(domain, RecordType::A) {
            Ok(q) => q,
            Err(e) => {
                last_error = Some(e.to_string());
                continue;
            }
        };

        match exchange_dns_with_metrics(server, &query, dpi, PROBE_TIMEOUT).await {
            Ok(res) => match parse_response_details(&res.wire_response) {
                Ok((ResponseCode::NoError, mut ips, _)) => {
                    // If A returned NOERROR with zero records, try AAAA once before rejecting empty response.
                    if ips.is_empty()
                        && let Ok(q6) = build_query(domain, RecordType::AAAA)
                        && let Ok(res6) =
                            exchange_dns_with_metrics(server, &q6, dpi, PROBE_TIMEOUT).await
                        && let Ok((rc6, ips6, _)) = parse_response_details(&res6.wire_response)
                        && rc6 == ResponseCode::NoError
                    {
                        ips = ips6;
                    }
                    if ips.is_empty() {
                        last_error = Some(format!("Пустой ответ DNS для {domain}"));
                        continue;
                    }
                    let rtt = u32::try_from(res.rtt.as_millis()).unwrap_or(u32::MAX);
                    rtts_ms.push(rtt);
                    if let Some(hs) = res.handshake_time {
                        tls_times_ms.push(u32::try_from(hs.as_millis()).unwrap_or(u32::MAX));
                    }
                    if is_bogus_answer(domain, &ips) {
                        bogus_detected = true;
                    }
                    if domain == "api.openai.com" {
                        for &ip in &ips {
                            if !openai_ips.contains(&ip) {
                                openai_ips.push(ip);
                            }
                        }
                    }
                    for ip in ips {
                        if !sample_ips.contains(&ip) && sample_ips.len() < 4 {
                            sample_ips.push(ip);
                        }
                    }
                }
                Ok((rcode, _, _)) => {
                    last_error = Some(format!("Ответ {rcode:?} для {domain}"));
                }
                Err(err) => {
                    last_error = Some(err.to_string());
                }
            },
            Err(err) => {
                if matches!(err, crate::DnsError::Tls(_)) {
                    tls_failed = true;
                }
                last_error = Some(err.to_string());
            }
        }
    }

    let total = BENCH_PROBE_DOMAINS.len() as f32;
    let availability = if total > 0.0 {
        rtts_ms.len() as f32 / total
    } else {
        0.0
    };

    let rtt_median_ms = median_u32(&mut rtts_ms);
    let tls_ms = median_u32(&mut tls_times_ms);

    let api_ok = if verify_api && !bogus_detected && !openai_ips.is_empty() {
        let probe_dpi = effective_probe_dpi(server, dpi);
        Some(probe_api_tls_reachability("api.openai.com", &openai_ips, &probe_dpi).await)
    } else {
        None
    };

    let verdict = if rtts_ms.is_empty() {
        DnsVerdict::Dead
    } else if bogus_detected {
        DnsVerdict::Bogus
    } else if rtts_ms.len() < BENCH_PROBE_DOMAINS.len() || api_ok == Some(false) {
        DnsVerdict::Flaky
    } else if rtt_median_ms.unwrap_or(0) >= SLOW_RTT_THRESHOLD_MS {
        DnsVerdict::Slow
    } else {
        DnsVerdict::Good
    };

    let resolved_sample: Vec<String> = sample_ips.iter().map(ToString::to_string).collect();
    let detail = match verdict {
        DnsVerdict::Dead => {
            if tls_failed {
                format!(
                    "Ошибка TLS: {}",
                    last_error.unwrap_or_else(|| "сбой проверки сертификата".into())
                )
            } else {
                format!(
                    "Нет ответа / сбой: {}",
                    last_error.unwrap_or_else(|| "таймаут".into())
                )
            }
        }
        DnsVerdict::Bogus => {
            format!("Подмена IP / заглушка: {}", resolved_sample.join(", "))
        }
        DnsVerdict::Flaky => {
            if api_ok == Some(false) {
                "DNS отвечает, но TLS-проверка ИИ-API не прошла".to_string()
            } else {
                format!(
                    "Частичный ответ ({}/{}): {}",
                    rtts_ms.len(),
                    BENCH_PROBE_DOMAINS.len(),
                    last_error.unwrap_or_default()
                )
            }
        }
        DnsVerdict::Slow => format!("Медленно ({} мс)", rtt_median_ms.unwrap_or(0)),
        DnsVerdict::Good => format!("Проверен ({} мс)", rtt_median_ms.unwrap_or(0)),
    };

    DnsBenchRow {
        server_id: server.id.clone(),
        name: server.name.clone(),
        rtt_median_ms,
        tls_ms,
        availability,
        bogus: bogus_detected,
        api_ok,
        verdict,
        resolved_sample,
        detail,
    }
}

fn effective_probe_dpi(server: &DnsServerConfig, dpi: &DpiStrategy) -> DpiStrategy {
    if server.use_dpi_desync && matches!(dpi, DpiStrategy::Off) {
        DpiStrategy::AutoCombo
    } else {
        dpi.clone()
    }
}

async fn probe_api_tls_reachability(sni_host: &str, ips: &[IpAddr], dpi: &DpiStrategy) -> bool {
    probe_api_tls_reachability_internal(sni_host, ips, 443, dpi, None).await
}

async fn probe_api_tls_reachability_internal(
    sni_host: &str,
    ips: &[IpAddr],
    port: u16,
    dpi: &DpiStrategy,
    custom_roots: Option<Arc<rustls::RootCertStore>>,
) -> bool {
    let Ok(tls_cfg) = build_tls_config(vec![b"http/1.1".to_vec()], custom_roots) else {
        return false;
    };
    let Ok(server_name) = ServerName::try_from(sni_host.to_string()) else {
        return false;
    };
    let connector = TlsConnector::from(Arc::new(tls_cfg));

    for &ip in ips {
        let res = timeout(PROBE_TIMEOUT, async {
            let tcp = TcpStream::connect(SocketAddr::new(ip, port)).await?;
            let _ = tcp.set_nodelay(true);
            let desync = DpiDesyncStream::new(tcp, dpi.clone());
            connector
                .connect(server_name.clone(), desync)
                .await
                .map_err(std::io::Error::other)
        })
        .await;
        if let Ok(Ok(_)) = res {
            return true;
        }
    }
    false
}

fn median_u32(values: &mut [u32]) -> Option<u32> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        Some(values[mid])
    } else {
        Some(values[mid - 1].saturating_add(values[mid]) / 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_ai_proxy_core::{DnsProtocol, DnsRoutingScope};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::Ipv4Addr;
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

    #[test]
    fn effective_probe_dpi_enforces_autocombo_when_server_uses_dpi_desync() {
        let mut srv = DnsServerConfig {
            id: "smart".to_string(),
            name: "Smart".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://lunemi.ru/dns-query".to_string(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(2, 26, 229, 27))],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: true,
        };

        assert_eq!(
            effective_probe_dpi(&srv, &DpiStrategy::Off),
            DpiStrategy::AutoCombo
        );
        assert_eq!(
            effective_probe_dpi(&srv, &DpiStrategy::TlsRecordSplit),
            DpiStrategy::TlsRecordSplit
        );

        srv.use_dpi_desync = false;
        assert_eq!(
            effective_probe_dpi(&srv, &DpiStrategy::Off),
            DpiStrategy::Off
        );
        assert_eq!(
            effective_probe_dpi(&srv, &DpiStrategy::AutoCombo),
            DpiStrategy::AutoCombo
        );
    }

    #[tokio::test]
    async fn probe_api_tls_reachability_completes_handshake_through_dpi_desync_stream() {
        let (certs, key, roots) = make_self_signed_cert("api.openai.com");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = acceptor.accept(tcp).await;
                    });
                }
            }
        });

        let ok = probe_api_tls_reachability_internal(
            "api.openai.com",
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            addr.port(),
            &DpiStrategy::AutoCombo,
            Some(roots.clone()),
        )
        .await;
        assert!(ok);

        let mismatch = probe_api_tls_reachability_internal(
            "wrong.example.com",
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            addr.port(),
            &DpiStrategy::AutoCombo,
            Some(roots),
        )
        .await;
        assert!(!mismatch);

        task.abort();
    }
}

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::DpiStrategy;
use agent_ai_proxy_core::dpi::DpiDesyncStream;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

use crate::upstream::build_tls_client_config;

/// Outcome of testing one userspace DPI strategy against a target TLS server.
#[derive(Debug, Clone)]
pub struct DpiStrategyProbeResult {
    pub strategy: DpiStrategy,
    pub label: String,
    pub success: bool,
    pub latency_ms: Option<u32>,
    pub error: Option<String>,
}

/// Summary report across all userspace DPI strategies for a target `(host, ip)`.
#[derive(Debug, Clone)]
pub struct DpiProbeReport {
    pub host: String,
    pub ip: IpAddr,
    pub best_strategy: Option<DpiStrategy>,
    pub results: Vec<DpiStrategyProbeResult>,
}

/// Concurrently tests userspace DPI desync strategies against `ip:443` with TLS SNI `host`
/// and selects the fastest working strategy.
pub async fn probe_userspace_strategies(
    host: &str,
    ip: IpAddr,
    timeout: Duration,
) -> DpiProbeReport {
    probe_userspace_strategies_on_port(host, ip, 443, timeout).await
}

/// Concurrently tests userspace DPI desync strategies against `ip:port` with TLS SNI `host`
/// and selects the fastest working strategy.
pub async fn probe_userspace_strategies_on_port(
    host: &str,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
) -> DpiProbeReport {
    let candidates = vec![
        (DpiStrategy::Off, "Off (Direct)".to_string()),
        (DpiStrategy::TlsRecordSplit, "TLS Record Split".to_string()),
        (
            DpiStrategy::TlsRecordMultiChunk { chunk_size: 24 },
            "TLS Record MultiChunk (24B)".to_string(),
        ),
        (
            DpiStrategy::TcpMultiSplit { delay_ms: 2 },
            "TCP MultiSplit (2ms)".to_string(),
        ),
        (DpiStrategy::AutoCombo, "AutoCombo".to_string()),
    ];

    let mut set = JoinSet::new();
    for (idx, (strategy, label)) in candidates.into_iter().enumerate() {
        let host = host.to_string();
        set.spawn(async move {
            let res = probe_one(&host, ip, port, strategy, label, timeout).await;
            (idx, res)
        });
    }

    let mut indexed = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            indexed.push(item);
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    let results: Vec<DpiStrategyProbeResult> = indexed.into_iter().map(|(_, r)| r).collect();

    let best_strategy = results
        .iter()
        .filter(|r| r.success)
        .min_by_key(|r| r.latency_ms.unwrap_or(u32::MAX))
        .map(|r| r.strategy.clone());

    DpiProbeReport {
        host: host.to_string(),
        ip,
        best_strategy,
        results,
    }
}

async fn probe_one(
    host: &str,
    ip: IpAddr,
    port: u16,
    strategy: DpiStrategy,
    label: String,
    timeout: Duration,
) -> DpiStrategyProbeResult {
    let start = Instant::now();
    let res = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(SocketAddr::new(ip, port)).await?;
        let _ = tcp.set_nodelay(true);
        let wrapped = DpiDesyncStream::new(tcp, strategy.clone());
        let cfg =
            build_tls_client_config(false).map_err(|e| std::io::Error::other(e.to_string()))?;
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let connector = TlsConnector::from(cfg);
        let _tls = connector.connect(server_name, wrapped).await?;
        Ok::<(), std::io::Error>(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            let elapsed = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
            DpiStrategyProbeResult {
                strategy,
                label,
                success: true,
                latency_ms: Some(elapsed),
                error: None,
            }
        }
        Ok(Err(err)) => DpiStrategyProbeResult {
            strategy,
            label,
            success: false,
            latency_ms: None,
            error: Some(err.to_string()),
        },
        Err(_) => DpiStrategyProbeResult {
            strategy,
            label,
            success: false,
            latency_ms: None,
            error: Some("timed out".to_string()),
        },
    }
}

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::serialize::binary::BinDecodable;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;

use crate::client::synthesize_status_response;
use crate::router::DomainDnsRouter;
use crate::{DnsError, Result};

const MAX_CONCURRENT_QUERIES: usize = 256;
const MAX_UDP_QUERY_BYTES: usize = 4096;
const MAX_TCP_QUERY_BYTES: usize = 4096;
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Localhost-only (`127.0.0.1` and optional `::1`) UDP + TCP DNS server backed by `DomainDnsRouter`.
pub struct LocalDnsServer {
    port: u16,
    shutdown_tx: watch::Sender<bool>,
}

impl LocalDnsServer {
    /// Starts UDP and TCP DNS listeners bound strictly to loopback addresses.
    pub async fn start(
        bind_v4: SocketAddr,
        bind_v6: Option<SocketAddr>,
        router: Arc<DomainDnsRouter>,
    ) -> Result<Self> {
        if !bind_v4.ip().is_loopback() || !bind_v4.is_ipv4() {
            return Err(DnsError::InvalidBindAddress(bind_v4.to_string()));
        }
        if let Some(v6) = bind_v6
            && (!v6.ip().is_loopback() || !v6.is_ipv6())
        {
            return Err(DnsError::InvalidBindAddress(v6.to_string()));
        }

        let udp_v4 = Arc::new(UdpSocket::bind(bind_v4).await?);
        let actual_port = udp_v4.local_addr()?.port();
        let tcp_v4 = TcpListener::bind(SocketAddr::new(bind_v4.ip(), actual_port)).await?;

        let (udp_v6, tcp_v6) = if let Some(v6) = bind_v6 {
            let target_port = if v6.port() == 0 {
                actual_port
            } else {
                v6.port()
            };
            let v6_addr = SocketAddr::new(v6.ip(), target_port);
            let u6 = Arc::new(UdpSocket::bind(v6_addr).await?);
            let t6 = TcpListener::bind(v6_addr).await?;
            (Some(u6), Some(t6))
        } else {
            (None, None)
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));

        spawn_udp_loop(udp_v4, router.clone(), sem.clone(), shutdown_rx.clone());
        spawn_tcp_loop(tcp_v4, router.clone(), sem.clone(), shutdown_rx.clone());

        if let (Some(u6), Some(t6)) = (udp_v6, tcp_v6) {
            spawn_udp_loop(u6, router.clone(), sem.clone(), shutdown_rx.clone());
            spawn_tcp_loop(t6, router, sem, shutdown_rx);
        }

        Ok(Self {
            port: actual_port,
            shutdown_tx,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for LocalDnsServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(crate) fn is_transient_socket_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::NotConnected
    ) {
        return true;
    }
    matches!(err.raw_os_error(), Some(10054 | 10040))
}

fn spawn_udp_loop(
    socket: Arc<UdpSocket>,
    router: Arc<DomainDnsRouter>,
    sem: Arc<Semaphore>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_QUERY_BYTES];
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = socket.recv_from(&mut buf) => {
                    let (len, peer) = match recv {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!("local DNS UDP recv_from error: {err}");
                            if is_transient_socket_error(&err) {
                                continue;
                            }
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
                    };
                    let packet = buf[..len].to_vec();
                    let sock = socket.clone();
                    let rtr = router.clone();
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(resp) = handle_dns_packet(&rtr, &packet).await {
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    });
                }
            }
        }
    });
}

fn spawn_tcp_loop(
    listener: TcpListener,
    router: Arc<DomainDnsRouter>,
    sem: Arc<Semaphore>,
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
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::warn!("local DNS TCP accept error: {err}");
                            if is_transient_socket_error(&err) {
                                continue;
                            }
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
                    };
                    let rtr = router.clone();
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_tcp_client(stream, &rtr).await;
                    });
                }
            }
        }
    });
}

async fn handle_tcp_client(mut stream: TcpStream, router: &DomainDnsRouter) -> Result<()> {
    let _ = stream.set_nodelay(true);
    loop {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if !(12..=MAX_TCP_QUERY_BYTES).contains(&qlen) {
            return Ok(());
        }
        let mut query = vec![0u8; qlen];
        if timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut query))
            .await
            .is_err()
        {
            return Ok(());
        }

        if let Some(resp) = handle_dns_packet(router, &query).await
            && let Ok(rlen) = u16::try_from(resp.len())
        {
            let _ = timeout(TCP_IO_TIMEOUT, async {
                stream.write_all(&rlen.to_be_bytes()).await?;
                stream.write_all(&resp).await?;
                stream.flush().await
            })
            .await;
        }
    }
}

async fn handle_dns_packet(router: &DomainDnsRouter, packet: &[u8]) -> Option<Vec<u8>> {
    let msg = Message::from_bytes(packet).ok()?;
    if msg.message_type() != MessageType::Query || msg.queries().is_empty() {
        return synthesize_status_response(packet, ResponseCode::FormErr);
    }

    match router.forward_raw(packet).await {
        Ok(resp) => Some(resp),
        Err(_) => synthesize_status_response(packet, ResponseCode::ServFail),
    }
}

#[cfg(test)]
mod tests {
    use super::is_transient_socket_error;
    use std::io::{Error, ErrorKind};

    #[test]
    fn classifies_transient_windows_socket_errors() {
        assert!(is_transient_socket_error(&Error::from(
            ErrorKind::ConnectionReset
        )));
        assert!(is_transient_socket_error(&Error::from(
            ErrorKind::WouldBlock
        )));
        assert!(is_transient_socket_error(&Error::from_raw_os_error(10054)));
        assert!(!is_transient_socket_error(&Error::from(
            ErrorKind::PermissionDenied
        )));
    }
}

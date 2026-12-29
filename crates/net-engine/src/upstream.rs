use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use agent_ai_proxy_core::DpiStrategy;
use agent_ai_proxy_core::dpi::DpiDesyncStream;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::TlsConnector;

use crate::bridge::AsyncDomainLookup;
use crate::{NetError, Result};

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

pub type BoxedStream = Box<dyn AsyncReadWrite>;

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    Direct,
    Http {
        host: String,
        port: u16,
        auth: Option<ProxyCredentials>,
    },
    Https {
        host: String,
        port: u16,
        sni: Option<String>,
        auth: Option<ProxyCredentials>,
        allow_insecure: bool,
    },
    Socks4 {
        host: String,
        port: u16,
        user_id: Option<String>,
    },
    Socks4a {
        host: String,
        port: u16,
        user_id: Option<String>,
    },
    Socks5 {
        host: String,
        port: u16,
        auth: Option<ProxyCredentials>,
    },
    Socks5h {
        host: String,
        port: u16,
        auth: Option<ProxyCredentials>,
    },
    Socks5s {
        host: String,
        port: u16,
        sni: Option<String>,
        auth: Option<ProxyCredentials>,
        allow_insecure: bool,
    },
    SmartDnsDirect {
        resolved_ips: Vec<IpAddr>,
    },
    Xray {
        socks_port: u16,
    },
}

/// Dials `dest_host:dest_port` through `target` using `dpi` desync where applicable.
pub async fn dial_upstream(
    target: &UpstreamTarget,
    dest_host: &str,
    dest_port: u16,
    dpi: &DpiStrategy,
    timeout: Duration,
) -> Result<BoxedStream> {
    dial_upstream_with_dns(target, dest_host, dest_port, dpi, timeout, None).await
}

/// Dials `dest_host:dest_port` through `target`, optionally resolving hostname-based proxy
/// endpoints via `clean_dns` before falling back to OS `UDP:53` `lookup_host`.
pub async fn dial_upstream_with_dns(
    target: &UpstreamTarget,
    dest_host: &str,
    dest_port: u16,
    dpi: &DpiStrategy,
    timeout: Duration,
    clean_dns: Option<&dyn AsyncDomainLookup>,
) -> Result<BoxedStream> {
    validate_host_token(dest_host, "destination host")?;
    if dest_port == 0 {
        return Err(NetError::InvalidTarget(
            "destination port must be non-zero".to_string(),
        ));
    }

    tokio::time::timeout(
        timeout,
        dial_upstream_inner(target, dest_host, dest_port, dpi, clean_dns),
    )
    .await
    .map_err(|_| NetError::Timeout)?
}

async fn dial_upstream_inner(
    target: &UpstreamTarget,
    dest_host: &str,
    dest_port: u16,
    dpi: &DpiStrategy,
    clean_dns: Option<&dyn AsyncDomainLookup>,
) -> Result<BoxedStream> {
    match target {
        UpstreamTarget::Direct => {
            let stream = connect_tcp_host_with_dns(dest_host, dest_port, clean_dns).await?;
            Ok(wrap_dpi(stream, dpi))
        }
        UpstreamTarget::SmartDnsDirect { resolved_ips } => {
            let stream = if resolved_ips.is_empty() {
                connect_tcp_host_with_dns(dest_host, dest_port, clean_dns).await?
            } else {
                connect_tcp_ips(resolved_ips, dest_port).await?
            };
            Ok(wrap_dpi(stream, dpi))
        }
        UpstreamTarget::Http { host, port, auth } => {
            validate_host_token(host, "proxy host")?;
            let stream = connect_tcp_host_with_dns(host, *port, clean_dns).await?;
            http_connect_handshake(stream, dest_host, dest_port, auth.as_ref()).await
        }
        UpstreamTarget::Https {
            host,
            port,
            sni,
            auth,
            allow_insecure,
        } => {
            validate_host_token(host, "proxy host")?;
            let tcp = connect_tcp_host_with_dns(host, *port, clean_dns).await?;
            let wrapped = wrap_dpi(tcp, dpi);
            let tls_host = sni.as_deref().unwrap_or(host);
            let tls = connect_tls(wrapped, tls_host, *allow_insecure).await?;
            http_connect_handshake(tls, dest_host, dest_port, auth.as_ref()).await
        }
        UpstreamTarget::Socks4 {
            host,
            port,
            user_id,
        } => {
            validate_host_token(host, "proxy host")?;
            let stream = connect_tcp_host_with_dns(host, *port, clean_dns).await?;
            socks4_handshake(stream, dest_host, dest_port, user_id.as_deref(), false).await
        }
        UpstreamTarget::Socks4a {
            host,
            port,
            user_id,
        } => {
            validate_host_token(host, "proxy host")?;
            let stream = connect_tcp_host_with_dns(host, *port, clean_dns).await?;
            socks4_handshake(stream, dest_host, dest_port, user_id.as_deref(), true).await
        }
        UpstreamTarget::Socks5 { host, port, auth } => {
            validate_host_token(host, "proxy host")?;
            let stream = connect_tcp_host_with_dns(host, *port, clean_dns).await?;
            socks5_handshake(stream, dest_host, dest_port, auth.as_ref(), false).await
        }
        UpstreamTarget::Socks5h { host, port, auth } => {
            validate_host_token(host, "proxy host")?;
            let stream = connect_tcp_host_with_dns(host, *port, clean_dns).await?;
            socks5_handshake(stream, dest_host, dest_port, auth.as_ref(), true).await
        }
        UpstreamTarget::Socks5s {
            host,
            port,
            sni,
            auth,
            allow_insecure,
        } => {
            validate_host_token(host, "proxy host")?;
            let tcp = connect_tcp_host_with_dns(host, *port, clean_dns).await?;
            let wrapped = wrap_dpi(tcp, dpi);
            let tls_host = sni.as_deref().unwrap_or(host);
            let tls = connect_tls(wrapped, tls_host, *allow_insecure).await?;
            socks5_handshake(tls, dest_host, dest_port, auth.as_ref(), true).await
        }
        UpstreamTarget::Xray { socks_port } => {
            if *socks_port == 0 {
                return Err(NetError::InvalidTarget(
                    "Xray SOCKS port must be non-zero".to_string(),
                ));
            }
            let stream = connect_tcp_host("127.0.0.1", *socks_port).await?;
            socks5_handshake(stream, dest_host, dest_port, None, true).await
        }
    }
}

fn validate_host_token(host: &str, label: &str) -> Result<()> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(NetError::InvalidTarget(format!(
            "invalid {label}: contains whitespace or control characters"
        )));
    }
    Ok(())
}

fn wrap_dpi<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    stream: S,
    dpi: &DpiStrategy,
) -> BoxedStream {
    match dpi {
        DpiStrategy::Off | DpiStrategy::ExternalPacketEngine { .. } => Box::new(stream),
        _ => Box::new(DpiDesyncStream::new(stream, dpi.clone())),
    }
}

async fn connect_tcp_host(host: &str, port: u16) -> Result<TcpStream> {
    connect_tcp_host_with_dns(host, port, None).await
}

/// Resolves `host` via `clean_dns` first (avoiding poisoned OS `UDP:53`), falling back to OS
/// `lookup_host` only if `clean_dns` is unset, returns no IPs, or fails to connect.
pub async fn connect_tcp_host_with_dns(
    host: &str,
    port: u16,
    clean_dns: Option<&dyn AsyncDomainLookup>,
) -> Result<TcpStream> {
    let bare = host.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        let stream = TcpStream::connect(SocketAddr::new(ip, port)).await?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let mut last_err: Option<io::Error> = None;

    if let Some(resolver) = clean_dns
        && let Ok(ips) = resolver.resolve(bare).await
        && !ips.is_empty()
    {
        for ip in ips {
            match TcpStream::connect(SocketAddr::new(ip, port)).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(err) => last_err = Some(err),
            }
        }
    }

    let addrs: Vec<SocketAddr> = match lookup_host((bare, port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => {
            return Err(match last_err {
                Some(err) => NetError::Io(err),
                None => NetError::DnsFailed(host.to_string()),
            });
        }
    };
    if addrs.is_empty() {
        return Err(match last_err {
            Some(err) => NetError::Io(err),
            None => NetError::DnsFailed(host.to_string()),
        });
    }

    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }

    Err(NetError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotConnected, "unable to connect")
    })))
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
    Err(NetError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotConnected, "no reachable IP")
    })))
}

pub(crate) fn build_tls_client_config(allow_insecure: bool) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| NetError::TlsError(e.to_string()))?;

    let cfg = if allow_insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier { provider }))
            .with_no_client_auth()
    } else {
        builder.with_platform_verifier().with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

async fn connect_tls<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    stream: S,
    sni_host: &str,
    allow_insecure: bool,
) -> Result<tokio_rustls::client::TlsStream<S>> {
    let cfg = build_tls_client_config(allow_insecure)?;
    let server_name = ServerName::try_from(sni_host.trim_matches(['[', ']']).to_string())
        .map_err(|e| NetError::TlsError(format!("invalid TLS server name `{sni_host}`: {e}")))?;
    let connector = TlsConnector::from(cfg);
    connector
        .connect(server_name, stream)
        .await
        .map_err(|e| NetError::TlsError(e.to_string()))
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    mut stream: S,
    dest_host: &str,
    dest_port: u16,
    auth: Option<&ProxyCredentials>,
) -> Result<BoxedStream> {
    let authority = format_authority(dest_host, dest_port);
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(creds) = auth {
        validate_header_value(&creds.username, "proxy username")?;
        validate_header_value(&creds.password, "proxy password")?;
        let raw = format!("{}:{}", creds.username, creds.password);
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head_bytes, leftover) = read_until_double_crlf(&mut stream, MAX_HTTP_HEADER_BYTES).await?;
    let head = String::from_utf8_lossy(&head_bytes);
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let status_code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| NetError::ProxyRejected {
            status: 502,
            reason: format!("malformed CONNECT status line: {status_line}"),
        })?;
    let reason = parts.next().unwrap_or("").trim().to_string();

    if !version.starts_with("HTTP/1.") {
        return Err(NetError::ProxyRejected {
            status: 502,
            reason: format!("unexpected HTTP version: {version}"),
        });
    }
    if status_code != 200 {
        if matches!(status_code, 400 | 403 | 404 | 405 | 410 | 451) {
            return Err(NetError::DestinationUnreachable(format!(
                "HTTP CONNECT returned {status_code} ({reason})"
            )));
        }
        return Err(NetError::ProxyRejected {
            status: status_code,
            reason,
        });
    }

    if leftover.is_empty() {
        Ok(Box::new(stream))
    } else {
        Ok(Box::new(PrefixedStream::new(leftover, stream)))
    }
}

fn validate_header_value(val: &str, label: &str) -> Result<()> {
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        return Err(NetError::InvalidTarget(format!(
            "invalid {label}: contains control characters"
        )));
    }
    Ok(())
}

fn format_authority(host: &str, port: u16) -> String {
    let bare = host.trim_matches(['[', ']']);
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

async fn read_until_double_crlf<S: AsyncRead + Unpin>(
    stream: &mut S,
    max_bytes: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = find_double_crlf(&buf) {
            let head_end = pos + 4;
            let leftover = buf[head_end..].to_vec();
            buf.truncate(head_end);
            return Ok((buf, leftover));
        }
        if buf.len() >= max_bytes {
            return Err(NetError::InvalidTarget(
                "HTTP response headers exceeded maximum size".to_string(),
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(NetError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed while reading HTTP headers",
            )));
        }
        let remaining = max_bytes - buf.len();
        let take = n.min(remaining);
        buf.extend_from_slice(&tmp[..take]);
        if take < n {
            return Err(NetError::InvalidTarget(
                "HTTP response headers exceeded maximum size".to_string(),
            ));
        }
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn socks4_handshake<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    mut stream: S,
    dest_host: &str,
    dest_port: u16,
    user_id: Option<&str>,
    allow_4a: bool,
) -> Result<BoxedStream> {
    let user = user_id.unwrap_or("");
    if user.as_bytes().contains(&0) {
        return Err(NetError::InvalidTarget(
            "invalid SOCKS4 user_id: contains NUL byte".to_string(),
        ));
    }
    let bare_host = dest_host.trim_matches(['[', ']']);

    let mut req = Vec::with_capacity(16 + user.len() + bare_host.len());
    req.push(0x04); // VN
    req.push(0x01); // CD = CONNECT
    req.extend_from_slice(&dest_port.to_be_bytes());

    if let Ok(v4) = bare_host.parse::<std::net::Ipv4Addr>() {
        req.extend_from_slice(&v4.octets());
        req.extend_from_slice(user.as_bytes());
        req.push(0x00);
    } else if allow_4a {
        req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        req.extend_from_slice(user.as_bytes());
        req.push(0x00);
        req.extend_from_slice(bare_host.as_bytes());
        req.push(0x00);
    } else {
        let v4 = resolve_ipv4(bare_host).await?;
        req.extend_from_slice(&v4.octets());
        req.extend_from_slice(user.as_bytes());
        req.push(0x00);
    }

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut resp = [0u8; 8];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x00 {
        return Err(NetError::SocksError(format!(
            "unexpected SOCKS4 reply VN {}",
            resp[0]
        )));
    }
    if resp[1] != 0x5a {
        return Err(NetError::SocksError(format!(
            "SOCKS4 request rejected with code 0x{:02x}",
            resp[1]
        )));
    }
    Ok(Box::new(stream))
}

async fn resolve_ipv4(host: &str) -> Result<std::net::Ipv4Addr> {
    let addrs = lookup_host((host, 0))
        .await
        .map_err(|_| NetError::DnsFailed(host.to_string()))?;
    for addr in addrs {
        if let SocketAddr::V4(v4) = addr {
            return Ok(*v4.ip());
        }
    }
    Err(NetError::DnsFailed(format!(
        "{host} (no IPv4 record for SOCKS4)"
    )))
}

async fn resolve_ip(host: &str) -> Result<IpAddr> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs = lookup_host((host, 0))
        .await
        .map_err(|_| NetError::DnsFailed(host.to_string()))?;
    addrs
        .next()
        .map(|a| a.ip())
        .ok_or_else(|| NetError::DnsFailed(host.to_string()))
}

async fn socks5_handshake<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    mut stream: S,
    dest_host: &str,
    dest_port: u16,
    auth: Option<&ProxyCredentials>,
    remote_dns: bool,
) -> Result<BoxedStream> {
    let greeting: &[u8] = if auth.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting).await?;
    stream.flush().await?;

    let mut method_sel = [0u8; 2];
    stream.read_exact(&mut method_sel).await?;
    if method_sel[0] != 0x05 {
        return Err(NetError::SocksError(format!(
            "unexpected SOCKS5 version {}",
            method_sel[0]
        )));
    }

    match method_sel[1] {
        0x00 => {}
        0x02 => {
            let creds = auth.ok_or_else(|| {
                NetError::SocksError("server requested username/password auth".to_string())
            })?;
            let ulen = u8::try_from(creds.username.len()).map_err(|_| {
                NetError::InvalidTarget("SOCKS5 username exceeds 255 bytes".to_string())
            })?;
            let plen = u8::try_from(creds.password.len()).map_err(|_| {
                NetError::InvalidTarget("SOCKS5 password exceeds 255 bytes".to_string())
            })?;
            let mut auth_pkt = Vec::with_capacity(3 + creds.username.len() + creds.password.len());
            auth_pkt.push(0x01);
            auth_pkt.push(ulen);
            auth_pkt.extend_from_slice(creds.username.as_bytes());
            auth_pkt.push(plen);
            auth_pkt.extend_from_slice(creds.password.as_bytes());
            stream.write_all(&auth_pkt).await?;
            stream.flush().await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(NetError::SocksError(
                    "SOCKS5 username/password authentication failed".to_string(),
                ));
            }
        }
        other => {
            return Err(NetError::SocksError(format!(
                "SOCKS5 rejected auth method (0x{other:02x})"
            )));
        }
    }

    let bare_host = dest_host.trim_matches(['[', ']']);
    let mut req = Vec::with_capacity(16 + bare_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0

    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        append_socks5_ip(&mut req, ip);
    } else if remote_dns {
        let len = u8::try_from(bare_host.len()).map_err(|_| {
            NetError::InvalidTarget("destination domain exceeds 255 bytes".to_string())
        })?;
        req.push(0x03);
        req.push(len);
        req.extend_from_slice(bare_host.as_bytes());
    } else {
        let ip = resolve_ip(bare_host).await?;
        append_socks5_ip(&mut req, ip);
    }
    req.extend_from_slice(&dest_port.to_be_bytes());

    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut reply_head = [0u8; 4];
    stream.read_exact(&mut reply_head).await?;
    if reply_head[0] != 0x05 {
        return Err(NetError::SocksError(format!(
            "unexpected SOCKS5 reply version {}",
            reply_head[0]
        )));
    }
    if reply_head[1] != 0x00 {
        // RFC 1928 reply codes 0x02..=0x06 indicate destination/ruleset failure while the
        // SOCKS5 proxy itself responded normally (0x01 = general server failure may be upstream).
        if matches!(reply_head[1], 0x02..=0x06) {
            return Err(NetError::DestinationUnreachable(format!(
                "SOCKS5 CONNECT rejected destination with reply code 0x{:02x}",
                reply_head[1]
            )));
        }
        return Err(NetError::SocksError(format!(
            "SOCKS5 CONNECT failed with reply code 0x{:02x}",
            reply_head[1]
        )));
    }

    match reply_head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        atyp => {
            return Err(NetError::SocksError(format!(
                "unsupported SOCKS5 reply ATYP 0x{atyp:02x}"
            )));
        }
    }

    Ok(Box::new(stream))
}

fn append_socks5_ip(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
    }
}

/// Stream wrapper prepending leftover buffered bytes ahead of `inner`.
pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let to_copy = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct NoCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

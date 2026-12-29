use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agent_ai_proxy_core::dpi::TlsClientHelloInspector;
use agent_ai_proxy_core::{DomainRule, DpiStrategy, LogRingBuffer, RoutingConfig};
use agent_ai_proxy_net_engine::NetError;
use agent_ai_proxy_net_engine::bridge::{AsyncDomainLookup, LocalProxyBridge};
use agent_ai_proxy_net_engine::dpi_probe::{
    probe_userspace_strategies, probe_userspace_strategies_on_port,
};
use agent_ai_proxy_net_engine::pac::generate_pac;
use agent_ai_proxy_net_engine::upstream::{ProxyCredentials, UpstreamTarget, dial_upstream};
use rustls::pki_types::PrivateKeyDer;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

async fn spawn_echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

async fn spawn_mock_socks5_server(relay_target_port: u16, hits: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut greet = [0u8; 2];
                if client.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let nmethods = greet[1] as usize;
                let mut methods = vec![0u8; nmethods];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }

                let mut head = [0u8; 4];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let _host = match head[3] {
                    0x01 => {
                        let mut b = [0u8; 4];
                        client.read_exact(&mut b).await.unwrap();
                        std::net::Ipv4Addr::from(b).to_string()
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        client.read_exact(&mut len).await.unwrap();
                        let mut domain = vec![0u8; len[0] as usize];
                        client.read_exact(&mut domain).await.unwrap();
                        String::from_utf8_lossy(&domain).into_owned()
                    }
                    _ => return,
                };
                let mut port_buf = [0u8; 2];
                client.read_exact(&mut port_buf).await.unwrap();
                let req_port = u16::from_be_bytes(port_buf);
                assert_eq!(req_port, relay_target_port);

                hits.fetch_add(1, Ordering::SeqCst);
                let mut upstream = TcpStream::connect(("127.0.0.1", relay_target_port))
                    .await
                    .unwrap();
                client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    port
}

async fn spawn_mock_http_connect_proxy(relay_target_port: u16, hits: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if client.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    buf.push(byte[0]);
                }
                let req = String::from_utf8_lossy(&buf);
                assert!(req.starts_with(&format!("CONNECT api.openai.com:{relay_target_port} ")));
                hits.fetch_add(1, Ordering::SeqCst);

                let mut upstream = TcpStream::connect(("127.0.0.1", relay_target_port))
                    .await
                    .unwrap();
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn bridge_serves_selective_pac_and_routes_connect_through_socks5_and_direct_bypass() {
    let echo_port = spawn_echo_server().await;
    let socks_hits = Arc::new(AtomicUsize::new(0));
    let socks_port = spawn_mock_socks5_server(echo_port, socks_hits.clone()).await;

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let logger = Arc::new(LogRingBuffer::new(64));

    let bridge = LocalProxyBridge::start(
        0,
        Some(0),
        UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: socks_port,
            auth: None,
        },
        routing.clone(),
        DpiStrategy::Off,
        None,
        Some(logger),
    )
    .await
    .expect("bridge start");

    let bridge_port = bridge.bound_port();
    assert_ne!(bridge_port, 0);
    let local_socks_port = bridge.socks_port().expect("socks port");
    assert_ne!(local_socks_port, 0);

    // 1. Assert GET /proxy.pac returns selective PAC routing api.openai.com -> PROXY and sberbank.ru -> DIRECT
    let mut pac_sock = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    pac_sock
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut pac_resp = String::new();
    pac_sock.read_to_string(&mut pac_resp).await.unwrap();
    assert!(pac_resp.starts_with("HTTP/1.1 200 OK"));
    let (_, pac_body) = pac_resp.split_once("\r\n\r\n").unwrap();
    assert!(pac_body.contains(&format!("PROXY 127.0.0.1:{bridge_port}")));
    assert!(pac_body.contains("openai.com"));
    assert!(pac_body.contains("DIRECT"));
    assert!(pac_body.contains("[1,\"ru\"]"));

    // Verify generate_pac directly too
    let pac_str = generate_pac(&routing.read().unwrap(), bridge_port, false);
    assert!(pac_str.contains("FindProxyForURL"));

    // 2. Assert CONNECT api.openai.com:<echo_port> relays bidirectional bytes over SOCKS5h
    let mut conn = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    conn.write_all(
        format!("CONNECT api.openai.com:{echo_port} HTTP/1.1\r\nHost: api.openai.com:{echo_port}\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    conn.write_all(b"ping-socks5h").await.unwrap();
    let mut echo = [0u8; 12];
    conn.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping-socks5h");
    assert_eq!(socks_hits.load(Ordering::SeqCst), 1);
    drop(conn);

    // 3. Assert CONNECT 127.0.0.1:<echo_port> bypasses upstream SOCKS5h directly
    let mut direct_conn = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    direct_conn
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    head.clear();
    while !head.ends_with(b"\r\n\r\n") {
        direct_conn.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    direct_conn.write_all(b"direct-bypass").await.unwrap();
    let mut echo2 = [0u8; 13];
    direct_conn.read_exact(&mut echo2).await.unwrap();
    assert_eq!(&echo2, b"direct-bypass");
    assert_eq!(socks_hits.load(Ordering::SeqCst), 1); // unchanged!
    drop(direct_conn);

    // 4. Swap upstream to HTTP CONNECT proxy and test local SOCKS5 inbound -> HTTP CONNECT upstream
    let http_hits = Arc::new(AtomicUsize::new(0));
    let http_proxy_port = spawn_mock_http_connect_proxy(echo_port, http_hits.clone()).await;
    bridge.swap_upstream(UpstreamTarget::Http {
        host: "127.0.0.1".to_string(),
        port: http_proxy_port,
        auth: None,
    });

    let mut s5 = TcpStream::connect(("127.0.0.1", local_socks_port))
        .await
        .unwrap();
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut s5_greet = [0u8; 2];
    s5.read_exact(&mut s5_greet).await.unwrap();
    assert_eq!(s5_greet, [0x05, 0x00]);

    let domain = b"api.openai.com";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain);
    req.extend_from_slice(&echo_port.to_be_bytes());
    s5.write_all(&req).await.unwrap();
    let mut s5_rep = [0u8; 10];
    s5.read_exact(&mut s5_rep).await.unwrap();
    assert_eq!(s5_rep[1], 0x00);

    s5.write_all(b"via-http-connect").await.unwrap();
    let mut echo3 = [0u8; 16];
    s5.read_exact(&mut echo3).await.unwrap();
    assert_eq!(&echo3, b"via-http-connect");
    assert_eq!(http_hits.load(Ordering::SeqCst), 1);
    drop(s5);

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(bridge.active_connections(), 0);
    bridge.shutdown();
}

#[tokio::test]
async fn dial_upstream_rejects_crlf_and_bridge_blocks_updaters_and_supports_smart_dns() {
    let err = dial_upstream(
        &UpstreamTarget::Http {
            host: "127.0.0.1".to_string(),
            port: 8080,
            auth: None,
        },
        "evil.com\r\nX-Injected: 1",
        443,
        &DpiStrategy::Off,
        Duration::from_secs(1),
    )
    .await;
    assert!(matches!(err, Err(NetError::InvalidTarget(_))));

    let echo_port = spawn_echo_server().await;

    struct MockLookup;
    impl AsyncDomainLookup for MockLookup {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
        ) -> Pin<Box<dyn Future<Output = agent_ai_proxy_net_engine::Result<Vec<IpAddr>>> + Send + 'a>>
        {
            Box::pin(async { Ok(vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)]) })
        }
    }

    let cfg = RoutingConfig {
        block_updater_domains: true,
        smart_dns_domains: vec![DomainRule::exact("smart.example.test")],
        ..Default::default()
    };
    let routing = Arc::new(RwLock::new(cfg));

    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing,
        DpiStrategy::Off,
        Some(Arc::new(MockLookup)),
        None,
    )
    .await
    .unwrap();
    let port = bridge.bound_port();

    // Updater domain blocked with 403 Forbidden
    let mut upd = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    upd.write_all(
        b"CONNECT update.code.visualstudio.com:443 HTTP/1.1\r\nHost: update.code.visualstudio.com:443\r\n\r\n",
    )
    .await
    .unwrap();
    let mut resp = String::new();
    upd.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

    // SmartDNS route resolves through MockLookup (127.0.0.1) and connects to echo_port
    let mut smart = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    smart
        .write_all(
            format!("CONNECT smart.example.test:{echo_port} HTTP/1.1\r\nHost: smart.example.test:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        smart.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    smart.write_all(b"smart-dns-ok").await.unwrap();
    let mut echo = [0u8; 12];
    smart.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"smart-dns-ok");

    // Verify SOCKS5 auth credentials & SOCKS4a dialer against loopback mock servers
    let socks5_auth_hits = Arc::new(AtomicUsize::new(0));
    let auth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth_port = auth_listener.local_addr().unwrap().port();
    let hits_clone = socks5_auth_hits.clone();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = auth_listener.accept().await {
            let mut g = [0u8; 4];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x02, 0x00, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap(); // select user/pass auth
            let mut auth_head = [0u8; 2];
            s.read_exact(&mut auth_head).await.unwrap();
            let mut user = vec![0u8; auth_head[1] as usize];
            s.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"alice");
            assert_eq!(pass, b"secret");
            s.write_all(&[0x01, 0x00]).await.unwrap();
            let mut req_head = [0u8; 4];
            s.read_exact(&mut req_head).await.unwrap();
            assert_eq!(req_head[3], 0x03);
            let mut dlen = [0u8; 1];
            s.read_exact(&mut dlen).await.unwrap();
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            s.read_exact(&mut rest).await.unwrap();
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut up = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        }
    });

    let mut authed = dial_upstream(
        &UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: auth_port,
            auth: Some(ProxyCredentials {
                username: "alice".to_string(),
                password: "secret".to_string(),
            }),
        },
        "api.openai.com",
        echo_port,
        &DpiStrategy::Off,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    authed.write_all(b"auth-ok").await.unwrap();
    let mut auth_echo = [0u8; 7];
    authed.read_exact(&mut auth_echo).await.unwrap();
    assert_eq!(&auth_echo, b"auth-ok");
    assert_eq!(socks5_auth_hits.load(Ordering::SeqCst), 1);

    // Verify SOCKS4a dialer
    let s4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s4_port = s4_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = s4_listener.accept().await {
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(buf[0], 0x04);
            assert_eq!(buf[1], 0x01);
            assert_eq!(&buf[4..8], &[0, 0, 0, 1]);
            assert!(
                buf[..n]
                    .windows(b"api.openai.com".len())
                    .any(|w| w == b"api.openai.com")
            );
            let mut up = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
            s.write_all(&[0x00, 0x5a, 0, 0, 127, 0, 0, 1])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        }
    });
    let mut s4_stream = dial_upstream(
        &UpstreamTarget::Socks4a {
            host: "127.0.0.1".to_string(),
            port: s4_port,
            user_id: Some("agent".to_string()),
        },
        "api.openai.com",
        echo_port,
        &DpiStrategy::Off,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    s4_stream.write_all(b"s4a-ok").await.unwrap();
    let mut s4_echo = [0u8; 6];
    s4_stream.read_exact(&mut s4_echo).await.unwrap();
    assert_eq!(&s4_echo, b"s4a-ok");

    bridge.swap_dpi(DpiStrategy::TlsRecordSplit);
    bridge.shutdown();
}

#[tokio::test]
async fn plain_http_forwarding_socks4_socks5_credentials_redaction_and_tls_dialers() {
    // 1. ProxyCredentials Debug redaction + SOCKS4 NUL user_id rejection
    let creds = ProxyCredentials {
        username: "alice".to_string(),
        password: "super-secret-password".to_string(),
    };
    let debug_str = format!("{creds:?}");
    assert!(debug_str.contains("alice"));
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("super-secret-password"));

    let nul_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nul_port = nul_listener.local_addr().unwrap().port();
    let nul_err = dial_upstream(
        &UpstreamTarget::Socks4 {
            host: "127.0.0.1".to_string(),
            port: nul_port,
            user_id: Some("bad\0user".to_string()),
        },
        "127.0.0.1",
        80,
        &DpiStrategy::Off,
        Duration::from_secs(2),
    )
    .await;
    assert!(matches!(nul_err, Err(NetError::InvalidTarget(_))));
    drop(nul_listener);

    let echo_port = spawn_echo_server().await;

    // 2. Plain HTTP GET http://... forwarding through LocalProxyBridge (direct localhost bypass)
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = origin_listener.accept().await {
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                if s.read_exact(&mut b).await.is_err() {
                    return;
                }
                req.push(b[0]);
            }
            let req_str = String::from_utf8_lossy(&req);
            assert!(req_str.starts_with("GET /v1/models?x=1 HTTP/1.1\r\n"));
            assert!(!req_str.to_ascii_lowercase().contains("proxy-connection"));
            assert!(!req_str.to_ascii_lowercase().contains("proxy-authorization"));
            let body = b"models-ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            s.write_all(body).await.unwrap();
        }
    });

    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        Arc::new(RwLock::new(RoutingConfig::default())),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let mut http_client = TcpStream::connect(("127.0.0.1", bridge.bound_port()))
        .await
        .unwrap();
    http_client
        .write_all(
            format!(
                "GET http://127.0.0.1:{origin_port}/v1/models?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic YWJj\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut http_resp = String::new();
    http_client.read_to_string(&mut http_resp).await.unwrap();
    assert!(http_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(http_resp.ends_with("models-ok"));
    bridge.shutdown();

    // 3. Socks4 (local resolution) and Socks5 (local resolution) upstream handshakes
    let s4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s4_port = s4_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = s4_listener.accept().await {
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            assert_eq!(buf[0], 0x04);
            assert_eq!(buf[1], 0x01);
            assert_eq!(&buf[4..8], &[127, 0, 0, 1]);
            assert!(buf[8..n].starts_with(b"u4\0"));
            let mut up = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
            s.write_all(&[0x00, 0x5a, 0, 0, 127, 0, 0, 1])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        }
    });
    let mut s4 = dial_upstream(
        &UpstreamTarget::Socks4 {
            host: "127.0.0.1".to_string(),
            port: s4_port,
            user_id: Some("u4".to_string()),
        },
        "localhost",
        echo_port,
        &DpiStrategy::Off,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    s4.write_all(b"s4-local").await.unwrap();
    let mut s4_buf = [0u8; 8];
    s4.read_exact(&mut s4_buf).await.unwrap();
    assert_eq!(&s4_buf, b"s4-local");

    let s5_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s5_port = s5_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = s5_listener.accept().await {
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            s.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            // Local resolution must send ATYP 0x01 (IPv4) or 0x04 (IPv6), never 0x03 (domain)
            assert!(req[3] == 0x01 || req[3] == 0x04);
            let mut up = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        }
    });
    let mut s5 = dial_upstream(
        &UpstreamTarget::Socks5 {
            host: "127.0.0.1".to_string(),
            port: s5_port,
            auth: None,
        },
        "127.0.0.1",
        echo_port,
        &DpiStrategy::Off,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    s5.write_all(b"s5-local").await.unwrap();
    let mut s5_buf = [0u8; 8];
    s5.read_exact(&mut s5_buf).await.unwrap();
    assert_eq!(&s5_buf, b"s5-local");

    // 4. Https and Socks5s TLS dialer handshakes against loopback TlsAcceptor
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(certified.key_pair.serialize_der().into());
    let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    // Https CONNECT over TLS
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_port = https_listener.local_addr().unwrap().port();
    let https_acceptor = acceptor.clone();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = https_listener.accept().await
            && let Ok(mut tls) = https_acceptor.accept(tcp).await
        {
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if tls.read_exact(&mut b).await.is_err() {
                    return;
                }
                head.push(b[0]);
            }
            assert!(String::from_utf8_lossy(&head).starts_with("CONNECT api.openai.com:"));
            tls.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut up = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
        }
    });
    let mut https_stream = dial_upstream(
        &UpstreamTarget::Https {
            host: "127.0.0.1".to_string(),
            port: https_port,
            sni: Some("localhost".to_string()),
            auth: None,
            allow_insecure: true,
        },
        "api.openai.com",
        echo_port,
        &DpiStrategy::TlsRecordSplit,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    https_stream.write_all(b"https-tls-ok").await.unwrap();
    let mut https_echo = [0u8; 12];
    https_stream.read_exact(&mut https_echo).await.unwrap();
    assert_eq!(&https_echo, b"https-tls-ok");

    // Socks5s (SOCKS5 inside TLS)
    let s5s_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s5s_port = s5s_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = s5s_listener.accept().await
            && let Ok(mut tls) = acceptor.accept(tcp).await
        {
            let mut g = [0u8; 3];
            tls.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            tls.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req_head = [0u8; 4];
            tls.read_exact(&mut req_head).await.unwrap();
            assert_eq!(req_head[3], 0x03);
            let mut dlen = [0u8; 1];
            tls.read_exact(&mut dlen).await.unwrap();
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            tls.read_exact(&mut rest).await.unwrap();
            let mut up = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
            tls.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
        }
    });
    let mut s5s_stream = dial_upstream(
        &UpstreamTarget::Socks5s {
            host: "127.0.0.1".to_string(),
            port: s5s_port,
            sni: Some("localhost".to_string()),
            auth: None,
            allow_insecure: true,
        },
        "api.openai.com",
        echo_port,
        &DpiStrategy::Off,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    s5s_stream.write_all(b"socks5s-ok").await.unwrap();
    let mut s5s_echo = [0u8; 10];
    s5s_stream.read_exact(&mut s5s_echo).await.unwrap();
    assert_eq!(&s5s_echo, b"socks5s-ok");

    // 5. dpi_probe::probe_userspace_strategies_on_port & probe_userspace_strategies against loopback
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = probe_listener.local_addr().unwrap().port();
    let sni_hits = Arc::new(AtomicUsize::new(0));
    let sni_hits_clone = sni_hits.clone();
    tokio::spawn(async move {
        for _ in 0..5 {
            if let Ok((mut s, _)) = probe_listener.accept().await {
                let hits = sni_hits_clone.clone();
                tokio::spawn(async move {
                    // Read initial TLS ClientHello bytes (possibly split across records/TCP writes)
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    while let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(150), s.read(&mut tmp)).await
                    {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.len() >= 64 {
                            // Reassemble handshake payload if split across multiple TLS records
                            let mut payload = Vec::new();
                            let mut pos = 0usize;
                            while pos + 5 <= buf.len() && buf[pos] == 0x16 {
                                let rlen =
                                    u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
                                if pos + 5 + rlen > buf.len() {
                                    break;
                                }
                                payload.extend_from_slice(&buf[pos + 5..pos + 5 + rlen]);
                                pos += 5 + rlen;
                            }
                            if !payload.is_empty() {
                                let mut single = vec![0x16, 0x03, 0x01];
                                single.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                                single.extend_from_slice(&payload);
                                if let Some(loc) = TlsClientHelloInspector::find_sni(&single)
                                    && loc.host == "api.openai.com"
                                {
                                    hits.fetch_add(1, Ordering::SeqCst);
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }
    });

    let report = probe_userspace_strategies_on_port(
        "api.openai.com",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        probe_port,
        Duration::from_millis(400),
    )
    .await;
    assert_eq!(report.results.len(), 5);
    assert_eq!(sni_hits.load(Ordering::SeqCst), 5);

    let default_port_report = probe_userspace_strategies(
        "api.openai.com",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Duration::from_millis(200),
    )
    .await;
    assert_eq!(default_port_report.results.len(), 5);
}

#[tokio::test]
async fn connect_sidecar_header_routes_pinned_github_hosts_via_proxy_only() {
    let echo_port = spawn_echo_server().await;
    let socks_hits = Arc::new(AtomicUsize::new(0));
    let socks_port = spawn_mock_socks5_server(echo_port, socks_hits.clone()).await;

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: socks_port,
            auth: None,
        },
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();
    let bridge_port = bridge.bound_port();

    // Pinned sidecar host WITH `x-agentaiproxy-sidecar: 1` promotes Direct -> Proxy.
    let mut conn = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    conn.write_all(
        format!(
            "CONNECT objects.githubusercontent.com:{echo_port} HTTP/1.1\r\n\
             Host: objects.githubusercontent.com:{echo_port}\r\n\
             X-AgentAIProxy-Sidecar: 1\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        conn.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    conn.write_all(b"sidecar-ok").await.unwrap();
    let mut echo = [0u8; 10];
    conn.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"sidecar-ok");
    assert_eq!(socks_hits.load(Ordering::SeqCst), 1);
    drop(conn);

    // Arbitrary non-sidecar host WITH the same header MUST stay Direct (never routed through proxy).
    let mut bypass = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    bypass
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\
                 Host: 127.0.0.1:{echo_port}\r\n\
                 X-AgentAIProxy-Sidecar: 1\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    head.clear();
    while !head.ends_with(b"\r\n\r\n") {
        bypass.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    assert_eq!(
        socks_hits.load(Ordering::SeqCst),
        1,
        "arbitrary host with sidecar header must stay direct"
    );

    bridge.shutdown();
}

#[tokio::test]
async fn bridge_start_with_fallback_keeps_http_port_when_socks_port_is_occupied() {
    let probe_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let free_http = probe_http.local_addr().unwrap().port();
    drop(probe_http);

    let occupied_socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_socks = occupied_socks_listener.local_addr().unwrap().port();

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start_with_fallback(
        free_http,
        Some(occupied_socks),
        UpstreamTarget::Direct,
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    assert_eq!(bridge.bound_port(), free_http);
    let actual_socks = bridge.socks_port().expect("SOCKS5 listener expected");
    assert_ne!(actual_socks, occupied_socks);
    assert_ne!(actual_socks, free_http);

    bridge.shutdown();
    drop(occupied_socks_listener);
}

#[tokio::test]
async fn bridge_records_live_traffic_events_and_serves_valid_pac() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = sock.read(&mut buf).await
                && n > 0
            {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let cfg = RoutingConfig {
        block_updater_domains: true,
        ..RoutingConfig::default()
    };
    let routing = Arc::new(RwLock::new(cfg));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing.clone(),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();
    let port = bridge.bound_port();
    let mut rx = bridge.subscribe_traffic();

    // Verify /proxy.pac HTTP 200 content
    let mut pac_sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    pac_sock
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut pac_resp = String::new();
    pac_sock.read_to_string(&mut pac_resp).await.unwrap();
    assert!(pac_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(pac_resp.contains("FindProxyForURL"));
    assert!(pac_resp.contains(r#"[1,"ru"]"#));
    assert!(pac_resp.contains("openai.com"));

    // 1. Blocked updater target
    let mut upd = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    upd.write_all(
        b"CONNECT update.code.visualstudio.com:443 HTTP/1.1\r\nHost: update.code.visualstudio.com:443\r\n\r\n",
    )
    .await
    .unwrap();
    let mut upd_resp = String::new();
    upd.read_to_string(&mut upd_resp).await.unwrap();
    assert!(upd_resp.starts_with("HTTP/1.1 403 Forbidden"));

    // 2. Direct loopback CONNECT
    let mut direct = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    direct
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        direct.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    drop(direct);

    let events = bridge.recent_traffic();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].host, "update.code.visualstudio.com");
    assert!(!events[0].ok);
    assert_eq!(events[1].host, "127.0.0.1");
    assert_eq!(events[1].port, echo_port);
    assert!(events[1].ok);

    let ev1 = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev1.host, "update.code.visualstudio.com");

    bridge.clear_traffic();
    assert!(bridge.recent_traffic().is_empty());
    bridge.shutdown();
}

#[tokio::test]
async fn antigravity_preflight_probe_via_proxy_verifies_reachable_and_error_states() {
    use agent_ai_proxy_net_engine::probe::{ServiceEndpointSpec, probe_single_endpoint_via_proxy};
    use reqwest::Method;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for status_line in ["401 Unauthorized", "500 Internal Server Error"] {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing.clone(),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let spec = ServiceEndpointSpec {
        host: "127.0.0.1".to_string(),
        url: format!("http://127.0.0.1:{srv_port}/v1internal:loadCodeAssist"),
        method: Method::POST,
        body: Some("{}"),
        extra_headers: vec![("content-type", "application/json")],
        allow_2xx: false,
        allowed_statuses: vec![401],
        allowed_redirect_host: None,
        required: true,
    };

    let ok_res =
        probe_single_endpoint_via_proxy(bridge.bound_port(), &spec, Duration::from_secs(2), None)
            .await;
    assert!(ok_res.ok, "expected 401 reachable verdict, got: {ok_res:?}");
    assert_eq!(ok_res.status, Some(401));

    let err_res =
        probe_single_endpoint_via_proxy(bridge.bound_port(), &spec, Duration::from_secs(2), None)
            .await;
    assert!(
        !err_res.ok,
        "expected 500 failure verdict, got: {err_res:?}"
    );
    assert_eq!(err_res.status, Some(500));

    bridge.shutdown();
}

#[tokio::test]
async fn bridge_rejects_self_loop_connect_and_plain_http() {
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing.clone(),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();
    let port = bridge.bound_port();

    let mut conn1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req_connect =
        format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    conn1.write_all(req_connect.as_bytes()).await.unwrap();
    let mut buf1 = vec![0u8; 256];
    let n1 = conn1.read(&mut buf1).await.unwrap();
    let resp1 = String::from_utf8_lossy(&buf1[..n1]);
    assert!(resp1.starts_with("HTTP/1.1 400"), "got: {resp1}");

    let mut conn2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req_http =
        format!("GET http://localhost:{port}/proxy.pac HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");
    conn2.write_all(req_http.as_bytes()).await.unwrap();
    let mut buf2 = vec![0u8; 256];
    let n2 = conn2.read(&mut buf2).await.unwrap();
    let resp2 = String::from_utf8_lossy(&buf2[..n2]);
    assert!(resp2.starts_with("HTTP/1.1 400"), "got: {resp2}");

    bridge.shutdown();
}

#[tokio::test]
async fn bridge_fails_closed_when_smart_dns_fails() {
    struct FailingLookup;
    impl AsyncDomainLookup for FailingLookup {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = agent_ai_proxy_net_engine::Result<Vec<IpAddr>>>
                    + Send
                    + 'a,
            >,
        > {
            let h = host.to_string();
            Box::pin(async move {
                Err(NetError::InvalidTarget(format!(
                    "smart dns offline for {h}"
                )))
            })
        }
    }

    let cfg = RoutingConfig {
        smart_dns_domains: vec![DomainRule::exact("smart.fail.test")],
        ..Default::default()
    };
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        Arc::new(RwLock::new(cfg)),
        DpiStrategy::Off,
        Some(Arc::new(FailingLookup)),
        None,
    )
    .await
    .unwrap();
    let port = bridge.bound_port();

    let mut conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    conn.write_all(b"CONNECT smart.fail.test:443 HTTP/1.1\r\nHost: smart.fail.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    conn.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 502"), "got: {resp}");

    bridge.shutdown();
}

#[tokio::test]
async fn bridge_extension_mode_requires_header_and_toggles_full_proxy_for_non_ai_hosts() {
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing.clone(),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();
    let port = bridge.bound_port();
    assert!(!bridge.full_proxy_mode());

    // 1. Missing X-AgentAIProxy-Extension header -> 403 Forbidden
    let mut unauth = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    unauth
        .write_all(
            b"POST /extension-mode?full=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
    let mut unauth_resp = String::new();
    unauth.read_to_string(&mut unauth_resp).await.unwrap();
    assert!(
        unauth_resp.starts_with("HTTP/1.1 403"),
        "got: {unauth_resp}"
    );
    assert!(!bridge.full_proxy_mode());

    // 2. With extension header -> enables full-browser mode; non-AI host uses Proxy while .ru/localhost in selective mode stays Direct when disabled
    let mut enable = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    enable
        .write_all(
            b"POST /extension-mode?full=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AgentAIProxy-Extension: 1\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
    let mut enable_resp = String::new();
    enable.read_to_string(&mut enable_resp).await.unwrap();
    assert!(
        enable_resp.starts_with("HTTP/1.1 200"),
        "got: {enable_resp}"
    );
    assert!(
        enable_resp.contains("\"full_proxy\":true"),
        "got: {enable_resp}"
    );
    assert!(bridge.full_proxy_mode());

    // System /proxy.pac must STAY selective (return "DIRECT") when only a browser extension
    // enables its local full_proxy_mode, so unrelated OS apps/browsers never enter the tunnel.
    let mut pac_req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    pac_req
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut pac_resp = String::new();
    pac_req.read_to_string(&mut pac_resp).await.unwrap();
    assert!(
        pac_resp.contains("return \"DIRECT\";"),
        "expected OS /proxy.pac to remain selective during extension full_proxy_mode, got: {pac_resp}"
    );

    // 3. Connect through upstream mock SOCKS5 for a normally Direct host (`example.org`) and confirm it is routed via Proxy when full_proxy_mode is on
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = proxy_hits.clone();
    let target_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = target_echo.accept().await {
            let _ = s.write_all(b"VIA-PROXY").await;
        }
    });
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = socks_listener.accept().await {
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&[0x05, 0x00]).await;
            let _ = s.read(&mut buf).await;
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await;
            let mut up = TcpStream::connect(("127.0.0.1", target_port))
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        }
    });

    bridge.swap_upstream(UpstreamTarget::Socks5h {
        host: "127.0.0.1".to_string(),
        port: socks_port,
        auth: None,
    });

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client
        .write_all(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0u8; 64];
    let n = client.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).contains("200 Connection Established"));
    let mut payload = vec![0u8; 9];
    client.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"VIA-PROXY");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);

    // 4. Disable full mode
    let mut disable = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    disable
        .write_all(
            b"POST /extension-mode?full=0 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AgentAIProxy-Extension: 1\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
    let mut disable_resp = String::new();
    disable.read_to_string(&mut disable_resp).await.unwrap();
    assert!(
        disable_resp.contains("\"full_proxy\":false"),
        "got: {disable_resp}"
    );
    assert!(!bridge.full_proxy_mode());

    // 5. While paused, a background browser extension must NOT be able to re-enable full_proxy_mode
    bridge.set_paused(true);
    let mut paused_enable = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    paused_enable
        .write_all(
            b"POST /extension-mode?full=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AgentAIProxy-Extension: 1\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
    let mut paused_resp = String::new();
    paused_enable
        .read_to_string(&mut paused_resp)
        .await
        .unwrap();
    assert!(
        paused_resp.contains("\"full_proxy\":false") && paused_resp.contains("\"paused\":true"),
        "expected paused bridge to refuse full_proxy activation, got: {paused_resp}"
    );
    assert!(!bridge.full_proxy_mode());

    bridge.shutdown();
}

#[tokio::test]
async fn bridge_paused_forces_direct_pac_and_bypasses_upstream_for_ai_hosts() {
    let mut cfg = RoutingConfig::default();
    cfg.custom_proxy_domains
        .push(agent_ai_proxy_core::DomainRule {
            kind: agent_ai_proxy_core::DomainMatchKind::Exact,
            pattern: "paused-check.invalid".to_string(),
        });
    let routing = Arc::new(RwLock::new(cfg));
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = proxy_hits.clone();

    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = socks_listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let _ = s.shutdown().await;
        }
    });

    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: socks_port,
            auth: None,
        },
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let port = bridge.bound_port();
    bridge.set_paused(true);
    assert!(bridge.is_paused());

    // /proxy.pac returns unconditional DIRECT while paused
    let mut pac_req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    pac_req
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut pac_resp = String::new();
    pac_req.read_to_string(&mut pac_resp).await.unwrap();
    assert!(pac_resp.contains("return \"DIRECT\";"), "got: {pac_resp}");
    assert!(!pac_resp.contains("_PROXY_DIRECTIVE"), "got: {pac_resp}");

    // Even when connecting via CONNECT to a normally-proxied domain, paused mode must not dial upstream
    let mut connect_req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    connect_req
        .write_all(
            b"CONNECT paused-check.invalid:443 HTTP/1.1\r\nHost: paused-check.invalid:443\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        connect_req.read(&mut buf),
    )
    .await;
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "paused bridge must not route proxied domains through upstream proxy"
    );

    bridge.set_paused(false);
    assert!(!bridge.is_paused());

    let mut resumed_pac = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    resumed_pac
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resumed_resp = String::new();
    resumed_pac.read_to_string(&mut resumed_resp).await.unwrap();
    assert!(
        resumed_resp.contains("_PROXY_DIRECTIVE"),
        "expected full PAC after unpausing, got: {resumed_resp}"
    );

    bridge.shutdown();
}

#[tokio::test]
async fn bridge_kill_switch_blocks_ai_hosts_without_direct_leak_and_omits_pac_fallback() {
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let direct_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _direct_port = direct_echo.local_addr().unwrap().port();

    // Start with Direct upstream (not a verified tunnel) -> Kill Switch must block AI hosts 503
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing.clone(),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let port = bridge.bound_port();
    bridge.set_kill_switch(true);
    assert!(bridge.kill_switch_enabled());

    // 1. /proxy.pac with fallback=1 must NOT contain "; DIRECT" while Kill Switch is enabled
    let mut pac_req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    pac_req
        .write_all(
            b"GET /proxy.pac?fallback=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut pac_resp = String::new();
    pac_req.read_to_string(&mut pac_resp).await.unwrap();
    assert!(
        pac_resp.contains(&format!("PROXY 127.0.0.1:{port}\"")),
        "expected strict PAC without DIRECT fallback, got: {pac_resp}"
    );
    assert!(!pac_resp.contains("; DIRECT"), "got: {pac_resp}");

    // 2. CONNECT to AI host fails closed with 503 when upstream is Direct
    let mut req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    req.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    req.read_to_string(&mut resp).await.unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 503"),
        "expected 503 Kill Switch block, got: {resp}"
    );

    // 3. Proxy upstream that fails dial trips kill_switch_tripped and also blocks subsequent CONNECT with 503
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    bridge.swap_upstream(UpstreamTarget::Socks5h {
        host: "127.0.0.1".to_string(),
        port: dead_port,
        auth: None,
    });
    assert!(!bridge.kill_switch_tripped());

    let mut req_fail = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    req_fail
        .write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp_fail = String::new();
    req_fail.read_to_string(&mut resp_fail).await.unwrap();
    assert!(resp_fail.starts_with("HTTP/1.1 502"), "got: {resp_fail}");
    assert!(bridge.kill_switch_tripped());

    // Subsequent CONNECT immediately returns 503 while tripped (even before dialing upstream)
    let mut req_tripped = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    req_tripped
        .write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut resp_tripped = String::new();
    req_tripped.read_to_string(&mut resp_tripped).await.unwrap();
    assert!(
        resp_tripped.starts_with("HTTP/1.1 503"),
        "expected 503 after trip, got: {resp_tripped}"
    );

    bridge.shutdown();
}

#[tokio::test]
async fn extension_mode_endpoint_reports_bridge_id_and_upstream_health() {
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing.clone(),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();
    let port = bridge.bound_port();

    let read_mode = |p: u16| async move {
        let mut s = TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        s.write_all(
            b"GET /extension-mode HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).await.unwrap();
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        serde_json::from_str::<serde_json::Value>(body).unwrap()
    };

    // With Direct upstream: upstream_kind == "direct", upstream_ok == false
    let direct_json = read_mode(port).await;
    assert_eq!(direct_json["bridge_id"], "agentaiproxy");
    assert_eq!(direct_json["upstream_kind"], "direct");
    assert_eq!(direct_json["upstream_ok"], false);
    assert_eq!(direct_json["paused"], false);
    assert_eq!(direct_json["proxy_all_foreign"], false);

    // Swap to reachable local HTTP proxy + enable full proxy + pause -> verify fields
    let live_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = live_up.local_addr().unwrap().port();
    bridge.swap_upstream(UpstreamTarget::Http {
        host: "127.0.0.1".to_string(),
        port: up_port,
        auth: None,
    });
    bridge.set_full_proxy_mode(true);
    bridge.set_paused(true);

    let paused_json = read_mode(port).await;
    assert_eq!(paused_json["bridge_id"], "agentaiproxy");
    assert_eq!(paused_json["upstream_kind"], "proxy");
    assert_eq!(paused_json["upstream_ok"], false);
    assert_eq!(paused_json["full_proxy"], true);
    assert_eq!(paused_json["proxy_all_foreign"], false);
    assert_eq!(paused_json["paused"], true);

    bridge.set_paused(false);
    routing.write().unwrap().proxy_all_foreign = true;
    let live_json = read_mode(port).await;
    assert_eq!(live_json["upstream_kind"], "proxy");
    assert_eq!(live_json["upstream_ok"], true);
    assert_eq!(live_json["proxy_all_foreign"], true);
    assert_eq!(live_json["paused"], false);

    drop(live_up);
    bridge.shutdown();
}

#[tokio::test]
async fn bridge_disconnect_active_connections_aborts_open_tunnel() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 64];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();
    let port = bridge.bound_port();

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req =
        format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n");
    client.write_all(req.as_bytes()).await.unwrap();

    let mut hdr = [0u8; 64];
    let n = client.read(&mut hdr).await.unwrap();
    assert!(
        String::from_utf8_lossy(&hdr[..n]).contains("200 Connection Established"),
        "expected 200 Connection Established"
    );

    // Tunnel is alive and echoing
    client.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");

    // Force-disconnecting active bridge connections must immediately terminate the open tunnel
    bridge.disconnect_active_connections();
    let mut eof_buf = [0u8; 16];
    let read_res =
        tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut eof_buf))
            .await
            .expect("open CONNECT tunnel did not close after disconnect_active_connections");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "expected EOF or closed socket after disconnect, got {read_res:?}"
    );

    bridge.shutdown();
    let _ = echo_task.await;
}

#[tokio::test]
async fn bridge_routes_different_ai_services_to_independent_upstreams_over_one_port() {
    let echo_port = spawn_echo_server().await;
    let google_hits = Arc::new(AtomicUsize::new(0));
    let openai_hits = Arc::new(AtomicUsize::new(0));
    let google_socks = spawn_mock_socks5_server(echo_port, google_hits.clone()).await;
    let openai_socks = spawn_mock_socks5_server(echo_port, openai_hits.clone()).await;

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: google_socks,
            auth: None,
        },
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let mut overrides = std::collections::HashMap::new();
    overrides.insert(
        agent_ai_proxy_core::AiServiceGroup::OpenAi,
        UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: openai_socks,
            auth: None,
        },
    );
    bridge.set_service_upstreams(overrides);
    let port = bridge.bound_port();

    // Google AI host uses main upstream (google_socks)
    let mut g_conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    g_conn
        .write_all(
            format!(
                "CONNECT cloudcode-pa.googleapis.com:{echo_port} HTTP/1.1\r\nHost: cloudcode-pa.googleapis.com:{echo_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = [0u8; 64];
    let n = g_conn.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n]).contains("200"));
    drop(g_conn);

    // OpenAI host uses independent override (openai_socks) via the exact same bridge port
    let mut o_conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    o_conn
        .write_all(
            format!(
                "CONNECT api.openai.com:{echo_port} HTTP/1.1\r\nHost: api.openai.com:{echo_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let n2 = o_conn.read(&mut head).await.unwrap();
    assert!(String::from_utf8_lossy(&head[..n2]).contains("200"));
    drop(o_conn);

    assert_eq!(google_hits.load(Ordering::SeqCst), 1);
    assert_eq!(openai_hits.load(Ordering::SeqCst), 1);
    bridge.shutdown();
}

#[tokio::test]
async fn bridge_isolates_per_service_kill_switch_and_allows_explicit_smart_dns_override() {
    let echo_port = spawn_echo_server().await;
    let main_hits = Arc::new(AtomicUsize::new(0));
    let main_socks = spawn_mock_socks5_server(echo_port, main_hits.clone()).await;

    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    struct LocalhostLookup;
    impl AsyncDomainLookup for LocalhostLookup {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
        ) -> Pin<Box<dyn Future<Output = agent_ai_proxy_net_engine::Result<Vec<IpAddr>>> + Send + 'a>>
        {
            Box::pin(async { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) })
        }
    }

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: main_socks,
            auth: None,
        },
        routing,
        DpiStrategy::Off,
        Some(Arc::new(LocalhostLookup)),
        None,
    )
    .await
    .unwrap();
    bridge.set_kill_switch(true);

    // Secondary override for OpenAi points to a dead tunnel; Anthropic explicitly chooses SmartDnsDirect.
    let mut overrides = std::collections::HashMap::new();
    overrides.insert(
        agent_ai_proxy_core::AiServiceGroup::OpenAi,
        UpstreamTarget::Socks5h {
            host: "127.0.0.1".to_string(),
            port: dead_port,
            auth: None,
        },
    );
    overrides.insert(
        agent_ai_proxy_core::AiServiceGroup::Anthropic,
        UpstreamTarget::SmartDnsDirect {
            resolved_ips: Vec::new(),
        },
    );
    overrides.insert(
        agent_ai_proxy_core::AiServiceGroup::Cursor,
        UpstreamTarget::Direct,
    );
    bridge.set_service_upstreams(overrides);
    let port = bridge.bound_port();

    // 1. Failing OpenAI secondary tunnel returns 502 and trips ONLY OpenAi's isolated Kill Switch.
    let mut openai_req = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    openai_req
        .write_all(
            format!("CONNECT api.openai.com:{echo_port} HTTP/1.1\r\nHost: api.openai.com:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut openai_resp = String::new();
    openai_req.read_to_string(&mut openai_resp).await.unwrap();
    assert!(
        openai_resp.starts_with("HTTP/1.1 502"),
        "got: {openai_resp}"
    );
    assert!(
        bridge.is_service_kill_switch_tripped(agent_ai_proxy_core::AiServiceGroup::OpenAi),
        "OpenAi secondary override must trip its own isolated Kill Switch"
    );
    assert!(
        !bridge.kill_switch_tripped(),
        "Secondary OpenAi failure MUST NOT trip global Kill Switch"
    );

    // Subsequent OpenAi CONNECT fails closed with 503 while tripped.
    let mut openai_req2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    openai_req2
        .write_all(
            format!("CONNECT api.openai.com:{echo_port} HTTP/1.1\r\nHost: api.openai.com:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut openai_resp2 = String::new();
    openai_req2.read_to_string(&mut openai_resp2).await.unwrap();
    assert!(
        openai_resp2.starts_with("HTTP/1.1 503"),
        "expected 503 for tripped OpenAi group, got: {openai_resp2}"
    );

    let snap = bridge.service_health_snapshot();
    assert!(snap[&agent_ai_proxy_core::AiServiceGroup::OpenAi].kill_switch_tripped);
    assert!(
        snap[&agent_ai_proxy_core::AiServiceGroup::OpenAi]
            .last_error
            .is_some()
    );

    // 2. Main/Google traffic MUST continue working unaffected!
    let mut g_conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    g_conn
        .write_all(
            format!("CONNECT cloudcode-pa.googleapis.com:{echo_port} HTTP/1.1\r\nHost: cloudcode-pa.googleapis.com:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut head = [0u8; 64];
    let n = g_conn.read(&mut head).await.unwrap();
    assert!(
        String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"),
        "Google/main route must remain unaffected"
    );
    assert_eq!(main_hits.load(Ordering::SeqCst), 1);

    // 3. Explicit per-service SmartDnsDirect override MUST NOT be blocked with 503 by global Kill Switch.
    let mut claude_conn = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    claude_conn
        .write_all(
            format!("CONNECT api.anthropic.com:{echo_port} HTTP/1.1\r\nHost: api.anthropic.com:{echo_port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let n_c = claude_conn.read(&mut head).await.unwrap();
    assert!(
        String::from_utf8_lossy(&head[..n_c]).starts_with("HTTP/1.1 200"),
        "explicit SmartDnsDirect override must not be blocked with 503 by global kill switch"
    );

    // 4. Clearing OpenAi's service Kill Switch resets its tripped state.
    bridge.clear_service_kill_switch(agent_ai_proxy_core::AiServiceGroup::OpenAi);
    assert!(!bridge.is_service_kill_switch_tripped(agent_ai_proxy_core::AiServiceGroup::OpenAi));

    bridge.shutdown();
}

#[tokio::test]
async fn pac_excludes_gstatic_in_passive_mode_and_upstream_uses_clean_dns() {
    use agent_ai_proxy_net_engine::pac::generate_pac_with_options;
    use agent_ai_proxy_net_engine::upstream::dial_upstream_with_dns;

    let routing = RoutingConfig::default();
    let passive_pac = generate_pac_with_options(&routing, 18080, false, false);
    assert!(
        !passive_pac.contains("www.gstatic.com"),
        "passive PAC must exclude www.gstatic.com for reCAPTCHA compatibility"
    );
    assert!(
        !passive_pac.contains("ssl.gstatic.com"),
        "passive PAC must exclude ssl.gstatic.com for reCAPTCHA compatibility"
    );
    assert!(
        passive_pac.contains("play.googleapis.com") && passive_pac.contains("pki.goog"),
        "passive PAC should still include non-gstatic tspu_assist_domains"
    );

    // Full-browser PAC mode includes gstatic via default_return / proxy rules.
    let full_pac = generate_pac_with_options(&routing, 18080, false, true);
    assert!(full_pac.contains("www.gstatic.com"));

    // Clean DNS helper resolves unresolvable hostname-based proxy without OS UDP:53.
    let echo_port = spawn_echo_server().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let socks_port = spawn_mock_socks5_server(echo_port, hits.clone()).await;

    struct MockCleanDns;
    impl AsyncDomainLookup for MockCleanDns {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
        ) -> Pin<Box<dyn Future<Output = agent_ai_proxy_net_engine::Result<Vec<IpAddr>>> + Send + 'a>>
        {
            let ok = host.eq_ignore_ascii_case("my-vps.nonexistent.invalid");
            Box::pin(async move {
                if ok {
                    Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
                } else {
                    Err(NetError::DnsFailed(host.to_string()))
                }
            })
        }
    }

    let clean = MockCleanDns;
    let mut stream = dial_upstream_with_dns(
        &UpstreamTarget::Socks5h {
            host: "my-vps.nonexistent.invalid".to_string(),
            port: socks_port,
            auth: None,
        },
        "api.openai.com",
        echo_port,
        &DpiStrategy::Off,
        Duration::from_secs(2),
        Some(&clean),
    )
    .await
    .expect("dial_upstream_with_dns must resolve proxy host via clean DNS");
    stream.write_all(b"clean-dns").await.unwrap();
    let mut buf = [0u8; 9];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"clean-dns");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

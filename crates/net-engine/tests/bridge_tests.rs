use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agent_ai_proxy_core::{DomainRule, DpiStrategy, LogRingBuffer, RoutingConfig};
use agent_ai_proxy_net_engine::NetError;
use agent_ai_proxy_net_engine::bridge::{AsyncDomainLookup, LocalProxyBridge};
use agent_ai_proxy_net_engine::pac::generate_pac;
use agent_ai_proxy_net_engine::upstream::{ProxyCredentials, UpstreamTarget, dial_upstream};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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

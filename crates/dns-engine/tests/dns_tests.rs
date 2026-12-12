use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agent_ai_proxy_core::{
    DnsProtocol, DnsRoutingScope, DnsServerConfig, DomainRule, DpiStrategy, RoutingConfig,
};
use agent_ai_proxy_dns_engine::client::{
    build_query, extract_question_name_and_type, parse_a_aaaa_answers, synthesize_a_response,
    synthesize_status_response,
};
use agent_ai_proxy_dns_engine::windows_dns;
use agent_ai_proxy_dns_engine::{
    DnsVerdict, DomainDnsRouter, FakeIpTable, LocalDnsServer, exchange_dns, is_bogus_answer,
    parse_mobileconfig, run_dns_benchmark,
};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[test]
fn bogus_answer_detector_flags_private_loopback_and_sinkhole_ips_for_public_domains() {
    assert!(is_bogus_answer(
        "cloudcode-pa.googleapis.com",
        &["127.0.0.1".parse().unwrap()]
    ));
    assert!(is_bogus_answer(
        "cloudcode-pa.googleapis.com",
        &["10.10.34.35".parse().unwrap()]
    ));
    assert!(is_bogus_answer(
        "api.openai.com",
        &["0.0.0.0".parse().unwrap()]
    ));
    assert!(!is_bogus_answer(
        "cloudcode-pa.googleapis.com",
        &["142.250.185.10".parse().unwrap()]
    ));
    assert!(!is_bogus_answer(
        "localhost",
        &["127.0.0.1".parse().unwrap()]
    ));
    assert!(!is_bogus_answer(
        "printer.local",
        &["192.168.1.50".parse().unwrap()]
    ));
}

#[test]
fn fake_ip_table_allocates_within_198_18_slash_15_and_roundtrips() {
    let table = FakeIpTable::new();
    let ip1 = table.assign("api.openai.com");
    let ip2 = table.assign("api.openai.com");
    let ip3 = table.assign("gemini.google.com");
    assert_eq!(ip1, ip2);
    assert_ne!(ip1, ip3);
    assert!(Ipv4Addr::new(198, 18, 0, 0) <= ip1 && ip1 <= Ipv4Addr::new(198, 19, 255, 254));
    assert_eq!(table.lookup(ip1).as_deref(), Some("api.openai.com"));

    table.clear();
    assert_eq!(table.lookup(ip1), None);
}

#[test]
fn mobileconfig_parser_extracts_doh_and_dot_endpoints_with_bootstrap_ips() {
    let xml = include_bytes!("fixtures/sample.mobileconfig");
    let servers = parse_mobileconfig(xml).unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].protocol, DnsProtocol::Doh);
    assert!(!servers[0].bootstrap_ips.is_empty());
    assert_eq!(
        servers[0].endpoint,
        "https://dns.example-resolver.test/dns-query"
    );
}

#[test]
fn mobileconfig_parser_handles_dot_specific_domains_and_cms_der_wrapper() {
    let plist_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadDisplayName</key>
      <string>Custom DoT</string>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>TLS</string>
        <key>ServerName</key>
        <string>dot.example.test</string>
        <key>ServerAddresses</key>
        <array>
          <string>9.9.9.9</string>
        </array>
        <key>SupplementalMatchDomains</key>
        <array>
          <string>api.openai.com</string>
        </array>
      </dict>
    </dict>
  </array>
</dict>
</plist>"#;

    // Wrap the XML inside a minimal CMS-like ASN.1 DER envelope (0x30 SEQUENCE + OCTET STRING).
    let mut der = vec![
        0x30, 0x82, 0x00, 0x00, 0x06, 0x03, 0x2A, 0x03, 0x04, 0x04, 0x82,
    ];
    let len_bytes = (plist_xml.len() as u16).to_be_bytes();
    der.extend_from_slice(&len_bytes);
    der.extend_from_slice(plist_xml);
    let total_inner = (der.len() - 4) as u16;
    der[2..4].copy_from_slice(&total_inner.to_be_bytes());

    let servers = parse_mobileconfig(&der).unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].protocol, DnsProtocol::Dot);
    assert_eq!(servers[0].endpoint, "tls://dot.example.test:853");
    assert_eq!(
        servers[0].bootstrap_ips,
        vec!["9.9.9.9".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        servers[0].routing_scope,
        DnsRoutingScope::SpecificDomains(vec!["api.openai.com".to_string()])
    );
}

#[test]
fn manual_adapter_dns_rejects_loopback_addresses() {
    let err = windows_dns::validate_manual_adapter_ips(&["127.0.0.1".parse().unwrap()], &[]);
    assert!(err.is_err());

    let err_v6 = windows_dns::validate_manual_adapter_ips(&[], &[Ipv6Addr::LOCALHOST]);
    assert!(err_v6.is_err());

    let err_unspec = windows_dns::validate_manual_adapter_ips(&[Ipv4Addr::UNSPECIFIED], &[]);
    assert!(err_unspec.is_err());

    assert!(windows_dns::validate_manual_adapter_ips(&[Ipv4Addr::new(1, 1, 1, 1)], &[]).is_ok());
}

#[test]
fn windows_dns_input_validation_rejects_injection_chars() {
    assert!(windows_dns::validate_adapter_name("Ethernet").is_ok());
    assert!(windows_dns::validate_adapter_name("Wi-Fi 2").is_ok());
    assert!(windows_dns::validate_adapter_name("Беспроводная сеть").is_ok());
    assert!(windows_dns::validate_adapter_name("Ethernet #2").is_ok());
    assert!(windows_dns::validate_adapter_name("Ethernet; calc.exe").is_err());
    assert!(windows_dns::validate_adapter_name("Ethernet' -Force").is_err());
    assert!(windows_dns::validate_adapter_name("Ethernet'; calc").is_err());
    assert!(windows_dns::validate_adapter_name("Wi-Fi`whoami`").is_err());
    assert!(windows_dns::validate_adapter_name("a$b").is_err());
    assert!(windows_dns::validate_adapter_name("a\nb").is_err());
    assert!(windows_dns::validate_adapter_name("a\\b").is_err());
    assert!(windows_dns::validate_adapter_name("").is_err());

    assert!(windows_dns::validate_domain_label(".openai.com").is_ok());
    assert!(windows_dns::validate_domain_label("api.openai.com").is_ok());
    assert!(windows_dns::validate_domain_label("openai.com; Invoke-Expression").is_err());
}

async fn spawn_mock_udp_dns(fixed_ip: Ipv4Addr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            let query = &buf[..len];
            if let Ok(resp) = synthesize_a_response(query, fixed_ip, 60) {
                let _ = sock.send_to(&resp, peer).await;
            }
        }
    });
    (addr, handle)
}

async fn spawn_mock_tcp_dns(fixed_ip: Ipv4Addr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let qlen = u16::from_be_bytes(len_buf) as usize;
                let mut qbuf = vec![0u8; qlen];
                if stream.read_exact(&mut qbuf).await.is_err() {
                    return;
                }
                if let Ok(resp) = synthesize_a_response(&qbuf, fixed_ip, 60) {
                    let rlen = (resp.len() as u16).to_be_bytes();
                    let _ = stream.write_all(&rlen).await;
                    let _ = stream.write_all(&resp).await;
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn local_dns_server_returns_fake_ip_for_routed_domain_and_real_answer_for_bypass() {
    let real_bypass_ip = Ipv4Addr::new(93, 184, 216, 34);
    let (mock_addr, mock_handle) = spawn_mock_udp_dns(real_bypass_ip).await;

    let bypass_server = DnsServerConfig {
        id: "mock-bypass".to_string(),
        name: "Mock Bypass".to_string(),
        protocol: DnsProtocol::Udp,
        endpoint: mock_addr.to_string(),
        bootstrap_ips: vec![mock_addr.ip()],
        port: Some(mock_addr.port()),
        sni_override: None,
        use_dpi_desync: false,
        routing_scope: DnsRoutingScope::FallbackOnly,
        built_in: false,
    };

    let smart_server = DnsServerConfig {
        id: "mock-smart".to_string(),
        name: "Mock Smart".to_string(),
        protocol: DnsProtocol::Udp,
        endpoint: mock_addr.to_string(),
        bootstrap_ips: vec![mock_addr.ip()],
        port: Some(mock_addr.port()),
        sni_override: None,
        use_dpi_desync: false,
        routing_scope: DnsRoutingScope::GlobalAiDomains,
        built_in: false,
    };

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let router = Arc::new(DomainDnsRouter::new(
        routing,
        vec![smart_server],
        Some("mock-smart".to_string()),
        DpiStrategy::Off,
        None,
    ));
    router.set_bypass_servers(vec![bypass_server]);

    let fake_table = Arc::new(FakeIpTable::new());
    router.set_fake_ip_table(Some(fake_table.clone()));

    let server = LocalDnsServer::start("127.0.0.1:0".parse().unwrap(), None, router.clone())
        .await
        .unwrap();
    let port = server.port();

    let local_srv = DnsServerConfig {
        id: "local".to_string(),
        name: "Local".to_string(),
        protocol: DnsProtocol::Udp,
        endpoint: format!("127.0.0.1:{port}"),
        bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        port: Some(port),
        sni_override: None,
        use_dpi_desync: false,
        routing_scope: DnsRoutingScope::FallbackOnly,
        built_in: false,
    };

    // 1. Routed AI domain -> Fake-IP in 198.18.0.0/15
    let q_ai = build_query("api.openai.com", RecordType::A).unwrap();
    let resp_ai = exchange_dns(&local_srv, &q_ai, &DpiStrategy::Off, Duration::from_secs(2))
        .await
        .unwrap();
    let (ips_ai, _) = parse_a_aaaa_answers(&resp_ai).unwrap();
    assert_eq!(ips_ai.len(), 1);
    let IpAddr::V4(fake_v4) = ips_ai[0] else {
        panic!("expected IPv4 fake-ip");
    };
    assert!(Ipv4Addr::new(198, 18, 0, 0) <= fake_v4 && fake_v4 <= Ipv4Addr::new(198, 19, 255, 254));
    assert_eq!(
        fake_table.lookup(fake_v4).as_deref(),
        Some("api.openai.com")
    );

    // 2. Bypass `.ru` domain -> forwarded to mock bypass upstream -> real answer
    let q_ru = build_query("example.ru", RecordType::A).unwrap();
    let resp_ru = exchange_dns(&local_srv, &q_ru, &DpiStrategy::Off, Duration::from_secs(2))
        .await
        .unwrap();
    let (ips_ru, _) = parse_a_aaaa_answers(&resp_ru).unwrap();
    assert_eq!(ips_ru, vec![IpAddr::V4(real_bypass_ip)]);

    // 3. Also test TCP transport on LocalDnsServer
    let local_tcp = DnsServerConfig {
        protocol: DnsProtocol::Tcp,
        ..local_srv
    };
    let resp_tcp = exchange_dns(&local_tcp, &q_ru, &DpiStrategy::Off, Duration::from_secs(2))
        .await
        .unwrap();
    let (ips_tcp, _) = parse_a_aaaa_answers(&resp_tcp).unwrap();
    assert_eq!(ips_tcp, vec![IpAddr::V4(real_bypass_ip)]);

    server.shutdown();
    mock_handle.abort();
}

#[tokio::test]
async fn local_dns_server_rejects_non_loopback_bind() {
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let router = Arc::new(DomainDnsRouter::new(
        routing,
        Vec::new(),
        None,
        DpiStrategy::Off,
        None,
    ));
    let res = LocalDnsServer::start("0.0.0.0:0".parse().unwrap(), None, router).await;
    assert!(res.is_err());
}

#[tokio::test]
async fn router_prefers_specific_domains_and_falls_back_on_failure_or_bogus() {
    let custom_ip = Ipv4Addr::new(93, 184, 216, 10);
    let fallback_ip = Ipv4Addr::new(93, 184, 216, 20);
    let sinkhole_ip = Ipv4Addr::new(10, 10, 34, 35);

    let (custom_addr, custom_handle) = spawn_mock_udp_dns(custom_ip).await;
    let (fallback_addr, fallback_handle) = spawn_mock_tcp_dns(fallback_ip).await;
    let (bogus_addr, bogus_handle) = spawn_mock_udp_dns(sinkhole_ip).await;

    let servers = vec![
        DnsServerConfig {
            id: "bogus-primary".to_string(),
            name: "Bogus Primary".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: bogus_addr.to_string(),
            bootstrap_ips: vec![bogus_addr.ip()],
            port: Some(bogus_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        },
        DnsServerConfig {
            id: "specific-claude".to_string(),
            name: "Specific Claude".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: custom_addr.to_string(),
            bootstrap_ips: vec![custom_addr.ip()],
            port: Some(custom_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::SpecificDomains(vec!["claude.ai".to_string()]),
            built_in: false,
        },
        DnsServerConfig {
            id: "fallback-clean".to_string(),
            name: "Fallback Clean".to_string(),
            protocol: DnsProtocol::Tcp,
            endpoint: fallback_addr.to_string(),
            bootstrap_ips: vec![fallback_addr.ip()],
            port: Some(fallback_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: false,
        },
    ];

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let router = DomainDnsRouter::new(
        routing,
        servers,
        Some("bogus-primary".to_string()),
        DpiStrategy::Off,
        None,
    );

    // SpecificDomains wins for claude.ai
    let claude_ips = router.resolve_a("api.claude.ai").await.unwrap();
    assert_eq!(claude_ips, vec![IpAddr::V4(custom_ip)]);

    // GlobalAiDomains tries bogus-primary, detects sinkhole 10.10.34.35, and falls back to fallback-clean
    let openai_ips = router.resolve_a("api.openai.com").await.unwrap();
    assert_eq!(openai_ips, vec![IpAddr::V4(fallback_ip)]);

    let _ = extract_question_name_and_type(&build_query("api.openai.com", RecordType::A).unwrap())
        .unwrap();

    custom_handle.abort();
    fallback_handle.abort();
    bogus_handle.abort();
}

#[tokio::test]
async fn benchmark_classifies_good_bogus_and_dead_servers() {
    let good_ip = Ipv4Addr::new(142, 250, 185, 10);
    let sinkhole_ip = Ipv4Addr::new(10, 10, 34, 35);
    let (good_addr, good_handle) = spawn_mock_udp_dns(good_ip).await;
    let (bogus_addr, bogus_handle) = spawn_mock_udp_dns(sinkhole_ip).await;

    // Bind an unused UDP port and drop it so probes fail fast / dead
    let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    let servers = vec![
        DnsServerConfig {
            id: "good".to_string(),
            name: "Good".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: good_addr.to_string(),
            bootstrap_ips: vec![good_addr.ip()],
            port: Some(good_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        },
        DnsServerConfig {
            id: "bogus".to_string(),
            name: "Bogus".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: bogus_addr.to_string(),
            bootstrap_ips: vec![bogus_addr.ip()],
            port: Some(bogus_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        },
        DnsServerConfig {
            id: "dead".to_string(),
            name: "Dead".to_string(),
            protocol: DnsProtocol::Tcp,
            endpoint: dead_addr.to_string(),
            bootstrap_ips: vec![dead_addr.ip()],
            port: Some(dead_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        },
    ];

    let rows = run_dns_benchmark(&servers, &DpiStrategy::Off, false, |_| {}).await;
    assert_eq!(rows.len(), 3);

    let good_row = rows.iter().find(|r| r.server_id == "good").unwrap();
    assert_eq!(good_row.verdict, DnsVerdict::Good);
    assert!(!good_row.bogus);
    assert!((good_row.availability - 1.0).abs() < f32::EPSILON);

    let bogus_row = rows.iter().find(|r| r.server_id == "bogus").unwrap();
    assert_eq!(bogus_row.verdict, DnsVerdict::Bogus);
    assert!(bogus_row.bogus);

    let dead_row = rows.iter().find(|r| r.server_id == "dead").unwrap();
    assert_eq!(dead_row.verdict, DnsVerdict::Dead);
    assert_eq!(dead_row.availability, 0.0);

    good_handle.abort();
    bogus_handle.abort();
}

async fn spawn_mock_udp_status_dns(
    rcode: ResponseCode,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
            hits_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(resp) = synthesize_status_response(&buf[..len], rcode) {
                let _ = sock.send_to(&resp, peer).await;
            }
        }
    });
    (addr, hits, handle)
}

#[tokio::test]
async fn router_fails_over_on_servfail_and_refused_without_caching() {
    let healthy_ip = Ipv4Addr::new(93, 184, 216, 42);
    let (servfail_addr, servfail_hits, servfail_handle) =
        spawn_mock_udp_status_dns(ResponseCode::ServFail).await;
    let (refused_addr, refused_hits, refused_handle) =
        spawn_mock_udp_status_dns(ResponseCode::Refused).await;
    let (healthy_addr, healthy_handle) = spawn_mock_udp_dns(healthy_ip).await;

    let servers = vec![
        DnsServerConfig {
            id: "servfail-primary".to_string(),
            name: "ServFail".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: servfail_addr.to_string(),
            bootstrap_ips: vec![servfail_addr.ip()],
            port: Some(servfail_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        },
        DnsServerConfig {
            id: "refused-fallback".to_string(),
            name: "Refused".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: refused_addr.to_string(),
            bootstrap_ips: vec![refused_addr.ip()],
            port: Some(refused_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: false,
        },
        DnsServerConfig {
            id: "healthy-fallback".to_string(),
            name: "Healthy".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: healthy_addr.to_string(),
            bootstrap_ips: vec![healthy_addr.ip()],
            port: Some(healthy_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: false,
        },
    ];

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let router = DomainDnsRouter::new(
        routing,
        servers,
        Some("servfail-primary".to_string()),
        DpiStrategy::Off,
        None,
    );

    // First query skips ServFail and Refused, succeeds on Healthy
    let ips = router.resolve_a("api.openai.com").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(healthy_ip)]);
    assert_eq!(servfail_hits.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(refused_hits.load(std::sync::atomic::Ordering::Relaxed), 1);

    // Second query hits cache of Healthy (ServFail/Refused were never cached or re-queried)
    let ips2 = router.resolve_a("api.openai.com").await.unwrap();
    assert_eq!(ips2, vec![IpAddr::V4(healthy_ip)]);
    assert_eq!(servfail_hits.load(std::sync::atomic::Ordering::Relaxed), 1);

    servfail_handle.abort();
    refused_handle.abort();
    healthy_handle.abort();
}

#[tokio::test]
async fn benchmark_excludes_servfail_and_refused_from_good_verdict() {
    let (servfail_addr, _, servfail_handle) =
        spawn_mock_udp_status_dns(ResponseCode::ServFail).await;
    let (refused_addr, _, refused_handle) = spawn_mock_udp_status_dns(ResponseCode::Refused).await;

    let servers = vec![
        DnsServerConfig {
            id: "servfail".to_string(),
            name: "ServFail".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: servfail_addr.to_string(),
            bootstrap_ips: vec![servfail_addr.ip()],
            port: Some(servfail_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        },
        DnsServerConfig {
            id: "refused".to_string(),
            name: "Refused".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: refused_addr.to_string(),
            bootstrap_ips: vec![refused_addr.ip()],
            port: Some(refused_addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        },
    ];

    let rows = run_dns_benchmark(&servers, &DpiStrategy::Off, false, |_| {}).await;
    for row in rows {
        assert_eq!(row.verdict, DnsVerdict::Dead);
        assert_eq!(row.availability, 0.0);
        assert_eq!(row.rtt_median_ms, None);
    }

    servfail_handle.abort();
    refused_handle.abort();
}

#[tokio::test]
async fn router_applies_fake_ip_only_for_proxy_and_skips_for_smart_dns() {
    let real_smart_dns_ip = Ipv4Addr::new(93, 184, 216, 77);
    let (smart_addr, smart_handle) = spawn_mock_udp_dns(real_smart_dns_ip).await;

    let mut cfg = RoutingConfig::default();
    cfg.smart_dns_domains
        .push(DomainRule::suffix("smartonly.example"));

    let smart_server = DnsServerConfig {
        id: "smart-srv".to_string(),
        name: "Smart DNS".to_string(),
        protocol: DnsProtocol::Udp,
        endpoint: smart_addr.to_string(),
        bootstrap_ips: vec![smart_addr.ip()],
        port: Some(smart_addr.port()),
        sni_override: None,
        use_dpi_desync: false,
        routing_scope: DnsRoutingScope::GlobalAiDomains,
        built_in: false,
    };

    let router = DomainDnsRouter::new(
        Arc::new(RwLock::new(cfg)),
        vec![smart_server],
        Some("smart-srv".to_string()),
        DpiStrategy::Off,
        None,
    );
    let fake_table = Arc::new(FakeIpTable::new());
    router.set_fake_ip_table(Some(fake_table.clone()));

    // RouteAction::Proxy -> Fake-IP in 198.18.0.0/15
    let proxy_ips = router.resolve_a("api.openai.com").await.unwrap();
    assert_eq!(proxy_ips.len(), 1);
    let IpAddr::V4(fake_v4) = proxy_ips[0] else {
        panic!("expected IPv4 fake-ip");
    };
    assert!(Ipv4Addr::new(198, 18, 0, 0) <= fake_v4 && fake_v4 <= Ipv4Addr::new(198, 19, 255, 254));
    assert_eq!(
        fake_table.lookup(fake_v4).as_deref(),
        Some("api.openai.com")
    );

    // RouteAction::SmartDns -> Real Smart DNS answer, NOT Fake-IP
    let smart_ips = router.resolve_a("api.smartonly.example").await.unwrap();
    assert_eq!(smart_ips, vec![IpAddr::V4(real_smart_dns_ip)]);

    smart_handle.abort();
}

#[tokio::test]
async fn router_clear_cache_evicts_cached_entries() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let answer_ip = Ipv4Addr::new(93, 184, 216, 88);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, peer)) = sock.recv_from(&mut buf).await {
                hits_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Ok(resp) = synthesize_a_response(&buf[..len], answer_ip, 300) {
                    let _ = sock.send_to(&resp, peer).await;
                }
            }
        });

        let smart_server = DnsServerConfig {
            id: "counting-smart".to_string(),
            name: "Counting Smart".to_string(),
            protocol: DnsProtocol::Udp,
            endpoint: addr.to_string(),
            bootstrap_ips: vec![addr.ip()],
            port: Some(addr.port()),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        };

        let router = DomainDnsRouter::new(
            Arc::new(RwLock::new(RoutingConfig::default())),
            vec![smart_server],
            Some("counting-smart".to_string()),
            DpiStrategy::Off,
            None,
        );

        let ips1 = router.resolve_a("api.openai.com").await.unwrap();
        assert_eq!(ips1, vec![IpAddr::V4(answer_ip)]);
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

        // Second lookup should hit cache without touching upstream.
        let ips2 = router.resolve_a("api.openai.com").await.unwrap();
        assert_eq!(ips2, vec![IpAddr::V4(answer_ip)]);
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 1);

        // Clearing cache forces a fresh upstream query.
        router.clear_cache();
        let ips3 = router.resolve_a("api.openai.com").await.unwrap();
        assert_eq!(ips3, vec![IpAddr::V4(answer_ip)]);
        assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 2);

        handle.abort();
    })
    .await
    .expect("test timed out");
}

#[test]
fn load_latest_snapshot_reads_newest_valid_snapshot_file() {
    let dir = tempfile::tempdir().unwrap();
    assert!(windows_dns::load_latest_snapshot(dir.path()).is_none());

    let older = windows_dns::NrptSnapshot {
        id: "snap-older".to_string(),
        created_at_unix_ms: 100,
        reg_backup_path: None,
        adapters: vec![],
    };
    let newer = windows_dns::NrptSnapshot {
        id: "snap-newer".to_string(),
        created_at_unix_ms: 500,
        reg_backup_path: None,
        adapters: vec![windows_dns::AdapterDnsBackup {
            interface_alias: "Ethernet".to_string(),
            interface_index: 5,
            ipv4_servers: vec!["1.1.1.1".to_string()],
            ipv6_servers: vec![],
        }],
    };
    std::fs::write(
        dir.path().join("snapshot-100.json"),
        serde_json::to_vec(&older).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.path().join("broken-999.json"), b"{not-json").unwrap();
    std::fs::write(
        dir.path().join("snapshot-500.json"),
        serde_json::to_vec(&newer).unwrap(),
    )
    .unwrap();

    let loaded = windows_dns::load_latest_snapshot(dir.path()).unwrap();
    assert_eq!(loaded.id, "snap-newer");
    assert_eq!(loaded.adapters.len(), 1);
}

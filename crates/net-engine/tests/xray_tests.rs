use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use agent_ai_proxy_core::{DpiStrategy, LogRingBuffer, XrayProtocol, XraySummary};
use agent_ai_proxy_net_engine::NetError;
use agent_ai_proxy_net_engine::upstream::{UpstreamTarget, dial_upstream};
use agent_ai_proxy_net_engine::xray_config::build_xray_json;
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::{
    XraySecurity, XrayTransport, parse_share_uri, parse_subscription_payload,
};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn parses_vless_reality_vision_and_builds_valid_xray_json() {
    let uri = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=TEST_PBK_VALUE&sid=a1b2c3d4&type=tcp#DE-Reality";
    let parsed = parse_share_uri(uri).unwrap();
    assert_eq!(parsed.protocol, XrayProtocol::Vless);
    assert_eq!(parsed.host, "203.0.113.10");
    assert_eq!(parsed.port, 443);
    assert_eq!(parsed.remark.as_deref(), Some("DE-Reality"));
    assert_eq!(parsed.transport, XrayTransport::Tcp);

    let summary = XraySummary::from(&parsed);
    assert_eq!(summary.transport, "tcp");
    assert_eq!(summary.security, "reality");
    assert_eq!(summary.sni.as_deref(), Some("www.microsoft.com"));

    let cfg = build_xray_json(&parsed, 19081).unwrap();
    assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(cfg["inbounds"][0]["port"], 19081);
    assert_eq!(cfg["outbounds"][0]["protocol"], "vless");
    assert_eq!(
        cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["flow"],
        "xtls-rprx-vision"
    );
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["security"], "reality");
    assert_eq!(
        cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
        "TEST_PBK_VALUE"
    );
    assert_eq!(
        cfg["outbounds"][0]["streamSettings"]["realitySettings"]["shortId"],
        "a1b2c3d4"
    );
}

#[test]
fn parses_vless_xhttp_and_grpc_transports() {
    let xhttp = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&mode=packet-up&path=%2Fapi&host=cdn.example.com&security=tls&sni=cdn.example.com&extra=%7B%22xPaddingBytes%22%3A%22100-500%22%7D#XHTTP";
    let cfg = build_xray_json(&parse_share_uri(xhttp).unwrap(), 19082).unwrap();
    assert_eq!(cfg["outbounds"][0]["streamSettings"]["network"], "xhttp");
    assert_eq!(
        cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["mode"],
        "packet-up"
    );
    assert_eq!(
        cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["path"],
        "/api"
    );
    assert_eq!(
        cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["host"],
        "cdn.example.com"
    );
    assert_eq!(
        cfg["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"],
        "100-500"
    );

    let grpc = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=grpc&serviceName=tun&mode=multi&security=reality&sni=yahoo.com&pbk=PBK&fp=firefox#gRPC";
    let gcfg = build_xray_json(&parse_share_uri(grpc).unwrap(), 19083).unwrap();
    assert_eq!(gcfg["outbounds"][0]["streamSettings"]["network"], "grpc");
    assert_eq!(
        gcfg["outbounds"][0]["streamSettings"]["grpcSettings"]["serviceName"],
        "tun"
    );
    assert_eq!(
        gcfg["outbounds"][0]["streamSettings"]["grpcSettings"]["multiMode"],
        true
    );
}

#[test]
fn parses_vless_ws_httpupgrade_and_splithttp() {
    let ws = "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:8443?type=ws&path=%2Fws&host=ws.example.com&security=tls&sni=ws.example.com&alpn=h2,http%2F1.1&allowInsecure=1#WS-IPv6";
    let parsed_ws = parse_share_uri(ws).unwrap();
    assert_eq!(parsed_ws.host, "2001:db8::1");
    assert_eq!(parsed_ws.port, 8443);
    assert_eq!(
        parsed_ws.security,
        XraySecurity::Tls {
            sni: Some("ws.example.com".to_string()),
            fp: None,
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
            allow_insecure: true,
        }
    );
    let ws_cfg = build_xray_json(&parsed_ws, 19084).unwrap();
    assert_eq!(ws_cfg["outbounds"][0]["streamSettings"]["network"], "ws");
    assert_eq!(
        ws_cfg["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
        "/ws"
    );
    assert_eq!(
        ws_cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"],
        true
    );

    let hu = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=httpupgrade&path=%2Fhup&host=hu.example.com&security=tls&sni=hu.example.com#HUP";
    let hu_cfg = build_xray_json(&parse_share_uri(hu).unwrap(), 19085).unwrap();
    assert_eq!(
        hu_cfg["outbounds"][0]["streamSettings"]["network"],
        "httpupgrade"
    );
    assert_eq!(
        hu_cfg["outbounds"][0]["streamSettings"]["httpupgradeSettings"]["path"],
        "/hup"
    );

    let split = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=splithttp&path=%2Fsplit&security=none#Split";
    let split_cfg = build_xray_json(&parse_share_uri(split).unwrap(), 19086).unwrap();
    assert_eq!(
        split_cfg["outbounds"][0]["streamSettings"]["network"],
        "xhttp"
    );
}

#[test]
fn parses_vmess_trojan_and_shadowsocks_uris() {
    let vmess_json = r#"{"v":"2","ps":"VMess-WS","add":"vmess.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.vmess.example.com","path":"/vm","tls":"tls","sni":"cdn.vmess.example.com","fp":"chrome"}"#;
    let vmess_uri = format!(
        "vmess://{}",
        base64::engine::general_purpose::STANDARD.encode(vmess_json.as_bytes())
    );
    let vmess_parsed = parse_share_uri(&vmess_uri).unwrap();
    assert_eq!(vmess_parsed.protocol, XrayProtocol::Vmess);
    let vmess_cfg = build_xray_json(&vmess_parsed, 19087).unwrap();
    assert_eq!(vmess_cfg["outbounds"][0]["protocol"], "vmess");
    assert_eq!(
        vmess_cfg["outbounds"][0]["settings"]["vnext"][0]["users"][0]["security"],
        "auto"
    );
    assert_eq!(
        vmess_cfg["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
        "/vm"
    );

    let trojan_uri = "trojan://secret-pass@trojan.example.com:443?sni=trojan.example.com&type=grpc&serviceName=tr#Trojan";
    let trojan_parsed = parse_share_uri(trojan_uri).unwrap();
    assert_eq!(trojan_parsed.protocol, XrayProtocol::Trojan);
    let trojan_cfg = build_xray_json(&trojan_parsed, 19088).unwrap();
    assert_eq!(trojan_cfg["outbounds"][0]["protocol"], "trojan");
    assert_eq!(
        trojan_cfg["outbounds"][0]["settings"]["servers"][0]["password"],
        "secret-pass"
    );
    assert_eq!(
        trojan_cfg["outbounds"][0]["streamSettings"]["security"],
        "tls"
    );

    let ss_userinfo =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"2022-blake3-aes-128-gcm:ss-pass");
    let ss_uri = format!("ss://{ss_userinfo}@ss.example.com:8388#SS-2022");
    let ss_parsed = parse_share_uri(&ss_uri).unwrap();
    assert_eq!(ss_parsed.protocol, XrayProtocol::Shadowsocks);
    let ss_cfg = build_xray_json(&ss_parsed, 19089).unwrap();
    assert_eq!(ss_cfg["outbounds"][0]["protocol"], "shadowsocks");
    assert_eq!(
        ss_cfg["outbounds"][0]["settings"]["servers"][0]["method"],
        "2022-blake3-aes-128-gcm"
    );
}

#[test]
fn decodes_base64_subscription_payload() {
    let raw = [
        "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=reality&sni=example.com&pbk=PBK1#One",
        "trojan://pass@2.2.2.2:443?sni=two.example.com#Two",
        "invalid://not-supported",
    ]
    .join("\n");
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    let results = parse_subscription_payload(&b64);
    assert_eq!(results.len(), 3);
    assert!(results[0].is_ok());
    assert!(results[1].is_ok());
    assert!(results[2].is_err());
}

#[test]
fn rejects_malformed_vless_reality_missing_pbk_or_bad_extra_json() {
    let bad_reality =
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=example.com";
    assert!(parse_share_uri(bad_reality).is_err());

    let missing_sni =
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&pbk=TEST_PBK";
    assert!(parse_share_uri(missing_sni).is_err());

    let bad_extra =
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=xhttp&extra=not-json";
    assert!(parse_share_uri(bad_extra).is_err());
}

#[test]
fn rejects_crlf_and_control_characters_in_fields() {
    let crlf_sni = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&sni=bad%0d%0a.example.com";
    assert!(matches!(
        parse_share_uri(crlf_sni),
        Err(NetError::InvalidTarget(_))
    ));

    let crlf_path =
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=ws&path=%2Fws%0aInjected";
    assert!(matches!(
        parse_share_uri(crlf_path),
        Err(NetError::InvalidTarget(_))
    ));

    let crlf_host_hdr = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=xhttp&host=evil%0d%0aX-Injected:1";
    assert!(matches!(
        parse_share_uri(crlf_host_hdr),
        Err(NetError::InvalidTarget(_))
    ));
}

#[test]
fn xray_outbound_debug_redacts_secrets() {
    let uri = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&sni=www.microsoft.com&pbk=SUPER_SECRET_PBK&sid=deadbeef#Test";
    let parsed = parse_share_uri(uri).unwrap();
    let dbg = format!("{parsed:?}");
    assert!(!dbg.contains("11111111-2222-3333-4444-555555555555"));
    assert!(!dbg.contains("SUPER_SECRET_PBK"));
    assert!(!dbg.contains("deadbeef"));
}

#[test]
fn supervisor_rejects_unpinned_or_missing_xray_binary() {
    let uri = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&sni=www.microsoft.com&pbk=TEST_PBK#Test";
    let parsed = parse_share_uri(uri).unwrap();

    let missing = Path::new("Z:/nonexistent/xray.exe");
    assert!(XraySupervisor::start(missing, &parsed, false, None).is_err());

    let dir = tempfile::tempdir().unwrap();
    let fake_bin = dir.path().join("xray.exe");
    std::fs::write(&fake_bin, b"not-real-xray-binary").unwrap();
    let err = XraySupervisor::start(&fake_bin, &parsed, false, None);
    assert!(err.is_err());
}

fn compile_mock_xray(dir: &Path) -> PathBuf {
    let src = dir.join("mock_xray.rs");
    let exe = dir.join("mock_xray.exe");
    let code = r#"
use std::io::{self, Read};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

fn extract_port(json: &str) -> u16 {
    if let Some(idx) = json.find("\"port\":") {
        let rest = &json[idx + 7..];
        let digits: String = rest
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(p) = digits.parse::<u16>() {
            return p;
        }
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.get(1).map(String::as_str), Some("run"));
    assert_eq!(args.get(2).map(String::as_str), Some("-c"));
    assert_eq!(args.get(3).map(String::as_str), Some("stdin:"));

    let mut cfg = String::new();
    io::stdin().read_to_string(&mut cfg).unwrap();
    let port = extract_port(&cfg);
    assert!(port > 0, "expected valid port in stdin config");

    eprintln!("xray boot vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?pbk=SECRET_PBK_LEAK&sid=beef");

    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    for stream in listener.incoming() {
        if stream.is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
}
"#;
    std::fs::write(&src, code).unwrap();
    let status = Command::new("rustc")
        .arg("--edition=2024")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .status()
        .expect("rustc must be available to compile mock sidecar in tests");
    assert!(status.success(), "mock_xray compilation failed");
    exe
}

#[test]
fn supervisor_starts_mock_sidecar_via_stdin_redacts_logs_and_stops_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mock_bin = compile_mock_xray(dir.path());
    let uri = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&sni=www.microsoft.com&pbk=TEST_PBK#Test";
    let parsed = parse_share_uri(uri).unwrap();
    let logger = Arc::new(LogRingBuffer::new(64));

    let mut sup = XraySupervisor::start(&mock_bin, &parsed, true, Some(logger.clone())).unwrap();
    assert!(sup.socks_port() > 0);
    assert!(sup.is_alive());

    // Give the stderr reader thread a brief moment to flush the log line
    std::thread::sleep(Duration::from_millis(100));
    let entries = logger.snapshot();
    assert!(
        entries.iter().any(|e| e.message.contains("xray boot")),
        "expected redacted xray stderr line in LogRingBuffer"
    );
    for e in &entries {
        assert!(!e.message.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!e.message.contains("SECRET_PBK_LEAK"));
    }

    sup.stop();
    assert!(!sup.is_alive());
}

#[tokio::test]
async fn upstream_xray_dials_loopback_socks5h() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut greet = [0u8; 3];
        sock.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x01, 0x00]);
        sock.write_all(&[0x05, 0x00]).await.unwrap();

        let mut head = [0u8; 4];
        sock.read_exact(&mut head).await.unwrap();
        assert_eq!(head[0], 0x05);
        assert_eq!(head[1], 0x01);
        assert_eq!(head[3], 0x03); // Socks5h remote DNS domain ATYP
        let mut len = [0u8; 1];
        sock.read_exact(&mut len).await.unwrap();
        let mut domain = vec![0u8; len[0] as usize];
        sock.read_exact(&mut domain).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&domain), "api.openai.com");
        let mut port_buf = [0u8; 2];
        sock.read_exact(&mut port_buf).await.unwrap();
        assert_eq!(u16::from_be_bytes(port_buf), 443);

        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        sock.write_all(b"pong").await.unwrap();
    });

    let mut stream: Box<dyn agent_ai_proxy_net_engine::upstream::AsyncReadWrite> = dial_upstream(
        &UpstreamTarget::Xray { socks_port },
        "api.openai.com",
        443,
        &DpiStrategy::Off,
        Duration::from_secs(2),
    )
    .await
    .unwrap();

    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    server.await.unwrap();
}

#[test]
fn warp_hop2_xray_json_and_companion_supervisor_stop_atomically() {
    use agent_ai_proxy_net_engine::warp::WarpAccountRecord;
    use agent_ai_proxy_net_engine::xray_config::build_warp_hop2_xray_json;

    let acc = WarpAccountRecord {
        private_key: "TEST_HOP2_PRIVKEY".to_string(),
        peer_public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=".to_string(),
        address_v4: "172.16.0.2/32".to_string(),
        address_v6: "2606:4700:110:8000::2/128".to_string(),
        reserved: [11, 22, 33],
        last_good_endpoint: None,
    };

    let json = build_warp_hop2_xray_json(&acc, "162.159.193.1:2408", 19101, 19102);
    assert_eq!(json["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(json["inbounds"][0]["port"], 19102);
    assert_eq!(json["outbounds"][0]["protocol"], "wireguard");
    assert_eq!(json["outbounds"][0]["settings"]["mtu"], 1220);
    assert_eq!(
        json["outbounds"][0]["settings"]["reserved"],
        serde_json::json!([11, 22, 33])
    );
    assert_eq!(
        json["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
        "hop1"
    );
    assert_eq!(json["outbounds"][1]["tag"], "hop1");
    assert_eq!(json["outbounds"][1]["protocol"], "socks");
    assert_eq!(
        json["outbounds"][1]["settings"]["servers"][0]["port"],
        19101
    );

    // Verify companion lifecycle: Hop 2 wraps Hop 1 and stop() terminates both cleanly.
    let dir = tempfile::tempdir().unwrap();
    let mock_bin = compile_mock_xray(dir.path());
    let uri = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&sni=www.microsoft.com&pbk=TEST_PBK#Hop1";
    let parsed = parse_share_uri(uri).unwrap();
    let hop1 = XraySupervisor::start(&mock_bin, &parsed, true, None).unwrap();
    let hop1_port = hop1.socks_port();
    assert!(hop1.is_alive());

    let mut hop2 = XraySupervisor::start_raw_json_with_companion(
        &mock_bin,
        |local_port| {
            Ok(build_warp_hop2_xray_json(
                &acc,
                "162.159.193.1:2408",
                hop1_port,
                local_port,
            ))
        },
        Some(hop1),
        true,
        None,
    )
    .unwrap();
    assert!(hop2.has_companion());
    assert!(hop2.is_alive());
    assert_ne!(hop2.socks_port(), hop1_port);

    hop2.stop();
    assert!(!hop2.is_alive());
    assert!(!hop2.has_companion());
    // Hop 1 loopback port must no longer accept connections after atomic stop.
    assert!(
        std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], hop1_port)),
            Duration::from_millis(200),
        )
        .is_err()
    );
}

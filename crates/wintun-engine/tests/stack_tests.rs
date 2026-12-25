use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use agent_ai_proxy_dns_engine::FakeIpTable;
use agent_ai_proxy_wintun_engine::{
    PacketDecision, SplitTunConfig, TUN_MTU, TunStack, TunStatsCounters, WINTUN_ADAPTER_NAME,
    WINTUN_ROUTE_PREFIX, WintunRouter, build_icmp_port_unreachable, handle_ipv4_packet,
    handle_ipv4_packet_with_pid_lookup, netsh_cleanup_commands, netsh_configure_commands,
    netsh_set_route_command, resolve_tcp_v4_owner_exe,
};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as SmolTcpBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = header.as_chunks::<2>();
    for &[a, b] in chunks {
        sum += u16::from_be_bytes([a, b]) as u32;
    }
    if let Some(&rem) = remainder.first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for &[a, b] in src.octets().as_chunks::<2>().0 {
        sum += u16::from_be_bytes([a, b]) as u32;
    }
    for &[a, b] in dst.octets().as_chunks::<2>().0 {
        sum += u16::from_be_bytes([a, b]) as u32;
    }
    sum += proto as u32;
    sum += payload.len() as u32;

    let (chunks, remainder) = payload.as_chunks::<2>();
    for &[a, b] in chunks {
        sum += u16::from_be_bytes([a, b]) as u32;
    }
    if let Some(&rem) = remainder.first() {
        sum += (rem as u32) << 8;
    }

    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let udp_csum = pseudo_header_checksum(src_ip, dst_ip, 17, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());

    pkt
}

fn build_ipv4_tcp_syn(src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16) -> Vec<u8> {
    let total_len = 40;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&1u32.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = 0x02; // SYN
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
    let tcp_csum = pseudo_header_checksum(src_ip, dst_ip, 6, &pkt[20..]);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());

    pkt
}

#[test]
fn udp_443_to_fake_ip_is_dropped_to_force_tcp_fallback() {
    let table = FakeIpTable::new();
    let dst = table.assign("gemini.google.com");
    let pkt = build_ipv4_udp_packet(Ipv4Addr::new(198, 18, 0, 1), 54321, dst, 443, b"quic-init");
    assert_eq!(
        handle_ipv4_packet(&pkt, &table, None),
        PacketDecision::DropQuicWithIcmp
    );
}

#[test]
fn tcp_443_to_fake_ip_maps_back_to_domain_and_ignores_non_fake_ips() {
    let table = FakeIpTable::new();
    let dst = table.assign("api.openai.com");
    let routed = build_ipv4_tcp_syn(Ipv4Addr::new(198, 18, 0, 1), 55000, dst, 443);
    assert_eq!(
        handle_ipv4_packet(&routed, &table, None),
        PacketDecision::RelayTcp {
            domain: "api.openai.com".into(),
            port: 443
        }
    );
    let regular = build_ipv4_tcp_syn(
        Ipv4Addr::new(192, 168, 1, 5),
        55001,
        Ipv4Addr::new(77, 88, 55, 242),
        443,
    );
    assert_eq!(
        handle_ipv4_packet(&regular, &table, None),
        PacketDecision::Ignore
    );
}

#[test]
fn pid_allowlist_relays_matching_exe_and_bypasses_others() {
    let table = FakeIpTable::new();
    let dst = table.assign("claude.ai");
    let pkt = build_ipv4_tcp_syn(Ipv4Addr::new(198, 18, 0, 1), 56000, dst, 443);
    let allowed = vec!["claude.exe".to_string(), "Cursor.exe".to_string()];

    let matching =
        handle_ipv4_packet_with_pid_lookup(&pkt, &table, Some(&allowed), |_, _, _, _| {
            Some("Claude.exe".to_string())
        });
    assert_eq!(
        matching,
        PacketDecision::RelayTcp {
            domain: "claude.ai".into(),
            port: 443
        }
    );

    let non_matching =
        handle_ipv4_packet_with_pid_lookup(&pkt, &table, Some(&allowed), |_, _, _, _| {
            Some("chrome.exe".to_string())
        });
    assert_eq!(
        non_matching,
        PacketDecision::BypassDirect {
            domain: "claude.ai".into(),
            port: 443
        }
    );
}

#[test]
fn default_mode_excludes_browsers_and_relays_ai_processes() {
    let table = FakeIpTable::new();
    let dst = table.assign("api.openai.com");
    let pkt = build_ipv4_tcp_syn(Ipv4Addr::new(198, 18, 0, 1), 56100, dst, 443);

    for browser in [
        "chrome.exe",
        "Opera_GX.exe",
        "msedge.exe",
        "firefox.exe",
        "discord.exe",
    ] {
        let decision = handle_ipv4_packet_with_pid_lookup(&pkt, &table, None, |_, _, _, _| {
            Some(browser.to_string())
        });
        assert_eq!(
            decision,
            PacketDecision::BypassDirect {
                domain: "api.openai.com".into(),
                port: 443
            },
            "expected `{browser}` to bypass Split-TUN by default"
        );
    }

    for ai_app in [
        Some("codex.exe"),
        Some("Antigravity.exe"),
        Some("language_server_windows_x64.exe"),
        None,
    ] {
        let decision = handle_ipv4_packet_with_pid_lookup(&pkt, &table, None, |_, _, _, _| {
            ai_app.map(str::to_string)
        });
        assert_eq!(
            decision,
            PacketDecision::RelayTcp {
                domain: "api.openai.com".into(),
                port: 443
            },
            "expected `{ai_app:?}` to relay through Split-TUN by default"
        );
    }
}

#[test]
fn pid_filter_supports_wildcards_and_exclusions() {
    let table = FakeIpTable::new();
    let dst = table.assign("cloudcode-pa.googleapis.com");
    let pkt = build_ipv4_tcp_syn(Ipv4Addr::new(198, 18, 0, 1), 56200, dst, 443);

    let wildcard_allow = vec!["language_server*.exe".to_string(), "codex*.exe".to_string()];
    assert_eq!(
        handle_ipv4_packet_with_pid_lookup(&pkt, &table, Some(&wildcard_allow), |_, _, _, _| {
            Some("C:\\Program Files\\Antigravity\\language_server_windows_x64.exe".to_string())
        }),
        PacketDecision::RelayTcp {
            domain: "cloudcode-pa.googleapis.com".into(),
            port: 443
        }
    );

    let exclude_only = vec!["!docker.exe".to_string()];
    assert_eq!(
        handle_ipv4_packet_with_pid_lookup(&pkt, &table, Some(&exclude_only), |_, _, _, _| {
            Some("docker.exe".to_string())
        }),
        PacketDecision::BypassDirect {
            domain: "cloudcode-pa.googleapis.com".into(),
            port: 443
        }
    );
    assert_eq!(
        handle_ipv4_packet_with_pid_lookup(&pkt, &table, Some(&exclude_only), |_, _, _, _| {
            Some("codex.exe".to_string())
        }),
        PacketDecision::RelayTcp {
            domain: "cloudcode-pa.googleapis.com".into(),
            port: 443
        }
    );
}

#[test]
fn router_rejects_bare_or_missing_wintun_dll_path() {
    let table = Arc::new(FakeIpTable::new());
    let bare = SplitTunConfig {
        wintun_dll: PathBuf::from("wintun.dll"),
        expected_sha256: None,
        bridge_port: 18080,
        allowed_exe_names: None,
        allow_non443_udp_socks_port: None,
    };
    assert!(WintunRouter::start(bare, table.clone()).is_err());

    let dir = tempfile::tempdir().expect("tempdir");
    let missing = SplitTunConfig {
        wintun_dll: dir.path().join("wintun.dll"),
        expected_sha256: None,
        bridge_port: 18080,
        allowed_exe_names: None,
        allow_non443_udp_socks_port: None,
    };
    assert!(WintunRouter::start(missing, table).is_err());
}

#[test]
fn icmp_port_unreachable_has_type3_code3_and_valid_checksums() {
    let dst = Ipv4Addr::new(198, 18, 0, 10);
    let src = Ipv4Addr::new(198, 18, 0, 1);
    let udp = build_ipv4_udp_packet(src, 44444, dst, 443, b"quic-client-hello");

    let icmp = build_icmp_port_unreachable(&udp).expect("icmp packet");
    assert_eq!(icmp[9], 1); // ICMP
    assert_eq!(&icmp[12..16], &dst.octets());
    assert_eq!(&icmp[16..20], &src.octets());
    assert_eq!(ipv4_checksum(&icmp[..20]), 0);

    assert_eq!(icmp[20], 3); // Type 3: Destination Unreachable
    assert_eq!(icmp[21], 3); // Code 3: Port Unreachable
    assert_eq!(ipv4_checksum(&icmp[20..]), 0);
}

#[test]
fn netsh_routes_never_install_default_gateway_only_fake_ip_cidr() {
    let setup = netsh_configure_commands(WINTUN_ADAPTER_NAME);
    let fallback = netsh_set_route_command(WINTUN_ADAPTER_NAME);
    let cleanup = netsh_cleanup_commands(WINTUN_ADAPTER_NAME);

    let all_args: Vec<String> = setup
        .into_iter()
        .chain(std::iter::once(fallback))
        .chain(cleanup)
        .flatten()
        .collect();
    assert!(
        all_args.iter().all(|a| !a.contains("0.0.0.0/0")),
        "0.0.0.0/0 must NEVER appear in split-tunnel route commands"
    );
    assert!(
        all_args.iter().any(|a| a.contains(WINTUN_ROUTE_PREFIX)),
        "expected 198.18.0.0/15 Fake-IP route prefix"
    );
}

#[test]
fn resolve_tcp_v4_owner_exe_identifies_live_loopback_socket_process() {
    let listener = StdTcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("bind");
    let server_addr = listener.local_addr().expect("local_addr");
    let client = StdTcpStream::connect(server_addr).expect("connect");
    let client_addr = client.local_addr().expect("client local_addr");
    let _accepted = listener.accept().expect("accept");

    let (local_v4, remote_v4) = match (client_addr.ip(), server_addr.ip()) {
        (std::net::IpAddr::V4(l), std::net::IpAddr::V4(r)) => (l, r),
        _ => unreachable!("loopback ipv4"),
    };

    let exe = resolve_tcp_v4_owner_exe(local_v4, client_addr.port(), remote_v4, server_addr.port());
    let exe_name = exe.expect("current test process exe should resolve");
    if cfg!(windows) {
        assert!(
            exe_name.to_ascii_lowercase().ends_with(".exe"),
            "expected .exe basename, got `{exe_name}`"
        );
    } else {
        assert!(
            !exe_name.is_empty() && exe_name.contains("stack_tests"),
            "expected stack_tests basename, got `{exe_name}`"
        );
    }
}

struct MockClientDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct MockRx(Vec<u8>);
impl RxToken for MockRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MockTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for MockTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for MockClientDevice {
    type RxToken<'a> = MockRx;
    type TxToken<'a> = MockTx<'a>;

    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let p = self.rx.pop_front()?;
        Some((MockRx(p), MockTx(&mut self.tx)))
    }

    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MockTx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = TUN_MTU;
        caps
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tun_stack_relays_tcp_through_connect_bridge_and_drops_quic_with_icmp() {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .expect("bind mock bridge");
    let bridge_port = listener.local_addr().expect("addr").port();

    let bridge_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = stream.read(&mut tmp).await.expect("read CONNECT");
            assert!(n > 0, "unexpected EOF waiting for CONNECT");
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req = String::from_utf8_lossy(&buf);
        assert!(
            req.starts_with("CONNECT api.openai.com:443 HTTP/1.1"),
            "unexpected CONNECT line: {req}"
        );

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .expect("write 200");

        let mut payload = [0u8; 64];
        let n = stream.read(&mut payload).await.expect("read tunnel data");
        stream
            .write_all(&payload[..n])
            .await
            .expect("echo tunnel data");
    });

    let fake_ip = Arc::new(FakeIpTable::new());
    let dst_ip = fake_ip.assign("api.openai.com");
    let stats = Arc::new(TunStatsCounters::default());
    let rt_handle = tokio::runtime::Handle::current();

    let mut stack = TunStack::new(
        bridge_port,
        Arc::clone(&fake_ip),
        None,
        None,
        Arc::clone(&stats),
        None,
    );

    // Verify QUIC UDP/443 drops with ICMP Type 3 Code 3 inside TunStack.
    let quic_pkt = build_ipv4_udp_packet(
        Ipv4Addr::new(198, 18, 0, 1),
        51000,
        dst_ip,
        443,
        b"quic-probe",
    );
    stack.process_inbound_packet(&quic_pkt, &rt_handle);
    let quic_replies = stack.drain_outbound_packets();
    assert_eq!(quic_replies.len(), 1);
    assert_eq!(quic_replies[0][20], 3);
    assert_eq!(quic_replies[0][21], 3);
    assert_eq!(stats.dropped_quic.load(Ordering::Relaxed), 1);

    // Now drive a real virtual TCP client over smoltcp through TunStack -> mock CONNECT bridge.
    let mut client_dev = MockClientDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let mut client_iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut client_dev,
        SmolInstant::from_millis(0),
    );
    client_iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
            15,
        ));
    });

    let mut client_sockets = SocketSet::new(vec![]);
    let client_sock = SmolTcpSocket::new(
        SmolTcpBuffer::new(vec![0u8; 16384]),
        SmolTcpBuffer::new(vec![0u8; 16384]),
    );
    let client_handle = client_sockets.add(client_sock);
    client_sockets
        .get_mut::<SmolTcpSocket>(client_handle)
        .connect(
            client_iface.context(),
            (
                IpAddress::Ipv4(Ipv4Address::from_octets(dst_ip.octets())),
                443,
            ),
            55123,
        )
        .expect("client connect");

    let start = Instant::now();
    let mut sent_payload = false;
    let mut echoed = Vec::new();

    while start.elapsed() < Duration::from_secs(5) {
        let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
        client_iface.poll(now, &mut client_dev, &mut client_sockets);

        {
            let sock = client_sockets.get_mut::<SmolTcpSocket>(client_handle);
            if !sent_payload && sock.can_send() {
                sock.send_slice(b"hello-ai-proxy").expect("send");
                sent_payload = true;
            }
            if sock.can_recv() {
                let _ = sock.recv(|b| {
                    echoed.extend_from_slice(b);
                    (b.len(), ())
                });
            }
        }

        if echoed == b"hello-ai-proxy" {
            break;
        }

        while let Some(pkt) = client_dev.tx.pop_front() {
            stack.process_inbound_packet(&pkt, &rt_handle);
        }
        stack.poll_and_relay(&rt_handle);
        for pkt in stack.drain_outbound_packets() {
            client_dev.rx.push_back(pkt);
        }

        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(echoed, b"hello-ai-proxy");
    assert!(stats.bytes_rx.load(Ordering::Relaxed) >= 14);
    assert!(stats.bytes_tx.load(Ordering::Relaxed) >= 14);
    bridge_task.await.expect("bridge task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_upstream_transfer_with_immediate_eof_delivers_all_bytes_without_truncation() {
    tokio::time::timeout(Duration::from_secs(15), async {
        const PAYLOAD_LEN: usize = 160 * 1024; // >128 KiB and >2.5x smoltcp's 64 KiB TX buffer
        let expected: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
        let expected_clone = expected.clone();

        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind mock bridge");
        let bridge_port = listener.local_addr().expect("addr").port();

        let bridge_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = stream.read(&mut tmp).await.expect("read CONNECT");
                assert!(n > 0, "unexpected EOF waiting for CONNECT");
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .expect("write 200");
            stream
                .write_all(&expected_clone)
                .await
                .expect("write large upstream payload");
            stream.shutdown().await.expect("immediate upstream EOF");
        });

        let fake_ip = Arc::new(FakeIpTable::new());
        let dst_ip = fake_ip.assign("generativelanguage.googleapis.com");
        let stats = Arc::new(TunStatsCounters::default());
        let rt_handle = tokio::runtime::Handle::current();

        let mut stack = TunStack::new(
            bridge_port,
            Arc::clone(&fake_ip),
            None,
            None,
            Arc::clone(&stats),
            None,
        );

        let mut client_dev = MockClientDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut client_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
                15,
            ));
        });

        let mut client_sockets = SocketSet::new(vec![]);
        let client_sock = SmolTcpSocket::new(
            SmolTcpBuffer::new(vec![0u8; 32768]),
            SmolTcpBuffer::new(vec![0u8; 8192]),
        );
        let client_handle = client_sockets.add(client_sock);
        client_sockets
            .get_mut::<SmolTcpSocket>(client_handle)
            .connect(
                client_iface.context(),
                (
                    IpAddress::Ipv4(Ipv4Address::from_octets(dst_ip.octets())),
                    443,
                ),
                55222,
            )
            .expect("client connect");

        let start = Instant::now();
        let mut received = Vec::with_capacity(PAYLOAD_LEN);
        let mut was_established = false;
        let mut saw_remote_eof = false;

        while start.elapsed() < Duration::from_secs(10) {
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            client_iface.poll(now, &mut client_dev, &mut client_sockets);

            let mut progressed = false;
            {
                let sock = client_sockets.get_mut::<SmolTcpSocket>(client_handle);
                if sock.may_recv() {
                    was_established = true;
                }
                while sock.can_recv() {
                    let _ = sock.recv(|b| {
                        received.extend_from_slice(b);
                        progressed = true;
                        (b.len(), ())
                    });
                }
                if was_established && !sock.can_recv() && !sock.may_recv() {
                    saw_remote_eof = true;
                    break;
                }
            }

            while let Some(pkt) = client_dev.tx.pop_front() {
                stack.process_inbound_packet(&pkt, &rt_handle);
                progressed = true;
            }
            stack.poll_and_relay(&rt_handle);
            for pkt in stack.drain_outbound_packets() {
                client_dev.rx.push_back(pkt);
                progressed = true;
            }

            if progressed {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        // Drop TunStack before awaiting bridge_task so any stalled relay unblocks on closed channel.
        drop(stack);
        tokio::time::timeout(Duration::from_secs(5), bridge_task)
            .await
            .expect("bridge task timed out")
            .expect("bridge task");
        assert!(saw_remote_eof, "expected clean FIN/EOF after full transfer");
        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);
        assert_eq!(stats.bytes_tx.load(Ordering::Relaxed), PAYLOAD_LEN as u64);
    })
    .await
    .expect("large_upstream_transfer_with_immediate_eof_delivers_all_bytes_without_truncation timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_fin_wait2_flow_is_evicted_after_timeout_and_resets_active_flows() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .expect("bind mock bridge");
        let bridge_port = listener.local_addr().expect("addr").port();

        let bridge_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = stream.read(&mut tmp).await.expect("read CONNECT");
                assert!(n > 0, "unexpected EOF waiting for CONNECT");
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .expect("write 200");
            stream.write_all(b"hello").await.expect("write hello");
            stream.shutdown().await.expect("upstream EOF");
        });

        let fake_ip = Arc::new(FakeIpTable::new());
        let dst_ip = fake_ip.assign("api.anthropic.com");
        let stats = Arc::new(TunStatsCounters::default());
        let rt_handle = tokio::runtime::Handle::current();

        let mut stack = TunStack::with_timeouts(
            bridge_port,
            Arc::clone(&fake_ip),
            None,
            None,
            Arc::clone(&stats),
            None,
            Duration::from_secs(5),
            Duration::from_millis(80),
        );

        let mut client_dev = MockClientDevice {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        };
        let mut client_iface = Interface::new(
            IfaceConfig::new(HardwareAddress::Ip),
            &mut client_dev,
            SmolInstant::from_millis(0),
        );
        client_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(198, 18, 0, 1)),
                15,
            ));
        });

        let mut client_sockets = SocketSet::new(vec![]);
        let client_sock = SmolTcpSocket::new(
            SmolTcpBuffer::new(vec![0u8; 16384]),
            SmolTcpBuffer::new(vec![0u8; 16384]),
        );
        let client_handle = client_sockets.add(client_sock);
        client_sockets
            .get_mut::<SmolTcpSocket>(client_handle)
            .connect(
                client_iface.context(),
                (
                    IpAddress::Ipv4(Ipv4Address::from_octets(dst_ip.octets())),
                    443,
                ),
                55333,
            )
            .expect("client connect");

        let start = Instant::now();
        let mut received = Vec::new();
        let mut was_established = false;
        let mut saw_remote_eof = false;
        let mut saw_active_flow = false;

        // Intentionally never call `client_sock.close()` so TunStack's socket enters FinWait2
        // and must be evicted by `fin_wait2_timeout` (80ms) rather than leaking forever.
        while start.elapsed() < Duration::from_secs(5) {
            let now = SmolInstant::from_millis(start.elapsed().as_millis() as i64);
            client_iface.poll(now, &mut client_dev, &mut client_sockets);

            let mut progressed = false;
            {
                let sock = client_sockets.get_mut::<SmolTcpSocket>(client_handle);
                if sock.may_recv() {
                    was_established = true;
                }
                while sock.can_recv() {
                    let _ = sock.recv(|b| {
                        received.extend_from_slice(b);
                        progressed = true;
                        (b.len(), ())
                    });
                }
                if was_established && !sock.can_recv() && !sock.may_recv() {
                    saw_remote_eof = true;
                }
            }

            while let Some(pkt) = client_dev.tx.pop_front() {
                stack.process_inbound_packet(&pkt, &rt_handle);
                progressed = true;
            }
            stack.poll_and_relay(&rt_handle);
            for pkt in stack.drain_outbound_packets() {
                client_dev.rx.push_back(pkt);
                progressed = true;
            }

            let active = stats.active_flows.load(Ordering::Relaxed);
            if active > 0 {
                saw_active_flow = true;
            }
            if saw_remote_eof && active == 0 {
                break;
            }

            if progressed {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        drop(stack);
        tokio::time::timeout(Duration::from_secs(5), bridge_task)
            .await
            .expect("bridge task timed out")
            .expect("bridge task");

        assert!(saw_active_flow, "expected active_flows to reach 1");
        assert!(saw_remote_eof, "expected client to observe server FIN");
        assert_eq!(received, b"hello");
        assert_eq!(
            stats.active_flows.load(Ordering::Relaxed),
            0,
            "stalled FinWait2 flow must be evicted so active_flows drops to 0"
        );
    })
    .await
    .expect("stalled_fin_wait2_flow_is_evicted_after_timeout_and_resets_active_flows timed out");
}

#[test]
fn address_conflict_detection_and_show_addresses_parser_work_in_en_and_ru() {
    use agent_ai_proxy_wintun_engine::router::{
        is_address_already_exists_error, netsh_show_addresses_command, show_addresses_contains_ip,
    };

    assert!(is_address_already_exists_error(
        "netsh interface ipv4 set address failed: The object already exists."
    ));
    assert!(is_address_already_exists_error(
        "netsh failed (exit code: 1): Этот объект уже существует."
    ));
    assert!(is_address_already_exists_error(
        "ошибка: ЭТОТ ОБЪЕКТ УЖЕ СУЩЕСТВУЕТ"
    ));
    assert!(!is_address_already_exists_error(
        "The filename, directory name, or volume label syntax is incorrect."
    ));

    let show_args = netsh_show_addresses_command(WINTUN_ADAPTER_NAME);
    let expected_name_arg = format!("name={WINTUN_ADAPTER_NAME}");
    assert_eq!(
        show_args,
        vec![
            "interface",
            "ipv4",
            "show",
            "addresses",
            expected_name_arg.as_str()
        ]
    );

    let en_out = r#"
Configuration for interface "AgentAIProxy TUN"
    DHCP enabled:                         No
    IP Address:                           198.18.0.1
    Subnet Prefix:                        198.18.0.0/15 (mask 255.254.0.0)
"#;
    assert!(show_addresses_contains_ip(en_out, "198.18.0.1"));

    let ru_out = r#"
Настройка интерфейса "AgentAIProxy TUN"
    DHCP включен:                         Нет
    IP-адрес:                             198.18.0.1
    Префикс подсети:                      198.18.0.0/15 (маска 255.254.0.0)
"#;
    assert!(show_addresses_contains_ip(ru_out, "198.18.0.1"));

    // Must not falsely match a longer address sharing the same prefix
    let prefix_only = "    IP Address:                           198.18.0.10\n";
    assert!(!show_addresses_contains_ip(prefix_only, "198.18.0.1"));

    #[cfg(not(windows))]
    {
        assert!(
            !WINTUN_ADAPTER_NAME.is_empty()
                && WINTUN_ADAPTER_NAME.len() < 16
                && !WINTUN_ADAPTER_NAME.contains(' '),
            "Linux TUN adapter name `{WINTUN_ADAPTER_NAME}` must satisfy IFNAMSIZ (<16) and contain no spaces"
        );
    }
}

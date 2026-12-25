use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::io::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{
    DnsProtocol, DnsRoutingScope, DnsServerConfig, DpiStrategy, LogLevel, LogRingBuffer,
};
use agent_ai_proxy_dns_engine::FakeIpTable;
use agent_ai_proxy_dns_engine::client::{exchange_dns, parse_a_aaaa_answers};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket as TokioTcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

#[cfg(not(any(windows, unix)))]
use crate::pid::resolve_tcp_v4_owner_exe;
#[cfg(any(windows, unix))]
use crate::pid::{bind_ipv4_socket_to_physical_nic, resolve_tcp_v4_owner_exe};

/// Shared MTU for the Wintun virtual adapter and `smoltcp` IP interface.
pub const TUN_MTU: usize = 1420;
const TUN_GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TCP_RING_CAPACITY: usize = 256 * 1024;
const DIRECT_BYPASS_RING_CAPACITY: usize = 64 * 1024;
const CHANNEL_CAPACITY: usize = 128;
const RELAY_CHUNK_BYTES: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_BYPASS_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_CONNECT_HEADER_BYTES: usize = 16 * 1024;
const MAX_ACTIVE_FLOWS: usize = 4096;

/// Browsers and heavy non-AI desktop apps automatically bypassed out the physical NIC
/// when `allowed_exes` is `None` (browsers use the extension / selective PAC instead).
pub const DEFAULT_TUN_EXCLUDED_EXES: &[&str] = &[
    // Windows binaries
    "chrome.exe",
    "opera.exe",
    "opera_gx.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "vivaldi.exe",
    "browser.exe",
    "arc.exe",
    "waterfox.exe",
    "librewolf.exe",
    "steam.exe",
    "steamwebhelper.exe",
    "discord.exe",
    "telegram.exe",
    "qbittorrent.exe",
    "utorrent.exe",
    "onedrive.exe",
    "dropbox.exe",
    "googledrivesync.exe",
    "googleupdate.exe",
    "microsoftedgeupdate.exe",
    // Linux binaries (no `.exe` suffix)
    "chrome",
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "opera",
    "msedge",
    "microsoft-edge",
    "firefox",
    "firefox-esr",
    "firefox-bin",
    "brave",
    "brave-browser",
    "vivaldi-bin",
    "yandex-browser",
    "waterfox",
    "librewolf",
    "steam",
    "steamwebhelper",
    "discord",
    "telegram-desktop",
    "telegram",
    "qbittorrent",
];

/// Packet-level routing decision for an inbound IPv4 packet on the TUN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketDecision {
    RelayTcp { domain: String, port: u16 },
    DropQuicWithIcmp,
    BypassDirect { domain: String, port: u16 },
    Ignore,
}

/// Atomic counters shared between `TunStack`, `WintunRouter`, and callers calling `stats()`.
#[derive(Debug, Default)]
pub struct TunStatsCounters {
    pub active_flows: AtomicUsize,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub dropped_quic: AtomicU64,
    pub bypassed_pid_flows: AtomicU64,
}

/// Returns `true` if `ip` belongs to the RFC 2544 Fake-IP subnet `198.18.0.0/15`.
pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
    (u32::from(ip) & 0xFFFE_0000) == 0xC612_0000
}

/// Evaluates an IPv4 packet against `FakeIpTable` and optional `allowed_exes` using the live
/// Windows TCP owner-PID table.
pub fn handle_ipv4_packet(
    pkt: &[u8],
    fake_ip: &FakeIpTable,
    allowed_exes: Option<&[String]>,
) -> PacketDecision {
    handle_ipv4_packet_with_pid_lookup(pkt, fake_ip, allowed_exes, resolve_tcp_v4_owner_exe)
}

/// Evaluates an IPv4 packet against `FakeIpTable` and optional `allowed_exes` with an injected
/// owner-exe lookup function (used for deterministic tests without live OS TCP sockets).
pub fn handle_ipv4_packet_with_pid_lookup<F>(
    pkt: &[u8],
    fake_ip: &FakeIpTable,
    allowed_exes: Option<&[String]>,
    lookup_owner: F,
) -> PacketDecision
where
    F: FnOnce(Ipv4Addr, u16, Ipv4Addr, u16) -> Option<String>,
{
    let Some(parsed) = parse_ipv4_packet(pkt) else {
        return PacketDecision::Ignore;
    };

    if !is_fake_ip(parsed.dst_ip) {
        return PacketDecision::Ignore;
    }

    let Some(domain) = fake_ip.lookup(parsed.dst_ip) else {
        return PacketDecision::Ignore;
    };

    match parsed.proto {
        17 => {
            if parsed.payload.len() < 8 {
                return PacketDecision::Ignore;
            }
            let dst_port = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);
            if dst_port == 443 {
                PacketDecision::DropQuicWithIcmp
            } else {
                PacketDecision::Ignore
            }
        }
        6 => {
            if parsed.payload.len() < 20 {
                return PacketDecision::Ignore;
            }
            let src_port = u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]);
            let dst_port = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);

            let owner = lookup_owner(parsed.src_ip, src_port, parsed.dst_ip, dst_port);
            if should_relay_owner_exe(owner.as_deref(), allowed_exes) {
                PacketDecision::RelayTcp {
                    domain,
                    port: dst_port,
                }
            } else {
                PacketDecision::BypassDirect {
                    domain,
                    port: dst_port,
                }
            }
        }
        _ => PacketDecision::Ignore,
    }
}

/// Builds a valid IPv4 + ICMP Destination/Port Unreachable (`type=3, code=3`) packet in response
/// to an inbound Fake-IP UDP/443 (QUIC) packet so client apps fall back immediately to TCP/TLS.
pub fn build_icmp_port_unreachable(original_ipv4_pkt: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_ipv4_packet(original_ipv4_pkt)?;
    let quote_len = (parsed.ihl + 8).min(original_ipv4_pkt.len());
    let quote = original_ipv4_pkt.get(..quote_len)?;

    let icmp_len = 8 + quote.len();
    let total_len = 20 + icmp_len;
    let mut out = vec![0u8; total_len];

    out[0] = 0x45;
    out[2..4].copy_from_slice(&(u16::try_from(total_len).ok()?).to_be_bytes());
    out[6] = 0x40; // Don't Fragment
    out[8] = 64; // TTL
    out[9] = 1; // ICMP
    out[12..16].copy_from_slice(&parsed.dst_ip.octets());
    out[16..20].copy_from_slice(&parsed.src_ip.octets());
    let ip_sum = internet_checksum(&out[..20]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    out[20] = 3; // Type: Destination Unreachable
    out[21] = 3; // Code: Port Unreachable
    // out[24..28] = unused (zero)
    out[28..].copy_from_slice(quote);
    let icmp_sum = internet_checksum(&out[20..]);
    out[22..24].copy_from_slice(&icmp_sum.to_be_bytes());

    Some(out)
}

#[derive(Debug, Clone, Copy)]
struct ParsedIpv4<'a> {
    ihl: usize,
    proto: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    payload: &'a [u8],
}

fn parse_ipv4_packet(pkt: &[u8]) -> Option<ParsedIpv4<'_>> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let payload = pkt.get(ihl..total_len)?;
    Some(ParsedIpv4 {
        ihl,
        proto,
        src_ip,
        dst_ip,
        payload,
    })
}

fn should_relay_owner_exe(owner: Option<&str>, allowed_exes: Option<&[String]>) -> bool {
    let Some(entries) = allowed_exes else {
        // Default mode: relay all AI-domain flows except known browsers & heavy non-AI apps.
        return !owner.is_some_and(|exe| {
            DEFAULT_TUN_EXCLUDED_EXES
                .iter()
                .any(|excluded| exe_name_matches(exe, excluded))
        });
    };

    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    for raw in entries {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('!') {
            let neg = neg.trim();
            if !neg.is_empty() {
                excludes.push(neg);
            }
        } else {
            includes.push(trimmed);
        }
    }

    if owner.is_some_and(|exe| excludes.iter().any(|pat| exe_name_matches(exe, pat))) {
        return false;
    }

    if includes.is_empty() {
        return !owner.is_some_and(|exe| {
            DEFAULT_TUN_EXCLUDED_EXES
                .iter()
                .any(|excluded| exe_name_matches(exe, excluded))
        });
    }

    owner.is_some_and(|exe| includes.iter().any(|pat| exe_name_matches(exe, pat)))
}

fn exe_basename_lower(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

fn exe_name_matches(actual_exe: &str, configured: &str) -> bool {
    let actual_base = exe_basename_lower(actual_exe);
    let cfg_base = exe_basename_lower(configured);
    if actual_base.is_empty() || cfg_base.is_empty() {
        return false;
    }
    if cfg_base.contains('*') {
        wildcard_match_ascii(&actual_base, &cfg_base)
    } else {
        actual_base == cfg_base
    }
}

fn wildcard_match_ascii(text: &str, pattern: &str) -> bool {
    let t = text.as_bytes();
    let p = pattern.as_bytes();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

#[derive(Debug, Clone)]
enum FlowAction {
    ProxyConnect { domain: String, port: u16 },
    DirectBypass { domain: String, port: u16 },
}

const TCP_PEER_TIMEOUT_SECS: u64 = 60;
const DEFAULT_FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_FIN_WAIT2_TIMEOUT: Duration = Duration::from_secs(30);

struct FlowEntry {
    handle: SocketHandle,
    to_upstream_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_eof: bool,
    pending_tx: Vec<u8>,
    pending_offset: usize,
    last_activity: Instant,
    fin_wait_since: Option<Instant>,
}

/// Virtual `smoltcp` `Medium::Ip` packet device backed by in-memory queues.
struct VirtualTunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl VirtualTunDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

struct TunRxToken(Vec<u8>);

impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TunTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl TxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

impl Device for VirtualTunDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            TunRxToken(pkt),
            TunTxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Userspace `smoltcp` TCP/IP stack that terminates Fake-IP flows (`198.18.0.0/15`), drops QUIC
/// (`UDP/443`) with ICMP Port Unreachable, relays allowed TCP via `127.0.0.1:<bridge_port>`
/// `CONNECT`, and bypasses disallowed PIDs directly out the physical NIC.
pub struct TunStack {
    bridge_port: u16,
    fake_ip: Arc<FakeIpTable>,
    allowed_exes: Option<Vec<String>>,
    tun_if_index: Option<u32>,
    stats: Arc<TunStatsCounters>,
    logger: Option<Arc<LogRingBuffer>>,
    device: VirtualTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: HashMap<FlowKey, FlowEntry>,
    start_instant: Instant,
    idle_timeout: Duration,
    fin_wait2_timeout: Duration,
}

impl TunStack {
    pub fn new(
        bridge_port: u16,
        fake_ip: Arc<FakeIpTable>,
        allowed_exes: Option<Vec<String>>,
        tun_if_index: Option<u32>,
        stats: Arc<TunStatsCounters>,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Self {
        Self::with_timeouts(
            bridge_port,
            fake_ip,
            allowed_exes,
            tun_if_index,
            stats,
            logger,
            DEFAULT_FLOW_IDLE_TIMEOUT,
            DEFAULT_FIN_WAIT2_TIMEOUT,
        )
    }

    /// Creates a `TunStack` with explicit per-flow idle and `FIN-WAIT-2` eviction timeouts.
    #[allow(clippy::too_many_arguments)]
    pub fn with_timeouts(
        bridge_port: u16,
        fake_ip: Arc<FakeIpTable>,
        allowed_exes: Option<Vec<String>>,
        tun_if_index: Option<u32>,
        stats: Arc<TunStatsCounters>,
        logger: Option<Arc<LogRingBuffer>>,
        idle_timeout: Duration,
        fin_wait2_timeout: Duration,
    ) -> Self {
        let mut device = VirtualTunDevice::new(TUN_MTU);
        let cfg = IfaceConfig::new(HardwareAddress::Ip);
        let now = SmolInstant::from_millis(0);
        let mut iface = Interface::new(cfg, &mut device, now);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::from_octets(TUN_GATEWAY_IP.octets())),
                15,
            ));
        });
        iface.set_any_ip(true);

        Self {
            bridge_port,
            fake_ip,
            allowed_exes,
            tun_if_index,
            stats,
            logger,
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            start_instant: Instant::now(),
            idle_timeout,
            fin_wait2_timeout,
        }
    }

    /// Processes a single inbound IPv4 packet from Wintun (or a test harness).
    pub fn process_inbound_packet(&mut self, pkt: &[u8], rt: &tokio::runtime::Handle) {
        self.process_inbound_packet_with_pid_lookup(pkt, rt, resolve_tcp_v4_owner_exe);
    }

    /// Same as `process_inbound_packet` with an injectable PID lookup hook for tests.
    pub fn process_inbound_packet_with_pid_lookup<F>(
        &mut self,
        pkt: &[u8],
        rt: &tokio::runtime::Handle,
        lookup_owner: F,
    ) where
        F: FnOnce(Ipv4Addr, u16, Ipv4Addr, u16) -> Option<String>,
    {
        let Some(parsed) = parse_ipv4_packet(pkt) else {
            return;
        };
        if !is_fake_ip(parsed.dst_ip) {
            return;
        }

        if parsed.proto == 17 {
            if parsed.payload.len() >= 8 {
                let dst_port = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);
                if dst_port == 443 && self.fake_ip.lookup(parsed.dst_ip).is_some() {
                    self.stats.dropped_quic.fetch_add(1, Ordering::Relaxed);
                    if let Some(icmp) = build_icmp_port_unreachable(pkt) {
                        self.device.tx_queue.push_back(icmp);
                    }
                    self.log(
                        LogLevel::Debug,
                        "Dropped Fake-IP UDP/443 QUIC packet with ICMP Port Unreachable",
                    );
                }
            }
            return;
        }

        if parsed.proto != 6 || parsed.payload.len() < 20 {
            return;
        }

        let src_port = u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]);
        let dst_port = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);
        let flags = parsed.payload[13];
        let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;

        let key = FlowKey {
            src_ip: parsed.src_ip,
            src_port,
            dst_ip: parsed.dst_ip,
            dst_port,
        };

        if !self.flows.contains_key(&key) {
            if !is_syn || self.flows.len() >= MAX_ACTIVE_FLOWS {
                return;
            }
            let decision = handle_ipv4_packet_with_pid_lookup(
                pkt,
                &self.fake_ip,
                self.allowed_exes.as_deref(),
                lookup_owner,
            );
            let action = match decision {
                PacketDecision::RelayTcp { domain, port } => {
                    FlowAction::ProxyConnect { domain, port }
                }
                PacketDecision::BypassDirect { domain, port } => {
                    self.stats
                        .bypassed_pid_flows
                        .fetch_add(1, Ordering::Relaxed);
                    FlowAction::DirectBypass { domain, port }
                }
                PacketDecision::DropQuicWithIcmp | PacketDecision::Ignore => return,
            };

            if !self.register_flow(key, action, rt) {
                return;
            }
        }

        self.device.rx_queue.push_back(pkt.to_vec());
        // Poll immediately so a newly added `Listen` socket consumes its SYN before any
        // subsequent SYN targeting the same `(dst_ip, dst_port)` arrives.
        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    /// Pumps `smoltcp` timers, drains inbound/outbound socket buffers, and sweeps closed flows.
    pub fn poll_and_relay(&mut self, _rt: &tokio::runtime::Handle) {
        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        let wall_now = Instant::now();
        let mut closed_keys = Vec::new();
        for (key, flow) in &mut self.flows {
            let sock = self.sockets.get_mut::<TcpSocket>(flow.handle);

            // 1. Drain TUN -> upstream.
            if let Some(tx) = &flow.to_upstream_tx {
                while sock.can_recv() {
                    let Ok(permit) = tx.try_reserve() else {
                        break;
                    };
                    let mut chunk = Vec::new();
                    let recv_res = sock.recv(|buf| {
                        let take = buf.len().min(RELAY_CHUNK_BYTES);
                        chunk.extend_from_slice(&buf[..take]);
                        (take, take)
                    });
                    match recv_res {
                        Ok(n) if n > 0 => {
                            flow.last_activity = wall_now;
                            if flow.fin_wait_since.is_some() {
                                flow.fin_wait_since = Some(wall_now);
                            }
                            self.stats.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                            permit.send(chunk);
                        }
                        _ => {
                            drop(permit);
                            break;
                        }
                    }
                }
            }

            // If client half-closed (FIN received from TUN), close our upstream sender only after
            // all buffered RX bytes in smoltcp have been drained into the relay channel.
            if !sock.can_recv()
                && matches!(
                    sock.state(),
                    TcpState::CloseWait
                        | TcpState::LastAck
                        | TcpState::Closing
                        | TcpState::TimeWait
                        | TcpState::Closed
                )
            {
                flow.to_upstream_tx.take();
            }

            // 2. Drain upstream -> TUN.
            let mut wrote_any = true;
            while wrote_any && sock.can_send() {
                wrote_any = false;
                if flow.pending_offset >= flow.pending_tx.len() {
                    flow.pending_tx.clear();
                    flow.pending_offset = 0;
                    match flow.from_upstream_rx.try_recv() {
                        Ok(data) if !data.is_empty() => {
                            flow.pending_tx = data;
                        }
                        Ok(_) => {
                            wrote_any = true;
                            continue;
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.from_upstream_eof = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }

                if flow.pending_offset < flow.pending_tx.len() {
                    let slice = &flow.pending_tx[flow.pending_offset..];
                    if let Ok(sent) = sock.send_slice(slice)
                        && sent > 0
                    {
                        flow.pending_offset += sent;
                        flow.last_activity = wall_now;
                        self.stats
                            .bytes_tx
                            .fetch_add(sent as u64, Ordering::Relaxed);
                        wrote_any = true;
                    }
                }
            }

            if flow.from_upstream_eof
                && flow.pending_offset >= flow.pending_tx.len()
                && sock.may_send()
            {
                sock.close();
            }

            if sock.state() == TcpState::FinWait2 {
                if flow.fin_wait_since.is_none() {
                    flow.fin_wait_since = Some(wall_now);
                }
            } else {
                flow.fin_wait_since = None;
            }

            let idle_expired = wall_now.duration_since(flow.last_activity) >= self.idle_timeout;
            let fin_wait2_expired = flow
                .fin_wait_since
                .is_some_and(|since| wall_now.duration_since(since) >= self.fin_wait2_timeout);

            if idle_expired || fin_wait2_expired {
                flow.to_upstream_tx.take();
                sock.abort();
                closed_keys.push(*key);
            } else if sock.state() == TcpState::Closed {
                closed_keys.push(*key);
            }
        }

        if !closed_keys.is_empty() {
            for key in closed_keys {
                if let Some(flow) = self.flows.remove(&key) {
                    self.sockets.remove(flow.handle);
                }
            }
            self.stats
                .active_flows
                .store(self.flows.len(), Ordering::Relaxed);
        }

        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    /// Drains all IPv4 packets generated by `smoltcp` or ICMP fallback replies.
    pub fn drain_outbound_packets(&mut self) -> Vec<Vec<u8>> {
        self.device.tx_queue.drain(..).collect()
    }

    /// Suggested wait duration (ms) until the next `smoltcp` timer/retransmit event.
    pub fn poll_delay_ms(&mut self) -> Option<u32> {
        let now = self.smol_now();
        self.iface
            .poll_delay(now, &self.sockets)
            .map(|d| u32::try_from(d.total_millis()).unwrap_or(u32::MAX))
    }

    fn smol_now(&self) -> SmolInstant {
        let ms = i64::try_from(self.start_instant.elapsed().as_millis()).unwrap_or(i64::MAX);
        SmolInstant::from_millis(ms)
    }

    fn register_flow(
        &mut self,
        key: FlowKey,
        action: FlowAction,
        rt: &tokio::runtime::Handle,
    ) -> bool {
        let ring_cap = match action {
            FlowAction::DirectBypass { .. } => DIRECT_BYPASS_RING_CAPACITY,
            FlowAction::ProxyConnect { .. } => TCP_RING_CAPACITY,
        };
        let rx_buf = TcpSocketBuffer::new(vec![0u8; ring_cap]);
        let tx_buf = TcpSocketBuffer::new(vec![0u8; ring_cap]);
        let mut sock = TcpSocket::new(rx_buf, tx_buf);
        sock.set_timeout(Some(SmolDuration::from_secs(TCP_PEER_TIMEOUT_SECS)));
        let endpoint = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(Ipv4Address::from_octets(
                key.dst_ip.octets(),
            ))),
            port: key.dst_port,
        };
        if sock.listen(endpoint).is_err() {
            return false;
        }
        let handle = self.sockets.add(sock);

        let (to_upstream_tx, to_upstream_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
        let (from_upstream_tx, from_upstream_rx) = mpsc::channel::<Vec<u8>>(CHANNEL_CAPACITY);
        let bridge_port = self.bridge_port;
        let tun_if_index = self.tun_if_index;
        let logger = self.logger.clone();

        rt.spawn(async move {
            let res = match action {
                FlowAction::ProxyConnect { domain, port } => {
                    run_proxy_connect_relay(
                        bridge_port,
                        &domain,
                        port,
                        to_upstream_rx,
                        from_upstream_tx,
                    )
                    .await
                }
                FlowAction::DirectBypass { domain, port } => {
                    run_direct_bypass_relay(
                        &domain,
                        port,
                        tun_if_index,
                        to_upstream_rx,
                        from_upstream_tx,
                    )
                    .await
                }
            };
            if let Err(msg) = res
                && let Some(log) = logger
            {
                log.push(LogLevel::Warn, "Wintun", msg);
            }
        });

        self.flows.insert(
            key,
            FlowEntry {
                handle,
                to_upstream_tx: Some(to_upstream_tx),
                from_upstream_rx,
                from_upstream_eof: false,
                pending_tx: Vec::new(),
                pending_offset: 0,
                last_activity: Instant::now(),
                fin_wait_since: None,
            },
        );
        self.stats
            .active_flows
            .store(self.flows.len(), Ordering::Relaxed);
        true
    }

    fn log(&self, level: LogLevel, message: impl AsRef<str>) {
        if let Some(logger) = &self.logger {
            logger.push(level, "Wintun", message);
        }
    }
}

async fn run_proxy_connect_relay(
    bridge_port: u16,
    domain: &str,
    port: u16,
    to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
) -> std::result::Result<(), String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, bridge_port));
    let mut stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("timeout connecting to local proxy bridge 127.0.0.1:{bridge_port}"))?
        .map_err(|e| format!("failed to connect to local proxy bridge: {e}"))?;
    let _ = stream.set_nodelay(true);

    let req = format!("CONNECT {domain}:{port} HTTP/1.1\r\nHost: {domain}:{port}\r\n\r\n");
    timeout(CONNECT_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| format!("timeout writing CONNECT {domain}:{port}"))?
        .map_err(|e| format!("failed writing CONNECT {domain}:{port}: {e}"))?;

    let mut hdr_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = timeout(CONNECT_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| format!("timeout reading CONNECT response for {domain}:{port}"))?
            .map_err(|e| format!("failed reading CONNECT response for {domain}:{port}: {e}"))?;
        if n == 0 {
            return Err(format!(
                "proxy bridge closed during CONNECT {domain}:{port}"
            ));
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > MAX_CONNECT_HEADER_BYTES {
            return Err(format!(
                "oversized CONNECT response header for {domain}:{port}"
            ));
        }
    };

    let status_line = String::from_utf8_lossy(&hdr_buf[..hdr_end])
        .lines()
        .next()
        .unwrap_or_default()
        .to_string();
    if !status_line.contains(" 200") {
        return Err(format!(
            "proxy bridge rejected CONNECT {domain}:{port}: {status_line}"
        ));
    }

    if hdr_end < hdr_buf.len()
        && from_upstream_tx
            .send(hdr_buf[hdr_end..].to_vec())
            .await
            .is_err()
    {
        return Ok(());
    }

    relay_stream_bidirectional(stream, to_upstream_rx, from_upstream_tx).await
}

async fn run_direct_bypass_relay(
    domain: &str,
    port: u16,
    tun_if_index: Option<u32>,
    to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
) -> std::result::Result<(), String> {
    let real_ip = resolve_real_ipv4(domain).await?;
    let sock = TokioTcpSocket::new_v4().map_err(|e| format!("TcpSocket::new_v4 failed: {e}"))?;
    #[cfg(windows)]
    bind_ipv4_socket_to_physical_nic(sock.as_socket(), real_ip, tun_if_index)
        .map_err(|e| format!("physical NIC socket bind failed: {e}"))?;
    #[cfg(unix)]
    bind_ipv4_socket_to_physical_nic(sock.as_fd(), real_ip, tun_if_index)
        .map_err(|e| format!("physical NIC socket bind failed: {e}"))?;
    #[cfg(not(any(windows, unix)))]
    let _ = tun_if_index;

    let stream = timeout(
        CONNECT_TIMEOUT,
        sock.connect(SocketAddr::new(IpAddr::V4(real_ip), port)),
    )
    .await
    .map_err(|_| format!("timeout connecting directly to {domain} ({real_ip}:{port})"))?
    .map_err(|e| format!("direct bypass connect to {domain} ({real_ip}:{port}) failed: {e}"))?;
    let _ = stream.set_nodelay(true);

    relay_stream_bidirectional(stream, to_upstream_rx, from_upstream_tx).await
}

fn bypass_dns_servers() -> Vec<DnsServerConfig> {
    vec![
        DnsServerConfig {
            id: "wintun-bypass-udp-cf".into(),
            name: "Bypass Direct UDP Cloudflare".into(),
            protocol: DnsProtocol::Udp,
            endpoint: "1.1.1.1:53".into(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            port: Some(53),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "wintun-bypass-udp-google".into(),
            name: "Bypass Direct UDP Google".into(),
            protocol: DnsProtocol::Udp,
            endpoint: "8.8.8.8:53".into(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
            port: Some(53),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "wintun-bypass-doh-cf".into(),
            name: "Bypass Direct DoH Cloudflare".into(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://1.1.1.1/dns-query".into(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "wintun-bypass-doh-google".into(),
            name: "Bypass Direct DoH Google".into(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://8.8.8.8/dns-query".into(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
        DnsServerConfig {
            id: "wintun-bypass-doh-quad9".into(),
            name: "Bypass Direct DoH Quad9".into(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.quad9.net/dns-query".into(),
            bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::FallbackOnly,
            built_in: true,
        },
    ]
}

async fn resolve_real_ipv4(domain: &str) -> std::result::Result<Ipv4Addr, String> {
    if let Ok(ip) = domain.parse::<Ipv4Addr>() {
        if !is_fake_ip(ip) {
            return Ok(ip);
        }
        return Err(format!("cannot bypass-connect to Fake-IP literal {ip}"));
    }

    let query = build_dns_a_query(domain)?;

    for srv in bypass_dns_servers() {
        if let Ok(resp) = exchange_dns(&srv, &query, &DpiStrategy::Off, DNS_BYPASS_TIMEOUT).await
            && let Ok((ips, _)) = parse_a_aaaa_answers(&resp)
            && let Some(v4) = ips.into_iter().find_map(|ip| match ip {
                IpAddr::V4(v4) if !is_fake_ip(v4) => Some(v4),
                _ => None,
            })
        {
            return Ok(v4);
        }
    }

    if let Ok(Ok(addrs)) = timeout(DNS_BYPASS_TIMEOUT, tokio::net::lookup_host((domain, 0))).await
        && let Some(v4) = addrs.into_iter().find_map(|sa| match sa.ip() {
            IpAddr::V4(v4) if !is_fake_ip(v4) => Some(v4),
            _ => None,
        })
    {
        return Ok(v4);
    }

    Err(format!("failed to resolve non-Fake-IP IPv4 for `{domain}`"))
}

fn build_dns_a_query(domain: &str) -> std::result::Result<Vec<u8>, String> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(format!("invalid domain `{domain}`"));
    }
    let mut pkt = Vec::with_capacity(18 + trimmed.len());
    pkt.extend_from_slice(&[
        0x13, 0x37, // Transaction ID
        0x01, 0x00, // Standard query, recursion desired
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
    ]);
    for label in trimmed.split('.') {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err(format!("invalid DNS label in `{domain}`"));
        }
        pkt.push(len as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Ok(pkt)
}

async fn relay_stream_bidirectional(
    stream: TcpStream,
    mut to_upstream_rx: mpsc::Receiver<Vec<u8>>,
    from_upstream_tx: mpsc::Sender<Vec<u8>>,
) -> std::result::Result<(), String> {
    let (mut reader, mut writer) = stream.into_split();

    let mut read_buf = vec![0u8; RELAY_CHUNK_BYTES];
    let mut rx_open = true;

    loop {
        tokio::select! {
            maybe_chunk = to_upstream_rx.recv(), if rx_open => {
                match maybe_chunk {
                    Some(data) => {
                        if let Err(e) = writer.write_all(&data).await {
                            return Err(format!("upstream write error: {e}"));
                        }
                    }
                    None => {
                        rx_open = false;
                        let _ = writer.shutdown().await;
                    }
                }
            }
            read_res = reader.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        if from_upstream_tx.send(read_buf[..n].to_vec()).await.is_err() {
                            return Ok(());
                        }
                    }
                    Err(e) => return Err(format!("upstream read error: {e}")),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_dns_servers_include_udp_and_doh_with_bootstrap_ips() {
        let servers = bypass_dns_servers();
        assert!(servers.iter().any(|s| s.protocol == DnsProtocol::Udp));
        assert!(servers.iter().any(|s| s.protocol == DnsProtocol::Doh));
        for srv in &servers {
            assert!(
                !srv.bootstrap_ips.is_empty(),
                "server `{}` must have bootstrap IPs",
                srv.id
            );
            for &ip in &srv.bootstrap_ips {
                if let IpAddr::V4(v4) = ip {
                    assert!(
                        !is_fake_ip(v4),
                        "bootstrap IP `{v4}` must not be in Fake-IP range"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn resolve_real_ipv4_rejects_fake_ip_and_accepts_public_literal() {
        assert!(resolve_real_ipv4("198.18.0.5").await.is_err());
        assert_eq!(
            resolve_real_ipv4("93.184.216.34").await,
            Ok(Ipv4Addr::new(93, 184, 216, 34))
        );
    }
}

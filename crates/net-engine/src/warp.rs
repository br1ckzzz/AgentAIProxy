use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_core::dpi::DpiDesyncStream;
use agent_ai_proxy_core::{
    AiService, DpiStrategy, LogLevel, LogRingBuffer, RoutingConfig, SecretStore,
};
use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use crate::bridge::{AsyncDnsCandidateResolver, LocalProxyBridge};
use crate::probe::{
    ProbeFailureKind, ServiceProbeResult, probe_routing_config, verify_service_via_proxy,
};
use crate::upstream::{UpstreamTarget, build_tls_client_config, dial_upstream};
use crate::xray_config::build_warp_hop2_xray_json;
use crate::xray_supervisor::XraySupervisor;
use crate::{NetError, Result};

/// SecretStore key for built-in WARP Hop 1 credentials.
pub const WARP_HOP1_SECRET_KEY: &str = "builtin:warp:hop1_v1";
/// SecretStore key for built-in WARP Hop 2 (`WARP-in-WARP`) credentials.
pub const WARP_HOP2_SECRET_KEY: &str = "builtin:warp:hop2_v1";

pub const WARP_API_HOST: &str = "api.cloudflareclient.com";
pub const WARP_API_REG_PATH: &str = "/v0a2158/reg";
pub const WARP_API_BOOTSTRAP_IPS: &[&str] = &[
    "162.159.143.174",
    "172.66.3.170",
    "162.159.137.105",
    "162.159.138.105",
];

/// Cloudflare WARP anycast `/24` prefixes (`162.159.192/193/195`, `188.114.96..99`).
const WARP_ENDPOINT_PREFIXES: &[[u8; 3]] = &[
    [162, 159, 192],
    [188, 114, 96],
    [162, 159, 193],
    [188, 114, 97],
    [162, 159, 195],
    [188, 114, 98],
    [188, 114, 99],
];

const WARP_ENDPOINT_HOST_OCTETS: &[u8] = &[1, 2, 3, 5, 7, 10];
pub const WARP_ENDPOINT_PORTS: &[u16] = &[2408, 500, 1701, 4500, 854, 894];

const MAX_WARP_HTTP_RESPONSE_BYTES: usize = 128 * 1024;
const WARP_REG_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);
const DEFAULT_WARP_PEER_PUBKEY: &str = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

/// Persisted zero-config Cloudflare WARP account record stored encrypted inside `SecretStore`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpAccountRecord {
    pub private_key: String,
    pub peer_public_key: String,
    pub address_v4: String,
    pub address_v6: String,
    pub reserved: [u8; 3],
    #[serde(default)]
    pub last_good_endpoint: Option<String>,
}

impl fmt::Debug for WarpAccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarpAccountRecord")
            .field("private_key", &"[REDACTED]")
            .field("peer_public_key", &self.peer_public_key)
            .field("address_v4", &self.address_v4)
            .field("address_v6", &self.address_v6)
            .field("reserved", &self.reserved)
            .field("last_good_endpoint", &self.last_good_endpoint)
            .finish()
    }
}

/// Active built-in WARP topology mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpHopMode {
    OneHop,
    TwoHop,
}

/// Result of starting and live-verifying built-in Cloudflare WARP.
pub struct WarpStartOutcome {
    pub supervisor: XraySupervisor,
    pub hop_mode: WarpHopMode,
    pub probe: ServiceProbeResult,
    pub endpoint: String,
}

/// Configuration for `start_and_verify_builtin_warp`.
pub struct WarpStartConfig<'a> {
    pub wireproxy_bin: &'a Path,
    pub xray_bin: Option<&'a Path>,
    pub allow_unpinned: bool,
    pub secrets: &'a SecretStore,
    pub service: AiService,
    pub blocked_countries: &'a [String],
    pub routing: Arc<RwLock<RoutingConfig>>,
    pub dpi: &'a DpiStrategy,
    pub probe_timeout: Duration,
    pub dns_resolver: Option<Arc<dyn AsyncDnsCandidateResolver>>,
    pub logger: Option<Arc<LogRingBuffer>>,
}

// ============================================================================
// Pure Safe Rust RFC 7748 §5 X25519 Implementation (zero `unsafe`, no new deps)
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;
const X25519_BASEPOINT: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 9;
    b
};

#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const FE_ZERO: Fe = Fe([0, 0, 0, 0, 0]);
const FE_ONE: Fe = Fe([1, 0, 0, 0, 0]);

fn fe_reduce_u128(mut t: [u128; 5]) -> Fe {
    let c0 = t[0] >> 51;
    t[0] &= u128::from(MASK51);
    t[1] += c0;
    let c1 = t[1] >> 51;
    t[1] &= u128::from(MASK51);
    t[2] += c1;
    let c2 = t[2] >> 51;
    t[2] &= u128::from(MASK51);
    t[3] += c2;
    let c3 = t[3] >> 51;
    t[3] &= u128::from(MASK51);
    t[4] += c3;
    let c4 = t[4] >> 51;
    t[4] &= u128::from(MASK51);
    t[0] += c4 * 19;

    // Second short carry sweep guarantees every limb is strictly < 2^51.
    let c0 = t[0] >> 51;
    t[0] &= u128::from(MASK51);
    t[1] += c0;
    let c1 = t[1] >> 51;
    t[1] &= u128::from(MASK51);
    t[2] += c1;
    let c2 = t[2] >> 51;
    t[2] &= u128::from(MASK51);
    t[3] += c2;
    let c3 = t[3] >> 51;
    t[3] &= u128::from(MASK51);
    t[4] += c3;
    let c4 = t[4] >> 51;
    t[4] &= u128::from(MASK51);
    t[0] += c4 * 19;

    Fe([
        t[0] as u64,
        t[1] as u64,
        t[2] as u64,
        t[3] as u64,
        t[4] as u64,
    ])
}

fn fe_from_bytes(bytes: &[u8; 32]) -> Fe {
    let load64 = |offset: usize| -> u64 {
        u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ])
    };
    let h0 = load64(0) & MASK51;
    let h1 = (load64(6) >> 3) & MASK51;
    let h2 = (load64(12) >> 6) & MASK51;
    let h3 = (load64(19) >> 1) & MASK51;
    // Bit 255 is masked out by `& MASK51` (RFC 7748 §5 decodeUCoordinate).
    let h4 = (load64(24) >> 12) & MASK51;
    Fe([h0, h1, h2, h3, h4])
}

fn fe_to_bytes(a: Fe) -> [u8; 32] {
    let reduced = fe_reduce_u128([
        u128::from(a.0[0]),
        u128::from(a.0[1]),
        u128::from(a.0[2]),
        u128::from(a.0[3]),
        u128::from(a.0[4]),
    ]);
    let mut h = reduced.0;

    // Constant-time canonical reduction mod p = 2^255 - 19.
    let mut q = (h[0] + 19) >> 51;
    q = (h[1] + q) >> 51;
    q = (h[2] + q) >> 51;
    q = (h[3] + q) >> 51;
    q = (h[4] + q) >> 51;

    h[0] += 19 * q;
    let c0 = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c0;
    let c1 = h[1] >> 51;
    h[1] &= MASK51;
    h[2] += c1;
    let c2 = h[2] >> 51;
    h[2] &= MASK51;
    h[3] += c2;
    let c3 = h[3] >> 51;
    h[3] &= MASK51;
    h[4] += c3;
    h[4] &= MASK51;

    let w0 = h[0] | (h[1] << 51);
    let w1 = (h[1] >> 13) | (h[2] << 38);
    let w2 = (h[2] >> 26) | (h[3] << 25);
    let w3 = (h[3] >> 39) | (h[4] << 12);

    let mut out = [0u8; 32];
    out[0..8].copy_from_slice(&w0.to_le_bytes());
    out[8..16].copy_from_slice(&w1.to_le_bytes());
    out[16..24].copy_from_slice(&w2.to_le_bytes());
    out[24..32].copy_from_slice(&w3.to_le_bytes());
    out
}

fn fe_add(a: Fe, b: Fe) -> Fe {
    fe_reduce_u128([
        u128::from(a.0[0]) + u128::from(b.0[0]),
        u128::from(a.0[1]) + u128::from(b.0[1]),
        u128::from(a.0[2]) + u128::from(b.0[2]),
        u128::from(a.0[3]) + u128::from(b.0[3]),
        u128::from(a.0[4]) + u128::from(b.0[4]),
    ])
}

fn fe_sub(a: Fe, b: Fe) -> Fe {
    // Add 4*p before subtracting so each limb stays strictly non-negative.
    const P0_X4: u128 = 4 * ((1u128 << 51) - 19);
    const P_OTHER_X4: u128 = 4 * ((1u128 << 51) - 1);
    fe_reduce_u128([
        u128::from(a.0[0]) + P0_X4 - u128::from(b.0[0]),
        u128::from(a.0[1]) + P_OTHER_X4 - u128::from(b.0[1]),
        u128::from(a.0[2]) + P_OTHER_X4 - u128::from(b.0[2]),
        u128::from(a.0[3]) + P_OTHER_X4 - u128::from(b.0[3]),
        u128::from(a.0[4]) + P_OTHER_X4 - u128::from(b.0[4]),
    ])
}

fn fe_mul(a: Fe, b: Fe) -> Fe {
    let a0 = u128::from(a.0[0]);
    let a1 = u128::from(a.0[1]);
    let a2 = u128::from(a.0[2]);
    let a3 = u128::from(a.0[3]);
    let a4 = u128::from(a.0[4]);

    let b0 = u128::from(b.0[0]);
    let b1 = u128::from(b.0[1]);
    let b2 = u128::from(b.0[2]);
    let b3 = u128::from(b.0[3]);
    let b4 = u128::from(b.0[4]);

    let b1_19 = b1 * 19;
    let b2_19 = b2 * 19;
    let b3_19 = b3 * 19;
    let b4_19 = b4 * 19;

    let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
    let t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
    let t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
    let t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
    let t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

    fe_reduce_u128([t0, t1, t2, t3, t4])
}

fn fe_sq(a: Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_mul_a24(a: Fe) -> Fe {
    const A24: u128 = 121_665;
    fe_reduce_u128([
        u128::from(a.0[0]) * A24,
        u128::from(a.0[1]) * A24,
        u128::from(a.0[2]) * A24,
        u128::from(a.0[3]) * A24,
        u128::from(a.0[4]) * A24,
    ])
}

fn fe_invert(z: Fe) -> Fe {
    // Computes z^(p - 2) where p - 2 = 2^255 - 21:
    // bits 254..=5 are all 1, bits 4..=0 are 0b01011 (11, since 32 - 21 = 11).
    let mut res = FE_ONE;
    for bit in (0..255).rev() {
        res = fe_sq(res);
        let is_one = if bit >= 5 {
            true
        } else {
            ((0b01011u8 >> bit) & 1) == 1
        };
        if is_one {
            res = fe_mul(res, z);
        }
    }
    res
}

fn cswap(swap: u64, x2: &mut Fe, x3: &mut Fe) {
    let mask = 0u64.wrapping_sub(swap & 1);
    for i in 0..5 {
        let dummy = mask & (x2.0[i] ^ x3.0[i]);
        x2.0[i] ^= dummy;
        x3.0[i] ^= dummy;
    }
}

/// Computes RFC 7748 §5 X25519 scalar multiplication `X25519(k, u)`.
pub fn x25519(mut scalar: [u8; 32], u_coord: [u8; 32]) -> [u8; 32] {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;

    let x_1 = fe_from_bytes(&u_coord);
    let mut x_2 = FE_ONE;
    let mut z_2 = FE_ZERO;
    let mut x_3 = x_1;
    let mut z_3 = FE_ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = u64::from((scalar[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = fe_add(x_2, z_2);
        let aa = fe_sq(a);
        let b = fe_sub(x_2, z_2);
        let bb = fe_sq(b);
        let e = fe_sub(aa, bb);
        let c = fe_add(x_3, z_3);
        let d = fe_sub(x_3, z_3);
        let da = fe_mul(d, a);
        let cb = fe_mul(c, b);
        x_3 = fe_sq(fe_add(da, cb));
        z_3 = fe_mul(x_1, fe_sq(fe_sub(da, cb)));
        x_2 = fe_mul(aa, bb);
        z_2 = fe_mul(e, fe_add(aa, fe_mul_a24(e)));
    }

    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);
    fe_to_bytes(fe_mul(x_2, fe_invert(z_2)))
}

/// Generates a random WireGuard X25519 `(private_key_base64, public_key_base64)` keypair using
/// OS CSPRNG (`rustls` ring provider) and pure safe Rust RFC 7748 §5 scalar multiplication.
pub fn generate_wireguard_keypair() -> Result<(String, String)> {
    let mut secret = [0u8; 32];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut secret)
        .map_err(|_| NetError::Xray("failed to generate random bytes for WireGuard key".into()))?;
    secret[0] &= 248;
    secret[31] &= 127;
    secret[31] |= 64;

    let public = x25519(secret, X25519_BASEPOINT);
    Ok((BASE64.encode(secret), BASE64.encode(public)))
}

// ============================================================================
// SecretStore Persistence & Cloudflare WARP Registration
// ============================================================================

/// Decodes Cloudflare WARP's base64 `client_id` into the 3-byte WireGuard `reserved` header.
pub fn decode_warp_reserved(client_id: &str) -> Result<[u8; 3]> {
    let trimmed = client_id.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidTarget(
            "WARP client_id must not be empty".to_string(),
        ));
    }
    let bytes = BASE64
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| NetError::InvalidTarget(format!("invalid WARP client_id base64: {e}")))?;
    if bytes.len() < 3 {
        return Err(NetError::InvalidTarget(
            "WARP client_id decoded to fewer than 3 bytes".to_string(),
        ));
    }
    Ok([bytes[0], bytes[1], bytes[2]])
}

pub fn load_warp_account(secrets: &SecretStore, key: &str) -> Result<Option<WarpAccountRecord>> {
    let Some(raw) = secrets.get(key)? else {
        return Ok(None);
    };
    let parsed: WarpAccountRecord = serde_json::from_str(&raw)?;
    Ok(Some(parsed))
}

pub fn save_warp_account(
    secrets: &SecretStore,
    key: &str,
    record: &WarpAccountRecord,
) -> Result<()> {
    let json = serde_json::to_string(record)?;
    secrets.put(key, &json)?;
    Ok(())
}

/// Parses a Cloudflare `/v0a2158/reg` JSON payload into a `WarpAccountRecord`.
pub fn parse_warp_registration_response(
    private_key: String,
    body: &str,
) -> Result<WarpAccountRecord> {
    let root: serde_json::Value = serde_json::from_str(body)?;
    let cfg = root
        .get("config")
        .ok_or_else(|| NetError::Xray("WARP registration JSON missing `config`".to_string()))?;

    let client_id = cfg
        .get("client_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            NetError::Xray("WARP registration JSON missing `config.client_id`".to_string())
        })?;
    let reserved = decode_warp_reserved(client_id)?;

    let peer0 = cfg
        .get("peers")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first());

    let peer_public_key = peer0
        .and_then(|p| p.get("public_key"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_WARP_PEER_PUBKEY)
        .to_string();

    let addresses = cfg
        .get("interface")
        .and_then(|i| i.get("addresses"))
        .ok_or_else(|| {
            NetError::Xray(
                "WARP registration JSON missing `config.interface.addresses`".to_string(),
            )
        })?;

    let v4_raw = addresses
        .get("v4")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("172.16.0.2");
    let v6_raw = addresses
        .get("v6")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("2606:4700:110:8a36:df92:102a:9602:fa18");

    let address_v4 = normalize_cidr(v4_raw, 32);
    let address_v6 = normalize_cidr(v6_raw, 128);

    let last_good_endpoint = peer0
        .and_then(|p| p.get("endpoint"))
        .and_then(|e| e.get("v4"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.ends_with(":0"))
        .map(str::to_string);

    Ok(WarpAccountRecord {
        private_key,
        peer_public_key,
        address_v4,
        address_v6,
        reserved,
        last_good_endpoint,
    })
}

fn normalize_cidr(addr: &str, default_prefix: u8) -> String {
    let trimmed = addr.trim();
    if trimmed.contains('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}/{default_prefix}")
    }
}

/// Registers a new Cloudflare WARP Hop 1 account directly via clean DoH+DPI + hardcoded bootstrap
/// IPs wrapped in `DpiDesyncStream` (zero dependency on OS `UDP:53`).
pub async fn register_warp_direct(
    dns_resolver: Option<&dyn AsyncDnsCandidateResolver>,
    dpi: &DpiStrategy,
    timeout: Duration,
) -> Result<WarpAccountRecord> {
    let (private_key, public_key) = generate_wireguard_keypair()?;
    let effective_dpi = if matches!(dpi, DpiStrategy::Off) {
        DpiStrategy::AutoCombo
    } else {
        dpi.clone()
    };

    let mut candidate_ips: Vec<IpAddr> = Vec::new();
    let mut seen = HashSet::new();

    if let Some(resolver) = dns_resolver
        && let Ok(Ok(ips)) = tokio::time::timeout(
            Duration::from_secs(3),
            resolver.resolve_clean(WARP_API_HOST, &effective_dpi),
        )
        .await
    {
        for ip in ips {
            if seen.insert(ip) {
                candidate_ips.push(ip);
            }
        }
    }

    for ip_str in WARP_API_BOOTSTRAP_IPS {
        if let Ok(ip) = ip_str.parse::<IpAddr>()
            && seen.insert(ip)
        {
            candidate_ips.push(ip);
        }
    }

    let req_payload = build_warp_registration_request_bytes(&public_key)?;
    let tls_cfg = build_tls_client_config(false)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(WARP_API_HOST.to_string())
        .map_err(|e| NetError::TlsError(e.to_string()))?;

    let mut last_err = None;
    for ip in candidate_ips {
        let attempt = tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect(SocketAddr::new(ip, 443)).await?;
            let _ = tcp.set_nodelay(true);
            let dpi_stream = DpiDesyncStream::new(tcp, effective_dpi.clone());
            let mut tls = connector
                .connect(server_name.clone(), dpi_stream)
                .await
                .map_err(|e| NetError::TlsError(e.to_string()))?;
            send_http_post_and_read_body(&mut tls, &req_payload).await
        })
        .await;

        match attempt {
            Ok(Ok((status, body))) if (200..300).contains(&status) => {
                return parse_warp_registration_response(private_key, &body);
            }
            Ok(Ok((status, body))) => {
                last_err = Some(NetError::Xray(format!(
                    "WARP registration HTTP {status} via {ip}: {}",
                    body.chars().take(180).collect::<String>()
                )));
            }
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => last_err = Some(NetError::Timeout),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        NetError::Xray("WARP registration failed across all bootstrap IPs".to_string())
    }))
}

/// Registers a new Cloudflare WARP Hop 2 account routed through Hop 1's local SOCKS5 listener.
pub async fn register_warp_via_socks5(
    hop1_socks_port: u16,
    timeout: Duration,
) -> Result<WarpAccountRecord> {
    let (private_key, public_key) = generate_wireguard_keypair()?;
    let req_payload = build_warp_registration_request_bytes(&public_key)?;
    let tls_cfg = build_tls_client_config(false)?;
    let connector = TlsConnector::from(tls_cfg);
    let server_name = ServerName::try_from(WARP_API_HOST.to_string())
        .map_err(|e| NetError::TlsError(e.to_string()))?;

    let (status, body) = tokio::time::timeout(timeout, async {
        let stream = dial_upstream(
            &UpstreamTarget::Xray {
                socks_port: hop1_socks_port,
            },
            WARP_API_HOST,
            443,
            &DpiStrategy::Off,
            timeout,
        )
        .await?;
        let mut tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| NetError::TlsError(e.to_string()))?;
        send_http_post_and_read_body(&mut tls, &req_payload).await
    })
    .await
    .map_err(|_| NetError::Timeout)??;

    if !(200..300).contains(&status) {
        return Err(NetError::Xray(format!(
            "WARP Hop 2 registration HTTP {status}: {}",
            body.chars().take(180).collect::<String>()
        )));
    }
    parse_warp_registration_response(private_key, &body)
}

fn build_warp_registration_request_bytes(public_key: &str) -> Result<Vec<u8>> {
    let tos = format_rfc3339_utc_now();
    let json_body = serde_json::json!({
        "key": public_key,
        "install_id": "",
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "serial_number": "",
        "locale": "en_US"
    })
    .to_string();

    let req = format!(
        "POST {WARP_API_REG_PATH} HTTP/1.1\r\n\
         Host: {WARP_API_HOST}\r\n\
         User-Agent: okhttp/3.12.1\r\n\
         CF-Client-Version: a-6.10-2158\r\n\
         Content-Type: application/json; charset=UTF-8\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n{}",
        json_body.len(),
        json_body
    );
    Ok(req.into_bytes())
}

async fn send_http_post_and_read_body<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    request_bytes: &[u8],
) -> Result<(u16, String)> {
    stream.write_all(request_bytes).await?;
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        let remaining = MAX_WARP_HTTP_RESPONSE_BYTES.saturating_sub(raw.len());
        if remaining == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n.min(remaining)]);
    }

    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(NetError::Xray(
            "malformed HTTP response from WARP registration API".to_string(),
        ));
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            NetError::Xray("missing HTTP status code from WARP registration API".to_string())
        })?;

    let is_chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });

    let body_bytes = &raw[split + 4..];
    let decoded = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&decoded).into_owned()))
}

fn decode_chunked_body(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(rel_end) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&input[pos..pos + rel_end])
            .map_err(|_| NetError::Xray("invalid UTF-8 in chunked HTTP response".to_string()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| NetError::Xray("invalid hex size in chunked HTTP response".to_string()))?;
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        let end = pos.saturating_add(size).min(input.len());
        out.extend_from_slice(&input[pos..end]);
        pos = end;
        if input.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

fn format_rfc3339_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_735_689_600);
    format_rfc3339_utc(secs)
}

fn format_rfc3339_utc(unix_secs: u64) -> String {
    // Howard Hinnant's civil-from-days algorithm (UTC).
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

// ============================================================================
// Endpoint Pool & Hop 1 awg-wireproxy INI Builder
// ============================================================================

/// Builds an interleaved pool of Cloudflare WARP endpoint candidates across `/24` ranges
/// (`162.159.192/193/195`, `188.114.96..99`) and ports `[2408, 500, 1701, 4500, 854, 894]`,
/// placing `preferred` (`last_good_endpoint`) first when valid.
pub fn warp_endpoint_candidates(preferred: Option<&str>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let Some(pref) = preferred
        && let Ok(addr) = pref.trim().parse::<SocketAddr>()
        && seen.insert(addr)
    {
        out.push(addr);
    }

    // Interleave across ports and /24 prefixes so the very first entries cover diverse
    // subnets AND ports in case an ISP throttles a single subnet or UDP port.
    for (p_idx, &port) in WARP_ENDPOINT_PORTS.iter().enumerate() {
        for (s_idx, &[a, b, c]) in WARP_ENDPOINT_PREFIXES.iter().enumerate() {
            let host = WARP_ENDPOINT_HOST_OCTETS[(p_idx + s_idx) % WARP_ENDPOINT_HOST_OCTETS.len()];
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, host)), port);
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }

    out
}

/// Picks a Hop 2 Cloudflare WARP endpoint in a different `/24` subnet from `hop1_endpoint`.
pub fn warp_hop2_endpoint_for(hop1_endpoint: &str) -> String {
    let hop1_prefix = hop1_endpoint
        .trim()
        .parse::<SocketAddr>()
        .ok()
        .and_then(|sa| match sa.ip() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Some([o[0], o[1], o[2]])
            }
            IpAddr::V6(_) => None,
        });
    if hop1_prefix == Some([162, 159, 193]) {
        "162.159.192.1:2408".to_string()
    } else {
        "162.159.193.1:2408".to_string()
    }
}

/// Selects up to `max_candidates` UDP-reachable endpoints (rejecting any address that immediately
/// fails local UDP socket send/ICMP unreachable).
pub async fn select_warp_endpoint_candidates(
    preferred: Option<&str>,
    max_candidates: usize,
) -> Vec<SocketAddr> {
    let pool = warp_endpoint_candidates(preferred);
    let mut selected = Vec::with_capacity(max_candidates.min(pool.len()));

    for addr in pool {
        if selected.len() >= max_candidates {
            break;
        }
        if udp_can_send_probe(addr).await {
            selected.push(addr);
        }
    }

    if selected.is_empty() {
        return warp_endpoint_candidates(preferred)
            .into_iter()
            .take(max_candidates)
            .collect();
    }
    selected
}

async fn udp_can_send_probe(addr: SocketAddr) -> bool {
    let bind_addr = match addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return false;
    };
    if sock.connect(addr).await.is_err() {
        return false;
    }
    // Single 1-byte send checks route availability without triggering WireGuard state.
    sock.send(&[0u8]).await.is_ok()
}

/// Builds the Hop 1 `awg-wireproxy` INI config with AmneziaWG junk-packet obfuscation parameters
/// (`MTU = 1280`, `Jc = 4`, `Jmin = 40`, `Jmax = 70`, `S1 = 0`, `S2 = 0`, `H1..H4 = 1..4`,
/// `PersistentKeepalive = 25`) and loopback `[Socks5]` listener.
pub fn build_warp_hop1_wireproxy_ini(
    account: &WarpAccountRecord,
    endpoint: &str,
    socks_port: u16,
) -> Result<String> {
    if socks_port == 0 {
        return Err(NetError::InvalidTarget(
            "WARP wireproxy SOCKS5 port must be non-zero".to_string(),
        ));
    }
    let fields = [
        ("private_key", account.private_key.as_str()),
        ("peer_public_key", account.peer_public_key.as_str()),
        ("address_v4", account.address_v4.as_str()),
        ("address_v6", account.address_v6.as_str()),
        ("endpoint", endpoint),
    ];
    for (name, value) in fields {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.contains('\r')
            || trimmed.contains('\n')
            || trimmed.contains('\0')
        {
            return Err(NetError::InvalidTarget(format!(
                "invalid WARP field `{name}`"
            )));
        }
    }

    let addr_v4 = normalize_cidr(&account.address_v4, 32);
    let addr_v6 = normalize_cidr(&account.address_v6, 128);
    let ep = endpoint.trim();

    Ok(format!(
        "[Interface]\n\
         PrivateKey = {}\n\
         Address = {addr_v4}, {addr_v6}\n\
         MTU = 1280\n\
         Jc = 4\n\
         Jmin = 40\n\
         Jmax = 70\n\
         S1 = 0\n\
         S2 = 0\n\
         H1 = 1\n\
         H2 = 2\n\
         H3 = 3\n\
         H4 = 4\n\
         \n\
         [Peer]\n\
         PublicKey = {}\n\
         Endpoint = {ep}\n\
         AllowedIPs = 0.0.0.0/0, ::/0\n\
         PersistentKeepalive = 25\n\
         \n\
         [Socks5]\n\
         BindAddress = 127.0.0.1:{socks_port}\n",
        account.private_key.trim(),
        account.peer_public_key.trim(),
    ))
}

// ============================================================================
// Auto-Upgrade Orchestration: 1-hop WARP -> auto 2-hop WARP-in-WARP
// ============================================================================

/// Starts built-in Cloudflare WARP (`Hop 1` `awg-wireproxy`), probes in `FullTunnel` mode, and
/// automatically upgrades to 2-hop `WARP-in-WARP` (`xray` `wireguard` over Hop 1 SOCKS5 with
/// `companion = Some(Box::new(hop1))`) if Hop 1 exits in a geo-blocked country (e.g. `RU`).
pub async fn start_and_verify_builtin_warp(cfg: &WarpStartConfig<'_>) -> Result<WarpStartOutcome> {
    let mut hop1_account = match load_warp_account(cfg.secrets, WARP_HOP1_SECRET_KEY)? {
        Some(acc) => acc,
        None => {
            log_warp(
                cfg.logger.as_ref(),
                LogLevel::Info,
                "Registering built-in Cloudflare WARP Hop 1 account via clean DoH+DPI...",
            );
            let acc = register_warp_direct(
                cfg.dns_resolver.as_deref(),
                cfg.dpi,
                WARP_REG_ATTEMPT_TIMEOUT,
            )
            .await?;
            save_warp_account(cfg.secrets, WARP_HOP1_SECRET_KEY, &acc)?;
            acc
        }
    };

    let candidates =
        select_warp_endpoint_candidates(hop1_account.last_good_endpoint.as_deref(), 4).await;
    let probe_routing = Arc::new(RwLock::new(
        cfg.routing
            .read()
            .map(|r| probe_routing_config(&r))
            .unwrap_or_else(|_| probe_routing_config(&RoutingConfig::default())),
    ));

    let mut last_failure = String::from("Cloudflare WARP Hop 1 failed to connect");

    for endpoint_addr in candidates {
        let ep_str = endpoint_addr.to_string();
        let wireproxy_bin = cfg.wireproxy_bin.to_path_buf();
        let account_clone = hop1_account.clone();
        let ep_for_spawn = ep_str.clone();
        let allow_unpinned = cfg.allow_unpinned;
        let logger = cfg.logger.clone();

        let hop1_res = tokio::task::spawn_blocking(move || {
            XraySupervisor::start_wireproxy(
                &wireproxy_bin,
                |port| build_warp_hop1_wireproxy_ini(&account_clone, &ep_for_spawn, port),
                allow_unpinned,
                logger,
            )
        })
        .await
        .map_err(|e| NetError::Xray(format!("WARP Hop 1 join error: {e}")))?;

        let mut hop1 = match hop1_res {
            Ok(s) => s,
            Err(err) => {
                last_failure = err.to_string();
                continue;
            }
        };

        let hop1_probe = probe_socks_tunnel(
            hop1.socks_port(),
            cfg.service,
            cfg.blocked_countries,
            probe_routing.clone(),
            cfg.probe_timeout,
        )
        .await;

        if hop1_probe.ok {
            hop1_account.last_good_endpoint = Some(ep_str.clone());
            let _ = save_warp_account(cfg.secrets, WARP_HOP1_SECRET_KEY, &hop1_account);
            log_warp(
                cfg.logger.as_ref(),
                LogLevel::Info,
                &format!(
                    "Built-in WARP 1-hop verified via {ep_str} (exit={:?}, {} ms)",
                    hop1_probe.exit_country, hop1_probe.latency_ms
                ),
            );
            return Ok(WarpStartOutcome {
                supervisor: hop1,
                hop_mode: WarpHopMode::OneHop,
                probe: hop1_probe,
                endpoint: ep_str,
            });
        }

        let hop1_connected_but_geoblocked = hop1_probe.exit_country.is_some()
            || hop1_probe.classify_failure() == Some(ProbeFailureKind::GeoBlocked);

        if !hop1_connected_but_geoblocked {
            last_failure = hop1_probe
                .failure
                .unwrap_or_else(|| format!("WARP Hop 1 endpoint {ep_str} unreachable"));
            let _ = tokio::task::spawn_blocking(move || hop1.stop()).await;
            continue;
        }

        // Hop 1 transport works, but Cloudflare geofeed assigned a blocked exit country (e.g. RU).
        // Save Hop 1 good endpoint and auto-upgrade to 2-hop WARP-in-WARP via Xray wireguard.
        hop1_account.last_good_endpoint = Some(ep_str.clone());
        let _ = save_warp_account(cfg.secrets, WARP_HOP1_SECRET_KEY, &hop1_account);

        let Some(xray_bin) = cfg.xray_bin else {
            let _ = tokio::task::spawn_blocking(move || hop1.stop()).await;
            return Err(NetError::Xray(
                "Xray binary required to auto-upgrade WARP Hop 1 (geo-blocked) to 2-hop WARP-in-WARP"
                    .to_string(),
            ));
        };

        log_warp(
            cfg.logger.as_ref(),
            LogLevel::Info,
            &format!(
                "WARP Hop 1 exited in blocked region ({:?}); auto-upgrading to 2-hop WARP-in-WARP...",
                hop1_probe.exit_country
            ),
        );

        let mut hop2_account = match load_warp_account(cfg.secrets, WARP_HOP2_SECRET_KEY)? {
            Some(acc) => acc,
            None => {
                match register_warp_via_socks5(hop1.socks_port(), WARP_REG_ATTEMPT_TIMEOUT).await {
                    Ok(acc) => {
                        save_warp_account(cfg.secrets, WARP_HOP2_SECRET_KEY, &acc)?;
                        acc
                    }
                    Err(err) => {
                        let _ = tokio::task::spawn_blocking(move || hop1.stop()).await;
                        return Err(err);
                    }
                }
            }
        };

        let hop2_ep = hop2_account
            .last_good_endpoint
            .clone()
            .unwrap_or_else(|| warp_hop2_endpoint_for(&ep_str));
        let hop1_socks_port = hop1.socks_port();
        let xray_bin_buf = xray_bin.to_path_buf();
        let hop2_acc_clone = hop2_account.clone();
        let hop2_ep_clone = hop2_ep.clone();
        let allow_unpinned = cfg.allow_unpinned;
        let logger = cfg.logger.clone();

        let hop2_res = tokio::task::spawn_blocking(move || {
            XraySupervisor::start_raw_json_with_companion(
                &xray_bin_buf,
                |local_port| {
                    Ok(build_warp_hop2_xray_json(
                        &hop2_acc_clone,
                        &hop2_ep_clone,
                        hop1_socks_port,
                        local_port,
                    ))
                },
                Some(hop1),
                allow_unpinned,
                logger,
            )
        })
        .await
        .map_err(|e| NetError::Xray(format!("WARP Hop 2 join error: {e}")))?;

        let mut hop2 = hop2_res?;
        let hop2_probe = probe_socks_tunnel(
            hop2.socks_port(),
            cfg.service,
            cfg.blocked_countries,
            probe_routing.clone(),
            cfg.probe_timeout,
        )
        .await;

        if hop2_probe.ok {
            hop2_account.last_good_endpoint = Some(hop2_ep.clone());
            let _ = save_warp_account(cfg.secrets, WARP_HOP2_SECRET_KEY, &hop2_account);
            log_warp(
                cfg.logger.as_ref(),
                LogLevel::Info,
                &format!(
                    "Built-in WARP 2-hop (WARP-in-WARP) verified via {hop2_ep} (exit={:?}, {} ms)",
                    hop2_probe.exit_country, hop2_probe.latency_ms
                ),
            );
            return Ok(WarpStartOutcome {
                supervisor: hop2,
                hop_mode: WarpHopMode::TwoHop,
                probe: hop2_probe,
                endpoint: hop2_ep,
            });
        }

        let failure = hop2_probe
            .failure
            .unwrap_or_else(|| "WARP 2-hop verification failed".to_string());
        let _ = tokio::task::spawn_blocking(move || hop2.stop()).await;
        return Err(NetError::AutoRouteFailed(format!(
            "Built-in WARP 2-hop failed: {failure}"
        )));
    }

    Err(NetError::AutoRouteFailed(format!(
        "Built-in WARP failed: {last_failure}"
    )))
}

async fn probe_socks_tunnel(
    socks_port: u16,
    service: AiService,
    blocked_countries: &[String],
    routing: Arc<RwLock<RoutingConfig>>,
    timeout: Duration,
) -> ServiceProbeResult {
    let bridge = match LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Xray { socks_port },
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            return ServiceProbeResult {
                ok: false,
                latency_ms: 0,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: Some(err.to_string()),
            };
        }
    };
    let res =
        verify_service_via_proxy(bridge.bound_port(), service, blocked_countries, timeout).await;
    bridge.shutdown();
    res
}

fn log_warp(logger: Option<&Arc<LogRingBuffer>>, level: LogLevel, msg: &str) {
    if let Some(buf) = logger {
        buf.push(level, "WARP", msg);
    } else {
        match level {
            LogLevel::Error => tracing::error!(subsystem = "WARP", "{msg}"),
            LogLevel::Warn => tracing::warn!(subsystem = "WARP", "{msg}"),
            LogLevel::Debug => tracing::debug!(subsystem = "WARP", "{msg}"),
            LogLevel::Trace => tracing::trace!(subsystem = "WARP", "{msg}"),
            LogLevel::Info => tracing::info!(subsystem = "WARP", "{msg}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    fn bytes_to_hex(bytes: &[u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn rfc7748_section_6_1_test_vectors() {
        // Vector 1
        let k1 = hex_to_32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex_to_32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(
            bytes_to_hex(&x25519(k1, u1)),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );

        // Vector 2
        let k2 = hex_to_32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = hex_to_32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        assert_eq!(
            bytes_to_hex(&x25519(k2, u2)),
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        );

        // Iterated test vector: 1 iteration and 1,000 iterations
        let mut k = X25519_BASEPOINT;
        let mut u = X25519_BASEPOINT;
        for iter in 1..=1000 {
            let next = x25519(k, u);
            u = k;
            k = next;
            if iter == 1 {
                assert_eq!(
                    bytes_to_hex(&k),
                    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
                );
            }
        }
        assert_eq!(
            bytes_to_hex(&k),
            "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
        );

        // Diffie-Hellman key exchange vector from RFC 7748 §6.1
        let alice_priv =
            hex_to_32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub = x25519(alice_priv, X25519_BASEPOINT);
        assert_eq!(
            bytes_to_hex(&alice_pub),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );

        let bob_priv =
            hex_to_32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub = x25519(bob_priv, X25519_BASEPOINT);
        assert_eq!(
            bytes_to_hex(&bob_pub),
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        );

        let shared_a = x25519(alice_priv, bob_pub);
        let shared_b = x25519(bob_priv, alice_pub);
        assert_eq!(shared_a, shared_b);
        assert_eq!(
            bytes_to_hex(&shared_a),
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        );
    }

    #[test]
    fn generate_wireguard_keypair_produces_valid_clamped_keys() {
        let (priv_b64, pub_b64) = generate_wireguard_keypair().unwrap();
        let priv_bytes: [u8; 32] = BASE64.decode(&priv_b64).unwrap().try_into().unwrap();
        let pub_bytes: [u8; 32] = BASE64.decode(&pub_b64).unwrap().try_into().unwrap();
        assert_eq!(priv_bytes[0] & 7, 0);
        assert_eq!(priv_bytes[31] & 128, 0);
        assert_eq!(priv_bytes[31] & 64, 64);
        assert_eq!(x25519(priv_bytes, X25519_BASEPOINT), pub_bytes);
    }

    #[test]
    fn warp_registration_parsing_secret_store_and_ini_builder() {
        let body = r#"{
            "config": {
                "client_id": "AQIDBA==",
                "peers": [{
                    "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                    "endpoint": { "v4": "162.159.192.1:2408" }
                }],
                "interface": {
                    "addresses": {
                        "v4": "172.16.0.2",
                        "v6": "2606:4700:110:8000::2"
                    }
                }
            }
        }"#;
        let rec = parse_warp_registration_response("PRIVKEY_TEST".to_string(), body).unwrap();
        assert_eq!(rec.reserved, [1, 2, 3]);
        assert_eq!(rec.address_v4, "172.16.0.2/32");
        assert_eq!(rec.address_v6, "2606:4700:110:8000::2/128");
        assert_eq!(
            rec.last_good_endpoint.as_deref(),
            Some("162.159.192.1:2408")
        );
        assert!(!format!("{rec:?}").contains("PRIVKEY_TEST"));

        let tmp = tempfile::tempdir().unwrap();
        let store = SecretStore::open(tmp.path().join("secrets.dpapi.json")).unwrap();
        save_warp_account(&store, WARP_HOP1_SECRET_KEY, &rec).unwrap();
        let loaded = load_warp_account(&store, WARP_HOP1_SECRET_KEY)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, rec);

        let ini = build_warp_hop1_wireproxy_ini(&rec, "162.159.192.1:2408", 19091).unwrap();
        assert!(ini.contains("MTU = 1280"));
        assert!(ini.contains("Jc = 4"));
        assert!(ini.contains("Jmin = 40"));
        assert!(ini.contains("Jmax = 70"));
        assert!(ini.contains("S1 = 0"));
        assert!(ini.contains("S2 = 0"));
        assert!(ini.contains("H1 = 1"));
        assert!(ini.contains("H2 = 2"));
        assert!(ini.contains("H3 = 3"));
        assert!(ini.contains("H4 = 4"));
        assert!(ini.contains("PersistentKeepalive = 25"));
        assert!(ini.contains("BindAddress = 127.0.0.1:19091"));
    }

    #[test]
    fn warp_endpoint_pool_covers_ranges_and_ports_with_preferred_first() {
        let pool = warp_endpoint_candidates(Some("188.114.99.9:894"));
        assert_eq!(pool[0], "188.114.99.9:894".parse::<SocketAddr>().unwrap());
        assert!(
            pool.iter()
                .any(|a| a.ip().to_string().starts_with("162.159.192."))
        );
        assert!(
            pool.iter()
                .any(|a| a.ip().to_string().starts_with("162.159.193."))
        );
        assert!(
            pool.iter()
                .any(|a| a.ip().to_string().starts_with("162.159.195."))
        );
        assert!(
            pool.iter()
                .any(|a| a.ip().to_string().starts_with("188.114.96."))
        );
        assert!(
            pool.iter()
                .any(|a| a.ip().to_string().starts_with("188.114.99."))
        );
        for &p in WARP_ENDPOINT_PORTS {
            assert!(pool.iter().any(|a| a.port() == p));
        }
        assert_eq!(
            warp_hop2_endpoint_for("162.159.192.1:2408"),
            "162.159.193.1:2408"
        );
        assert_eq!(
            warp_hop2_endpoint_for("162.159.193.1:2408"),
            "162.159.192.1:2408"
        );
    }

    #[test]
    fn rfc3339_utc_formats_epoch_and_known_date() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_rfc3339_utc(1_735_689_600),
            "2025-01-01T00:00:00.000Z"
        );
    }
}

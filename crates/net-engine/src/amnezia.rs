use std::io::Read;
use std::net::IpAddr;

use agent_ai_proxy_core::AmneziaWgSummary;
use base64::Engine as _;
use flate2::read::ZlibDecoder;
use serde_json::Value;

use crate::xray_uri::parse_share_uri;
use crate::{NetError, Result};

const MAX_VPN_URI_DECOMPRESSED_BYTES: usize = 1024 * 1024;
const MAX_WG_CONFIG_BYTES: usize = 128 * 1024;

/// Decoded payload produced from a `vpn://` Amnezia link, `amneziawg://`/`wireguard://` URI, or INI `.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedAmneziaPayload {
    XrayUri(String),
    AmneziaWg(Box<ParsedAmneziaWg>),
}

/// Validated WireGuard / AmneziaWG client configuration ready for `wireproxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAmneziaWg {
    pub remark: Option<String>,
    pub private_key: String,
    pub address: String,
    pub mtu: Option<u16>,
    pub dns: Option<String>,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint_raw: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_ips: Option<String>,
    pub persistent_keepalive: Option<u16>,
    pub jc: Option<String>,
    pub jmin: Option<String>,
    pub jmax: Option<String>,
    pub s1: Option<String>,
    pub s2: Option<String>,
    pub s3: Option<String>,
    pub s4: Option<String>,
    pub h1: Option<String>,
    pub h2: Option<String>,
    pub h3: Option<String>,
    pub h4: Option<String>,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub i3: Option<String>,
    pub i4: Option<String>,
    pub i5: Option<String>,
}

impl ParsedAmneziaWg {
    /// Returns `true` if any AmneziaWG obfuscation parameters are configured.
    pub fn is_obfuscated(&self) -> bool {
        [
            &self.jc, &self.jmin, &self.jmax, &self.s1, &self.s2, &self.s3, &self.s4, &self.h1,
            &self.h2, &self.h3, &self.h4, &self.i1, &self.i2, &self.i3, &self.i4, &self.i5,
        ]
        .into_iter()
        .any(|v| v.is_some())
    }

    pub fn summary(&self) -> AmneziaWgSummary {
        AmneziaWgSummary {
            host: self.endpoint_host.clone(),
            port: self.endpoint_port,
            address: Some(self.address.clone()),
            obfuscated: self.is_obfuscated(),
            remark: self.remark.clone(),
        }
    }

    /// Serializes normalized `[Interface]` + `[Peer]` INI (without `[Socks5]`) for DPAPI storage.
    pub fn to_normalized_ini(&self) -> String {
        let mut out = String::new();
        out.push_str("[Interface]\n");
        out.push_str(&format!("PrivateKey = {}\n", self.private_key));
        out.push_str(&format!("Address = {}\n", self.address));
        if let Some(mtu) = self.mtu {
            out.push_str(&format!("MTU = {mtu}\n"));
        }
        if let Some(dns) = &self.dns {
            out.push_str(&format!("DNS = {dns}\n"));
        }
        for (k, val) in [
            ("Jc", &self.jc),
            ("Jmin", &self.jmin),
            ("Jmax", &self.jmax),
            ("S1", &self.s1),
            ("S2", &self.s2),
            ("S3", &self.s3),
            ("S4", &self.s4),
            ("H1", &self.h1),
            ("H2", &self.h2),
            ("H3", &self.h3),
            ("H4", &self.h4),
            ("I1", &self.i1),
            ("I2", &self.i2),
            ("I3", &self.i3),
            ("I4", &self.i4),
            ("I5", &self.i5),
        ] {
            if let Some(v) = val {
                out.push_str(&format!("{k} = {v}\n"));
            }
        }

        out.push_str("\n[Peer]\n");
        out.push_str(&format!("PublicKey = {}\n", self.public_key));
        if let Some(psk) = &self.preshared_key {
            out.push_str(&format!("PresharedKey = {psk}\n"));
        }
        out.push_str(&format!("Endpoint = {}\n", self.endpoint_raw));
        let allowed = self
            .allowed_ips
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("0.0.0.0/0, ::/0");
        out.push_str(&format!("AllowedIPs = {allowed}\n"));
        if let Some(ka) = self.persistent_keepalive {
            out.push_str(&format!("PersistentKeepalive = {ka}\n"));
        }
        out
    }

    /// Serializes a complete `awg-wireproxy` INI config with a loopback `[Socks5]` listener.
    pub fn to_wireproxy_ini(&self, socks_port: u16) -> Result<String> {
        if socks_port == 0 {
            return Err(NetError::InvalidTarget(
                "wireproxy SOCKS5 port must be non-zero".to_string(),
            ));
        }
        let mut ini = self.to_normalized_ini();
        ini.push_str(&format!(
            "\n[Socks5]\nBindAddress = 127.0.0.1:{socks_port}\n"
        ));
        Ok(ini)
    }
}

/// Parses an Amnezia `vpn://...` share URL, `amneziawg://`/`wireguard://` URL, or WireGuard/AWG `.conf` INI.
pub fn parse_amnezia_or_wireguard(input: &str) -> Result<ImportedAmneziaPayload> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidTarget(
            "AmneziaWG config or URI must not be empty".to_string(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("vpn://") {
        return decode_amnezia_vpn_uri(trimmed);
    }
    if lower.starts_with("amneziawg://")
        || lower.starts_with("awg://")
        || lower.starts_with("wireguard://")
        || lower.starts_with("wg://")
    {
        return Ok(ImportedAmneziaPayload::AmneziaWg(Box::new(
            parse_wireguard_share_uri(trimmed)?,
        )));
    }
    if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
        return Ok(ImportedAmneziaPayload::AmneziaWg(Box::new(
            parse_wireguard_ini(trimmed, None)?,
        )));
    }
    Err(NetError::InvalidTarget(
        "Expected vpn:// link, amneziawg:// / wireguard:// URI, or WireGuard [Interface]/[Peer] config"
            .to_string(),
    ))
}

fn decode_amnezia_vpn_uri(uri: &str) -> Result<ImportedAmneziaPayload> {
    let payload = uri
        .get(6..)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| NetError::InvalidTarget("empty vpn:// payload".to_string()))?;

    let decoded = decode_base64_flexible(payload)?;
    let json_bytes = if decoded.first() == Some(&b'{') {
        decoded
    } else {
        // Qt qCompress prepends a 4-byte big-endian uncompressed length header before zlib data.
        if decoded.len() < 6 {
            return Err(NetError::InvalidTarget(
                "vpn:// payload too short for Qt zlib header".to_string(),
            ));
        }
        let expected_len =
            u32::from_be_bytes([decoded[0], decoded[1], decoded[2], decoded[3]]) as usize;
        if expected_len > MAX_VPN_URI_DECOMPRESSED_BYTES {
            return Err(NetError::InvalidTarget(
                "vpn:// payload exceeds maximum allowed decompressed size".to_string(),
            ));
        }
        let mut decoder = ZlibDecoder::new(&decoded[4..]);
        let mut limited = (&mut decoder).take((MAX_VPN_URI_DECOMPRESSED_BYTES + 1) as u64);
        let mut buf = Vec::with_capacity(expected_len.min(64 * 1024));
        limited
            .read_to_end(&mut buf)
            .map_err(|e| NetError::InvalidTarget(format!("invalid vpn:// zlib stream: {e}")))?;
        if buf.len() > MAX_VPN_URI_DECOMPRESSED_BYTES {
            return Err(NetError::InvalidTarget(
                "vpn:// payload exceeded decompressed limit".to_string(),
            ));
        }
        buf
    };

    let root: Value = serde_json::from_slice(&json_bytes)
        .map_err(|e| NetError::InvalidTarget(format!("invalid vpn:// JSON payload: {e}")))?;

    let remark = root
        .get("description")
        .or_else(|| root.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            root.get("hostName")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| format!("Amnezia {h}"))
        });

    if let Some(containers) = root.get("containers").and_then(Value::as_array) {
        let default_container = root
            .get("defaultContainer")
            .and_then(Value::as_str)
            .unwrap_or("");

        // Prefer defaultContainer first if it matches AWG/WireGuard/Xray, then any matching container.
        let mut ordered: Vec<&Value> = Vec::with_capacity(containers.len());
        for c in containers {
            if c.get("container").and_then(Value::as_str) == Some(default_container) {
                ordered.push(c);
            }
        }
        for c in containers {
            if c.get("container").and_then(Value::as_str) != Some(default_container) {
                ordered.push(c);
            }
        }

        for container in ordered {
            let cname = container
                .get("container")
                .and_then(Value::as_str)
                .unwrap_or("");
            if matches!(cname, "amnezia-awg" | "amnezia-awg2" | "amnezia-wireguard")
                || container.get("awg").is_some()
                || container.get("wireguard").is_some()
            {
                let sub = container
                    .get("awg")
                    .or_else(|| container.get("wireguard"))
                    .unwrap_or(container);
                if let Some(parsed) = extract_awg_from_container_value(sub, remark.clone())? {
                    return Ok(ImportedAmneziaPayload::AmneziaWg(Box::new(parsed)));
                }
            }
            if cname == "amnezia-xray" || container.get("xray").is_some() {
                let sub = container.get("xray").unwrap_or(container);
                if let Some(uri) = extract_xray_uri_from_container_value(sub, remark.as_deref())? {
                    return Ok(ImportedAmneziaPayload::XrayUri(uri));
                }
            }
        }
    }

    if let Some(cfg_str) = root.get("config").and_then(Value::as_str) {
        let trimmed_cfg = cfg_str.trim();
        let lower_cfg = trimmed_cfg.to_ascii_lowercase();
        if lower_cfg.starts_with("vless://")
            || lower_cfg.starts_with("vmess://")
            || lower_cfg.starts_with("trojan://")
            || lower_cfg.starts_with("ss://")
        {
            parse_share_uri(trimmed_cfg)?;
            return Ok(ImportedAmneziaPayload::XrayUri(trimmed_cfg.to_string()));
        }
        if trimmed_cfg.contains("[Interface]") && trimmed_cfg.contains("[Peer]") {
            return Ok(ImportedAmneziaPayload::AmneziaWg(Box::new(
                parse_wireguard_ini(trimmed_cfg, remark)?,
            )));
        }
    }

    Err(NetError::InvalidTarget(
        "vpn:// payload did not contain an AmneziaWG/WireGuard or Xray container".to_string(),
    ))
}

fn extract_awg_from_container_value(
    sub: &Value,
    remark: Option<String>,
) -> Result<Option<ParsedAmneziaWg>> {
    let raw_last = sub.get("last_config").or_else(|| sub.get("config"));
    let Some(val) = raw_last else {
        return Ok(None);
    };
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.starts_with('{') {
            let nested: Value = serde_json::from_str(trimmed).map_err(|e| {
                NetError::InvalidTarget(format!("invalid AmneziaWG nested JSON config: {e}"))
            })?;
            return extract_awg_from_container_value(&nested, remark);
        }
        if trimmed.contains("[Interface]") && trimmed.contains("[Peer]") {
            return Ok(Some(parse_wireguard_ini(trimmed, remark)?));
        }
    } else if val.is_object() {
        return extract_awg_from_container_value(val, remark);
    }
    Ok(None)
}

fn extract_xray_uri_from_container_value(
    sub: &Value,
    remark: Option<&str>,
) -> Result<Option<String>> {
    let raw_last = sub.get("last_config").or_else(|| sub.get("config"));
    let Some(val) = raw_last else {
        return Ok(None);
    };
    let obj: Value = if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("vless://")
            || lower.starts_with("vmess://")
            || lower.starts_with("trojan://")
            || lower.starts_with("ss://")
        {
            parse_share_uri(trimmed)?;
            return Ok(Some(trimmed.to_string()));
        }
        if !trimmed.starts_with('{') {
            return Ok(None);
        }
        serde_json::from_str(trimmed).map_err(|e| {
            NetError::InvalidTarget(format!("invalid amnezia-xray JSON config: {e}"))
        })?
    } else if val.is_object() {
        val.clone()
    } else {
        return Ok(None);
    };

    let Some(outbounds) = obj.get("outbounds").and_then(Value::as_array) else {
        return Ok(None);
    };
    for outbound in outbounds {
        let proto = outbound
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if proto == "vless" {
            let Some(vnext) = outbound
                .get("settings")
                .and_then(|s| s.get("vnext"))
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            else {
                continue;
            };
            let Some(address) = vnext.get("address").and_then(Value::as_str) else {
                continue;
            };
            let Some(port) = vnext.get("port").and_then(Value::as_u64) else {
                continue;
            };
            let Some(user) = vnext
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            else {
                continue;
            };
            let Some(uuid) = user.get("id").and_then(Value::as_str) else {
                continue;
            };

            let mut params: Vec<(String, String)> = Vec::new();
            if let Some(enc) = user.get("encryption").and_then(Value::as_str)
                && !enc.is_empty()
            {
                params.push(("encryption".to_string(), enc.to_string()));
            }
            if let Some(flow) = user.get("flow").and_then(Value::as_str)
                && !flow.is_empty()
            {
                params.push(("flow".to_string(), flow.to_string()));
            }
            if let Some(ss) = outbound.get("streamSettings") {
                if let Some(net) = ss.get("network").and_then(Value::as_str) {
                    params.push(("type".to_string(), net.to_string()));
                }
                if let Some(sec) = ss.get("security").and_then(Value::as_str) {
                    params.push(("security".to_string(), sec.to_string()));
                }
                if let Some(rs) = ss.get("realitySettings") {
                    push_opt_str(&mut params, "sni", rs.get("serverName"));
                    push_opt_str(&mut params, "pbk", rs.get("publicKey"));
                    push_opt_str(&mut params, "sid", rs.get("shortId"));
                    push_opt_str(&mut params, "fp", rs.get("fingerprint"));
                    push_opt_str(&mut params, "spx", rs.get("spiderX"));
                }
                if let Some(ts) = ss.get("tlsSettings") {
                    push_opt_str(&mut params, "sni", ts.get("serverName"));
                    push_opt_str(&mut params, "fp", ts.get("fingerprint"));
                }
                if let Some(ws) = ss.get("wsSettings") {
                    push_opt_str(&mut params, "path", ws.get("path"));
                    if let Some(host) = ws
                        .get("headers")
                        .and_then(|h| h.get("Host"))
                        .and_then(Value::as_str)
                    {
                        params.push(("host".to_string(), host.to_string()));
                    }
                }
                if let Some(gs) = ss.get("grpcSettings") {
                    push_opt_str(&mut params, "serviceName", gs.get("serviceName"));
                }
            }

            let host_fmt = if address.contains(':') && !address.starts_with('[') {
                format!("[{address}]")
            } else {
                address.to_string()
            };
            let query = params
                .into_iter()
                .map(|(k, v)| format!("{}={}", percent_encode(&k), percent_encode(&v)))
                .collect::<Vec<_>>()
                .join("&");
            let frag = remark
                .map(|r| format!("#{}", percent_encode(r)))
                .unwrap_or_default();
            let built = format!(
                "vless://{}@{host_fmt}:{port}?{query}{frag}",
                percent_encode(uuid)
            );
            parse_share_uri(&built)?;
            return Ok(Some(built));
        }
    }
    Ok(None)
}

fn push_opt_str(params: &mut Vec<(String, String)>, key: &str, val: Option<&Value>) {
    if let Some(s) = val.and_then(Value::as_str).map(str::trim)
        && !s.is_empty()
    {
        params.push((key.to_string(), s.to_string()));
    }
}

/// Parses a `wireguard://` / `wg://` / `amneziawg://` / `awg://` share URI.
pub fn parse_wireguard_share_uri(uri: &str) -> Result<ParsedAmneziaWg> {
    let trimmed = uri.trim();
    let (_, rest) = trimmed.split_once("://").ok_or_else(|| {
        NetError::InvalidTarget("WireGuard/AmneziaWG URI must include `://`".to_string())
    })?;
    let (before_frag, remark) = match rest.split_once('#') {
        Some((head, frag)) => {
            let dec = percent_decode(frag);
            let r = if dec.trim().is_empty() {
                None
            } else {
                Some(dec.trim().to_string())
            };
            (head, r)
        }
        None => (rest, None),
    };
    let (authority, query) = before_frag.split_once('?').unwrap_or((before_frag, ""));
    let (userinfo, host_port) = authority.split_once('@').ok_or_else(|| {
        NetError::InvalidTarget(
            "WireGuard/AmneziaWG URI must include `<PrivateKey>@<host:port>`".to_string(),
        )
    })?;
    let private_key = percent_decode(userinfo.trim());
    let (endpoint_host, endpoint_port) = parse_host_port(host_port.trim())?;

    let mut public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut address: Option<String> = None;
    let mut mtu: Option<u16> = None;
    let mut dns: Option<String> = None;
    let mut allowed_ips: Option<String> = None;
    let mut persistent_keepalive: Option<u16> = None;
    let mut jc = None;
    let mut jmin = None;
    let mut jmax = None;
    let mut s1 = None;
    let mut s2 = None;
    let mut s3 = None;
    let mut s4 = None;
    let mut h1 = None;
    let mut h2 = None;
    let mut h3 = None;
    let mut h4 = None;
    let mut i1 = None;
    let mut i2 = None;
    let mut i3 = None;
    let mut i4 = None;
    let mut i5 = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = sanitize_ini_value(&percent_decode(v))?;
        if val.is_empty() {
            continue;
        }
        match k.trim().to_ascii_lowercase().as_str() {
            "publickey" | "public_key" | "pk" => public_key = Some(val),
            "presharedkey" | "preshared_key" | "psk" => preshared_key = Some(val),
            "address" | "ip" => address = Some(val),
            "mtu" => mtu = Some(parse_u16_field("MTU", &val)?),
            "dns" => dns = sanitize_dns_list(&val),
            "allowedips" | "allowed_ips" => allowed_ips = Some(val),
            "keepalive" | "persistentkeepalive" | "persistent_keepalive" => {
                persistent_keepalive = Some(parse_u16_field("PersistentKeepalive", &val)?)
            }
            "jc" => jc = Some(val),
            "jmin" => jmin = Some(val),
            "jmax" => jmax = Some(val),
            "s1" => s1 = Some(val),
            "s2" => s2 = Some(val),
            "s3" => s3 = Some(val),
            "s4" => s4 = Some(val),
            "h1" => h1 = Some(val),
            "h2" => h2 = Some(val),
            "h3" => h3 = Some(val),
            "h4" => h4 = Some(val),
            "i1" => i1 = Some(val),
            "i2" => i2 = Some(val),
            "i3" => i3 = Some(val),
            "i4" => i4 = Some(val),
            "i5" => i5 = Some(val),
            _ => {}
        }
    }

    finalize_parsed_awg(
        remark,
        private_key,
        address.unwrap_or_else(|| "10.0.0.2/32".to_string()),
        mtu,
        dns,
        public_key.unwrap_or_default(),
        preshared_key,
        host_port.trim().to_string(),
        endpoint_host,
        endpoint_port,
        allowed_ips,
        persistent_keepalive,
        [
            jc, jmin, jmax, s1, s2, s3, s4, h1, h2, h3, h4, i1, i2, i3, i4, i5,
        ],
    )
}

/// Parses raw `[Interface]` + `[Peer]` WireGuard / AmneziaWG INI configuration text.
pub fn parse_wireguard_ini(raw: &str, remark: Option<String>) -> Result<ParsedAmneziaWg> {
    if raw.len() > MAX_WG_CONFIG_BYTES {
        return Err(NetError::InvalidTarget(
            "WireGuard/AmneziaWG config exceeds 128 KiB limit".to_string(),
        ));
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut peer_count = 0usize;
    let mut private_key = String::new();
    let mut address = String::new();
    let mut mtu: Option<u16> = None;
    let mut dns: Option<String> = None;
    let mut public_key = String::new();
    let mut preshared_key: Option<String> = None;
    let mut endpoint_raw = String::new();
    let mut allowed_ips: Option<String> = None;
    let mut persistent_keepalive: Option<u16> = None;
    let mut awg_params: [Option<String>; 16] = Default::default();

    for line in raw.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with(';') {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            let sec_name = stripped[1..stripped.len() - 1].trim().to_ascii_lowercase();
            match sec_name.as_str() {
                "interface" => section = Section::Interface,
                "peer" => {
                    peer_count += 1;
                    if peer_count > 1 {
                        return Err(NetError::InvalidTarget(
                            "WireGuard/AmneziaWG config supports a single [Peer] block".to_string(),
                        ));
                    }
                    section = Section::Peer;
                }
                other => {
                    return Err(NetError::InvalidTarget(format!(
                        "unsupported INI section `[{other}]` in WireGuard/AmneziaWG config"
                    )));
                }
            }
            continue;
        }

        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = sanitize_ini_value(v.trim())?;
        if val.is_empty() {
            continue;
        }

        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => private_key = val,
                "address" => address = val,
                "mtu" => mtu = Some(parse_u16_field("MTU", &val)?),
                "dns" => dns = sanitize_dns_list(&val),
                "jc" => awg_params[0] = Some(val),
                "jmin" => awg_params[1] = Some(val),
                "jmax" => awg_params[2] = Some(val),
                "s1" => awg_params[3] = Some(val),
                "s2" => awg_params[4] = Some(val),
                "s3" => awg_params[5] = Some(val),
                "s4" => awg_params[6] = Some(val),
                "h1" => awg_params[7] = Some(val),
                "h2" => awg_params[8] = Some(val),
                "h3" => awg_params[9] = Some(val),
                "h4" => awg_params[10] = Some(val),
                "i1" => awg_params[11] = Some(val),
                "i2" => awg_params[12] = Some(val),
                "i3" => awg_params[13] = Some(val),
                "i4" => awg_params[14] = Some(val),
                "i5" => awg_params[15] = Some(val),
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => public_key = val,
                "presharedkey" => preshared_key = Some(val),
                "endpoint" => endpoint_raw = val,
                "allowedips" => allowed_ips = Some(val),
                "persistentkeepalive" => {
                    persistent_keepalive = Some(parse_u16_field("PersistentKeepalive", &val)?)
                }
                _ => {}
            },
            Section::None => {}
        }
    }

    let (endpoint_host, endpoint_port) = parse_host_port(&endpoint_raw)?;
    finalize_parsed_awg(
        remark,
        private_key,
        address,
        mtu,
        dns,
        public_key,
        preshared_key,
        endpoint_raw,
        endpoint_host,
        endpoint_port,
        allowed_ips,
        persistent_keepalive,
        awg_params,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_parsed_awg(
    remark: Option<String>,
    private_key: String,
    address: String,
    mtu: Option<u16>,
    dns: Option<String>,
    public_key: String,
    preshared_key: Option<String>,
    endpoint_raw: String,
    endpoint_host: String,
    endpoint_port: u16,
    allowed_ips: Option<String>,
    persistent_keepalive: Option<u16>,
    awg_params: [Option<String>; 16],
) -> Result<ParsedAmneziaWg> {
    let private_key = sanitize_ini_value(&private_key)?;
    let public_key = sanitize_ini_value(&public_key)?;
    let address = sanitize_ini_value(&address)?;
    if private_key.is_empty() {
        return Err(NetError::InvalidTarget(
            "WireGuard/AmneziaWG config missing `[Interface] PrivateKey`".to_string(),
        ));
    }
    if address.is_empty() {
        return Err(NetError::InvalidTarget(
            "WireGuard/AmneziaWG config missing `[Interface] Address`".to_string(),
        ));
    }
    if public_key.is_empty() {
        return Err(NetError::InvalidTarget(
            "WireGuard/AmneziaWG config missing `[Peer] PublicKey`".to_string(),
        ));
    }

    let [
        jc,
        jmin,
        jmax,
        s1,
        s2,
        s3,
        s4,
        h1,
        h2,
        h3,
        h4,
        i1,
        i2,
        i3,
        i4,
        i5,
    ] = awg_params;

    Ok(ParsedAmneziaWg {
        remark,
        private_key,
        address,
        mtu,
        dns,
        public_key,
        preshared_key,
        endpoint_raw,
        endpoint_host,
        endpoint_port,
        allowed_ips,
        persistent_keepalive,
        jc,
        jmin,
        jmax,
        s1,
        s2,
        s3,
        s4,
        h1,
        h2,
        h3,
        h4,
        i1,
        i2,
        i3,
        i4,
        i5,
    })
}

fn sanitize_ini_value(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.contains('\r') || trimmed.contains('\n') || trimmed.contains('\0') {
        return Err(NetError::InvalidTarget(
            "WireGuard/AmneziaWG parameter must not contain control or newline characters"
                .to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn sanitize_dns_list(raw: &str) -> Option<String> {
    let valid: Vec<String> = raw
        .split(',')
        .filter_map(|part| {
            let clean = part.trim().split('/').next().unwrap_or("").trim();
            clean.parse::<IpAddr>().ok().map(|ip| ip.to_string())
        })
        .collect();
    if valid.is_empty() {
        None
    } else {
        Some(valid.join(", "))
    }
}

fn parse_u16_field(name: &str, raw: &str) -> Result<u16> {
    raw.trim()
        .parse::<u16>()
        .map_err(|_| NetError::InvalidTarget(format!("invalid numeric `{name}` value `{raw}`")))
}

fn parse_host_port(raw: &str) -> Result<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(NetError::InvalidTarget(
            "WireGuard/AmneziaWG Endpoint must not be empty".to_string(),
        ));
    }
    let (host, port_str) = if let Some(rest) = s.strip_prefix('[') {
        let (h, tail) = rest
            .split_once("]:")
            .ok_or_else(|| NetError::InvalidTarget(format!("invalid IPv6 Endpoint `{s}`")))?;
        (h.trim(), tail.trim())
    } else {
        s.rsplit_once(':')
            .ok_or_else(|| NetError::InvalidTarget(format!("Endpoint `{s}` must be host:port")))?
    };
    if host.is_empty() || host.chars().any(char::is_whitespace) {
        return Err(NetError::InvalidTarget(format!(
            "invalid Endpoint host in `{s}`"
        )));
    }
    let port: u16 = port_str
        .parse()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| NetError::InvalidTarget(format!("invalid Endpoint port in `{s}`")))?;
    Ok((host.to_string(), port))
}

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>> {
    let mut normalized: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let rem = normalized.len() % 4;
    if rem != 0 {
        normalized.extend(std::iter::repeat_n('=', 4 - rem));
    }
    base64::engine::general_purpose::STANDARD
        .decode(normalized.as_bytes())
        .map_err(|e| NetError::InvalidTarget(format!("invalid base64 payload: {e}")))
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use super::*;

    fn encode_amnezia_vpn_uri(json: &Value) -> String {
        let raw = serde_json::to_vec(json).unwrap();
        let len_be = (raw.len() as u32).to_be_bytes();
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&raw).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut blob = Vec::with_capacity(4 + compressed.len());
        blob.extend_from_slice(&len_be);
        blob.extend_from_slice(&compressed);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob);
        format!("vpn://{b64}")
    }

    #[test]
    fn decodes_amnezia_vpn_uri_with_awg_container_and_builds_wireproxy_ini() {
        let ini = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.8.1.2/32\nMTU = 1280\nDNS = 1.1.1.1\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 80\nS2 = 90\nH1 = 1001\nH2 = 1002\nH3 = 1003\nH4 = 1004\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nPresharedKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\nEndpoint = awg.example.net:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n";
        let last_cfg = serde_json::json!({ "config": ini }).to_string();
        let payload = serde_json::json!({
            "description": "NL AmneziaWG",
            "defaultContainer": "amnezia-awg",
            "containers": [{
                "container": "amnezia-awg",
                "awg": { "last_config": last_cfg }
            }]
        });

        let vpn_uri = encode_amnezia_vpn_uri(&payload);
        let parsed = parse_amnezia_or_wireguard(&vpn_uri).unwrap();
        let ImportedAmneziaPayload::AmneziaWg(awg) = parsed else {
            panic!("expected AmneziaWg payload");
        };
        assert_eq!(awg.remark.as_deref(), Some("NL AmneziaWG"));
        assert_eq!(awg.endpoint_host, "awg.example.net");
        assert_eq!(awg.endpoint_port, 51820);
        assert!(awg.is_obfuscated());
        assert_eq!(awg.jc.as_deref(), Some("4"));
        assert_eq!(awg.h1.as_deref(), Some("1001"));

        let wp_ini = awg.to_wireproxy_ini(19001).unwrap();
        assert!(wp_ini.contains("[Socks5]\nBindAddress = 127.0.0.1:19001"));
        assert!(wp_ini.contains("S1 = 80"));
    }

    #[test]
    fn decodes_amnezia_vpn_uri_with_xray_vless_container() {
        let xray_json = serde_json::json!({
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "vless.example.com",
                        "port": 443,
                        "users": [{
                            "id": "11111111-2222-3333-4444-555555555555",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                        }]
                    }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "www.microsoft.com",
                        "publicKey": "pubkey123",
                        "shortId": "abcd",
                        "fingerprint": "chrome",
                        "spiderX": "/"
                    }
                }
            }]
        })
        .to_string();

        let vpn_uri = encode_amnezia_vpn_uri(&serde_json::json!({
            "description": "Amnezia Xray",
            "defaultContainer": "amnezia-xray",
            "containers": [{
                "container": "amnezia-xray",
                "xray": { "last_config": xray_json }
            }]
        }));

        let ImportedAmneziaPayload::XrayUri(vless) = parse_amnezia_or_wireguard(&vpn_uri).unwrap()
        else {
            panic!("expected XrayUri payload");
        };
        assert!(
            vless
                .starts_with("vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?")
        );
        let outbound = parse_share_uri(&vless).unwrap();
        assert_eq!(outbound.summary().host, "vless.example.com");
    }

    #[test]
    fn parses_amneziawg_share_uri_and_rejects_injected_ini_sections() {
        let awg_uri = "amneziawg://privKey123%3D@wg.example.org:51821?publicKey=pubKey456%3D&address=10.66.0.2/32&jc=5&s1=15&s2=25&h1=11&h2=22&h3=33&h4=44#HomeWG";
        let ImportedAmneziaPayload::AmneziaWg(awg) = parse_amnezia_or_wireguard(awg_uri).unwrap()
        else {
            panic!("expected AmneziaWg");
        };
        assert_eq!(awg.endpoint_host, "wg.example.org");
        assert_eq!(awg.endpoint_port, 51821);
        assert_eq!(awg.remark.as_deref(), Some("HomeWG"));
        assert!(awg.is_obfuscated());

        let injected = "[Interface]\nPrivateKey = A\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = B\nEndpoint = 1.2.3.4:51820\n[Socks5]\nBindAddress = 0.0.0.0:1080\n";
        assert!(parse_wireguard_ini(injected, None).is_err());
    }
}

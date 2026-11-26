use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv6Addr;

use agent_ai_proxy_core::{XrayProtocol, XraySummary};
use base64::Engine as _;

use crate::{NetError, Result};

/// Protocol-specific authentication and cipher parameters for an Xray outbound.
#[derive(Clone, PartialEq, Eq)]
pub enum XrayAuth {
    Vless {
        uuid: String,
        encryption: String,
        flow: Option<String>,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        security: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
}

impl fmt::Debug for XrayAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vless {
                encryption, flow, ..
            } => f
                .debug_struct("Vless")
                .field("uuid", &"[REDACTED]")
                .field("encryption", encryption)
                .field("flow", flow)
                .finish(),
            Self::Vmess {
                alter_id, security, ..
            } => f
                .debug_struct("Vmess")
                .field("uuid", &"[REDACTED]")
                .field("alter_id", alter_id)
                .field("security", security)
                .finish(),
            Self::Trojan { .. } => f
                .debug_struct("Trojan")
                .field("password", &"[REDACTED]")
                .finish(),
            Self::Shadowsocks { method, .. } => f
                .debug_struct("Shadowsocks")
                .field("method", method)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Xray stream transport configuration.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum XrayTransport {
    #[default]
    Tcp,
    Grpc {
        service_name: String,
        authority: Option<String>,
        multi_mode: bool,
    },
    Xhttp {
        path: String,
        host: Option<String>,
        mode: Option<String>,
        extra_json: Option<serde_json::Value>,
    },
    Ws {
        path: String,
        host: Option<String>,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
    },
}

/// Xray transport security settings (None, TLS, or REALITY).
#[derive(Clone, PartialEq, Eq, Default)]
pub enum XraySecurity {
    #[default]
    None,
    Tls {
        sni: Option<String>,
        fp: Option<String>,
        alpn: Vec<String>,
        allow_insecure: bool,
    },
    Reality {
        sni: String,
        fp: Option<String>,
        pbk: String,
        sid: Option<String>,
        spx: Option<String>,
    },
}

impl fmt::Debug for XraySecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::Tls {
                sni,
                fp,
                alpn,
                allow_insecure,
            } => f
                .debug_struct("Tls")
                .field("sni", sni)
                .field("fp", fp)
                .field("alpn", alpn)
                .field("allow_insecure", allow_insecure)
                .finish(),
            Self::Reality { sni, fp, .. } => f
                .debug_struct("Reality")
                .field("sni", sni)
                .field("fp", fp)
                .field("pbk", &"[REDACTED]")
                .field("sid", &"[REDACTED]")
                .field("spx", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Typed representation of a parsed Xray share URI (`vless://`, `vmess://`, `trojan://`, `ss://`).
#[derive(Debug, Clone, PartialEq)]
pub struct XrayOutboundConfig {
    pub protocol: XrayProtocol,
    pub host: String,
    pub port: u16,
    pub auth: XrayAuth,
    pub transport: XrayTransport,
    pub security: XraySecurity,
    pub remark: Option<String>,
}

impl XrayOutboundConfig {
    /// Extracts non-secret display fields for UI rendering.
    pub fn summary(&self) -> XraySummary {
        XraySummary::from(self)
    }
}

impl From<&XrayOutboundConfig> for XraySummary {
    fn from(cfg: &XrayOutboundConfig) -> Self {
        let transport = match &cfg.transport {
            XrayTransport::Tcp => "tcp",
            XrayTransport::Grpc { .. } => "grpc",
            XrayTransport::Xhttp { .. } => "xhttp",
            XrayTransport::Ws { .. } => "ws",
            XrayTransport::HttpUpgrade { .. } => "httpupgrade",
        }
        .to_string();

        let (security, sni) = match &cfg.security {
            XraySecurity::None => ("none".to_string(), None),
            XraySecurity::Tls { sni, .. } => ("tls".to_string(), sni.clone()),
            XraySecurity::Reality { sni, .. } => ("reality".to_string(), Some(sni.clone())),
        };

        Self {
            host: cfg.host.clone(),
            port: cfg.port,
            transport,
            security,
            sni,
            remark: cfg.remark.clone(),
        }
    }
}

/// Parses a single `vless://`, `vmess://`, `trojan://`, or `ss://` share URI.
pub fn parse_share_uri(uri: &str) -> Result<XrayOutboundConfig> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(NetError::InvalidTarget("empty share URI".to_string()));
    }
    if has_control_chars(trimmed) {
        return Err(NetError::InvalidTarget(
            "share URI contains control characters".to_string(),
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("vless://") {
        parse_vless(rest)
    } else if let Some(rest) = trimmed.strip_prefix("vmess://") {
        parse_vmess(rest)
    } else if let Some(rest) = trimmed.strip_prefix("trojan://") {
        parse_trojan(rest)
    } else if let Some(rest) = trimmed.strip_prefix("ss://") {
        parse_shadowsocks(rest)
    } else {
        Err(NetError::InvalidTarget(
            "unsupported share URI scheme (expected vless://, vmess://, trojan://, or ss://)"
                .to_string(),
        ))
    }
}

/// Parses a plaintext or base64-encoded subscription payload into individual node results.
pub fn parse_subscription_payload(body: &str) -> Vec<Result<XrayOutboundConfig>> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let decoded_text = if looks_like_plaintext_subscription(trimmed) {
        None
    } else {
        decode_base64_flexible(trimmed)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|s| looks_like_plaintext_subscription(s))
    };

    let text = decoded_text.as_deref().unwrap_or(trimmed);
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(parse_share_uri)
        .collect()
}

fn looks_like_plaintext_subscription(s: &str) -> bool {
    s.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .is_some_and(|line| line.contains("://"))
}

fn parse_vless(rest: &str) -> Result<XrayOutboundConfig> {
    let parts = parse_standard_uri_parts(rest)?;
    let uuid = percent_decode(parts.userinfo)?;
    validate_token(&uuid, "VLESS UUID")?;

    let encryption = parts
        .params
        .get("encryption")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("none")
        .to_string();
    validate_token(&encryption, "VLESS encryption")?;

    let flow = non_empty_param(&parts.params, "flow")?;
    let transport = parse_transport(&parts.params, "tcp")?;
    let security = parse_security(&parts.params, "none")?;

    Ok(XrayOutboundConfig {
        protocol: XrayProtocol::Vless,
        host: parts.host,
        port: parts.port,
        auth: XrayAuth::Vless {
            uuid,
            encryption,
            flow,
        },
        transport,
        security,
        remark: parts.remark,
    })
}

fn parse_trojan(rest: &str) -> Result<XrayOutboundConfig> {
    let parts = parse_standard_uri_parts(rest)?;
    let password = percent_decode(parts.userinfo)?;
    if password.is_empty() || has_control_chars(&password) {
        return Err(NetError::InvalidTarget(
            "invalid Trojan password".to_string(),
        ));
    }

    let transport = parse_transport(&parts.params, "tcp")?;
    let security = parse_security(&parts.params, "tls")?;

    Ok(XrayOutboundConfig {
        protocol: XrayProtocol::Trojan,
        host: parts.host,
        port: parts.port,
        auth: XrayAuth::Trojan { password },
        transport,
        security,
        remark: parts.remark,
    })
}

fn parse_shadowsocks(rest: &str) -> Result<XrayOutboundConfig> {
    let (before_frag, remark) = split_fragment(rest)?;
    let (main_part, query_part) = match before_frag.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (before_frag, None),
    };
    if let Some(q) = query_part {
        // Validate query parameters even for SIP002 plugin metadata so CRLF injection is rejected.
        let _ = parse_query_params(q)?;
    }

    let (method, password, host, port) = if let Some((userinfo, authority)) =
        main_part.rsplit_once('@')
    {
        let (host, port) = split_host_port(authority)?;
        let decoded_userinfo = if userinfo.contains(':') {
            percent_decode(userinfo)?
        } else {
            let raw = decode_base64_flexible(userinfo)?;
            String::from_utf8(raw)
                .map_err(|_| NetError::InvalidTarget("invalid UTF-8 in SS userinfo".to_string()))?
        };
        let (method, password) = decoded_userinfo.split_once(':').ok_or_else(|| {
            NetError::InvalidTarget("SS userinfo must be `method:password`".to_string())
        })?;
        (method.to_string(), password.to_string(), host, port)
    } else {
        // Legacy full-base64 SS URI: ss://<base64(method:password@host:port)>
        let raw = decode_base64_flexible(main_part)?;
        let decoded = String::from_utf8(raw)
            .map_err(|_| NetError::InvalidTarget("invalid UTF-8 in legacy SS URI".to_string()))?;
        let (creds, authority) = decoded.rsplit_once('@').ok_or_else(|| {
            NetError::InvalidTarget("legacy SS URI missing `@host:port`".to_string())
        })?;
        let (method, password) = creds.split_once(':').ok_or_else(|| {
            NetError::InvalidTarget("legacy SS URI missing `method:password`".to_string())
        })?;
        let (host, port) = split_host_port(authority)?;
        (method.to_string(), password.to_string(), host, port)
    };

    validate_token(&method, "Shadowsocks method")?;
    if password.is_empty() || has_control_chars(&password) {
        return Err(NetError::InvalidTarget(
            "invalid Shadowsocks password".to_string(),
        ));
    }

    Ok(XrayOutboundConfig {
        protocol: XrayProtocol::Shadowsocks,
        host,
        port,
        auth: XrayAuth::Shadowsocks { method, password },
        transport: XrayTransport::Tcp,
        security: XraySecurity::None,
        remark,
    })
}

fn parse_vmess(rest: &str) -> Result<XrayOutboundConfig> {
    let (b64_part, frag_remark) = split_fragment(rest)?;
    let bytes = decode_base64_flexible(b64_part)?;
    let obj: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| NetError::InvalidTarget(format!("invalid VMess JSON payload: {e}")))?;

    let host = json_required_str(&obj, "add")?;
    validate_host(&host)?;
    let port = json_u16(&obj, "port")?;
    if port == 0 {
        return Err(NetError::InvalidTarget(
            "VMess port must be non-zero".to_string(),
        ));
    }

    let uuid = json_required_str(&obj, "id")?;
    validate_token(&uuid, "VMess UUID")?;
    let alter_id = json_optional_u16(&obj, "aid")?.unwrap_or(0);
    let cipher = json_optional_str(&obj, "scy")?.unwrap_or_else(|| "auto".to_string());
    validate_token(&cipher, "VMess security")?;

    let net = json_optional_str(&obj, "net")?
        .unwrap_or_else(|| "tcp".to_string())
        .to_ascii_lowercase();
    let vmess_type = json_optional_str(&obj, "type")?;
    let host_hdr = json_optional_str(&obj, "host")?;
    if let Some(h) = &host_hdr {
        validate_header_token(h, "VMess host")?;
    }
    let path = json_optional_str(&obj, "path")?;
    if let Some(p) = &path {
        validate_no_control_chars(p, "VMess path")?;
    }

    let transport = match net.as_str() {
        "tcp" | "" => XrayTransport::Tcp,
        "ws" => XrayTransport::Ws {
            path: path.unwrap_or_else(|| "/".to_string()),
            host: host_hdr,
        },
        "httpupgrade" => XrayTransport::HttpUpgrade {
            path: path.unwrap_or_else(|| "/".to_string()),
            host: host_hdr,
        },
        "xhttp" | "splithttp" => XrayTransport::Xhttp {
            path: path.unwrap_or_else(|| "/".to_string()),
            host: host_hdr,
            mode: vmess_type,
            extra_json: None,
        },
        "grpc" => XrayTransport::Grpc {
            service_name: path.unwrap_or_default(),
            authority: host_hdr,
            multi_mode: vmess_type
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("multi")),
        },
        other => {
            return Err(NetError::InvalidTarget(format!(
                "unsupported VMess transport `{other}`"
            )));
        }
    };

    let tls_mode = json_optional_str(&obj, "tls")?
        .unwrap_or_default()
        .to_ascii_lowercase();
    let sni = json_optional_str(&obj, "sni")?;
    if let Some(s) = &sni {
        validate_host(s)?;
    }
    let fp = json_optional_str(&obj, "fp")?;
    if let Some(f) = &fp {
        validate_token(f, "VMess fingerprint")?;
    }
    let alpn = json_optional_str(&obj, "alpn")?
        .map(|s| parse_alpn_list(&s))
        .transpose()?
        .unwrap_or_default();
    let allow_insecure = obj
        .get("allowInsecure")
        .or_else(|| obj.get("allow_insecure"))
        .is_some_and(json_truthy);

    let security = match tls_mode.as_str() {
        "" | "none" => XraySecurity::None,
        "tls" => XraySecurity::Tls {
            sni,
            fp,
            alpn,
            allow_insecure,
        },
        "reality" => {
            let req_sni = sni.ok_or_else(|| {
                NetError::InvalidTarget("VMess reality requires `sni`".to_string())
            })?;
            let pbk = json_required_str(&obj, "pbk")?;
            validate_token(&pbk, "VMess reality pbk")?;
            let sid = json_optional_str(&obj, "sid")?;
            let spx = json_optional_str(&obj, "spx")?;
            XraySecurity::Reality {
                sni: req_sni,
                fp,
                pbk,
                sid,
                spx,
            }
        }
        other => {
            return Err(NetError::InvalidTarget(format!(
                "unsupported VMess security `{other}`"
            )));
        }
    };

    let ps_remark = json_optional_str(&obj, "ps")?;
    let remark = ps_remark.or(frag_remark);

    Ok(XrayOutboundConfig {
        protocol: XrayProtocol::Vmess,
        host,
        port,
        auth: XrayAuth::Vmess {
            uuid,
            alter_id,
            security: cipher,
        },
        transport,
        security,
        remark,
    })
}

struct StandardUriParts<'a> {
    userinfo: &'a str,
    host: String,
    port: u16,
    params: BTreeMap<String, String>,
    remark: Option<String>,
}

fn parse_standard_uri_parts(rest: &str) -> Result<StandardUriParts<'_>> {
    let (before_frag, remark) = split_fragment(rest)?;
    let (before_query, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_frag, None),
    };
    let (userinfo, authority) = before_query
        .rsplit_once('@')
        .ok_or_else(|| NetError::InvalidTarget("URI missing `userinfo@host:port`".to_string()))?;
    if userinfo.is_empty() {
        return Err(NetError::InvalidTarget(
            "URI missing userinfo before `@`".to_string(),
        ));
    }

    let (host, port) = split_host_port(authority)?;
    let params = match query_str {
        Some(q) => parse_query_params(q)?,
        None => BTreeMap::new(),
    };
    Ok(StandardUriParts {
        userinfo,
        host,
        port,
        params,
        remark,
    })
}

fn split_fragment(input: &str) -> Result<(&str, Option<String>)> {
    match input.split_once('#') {
        Some((head, frag)) => {
            let decoded = percent_decode(frag)?;
            validate_no_control_chars(&decoded, "remark")?;
            let remark = if decoded.is_empty() {
                None
            } else {
                Some(decoded)
            };
            Ok((head, remark))
        }
        None => Ok((input, None)),
    }
}

fn split_host_port(authority: &str) -> Result<(String, u16)> {
    let auth = authority.trim_end_matches('/');
    let (host, port_str) = if let Some(after_open) = auth.strip_prefix('[') {
        let (ipv6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| NetError::InvalidTarget("unclosed IPv6 `[` in authority".to_string()))?;
        let port_part = tail
            .strip_prefix(':')
            .ok_or_else(|| NetError::InvalidTarget("IPv6 authority missing `:port`".to_string()))?;
        ipv6.parse::<Ipv6Addr>()
            .map_err(|_| NetError::InvalidTarget(format!("invalid IPv6 address `{ipv6}`")))?;
        (ipv6.to_string(), port_part)
    } else {
        let (h, p) = auth
            .rsplit_once(':')
            .ok_or_else(|| NetError::InvalidTarget("authority missing `:port`".to_string()))?;
        if h.contains(':') {
            return Err(NetError::InvalidTarget(
                "IPv6 address must be wrapped in `[...]`".to_string(),
            ));
        }
        (h.to_string(), p)
    };

    validate_host(&host)?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| NetError::InvalidTarget(format!("invalid port `{port_str}`")))?;
    if port == 0 {
        return Err(NetError::InvalidTarget("port must be non-zero".to_string()));
    }
    Ok((host, port))
}

fn parse_query_params(query: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode(raw_k)?.to_ascii_lowercase();
        let val = percent_decode(raw_v)?;
        validate_no_control_chars(&key, "query key")?;
        validate_no_control_chars(&val, &format!("query parameter `{key}`"))?;
        map.insert(key, val);
    }
    Ok(map)
}

fn parse_transport(params: &BTreeMap<String, String>, default_kind: &str) -> Result<XrayTransport> {
    let kind = params
        .get("type")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_kind)
        .to_ascii_lowercase();

    match kind.as_str() {
        "tcp" => Ok(XrayTransport::Tcp),
        "grpc" => {
            let service_name = params.get("servicename").cloned().unwrap_or_default();
            validate_no_control_chars(&service_name, "gRPC serviceName")?;
            let authority = non_empty_param(params, "authority")?;
            if let Some(auth) = &authority {
                validate_header_token(auth, "gRPC authority")?;
            }
            let multi_mode = params
                .get("mode")
                .is_some_and(|m| m.eq_ignore_ascii_case("multi"))
                || params
                    .get("multimode")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            Ok(XrayTransport::Grpc {
                service_name,
                authority,
                multi_mode,
            })
        }
        "xhttp" | "splithttp" => {
            let path = non_empty_param(params, "path")?.unwrap_or_else(|| "/".to_string());
            validate_no_control_chars(&path, "XHTTP path")?;
            let host = non_empty_param(params, "host")?;
            if let Some(h) = &host {
                validate_header_token(h, "XHTTP host")?;
            }
            let mode = non_empty_param(params, "mode")?;
            if let Some(m) = &mode {
                validate_token(m, "XHTTP mode")?;
            }
            let extra_json = match non_empty_param(params, "extra")? {
                Some(raw_extra) => {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&raw_extra).map_err(|e| {
                            NetError::InvalidTarget(format!("invalid xhttp `extra` JSON: {e}"))
                        })?;
                    if !parsed.is_object() {
                        return Err(NetError::InvalidTarget(
                            "xhttp `extra` must be a JSON object".to_string(),
                        ));
                    }
                    Some(parsed)
                }
                None => None,
            };
            Ok(XrayTransport::Xhttp {
                path,
                host,
                mode,
                extra_json,
            })
        }
        "ws" => {
            let path = non_empty_param(params, "path")?.unwrap_or_else(|| "/".to_string());
            validate_no_control_chars(&path, "WS path")?;
            let host = non_empty_param(params, "host")?;
            if let Some(h) = &host {
                validate_header_token(h, "WS host")?;
            }
            Ok(XrayTransport::Ws { path, host })
        }
        "httpupgrade" => {
            let path = non_empty_param(params, "path")?.unwrap_or_else(|| "/".to_string());
            validate_no_control_chars(&path, "HTTPUpgrade path")?;
            let host = non_empty_param(params, "host")?;
            if let Some(h) = &host {
                validate_header_token(h, "HTTPUpgrade host")?;
            }
            Ok(XrayTransport::HttpUpgrade { path, host })
        }
        other => Err(NetError::InvalidTarget(format!(
            "unsupported Xray transport `{other}`"
        ))),
    }
}

fn parse_security(params: &BTreeMap<String, String>, default_sec: &str) -> Result<XraySecurity> {
    let sec = params
        .get("security")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_sec)
        .to_ascii_lowercase();

    let sni = non_empty_param(params, "sni")?.or(non_empty_param(params, "peer")?);
    if let Some(s) = &sni {
        validate_host(s)?;
    }
    let fp = non_empty_param(params, "fp")?;
    if let Some(f) = &fp {
        validate_token(f, "fingerprint")?;
    }

    match sec.as_str() {
        "none" => Ok(XraySecurity::None),
        "tls" => {
            let alpn = match non_empty_param(params, "alpn")? {
                Some(raw) => parse_alpn_list(&raw)?,
                None => Vec::new(),
            };
            let allow_insecure = params
                .get("allowinsecure")
                .or_else(|| params.get("insecure"))
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            Ok(XraySecurity::Tls {
                sni,
                fp,
                alpn,
                allow_insecure,
            })
        }
        "reality" => {
            let req_sni = sni.ok_or_else(|| {
                NetError::InvalidTarget("Reality security requires non-empty `sni`".to_string())
            })?;
            let pbk = non_empty_param(params, "pbk")?.ok_or_else(|| {
                NetError::InvalidTarget("Reality security requires non-empty `pbk`".to_string())
            })?;
            validate_token(&pbk, "Reality publicKey")?;
            let sid = non_empty_param(params, "sid")?;
            if let Some(s) = &sid {
                validate_token(s, "Reality shortId")?;
            }
            let spx = non_empty_param(params, "spx")?;
            if let Some(x) = &spx {
                validate_no_control_chars(x, "Reality spiderX")?;
            }
            Ok(XraySecurity::Reality {
                sni: req_sni,
                fp,
                pbk,
                sid,
                spx,
            })
        }
        other => Err(NetError::InvalidTarget(format!(
            "unsupported Xray security `{other}`"
        ))),
    }
}

fn non_empty_param(params: &BTreeMap<String, String>, key: &str) -> Result<Option<String>> {
    Ok(params.get(key).filter(|v| !v.is_empty()).cloned())
}

fn parse_alpn_list(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() {
            validate_token(trimmed, "ALPN protocol")?;
            out.push(trimmed.to_string());
        }
    }
    Ok(out)
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn validate_no_control_chars(s: &str, label: &str) -> Result<()> {
    if has_control_chars(s) {
        return Err(NetError::InvalidTarget(format!(
            "invalid {label}: contains control characters"
        )));
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() || has_control_chars(host) || host.chars().any(char::is_whitespace) {
        return Err(NetError::InvalidTarget(
            "invalid host/SNI: empty or contains whitespace/control characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_header_token(val: &str, label: &str) -> Result<()> {
    if val.is_empty() || has_control_chars(val) || val.chars().any(char::is_whitespace) {
        return Err(NetError::InvalidTarget(format!(
            "invalid {label}: empty or contains whitespace/control characters"
        )));
    }
    Ok(())
}

fn validate_token(val: &str, label: &str) -> Result<()> {
    if val.is_empty() || has_control_chars(val) || val.chars().any(char::is_whitespace) {
        return Err(NetError::InvalidTarget(format!(
            "invalid {label}: empty or contains whitespace/control characters"
        )));
    }
    Ok(())
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(NetError::InvalidTarget(
                    "truncated percent-escape in URI".to_string(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                NetError::InvalidTarget("invalid hex digit in percent-escape".to_string())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                NetError::InvalidTarget("invalid hex digit in percent-escape".to_string())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| NetError::InvalidTarget("invalid UTF-8 in percent-decoded URI".to_string()))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_flexible(input: &str) -> Result<Vec<u8>> {
    let normalized: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let unpadded = normalized.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(unpadded)
        .map_err(|e| NetError::InvalidTarget(format!("invalid base64 payload: {e}")))
}

fn json_required_str(obj: &serde_json::Value, key: &str) -> Result<String> {
    json_optional_str(obj, key)?
        .ok_or_else(|| NetError::InvalidTarget(format!("missing required `{key}` field")))
}

fn json_optional_str(obj: &serde_json::Value, key: &str) -> Result<Option<String>> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let s = val
        .as_str()
        .ok_or_else(|| NetError::InvalidTarget(format!("field `{key}` must be a string")))?;
    validate_no_control_chars(s, key)?;
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s.to_string()))
    }
}

fn json_u16(obj: &serde_json::Value, key: &str) -> Result<u16> {
    json_optional_u16(obj, key)?
        .ok_or_else(|| NetError::InvalidTarget(format!("missing required `{key}` port")))
}

fn json_optional_u16(obj: &serde_json::Value, key: &str) -> Result<Option<u16>> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    if let Some(n) = val.as_u64() {
        let port = u16::try_from(n)
            .map_err(|_| NetError::InvalidTarget(format!("`{key}` out of u16 range")))?;
        return Ok(Some(port));
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let port = trimmed
            .parse::<u16>()
            .map_err(|_| NetError::InvalidTarget(format!("invalid `{key}` number `{s}`")))?;
        return Ok(Some(port));
    }
    Err(NetError::InvalidTarget(format!(
        "field `{key}` must be an integer or numeric string"
    )))
}

fn json_truthy(val: &serde_json::Value) -> bool {
    if let Some(b) = val.as_bool() {
        return b;
    }
    if let Some(n) = val.as_u64() {
        return n != 0;
    }
    if let Some(s) = val.as_str() {
        return s == "1" || s.eq_ignore_ascii_case("true");
    }
    false
}

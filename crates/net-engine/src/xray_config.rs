use agent_ai_proxy_core::XrayProtocol;
use serde_json::{Map, Value, json};

use crate::xray_uri::{XrayAuth, XrayOutboundConfig, XraySecurity, XrayTransport};
use crate::{NetError, Result};

/// Builds a loopback-only Xray JSON configuration for stdin delivery (`xray.exe run -c stdin:`).
///
/// The SOCKS5 inbound is strictly bound to `127.0.0.1` so no LAN-facing proxy is ever exposed.
pub fn build_xray_json(outbound: &XrayOutboundConfig, loopback_socks_port: u16) -> Result<Value> {
    if loopback_socks_port == 0 {
        return Err(NetError::InvalidTarget(
            "loopback SOCKS port must be non-zero".to_string(),
        ));
    }
    if outbound.port == 0 {
        return Err(NetError::InvalidTarget(
            "outbound port must be non-zero".to_string(),
        ));
    }
    if outbound.host.trim().is_empty() {
        return Err(NetError::InvalidTarget(
            "outbound host must be non-empty".to_string(),
        ));
    }

    let outbound_json = build_outbound_json(outbound)?;

    Ok(json!({
        "log": {
            "loglevel": "warning"
        },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": loopback_socks_port,
                "protocol": "socks",
                "settings": {
                    "auth": "noauth",
                    "udp": true
                },
                "sniffing": {
                    "enabled": true,
                    "destOverride": ["http", "tls"]
                }
            }
        ],
        "outbounds": [
            outbound_json,
            {
                "tag": "direct",
                "protocol": "freedom"
            },
            {
                "tag": "block",
                "protocol": "blackhole"
            }
        ]
    }))
}

fn build_outbound_json(outbound: &XrayOutboundConfig) -> Result<Value> {
    let (protocol_name, settings) = match (&outbound.protocol, &outbound.auth) {
        (
            XrayProtocol::Vless,
            XrayAuth::Vless {
                uuid,
                encryption,
                flow,
            },
        ) => {
            let mut user = Map::new();
            user.insert("id".to_string(), Value::String(uuid.clone()));
            user.insert("encryption".to_string(), Value::String(encryption.clone()));
            if let Some(f) = flow
                && !f.is_empty()
            {
                user.insert("flow".to_string(), Value::String(f.clone()));
            }
            (
                "vless",
                json!({
                    "vnext": [{
                        "address": outbound.host,
                        "port": outbound.port,
                        "users": [Value::Object(user)]
                    }]
                }),
            )
        }
        (
            XrayProtocol::Vmess,
            XrayAuth::Vmess {
                uuid,
                alter_id,
                security,
            },
        ) => (
            "vmess",
            json!({
                "vnext": [{
                    "address": outbound.host,
                    "port": outbound.port,
                    "users": [{
                        "id": uuid,
                        "alterId": alter_id,
                        "security": security
                    }]
                }]
            }),
        ),
        (XrayProtocol::Trojan, XrayAuth::Trojan { password }) => (
            "trojan",
            json!({
                "servers": [{
                    "address": outbound.host,
                    "port": outbound.port,
                    "password": password
                }]
            }),
        ),
        (XrayProtocol::Shadowsocks, XrayAuth::Shadowsocks { method, password }) => (
            "shadowsocks",
            json!({
                "servers": [{
                    "address": outbound.host,
                    "port": outbound.port,
                    "method": method,
                    "password": password
                }]
            }),
        ),
        _ => {
            return Err(NetError::InvalidTarget(
                "Xray protocol does not match auth variant".to_string(),
            ));
        }
    };

    let stream_settings = build_stream_settings(&outbound.transport, &outbound.security)?;

    Ok(json!({
        "tag": "proxy",
        "protocol": protocol_name,
        "settings": settings,
        "streamSettings": stream_settings
    }))
}

fn build_stream_settings(transport: &XrayTransport, security: &XraySecurity) -> Result<Value> {
    let mut stream = Map::new();

    match transport {
        XrayTransport::Tcp => {
            stream.insert("network".to_string(), Value::String("tcp".to_string()));
        }
        XrayTransport::Grpc {
            service_name,
            authority,
            multi_mode,
        } => {
            stream.insert("network".to_string(), Value::String("grpc".to_string()));
            let mut grpc = Map::new();
            grpc.insert(
                "serviceName".to_string(),
                Value::String(service_name.clone()),
            );
            grpc.insert("multiMode".to_string(), Value::Bool(*multi_mode));
            if let Some(auth) = authority {
                grpc.insert("authority".to_string(), Value::String(auth.clone()));
            }
            stream.insert("grpcSettings".to_string(), Value::Object(grpc));
        }
        XrayTransport::Xhttp {
            path,
            host,
            mode,
            extra_json,
        } => {
            stream.insert("network".to_string(), Value::String("xhttp".to_string()));
            let mut xhttp = Map::new();
            xhttp.insert("path".to_string(), Value::String(path.clone()));
            if let Some(h) = host {
                xhttp.insert("host".to_string(), Value::String(h.clone()));
            }
            if let Some(m) = mode {
                xhttp.insert("mode".to_string(), Value::String(m.clone()));
            }
            if let Some(extra) = extra_json {
                xhttp.insert("extra".to_string(), extra.clone());
            }
            stream.insert("xhttpSettings".to_string(), Value::Object(xhttp));
        }
        XrayTransport::Ws { path, host } => {
            stream.insert("network".to_string(), Value::String("ws".to_string()));
            let mut ws = Map::new();
            ws.insert("path".to_string(), Value::String(path.clone()));
            if let Some(h) = host {
                ws.insert("host".to_string(), Value::String(h.clone()));
            }
            stream.insert("wsSettings".to_string(), Value::Object(ws));
        }
        XrayTransport::HttpUpgrade { path, host } => {
            stream.insert(
                "network".to_string(),
                Value::String("httpupgrade".to_string()),
            );
            let mut hu = Map::new();
            hu.insert("path".to_string(), Value::String(path.clone()));
            if let Some(h) = host {
                hu.insert("host".to_string(), Value::String(h.clone()));
            }
            stream.insert("httpupgradeSettings".to_string(), Value::Object(hu));
        }
    }

    match security {
        XraySecurity::None => {
            stream.insert("security".to_string(), Value::String("none".to_string()));
        }
        XraySecurity::Tls {
            sni,
            fp,
            alpn,
            allow_insecure,
        } => {
            stream.insert("security".to_string(), Value::String("tls".to_string()));
            let mut tls = Map::new();
            if let Some(s) = sni {
                tls.insert("serverName".to_string(), Value::String(s.clone()));
            }
            if let Some(f) = fp {
                tls.insert("fingerprint".to_string(), Value::String(f.clone()));
            }
            if !alpn.is_empty() {
                tls.insert(
                    "alpn".to_string(),
                    Value::Array(alpn.iter().cloned().map(Value::String).collect()),
                );
            }
            tls.insert("allowInsecure".to_string(), Value::Bool(*allow_insecure));
            stream.insert("tlsSettings".to_string(), Value::Object(tls));
        }
        XraySecurity::Reality {
            sni,
            fp,
            pbk,
            sid,
            spx,
        } => {
            if sni.trim().is_empty() || pbk.trim().is_empty() {
                return Err(NetError::InvalidTarget(
                    "Reality security requires non-empty `sni` and `pbk`".to_string(),
                ));
            }
            stream.insert("security".to_string(), Value::String("reality".to_string()));
            let mut reality = Map::new();
            reality.insert("serverName".to_string(), Value::String(sni.clone()));
            reality.insert("publicKey".to_string(), Value::String(pbk.clone()));
            if let Some(f) = fp {
                reality.insert("fingerprint".to_string(), Value::String(f.clone()));
            }
            if let Some(s) = sid {
                reality.insert("shortId".to_string(), Value::String(s.clone()));
            }
            if let Some(x) = spx {
                reality.insert("spiderX".to_string(), Value::String(x.clone()));
            }
            stream.insert("realitySettings".to_string(), Value::Object(reality));
        }
    }

    Ok(Value::Object(stream))
}

use std::io::Cursor;
use std::net::IpAddr;

use agent_ai_proxy_core::{DnsProtocol, DnsRoutingScope, DnsServerConfig};
use plist::{Dictionary, Value};
use url::Url;

use crate::{DnsError, Result};

const MAX_MOBILECONFIG_BYTES: usize = 4 * 1024 * 1024;
const DNS_SETTINGS_PAYLOAD_TYPE: &str = "com.apple.dnsSettings.managed";

/// Parses an Apple `.mobileconfig` XML plist (or CMS DER-signed `.mobileconfig`)
/// into `DnsServerConfig` entries with extracted bootstrap IPs and match domains.
pub fn parse_mobileconfig(bytes: &[u8]) -> Result<Vec<DnsServerConfig>> {
    if bytes.is_empty() {
        return Err(DnsError::InvalidMobileconfig(
            "mobileconfig input is empty".to_string(),
        ));
    }
    if bytes.len() > MAX_MOBILECONFIG_BYTES {
        return Err(DnsError::InvalidMobileconfig(
            "mobileconfig exceeds 4 MiB size limit".to_string(),
        ));
    }

    let xml_owned: Vec<u8>;
    let xml_bytes: &[u8] = if bytes.first() == Some(&0x30) {
        xml_owned = extract_plist_from_cms_der(bytes)?;
        &xml_owned
    } else {
        bytes
    };

    let root = Value::from_reader_xml(Cursor::new(xml_bytes))
        .map_err(|e| DnsError::InvalidMobileconfig(format!("XML plist parse error: {e}")))?;

    let root_dict = root
        .as_dictionary()
        .ok_or_else(|| DnsError::InvalidMobileconfig("plist root is not a dictionary".into()))?;

    let mut out = Vec::new();
    if let Some(Value::Array(payloads)) = root_dict.get("PayloadContent") {
        for (idx, item) in payloads.iter().enumerate() {
            if let Some(dict) = item.as_dictionary()
                && let Some(cfg) = parse_payload_dict(dict, idx)?
            {
                out.push(cfg);
            }
        }
    } else if let Some(cfg) = parse_payload_dict(root_dict, 0)? {
        out.push(cfg);
    }

    if out.is_empty() {
        return Err(DnsError::InvalidMobileconfig(
            "no supported DNS settings payload found".to_string(),
        ));
    }

    Ok(out)
}

fn parse_payload_dict(dict: &Dictionary, index: usize) -> Result<Option<DnsServerConfig>> {
    let payload_type = dict.get("PayloadType").and_then(Value::as_string);
    let dns_settings = match dict.get("DNSSettings").and_then(Value::as_dictionary) {
        Some(ds) => ds,
        None => {
            if payload_type == Some(DNS_SETTINGS_PAYLOAD_TYPE) {
                return Err(DnsError::InvalidMobileconfig(
                    "com.apple.dnsSettings.managed payload missing DNSSettings dict".to_string(),
                ));
            }
            return Ok(None);
        }
    };

    if let Some(pt) = payload_type
        && pt != DNS_SETTINGS_PAYLOAD_TYPE
    {
        return Ok(None);
    }

    let proto_str = dns_settings
        .get("DNSProtocol")
        .and_then(Value::as_string)
        .unwrap_or("HTTPS");

    let protocol = match proto_str.trim().to_ascii_uppercase().as_str() {
        "HTTPS" | "DOH" => DnsProtocol::Doh,
        "TLS" | "DOT" => DnsProtocol::Dot,
        "QUIC" | "DOQ" => DnsProtocol::Doq,
        other => {
            return Err(DnsError::InvalidMobileconfig(format!(
                "unsupported DNSProtocol `{other}`"
            )));
        }
    };

    let server_url = dns_settings
        .get("ServerURL")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let server_name = dns_settings
        .get("ServerName")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (endpoint, port, sni_override, host_hint) = match protocol {
        DnsProtocol::Doh => {
            let url_str = server_url.ok_or_else(|| {
                DnsError::InvalidMobileconfig("HTTPS DNS payload missing ServerURL".to_string())
            })?;
            let parsed = Url::parse(url_str).map_err(|e| {
                DnsError::InvalidMobileconfig(format!("invalid ServerURL `{url_str}`: {e}"))
            })?;
            if parsed.scheme() != "https" {
                return Err(DnsError::InvalidMobileconfig(format!(
                    "DoH ServerURL must use https:// scheme: `{url_str}`"
                )));
            }
            let host = parsed.host_str().unwrap_or("doh").to_string();
            let port = parsed.port_or_known_default().unwrap_or(443);
            let sni = server_name.map(str::to_string);
            (url_str.to_string(), Some(port), sni, host)
        }
        DnsProtocol::Dot => {
            if let Some(url_str) = server_url {
                let parsed = Url::parse(url_str).map_err(|e| {
                    DnsError::InvalidMobileconfig(format!("invalid DoT ServerURL `{url_str}`: {e}"))
                })?;
                let host = parsed.host_str().unwrap_or("dot").to_string();
                let port = parsed.port().unwrap_or(853);
                let sni = server_name
                    .map(str::to_string)
                    .or_else(|| Some(host.clone()));
                (format!("tls://{host}:{port}"), Some(port), sni, host)
            } else if let Some(name) = server_name {
                let (host, port) = split_host_optional_port(name, 853);
                (
                    format!("tls://{host}:{port}"),
                    Some(port),
                    Some(host.clone()),
                    host,
                )
            } else {
                return Err(DnsError::InvalidMobileconfig(
                    "TLS DNS payload missing ServerName and ServerURL".to_string(),
                ));
            }
        }
        DnsProtocol::Doq => {
            if let Some(url_str) = server_url {
                let parsed = Url::parse(url_str).map_err(|e| {
                    DnsError::InvalidMobileconfig(format!("invalid DoQ ServerURL `{url_str}`: {e}"))
                })?;
                let host = parsed.host_str().unwrap_or("doq").to_string();
                let port = parsed.port().unwrap_or(853);
                let sni = server_name
                    .map(str::to_string)
                    .or_else(|| Some(host.clone()));
                (format!("quic://{host}:{port}"), Some(port), sni, host)
            } else if let Some(name) = server_name {
                let (host, port) = split_host_optional_port(name, 853);
                (
                    format!("quic://{host}:{port}"),
                    Some(port),
                    Some(host.clone()),
                    host,
                )
            } else {
                return Err(DnsError::InvalidMobileconfig(
                    "QUIC DNS payload missing ServerName and ServerURL".to_string(),
                ));
            }
        }
        DnsProtocol::Udp | DnsProtocol::Tcp => unreachable!("only Doh/Dot/Doq parsed above"),
    };

    let mut bootstrap_ips = Vec::new();
    if let Some(Value::Array(addrs)) = dns_settings.get("ServerAddresses") {
        for entry in addrs {
            if let Some(ip_str) = entry.as_string()
                && let Ok(ip) = ip_str.trim().parse::<IpAddr>()
                && !bootstrap_ips.contains(&ip)
            {
                bootstrap_ips.push(ip);
            }
        }
    }

    let match_domains: Vec<String> = match dns_settings.get("SupplementalMatchDomains") {
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(Value::as_string)
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect(),
        _ => Vec::new(),
    };

    let routing_scope = if match_domains.is_empty() {
        DnsRoutingScope::GlobalAiDomains
    } else {
        DnsRoutingScope::SpecificDomains(match_domains)
    };

    let display_name = dict
        .get("PayloadDisplayName")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| host_hint.clone());

    let raw_id = dict
        .get("PayloadIdentifier")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host_hint);

    let id = sanitize_id(raw_id, index);

    Ok(Some(DnsServerConfig {
        id,
        name: display_name,
        protocol,
        endpoint,
        bootstrap_ips,
        port,
        sni_override,
        use_dpi_desync: false,
        routing_scope,
        built_in: false,
    }))
}

fn split_host_optional_port(input: &str, default_port: u16) -> (String, u16) {
    if let Some((host, port_str)) = input.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host.to_string(), port);
    }
    (input.to_string(), default_port)
}

fn sanitize_id(raw: &str, index: usize) -> String {
    let mut out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        format!("mobileconfig-{index}")
    } else {
        format!("mc-{trimmed}")
    }
}

/// Extracts the embedded XML plist from a CMS/PKCS#7 DER/BER signed `.mobileconfig` container.
fn extract_plist_from_cms_der(der: &[u8]) -> Result<Vec<u8>> {
    // Try collecting ASN.1 OCTET STRING content chunks containing XML plist first
    let mut chunks = Vec::new();
    collect_xml_octet_chunks(der, 0, &mut chunks);
    if !chunks.is_empty() && find_plist_slice(&chunks).is_some() {
        return Ok(find_plist_slice(&chunks).unwrap_or(chunks));
    }

    // Fallback: direct scan for `<?xml` or `<plist` up to `</plist>` in contiguous DER OCTET STRING
    if let Some(slice) = find_plist_slice(der) {
        return Ok(slice);
    }

    Err(DnsError::InvalidMobileconfig(
        "CMS signed mobileconfig does not contain an XML plist payload".to_string(),
    ))
}

fn find_plist_slice(data: &[u8]) -> Option<Vec<u8>> {
    let start = find_subslice(data, b"<?xml").or_else(|| find_subslice(data, b"<plist"))?;
    let end_tag = b"</plist>";
    let rel_end = find_subslice(&data[start..], end_tag)?;
    let end = start.checked_add(rel_end)?.checked_add(end_tag.len())?;
    Some(data[start..end].to_vec())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Bounded recursive BER/DER scanner collecting OCTET STRING payloads that appear inside CMS SignedData.
fn collect_xml_octet_chunks(data: &[u8], depth: usize, out: &mut Vec<u8>) {
    if depth > 24 {
        return;
    }
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        if (tag & 0x1F) == 0x1F {
            // High-tag-number form: skip continuation octets
            while pos < data.len() && (data[pos] & 0x80) != 0 {
                pos += 1;
            }
            if pos >= data.len() {
                break;
            }
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }

        let len_byte = data[pos];
        pos += 1;

        let (content_end, next_pos) = if len_byte == 0x80 {
            // Indefinite length (ends with 0x00 0x00)
            let Some(eoc) = find_eoc(&data[pos..]) else {
                break;
            };
            (pos + eoc, pos + eoc + 2)
        } else if (len_byte & 0x80) == 0 {
            let len = len_byte as usize;
            let Some(end) = pos.checked_add(len).filter(|&e| e <= data.len()) else {
                break;
            };
            (end, end)
        } else {
            let num_octets = (len_byte & 0x7F) as usize;
            if num_octets == 0 || num_octets > 4 || pos + num_octets > data.len() {
                break;
            }
            let mut len = 0usize;
            for &b in &data[pos..pos + num_octets] {
                len = (len << 8) | (b as usize);
            }
            pos += num_octets;
            let Some(end) = pos.checked_add(len).filter(|&e| e <= data.len()) else {
                break;
            };
            (end, end)
        };

        let is_constructed = (tag & 0x20) != 0;
        let is_octet_string = (tag & 0x1F) == 0x04 && (tag & 0xC0) == 0x00;

        if is_octet_string && !is_constructed {
            let slice = &data[pos..content_end];
            if !out.is_empty()
                || find_subslice(slice, b"<?xml").is_some()
                || find_subslice(slice, b"<plist").is_some()
            {
                out.extend_from_slice(slice);
            }
        } else if is_constructed || (tag & 0xC0) == 0x80 {
            collect_xml_octet_chunks(&data[pos..content_end], depth + 1, out);
        }

        pos = next_pos;
    }
}

fn find_eoc(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == [0x00, 0x00])
}

use agent_ai_proxy_core::{DomainMatchKind, DomainRule, RoutingConfig};

/// Generates a Windows/Browser Proxy Auto-Config (`proxy.pac`) script from `routing`.
///
/// Loopback, LAN/RFC1918, `.ru`/`.su`/`.рф`, and explicit direct bypass rules ALWAYS return `"DIRECT"`.
pub fn generate_pac(routing: &RoutingConfig, port: u16, browser_fallback: bool) -> String {
    generate_pac_with_options(routing, port, browser_fallback, false)
}

/// Hosts excluded from passive `/proxy.pac` rules (when `force_proxy_all_foreign == false`)
/// so reCAPTCHA and static assets on Russian/local websites continue working directly in browsers,
/// while AI desktop apps routed through `LocalProxyBridge` still get TSPU protection.
const PASSIVE_PAC_EXCLUDED_HOSTS: &[&str] = &["www.gstatic.com", "ssl.gstatic.com"];

fn is_excluded_from_passive_pac(rule: &DomainRule) -> bool {
    let normalized = rule
        .pattern
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    PASSIVE_PAC_EXCLUDED_HOSTS.iter().any(|h| *h == normalized)
}

/// Generates a PAC script allowing an optional runtime override (`force_proxy_all_foreign`) to
/// route all non-local/non-RU hosts through `127.0.0.1:<port>`.
pub fn generate_pac_with_options(
    routing: &RoutingConfig,
    port: u16,
    browser_fallback: bool,
    force_proxy_all_foreign: bool,
) -> String {
    let proxy_directive = if browser_fallback {
        format!("PROXY 127.0.0.1:{port}; DIRECT")
    } else {
        format!("PROXY 127.0.0.1:{port}")
    };

    let direct_js = encode_rules_js(&routing.direct_bypass_domains);
    let updater_js = if routing.block_updater_domains {
        encode_rules_js(&routing.updater_domains)
    } else {
        "[]".to_string()
    };
    let mut proxy_rules = Vec::with_capacity(
        routing.custom_proxy_domains.len()
            + routing.ai_domains.len()
            + routing.tspu_assist_domains.len(),
    );
    let passive_pac = !force_proxy_all_foreign && !routing.proxy_all_foreign;
    for r in &routing.custom_proxy_domains {
        if !(passive_pac && is_excluded_from_passive_pac(r)) {
            proxy_rules.push(r.clone());
        }
    }
    for r in &routing.ai_domains {
        if !(passive_pac && is_excluded_from_passive_pac(r)) {
            proxy_rules.push(r.clone());
        }
    }
    for r in &routing.tspu_assist_domains {
        if !(passive_pac && is_excluded_from_passive_pac(r)) {
            proxy_rules.push(r.clone());
        }
    }
    let proxy_js = encode_rules_js(&proxy_rules);
    let proxy_directive_js = serde_json::to_string(&proxy_directive)
        .unwrap_or_else(|_| format!("\"PROXY 127.0.0.1:{port}\""));
    let default_return = if routing.proxy_all_foreign || force_proxy_all_foreign {
        "_PROXY_DIRECTIVE"
    } else {
        "\"DIRECT\""
    };

    format!(
        r#"function _normalizeHost(host) {{
  var h = (host || "").toLowerCase();
  if (h.indexOf("[") === 0) {{
    var end = h.indexOf("]");
    if (end !== -1) h = h.substring(1, end);
  }} else {{
    var colon = h.indexOf(":");
    if (colon !== -1) h = h.substring(0, colon);
  }}
  while (h.length > 0 && h.charAt(h.length - 1) === ".") {{
    h = h.substring(0, h.length - 1);
  }}
  return h;
}}

function _matchesRules(h, rules) {{
  for (var i = 0; i < rules.length; i++) {{
    var r = rules[i];
    var p = r[1];
    if (!p) continue;
    if (r[0] === 0) {{
      if (h === p) return true;
    }} else if (r[0] === 1) {{
      if (h === p || (h.length > p.length && h.slice(-p.length - 1) === "." + p)) return true;
    }} else if (r[0] === 2) {{
      if (h.indexOf(p) !== -1) return true;
    }}
  }}
  return false;
}}

var _DIRECT_RULES = {direct_js};
var _UPDATER_RULES = {updater_js};
var _PROXY_RULES = {proxy_js};
var _PROXY_DIRECTIVE = {proxy_directive_js};

function FindProxyForURL(url, host) {{
  var h = _normalizeHost(host);
  if (!h) return "DIRECT";
  if (isPlainHostName(h) || h === "localhost" ||
      dnsDomainIs(h, ".localhost") || dnsDomainIs(h, ".local") ||
      dnsDomainIs(h, ".lan") || dnsDomainIs(h, ".internal")) {{
    return "DIRECT";
  }}
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {{
    if (isInNet(h, "127.0.0.0", "255.0.0.0") ||
        isInNet(h, "10.0.0.0", "255.0.0.0") ||
        isInNet(h, "172.16.0.0", "255.240.0.0") ||
        isInNet(h, "192.168.0.0", "255.255.0.0") ||
        isInNet(h, "169.254.0.0", "255.255.0.0") ||
        isInNet(h, "100.64.0.0", "255.192.0.0")) {{
      return "DIRECT";
    }}
  }}
  if (_matchesRules(h, _DIRECT_RULES)) return "DIRECT";
  if (_matchesRules(h, _UPDATER_RULES)) return _PROXY_DIRECTIVE;
  if (_matchesRules(h, _PROXY_RULES)) return _PROXY_DIRECTIVE;
  return {default_return};
}}
"#
    )
}

fn encode_rules_js(rules: &[DomainRule]) -> String {
    let mut entries: Vec<(u8, String)> = Vec::with_capacity(rules.len());
    for r in rules {
        let raw = r
            .pattern
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_lowercase();
        if raw.is_empty() {
            continue;
        }
        let kind = match r.kind {
            DomainMatchKind::Exact => 0,
            DomainMatchKind::Suffix => 1,
            DomainMatchKind::Keyword => 2,
        };
        let normalized = if !raw.is_ascii() && r.kind != DomainMatchKind::Keyword {
            punycode_domain(&raw).unwrap_or(raw)
        } else {
            raw
        };
        let entry = (kind, normalized);
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    let json = serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_string());
    escape_non_ascii_js(&json)
}

fn punycode_domain(host: &str) -> Option<String> {
    let parsed = reqwest::Url::parse(&format!("http://{host}/")).ok()?;
    parsed.host_str().map(str::to_string)
}

/// Escapes any non-ASCII code point as `\uXXXX` (using UTF-16 surrogate pairs when needed)
/// so Chrome's ASCII-only `pacScript.data` restriction never rejects custom keyword rules.
fn escape_non_ascii_js(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_pac_output_is_strictly_ascii_and_punycodes_idn_rules() {
        let mut routing = RoutingConfig::default();
        routing
            .direct_bypass_domains
            .push(DomainRule::suffix("пример.рф"));
        routing
            .custom_proxy_domains
            .push(DomainRule::keyword("тест"));

        let pac = generate_pac(&routing, 18080, true);
        assert!(pac.is_ascii(), "PAC script must be strictly ASCII: {pac}");
        assert!(pac.contains("xn--p1ai"));
        assert!(!pac.contains("рф"));
        assert_eq!(pac.matches("[1,\"xn--p1ai\"]").count(), 1);
        assert!(pac.contains("xn--e1afmkfd.xn--p1ai"));
        assert!(pac.contains("\\u0442\\u0435\\u0441\\u0442"));
        assert!(pac.contains("return \"DIRECT\";\n}"));

        let full_pac = generate_pac_with_options(&routing, 18080, true, true);
        assert!(full_pac.is_ascii());
        assert!(full_pac.contains("return _PROXY_DIRECTIVE;\n}"));
        assert!(full_pac.contains("if (_matchesRules(h, _DIRECT_RULES)) return \"DIRECT\";"));
    }
}

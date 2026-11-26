use agent_ai_proxy_core::{DomainMatchKind, DomainRule, RoutingConfig};

/// Generates a selective Windows/Browser Proxy Auto-Config (`proxy.pac`) script.
///
/// Loopback, LAN/RFC1918, `.ru`/`.su`/`.рф`, and non-routed domains ALWAYS return `"DIRECT"`.
/// Only configured AI/custom proxy domains (and optional blocked updater hosts) route through
/// `127.0.0.1:<port>`.
pub fn generate_pac(routing: &RoutingConfig, port: u16, browser_fallback: bool) -> String {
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
    let mut proxy_rules =
        Vec::with_capacity(routing.custom_proxy_domains.len() + routing.ai_domains.len());
    proxy_rules.extend(routing.custom_proxy_domains.iter().cloned());
    proxy_rules.extend(routing.ai_domains.iter().cloned());
    let proxy_js = encode_rules_js(&proxy_rules);
    let proxy_directive_js = serde_json::to_string(&proxy_directive)
        .unwrap_or_else(|_| format!("\"PROXY 127.0.0.1:{port}\""));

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
  return "DIRECT";
}}
"#
    )
}

fn encode_rules_js(rules: &[DomainRule]) -> String {
    let entries: Vec<(u8, String)> = rules
        .iter()
        .filter_map(|r| {
            let pat = r
                .pattern
                .trim()
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if pat.is_empty() {
                return None;
            }
            let kind = match r.kind {
                DomainMatchKind::Exact => 0,
                DomainMatchKind::Suffix => 1,
                DomainMatchKind::Keyword => 2,
            };
            Some((kind, pat))
        })
        .collect();
    serde_json::to_string(&entries).unwrap_or_else(|_| "[]".to_string())
}

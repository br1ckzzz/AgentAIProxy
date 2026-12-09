use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Supported AI services for targeted routing, probing, and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiService {
    Antigravity,
    Gemini,
    Codex,
    Claude,
    Cursor,
}

impl AiService {
    /// Returns all supported services in deterministic UI order.
    pub const fn all() -> &'static [Self] {
        &[
            Self::Antigravity,
            Self::Gemini,
            Self::Codex,
            Self::Claude,
            Self::Cursor,
        ]
    }
}

/// Decision produced by `RoutingConfig::classify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Direct,
    Proxy,
    SmartDns,
    BlockUpdater,
}

/// Matching strategy for a domain rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainMatchKind {
    Exact,
    Suffix,
    Keyword,
}

/// A single domain/host matching rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRule {
    pub pattern: String,
    pub kind: DomainMatchKind,
}

impl DomainRule {
    pub fn exact(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            kind: DomainMatchKind::Exact,
        }
    }

    pub fn suffix(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            kind: DomainMatchKind::Suffix,
        }
    }

    pub fn keyword(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            kind: DomainMatchKind::Keyword,
        }
    }

    /// Evaluates the rule against an already-normalized lowercase host (without port).
    pub fn matches(&self, normalized_host: &str) -> bool {
        let pat = self
            .pattern
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if pat.is_empty() || normalized_host.is_empty() {
            return false;
        }
        match self.kind {
            DomainMatchKind::Exact => normalized_host == pat,
            DomainMatchKind::Suffix => {
                normalized_host == pat
                    || (normalized_host.len() > pat.len()
                        && normalized_host.ends_with(&pat)
                        && normalized_host.as_bytes()[normalized_host.len() - pat.len() - 1]
                            == b'.')
            }
            DomainMatchKind::Keyword => normalized_host.contains(&pat),
        }
    }
}

/// Split-tunnel domain classification rules.
///
/// Regular internet and `.ru`/LAN/loopback traffic ALWAYS remains `RouteAction::Direct`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub ai_domains: Vec<DomainRule>,
    pub custom_proxy_domains: Vec<DomainRule>,
    pub direct_bypass_domains: Vec<DomainRule>,
    pub smart_dns_domains: Vec<DomainRule>,
    pub updater_domains: Vec<DomainRule>,
    pub block_updater_domains: bool,
    #[serde(default)]
    pub proxy_all_foreign: bool,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            ai_domains: default_ai_domains(),
            custom_proxy_domains: Vec::new(),
            direct_bypass_domains: default_direct_bypass_domains(),
            smart_dns_domains: Vec::new(),
            updater_domains: default_updater_domains(),
            block_updater_domains: false,
            proxy_all_foreign: false,
        }
    }
}

impl RoutingConfig {
    /// Classifies a host (or `host:port` / `[ipv6]:port`) into a `RouteAction`.
    pub fn classify(&self, host: &str) -> RouteAction {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return RouteAction::Direct;
        }

        // 1. Loopback, RFC1918, link-local, CGNAT, and explicit DIRECT bypasses always win.
        if is_local_or_private_host(&normalized)
            || self
                .direct_bypass_domains
                .iter()
                .any(|r| r.matches(&normalized))
        {
            return RouteAction::Direct;
        }

        // 2. Optional app updater host blocking over the local bridge.
        if self.block_updater_domains && self.updater_domains.iter().any(|r| r.matches(&normalized))
        {
            return RouteAction::BlockUpdater;
        }

        // 3. Custom proxy rules & built-in AI service domains.
        if self
            .custom_proxy_domains
            .iter()
            .any(|r| r.matches(&normalized))
            || self.ai_domains.iter().any(|r| r.matches(&normalized))
        {
            return RouteAction::Proxy;
        }

        // 4. Domains marked specifically for Smart DNS resolution without proxying.
        if self
            .smart_dns_domains
            .iter()
            .any(|r| r.matches(&normalized))
        {
            return RouteAction::SmartDns;
        }

        // 5. Either proxy all remaining non-local/non-RU hosts (e.g. built-in IDE/browser mode)
        // or keep regular internet direct by default.
        if self.proxy_all_foreign {
            RouteAction::Proxy
        } else {
            RouteAction::Direct
        }
    }
}

/// Normalizes a hostname or `host:port` string to lowercase hostname without brackets or port.
pub fn normalize_host(input: &str) -> String {
    let trimmed = input.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return String::new();
    }

    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            &rest[..end]
        } else {
            trimmed
        }
    } else if let Some((left, right)) = trimmed.rsplit_once(':') {
        // Only treat `:right` as port if there is a single colon (IPv6 literals have >= 2 colons).
        if !left.contains(':') && !right.is_empty() && right.bytes().all(|b| b.is_ascii_digit()) {
            left
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    without_port.trim_end_matches('.').to_ascii_lowercase()
}

/// Returns `true` for localhost, `.local`/`.lan`/`.internal` suffixes, and non-public IP literals.
pub fn is_local_or_private_host(host: &str) -> bool {
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".internal")
    {
        return true;
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_non_public_ip(ip);
    }

    false
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_non_public_v4(v4),
        IpAddr::V6(v6) => is_non_public_v6(v6),
    }
}

fn is_non_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        // CGNAT 100.64.0.0/10
        || (a == 100 && (64..=127).contains(&b))
}

fn is_non_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_non_public_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local fc00::/7
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local unicast fe80::/10
        || (seg0 & 0xffc0) == 0xfe80
}

fn default_direct_bypass_domains() -> Vec<DomainRule> {
    [
        ".ru",
        ".su",
        ".рф",
        ".xn--p1ai",
        "localhost",
        ".local",
        ".lan",
    ]
    .into_iter()
    .map(DomainRule::suffix)
    .collect()
}

fn default_ai_domains() -> Vec<DomainRule> {
    [
        // Antigravity & Google AI / Gemini / Flow / OAuth & Account Switcher
        "googleapis.com",
        "antigravity.google",
        "gemini.google.com",
        "labs.google",
        "flow.google",
        "notebooklm.google.com",
        "jules.google.com",
        "clients6.google.com",
        "accounts.google.com",
        "myaccount.google.com",
        "ogs.google.com",
        "accounts.youtube.com",
        "gds.google.com",
        "consent.google.com",
        "apis.google.com",
        "developers.google.com",
        "ai.google.dev",
        "aistudio.google.com",
        "makersuite.google.com",
        "deepmind.google",
        // OpenAI / ChatGPT / Codex
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
        // Anthropic / Claude
        "anthropic.com",
        "claude.ai",
        "claude.com",
        // Cursor
        "cursor.sh",
        "cursor.com",
        "cursorapi.com",
        // Windsurf / Codeium
        "windsurf.com",
        "codeium.com",
        // GitHub Copilot
        "githubcopilot.com",
        "copilot-proxy.githubusercontent.com",
        // Other major AI services
        "mistral.ai",
        "perplexity.ai",
        "x.ai",
        "grok.com",
        "openrouter.ai",
        "deepl.com",
    ]
    .into_iter()
    .map(DomainRule::suffix)
    .collect()
}

fn default_updater_domains() -> Vec<DomainRule> {
    [
        "update.code.visualstudio.com",
        "downloads.cursor.com",
        "redirector.gvt1.com",
    ]
    .into_iter()
    .map(DomainRule::suffix)
    .collect()
}

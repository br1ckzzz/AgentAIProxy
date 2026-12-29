use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::config::DpiStrategy;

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

/// Provider-level service groups for independent per-service route overrides over one local bridge.
///
/// Auth/login domains (`accounts.google.com`, `auth.openai.com`, etc.) are pinned to the same
/// provider group as their API endpoints so sessions and API requests share one exit IP/country.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiServiceGroup {
    Google,
    OpenAi,
    Anthropic,
    Cursor,
}

impl AiServiceGroup {
    pub const fn all() -> &'static [Self] {
        &[Self::Google, Self::OpenAi, Self::Anthropic, Self::Cursor]
    }
}

/// Maps an already-normalized lowercase hostname to its provider `AiServiceGroup` for
/// per-service route overrides. Returns `None` for non-grouped / generic domains.
pub fn service_group_for_host(normalized_host: &str) -> Option<AiServiceGroup> {
    let h = normalized_host.trim().trim_end_matches('.');
    if h.is_empty() {
        return None;
    }
    let has_suffix = |suffix: &str| {
        h.eq_ignore_ascii_case(suffix)
            || (h.len() > suffix.len()
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
                && h[h.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
    };

    if has_suffix("openai.com")
        || has_suffix("chatgpt.com")
        || has_suffix("oaistatic.com")
        || has_suffix("oaiusercontent.com")
    {
        return Some(AiServiceGroup::OpenAi);
    }

    if has_suffix("anthropic.com") || has_suffix("claude.ai") || has_suffix("claude.com") {
        return Some(AiServiceGroup::Anthropic);
    }

    if has_suffix("cursor.sh") || has_suffix("cursor.com") || has_suffix("cursorapi.com") {
        return Some(AiServiceGroup::Cursor);
    }

    if has_suffix("antigravity.google")
        || has_suffix("antigravity-unleash.goog")
        || has_suffix("aistudio.google.com")
        || has_suffix("ai.studio")
        || has_suffix("gemini.google.com")
        || has_suffix("gemini.google")
        || has_suffix("generativeai.google")
        || has_suffix("labs.google")
        || has_suffix("flow.google")
        || has_suffix("flow.google.com")
        || has_suffix("flowmusic.app")
        || has_suffix("flowmusic.google")
        || has_suffix("notebooklm.google")
        || has_suffix("notebooklm.google.com")
        || has_suffix("jules.google")
        || has_suffix("jules.google.com")
        || has_suffix("accounts.google.com")
        || has_suffix("accounts.gstatic.com")
        || has_suffix("signin.google.com")
        || has_suffix("myaccount.google.com")
        || has_suffix("ogs.google.com")
        || has_suffix("accounts.youtube.com")
        || has_suffix("gds.google.com")
        || has_suffix("oauth2.googleapis.com")
        || has_suffix("identitytoolkit.googleapis.com")
        || has_suffix("securetoken.googleapis.com")
        || has_suffix("www.googleapis.com")
        || has_suffix("people.googleapis.com")
        || has_suffix("antigravity-pa.googleapis.com")
        || has_suffix("antigravity.googleapis.com")
        || has_suffix("jetski-webchannel.googleapis.com")
        || has_suffix("generativelanguage.googleapis.com")
        || has_suffix("cloudcode-pa.googleapis.com")
        || has_suffix("daily-cloudcode-pa.googleapis.com")
        || has_suffix("daily-cloudcode-pa.sandbox.googleapis.com")
        || has_suffix("autopush-cloudcode-pa.googleapis.com")
        || has_suffix("alkalimakersuite-pa.googleapis.com")
        || has_suffix("alkalimakersuiteapplets.pa.googleapis.com")
        || has_suffix("alkalicore-pa.clients6.google.com")
        || has_suffix("alkalimakersuite-pa.clients6.google.com")
        || has_suffix("webchannel-alkalimakersuite-pa.clients6.google.com")
        || has_suffix("geminiweb-pa.clients6.google.com")
        || has_suffix("labs-pa.clients6.google.com")
        || has_suffix("notebooklm-pa.clients6.google.com")
        || has_suffix("notebooklm-pa.googleapis.com")
        || has_suffix("aicode.googleapis.com")
        || has_suffix("aida.googleapis.com")
        || has_suffix("robinfrontend-pa.googleapis.com")
        || has_suffix("aiplatform.googleapis.com")
        || has_suffix("cloudaicompanion.googleapis.com")
        || has_suffix("cloudaicompanion.sandbox.googleapis.com")
        || has_suffix("aisandbox-pa.googleapis.com")
        || has_suffix("jules-pa.googleapis.com")
    {
        return Some(AiServiceGroup::Google);
    }

    None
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
    /// Zero heap allocations for ASCII patterns.
    pub fn matches(&self, normalized_host: &str) -> bool {
        let raw_pat = self
            .pattern
            .trim()
            .trim_start_matches('.')
            .trim_end_matches('.');
        if raw_pat.is_empty() || normalized_host.is_empty() {
            return false;
        }
        if raw_pat.is_ascii() {
            match self.kind {
                DomainMatchKind::Exact => normalized_host.eq_ignore_ascii_case(raw_pat),
                DomainMatchKind::Suffix => {
                    if normalized_host.len() == raw_pat.len() {
                        normalized_host.eq_ignore_ascii_case(raw_pat)
                    } else if normalized_host.len() > raw_pat.len() {
                        let boundary = normalized_host.len() - raw_pat.len();
                        normalized_host.as_bytes()[boundary - 1] == b'.'
                            && normalized_host[boundary..].eq_ignore_ascii_case(raw_pat)
                    } else {
                        false
                    }
                }
                DomainMatchKind::Keyword => {
                    let needle = raw_pat.as_bytes();
                    let hay = normalized_host.as_bytes();
                    hay.windows(needle.len())
                        .any(|w| w.eq_ignore_ascii_case(needle))
                }
            }
        } else {
            let pat = raw_pat.to_lowercase();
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
    #[serde(default = "default_tspu_assist_domains")]
    pub tspu_assist_domains: Vec<DomainRule>,
    pub updater_domains: Vec<DomainRule>,
    pub block_updater_domains: bool,
    #[serde(default)]
    pub proxy_all_foreign: bool,
    #[serde(default)]
    pub service_dpi_overrides: BTreeMap<AiServiceGroup, DpiStrategy>,
    #[serde(default)]
    pub service_dns_overrides: BTreeMap<AiServiceGroup, String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            ai_domains: default_ai_domains(),
            custom_proxy_domains: Vec::new(),
            direct_bypass_domains: default_direct_bypass_domains(),
            smart_dns_domains: Vec::new(),
            tspu_assist_domains: default_tspu_assist_domains(),
            updater_domains: default_updater_domains(),
            block_updater_domains: false,
            proxy_all_foreign: false,
            service_dpi_overrides: BTreeMap::new(),
            service_dns_overrides: BTreeMap::new(),
        }
    }
}

impl RoutingConfig {
    /// Returns `true` if `host` matches a configured TSPU-assist auxiliary domain
    /// (and is not bypassed via loopback/private IP rules or `direct_bypass_domains`).
    pub fn is_tspu_assist_host(&self, host: &str) -> bool {
        let normalized = normalize_host(host);
        if normalized.is_empty()
            || is_local_or_private_host(&normalized)
            || self
                .direct_bypass_domains
                .iter()
                .any(|r| r.matches(&normalized))
        {
            return false;
        }
        self.tspu_assist_domains
            .iter()
            .any(|r| r.matches(&normalized))
    }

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

        // 3. Custom proxy rules, built-in AI service domains, & TSPU-assist auxiliary domains.
        if self
            .custom_proxy_domains
            .iter()
            .any(|r| r.matches(&normalized))
            || self.ai_domains.iter().any(|r| r.matches(&normalized))
            || self
                .tspu_assist_domains
                .iter()
                .any(|r| r.matches(&normalized))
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
        // Antigravity & Google AI / Gemini / Flow / IDX / OAuth & Account Switcher
        // Keep Google API rules targeted so YouTube, Drive, Chrome Sync, SafeBrowsing,
        // Fonts, and storage.googleapis.com never enter the AI tunnel.
        "antigravity-pa.googleapis.com",
        "antigravity.googleapis.com",
        "antigravity-unleash.goog",
        "jetski-webchannel.googleapis.com",
        "generativelanguage.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.sandbox.googleapis.com",
        "autopush-cloudcode-pa.googleapis.com",
        "alkalimakersuite-pa.googleapis.com",
        "alkalimakersuiteapplets.pa.googleapis.com",
        "alkalicore-pa.clients6.google.com",
        "alkalimakersuite-pa.clients6.google.com",
        "webchannel-alkalimakersuite-pa.clients6.google.com",
        "geminiweb-pa.clients6.google.com",
        "labs-pa.clients6.google.com",
        "notebooklm-pa.clients6.google.com",
        "aicode.googleapis.com",
        "aida.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "aiplatform.googleapis.com",
        "cloudaicompanion.googleapis.com",
        "cloudaicompanion.sandbox.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "jules-pa.googleapis.com",
        "notebooklm-pa.googleapis.com",
        "oauth2.googleapis.com",
        "identitytoolkit.googleapis.com",
        "securetoken.googleapis.com",
        "www.googleapis.com",
        "people.googleapis.com",
        "antigravity.google",
        "antigravity-hub-auto-updater-974169037036.us-central1.run.app",
        "antigravity-ide-auto-updater-974169037036.us-central1.run.app",
        "ai.google",
        "ai.google.dev",
        "ai.studio",
        "generativeai.google",
        "aistudio.google",
        "aistudio.google.com",
        "codeassist.google",
        "gemini.google",
        "gemini.google.com",
        "gemini.app.google",
        "gemini.gstatic.com",
        "gemini-api-docs-mcp.dev",
        "labs.google",
        "labs.google.com",
        "flow.google",
        "flow.google.com",
        "flowmusic.app",
        "flowmusic.google",
        "stitch.google.com",
        "notebooklm.google",
        "notebooklm.google.com",
        "jules.google",
        "jules.google.com",
        "colab.research.google.com",
        "assistant.google.com",
        "aitestkitchen.withgoogle.com",
        "idx.dev",
        "idx.google",
        "idx.google.com",
        "firebase.studio",
        "usercontent.goog",
        "accounts.google.com",
        "accounts.gstatic.com",
        "signin.google.com",
        "myaccount.google.com",
        "ogs.google.com",
        "accounts.youtube.com",
        "gds.google.com",
        "consent.google.com",
        "apis.google.com",
        "developers.google.com",
        "makersuite.google.com",
        "deepmind.google",
        // OpenAI / ChatGPT / Codex & Anthropic / Claude (auth, voice, feature flags)
        "openai.com",
        "openai.fm",
        "openaifoundation.org",
        "chatgpt.com",
        "chatgpt.site",
        "oaistatic.com",
        "oaistatsig.com",
        "oaiusercontent.com",
        "oaisidekickupdates.blob.core.windows.net",
        "anthropic.com",
        "anthropic.auth0.com",
        "claude.ai",
        "claude.com",
        "featuregates.org",
        "prodregistryv2.org",
        "statsigapi.net",
        "statsigcdn.com",
        "api.statsig.com",
        // AI coding, IDEs and web builders
        "cursor.sh",
        "cursor.com",
        "cursorapi.com",
        "cursor-cdn.com",
        "windsurf.com",
        "codeium.com",
        "githubcopilot.com",
        "copilot-proxy.githubusercontent.com",
        "augmentcode.com",
        "sourcegraph.com",
        "supermaven.com",
        "tabnine.com",
        "blackbox.ai",
        "ai-sdk.dev",
        "bolt.new",
        "bolt.host",
        "lovable.dev",
        "lovable.app",
        "v0.dev",
        "v0.app",
        "replit.com",
        "replit.dev",
        "repl.co",
        "stackblitz.com",
        // LLM chats, arenas, inference and HuggingFace
        "mistral.ai",
        "perplexity.ai",
        "x.ai",
        "grok.com",
        "openrouter.ai",
        "deepseek.com",
        "kimi.ai",
        "moonshot.cn",
        "qwen.ai",
        "qwenlm.ai",
        "tongyi.ai",
        "dashscope.com",
        "z.ai",
        "zhipuai.cn",
        "bigmodel.cn",
        "chatglm.cn",
        "minimax.io",
        "minimaxi.com",
        "01.ai",
        "lingyiwanwu.com",
        "baichuan-ai.com",
        "stepfun.com",
        "doubao.com",
        "coze.com",
        "coze.cn",
        "modelscope.com",
        "modelscope.cn",
        "lmarena.ai",
        "arena.ai",
        "lmsys.org",
        "phind.com",
        "you.com",
        "character.ai",
        "together.ai",
        "together.xyz",
        "fireworks.ai",
        "replicate.com",
        "replicate.delivery",
        "replicateassets.com",
        "fal.ai",
        "fal.run",
        "fal.media",
        "huggingface.co",
        "hf.co",
        "copilot.microsoft.com",
        "designer.microsoft.com",
        "create.microsoft.com",
        "sydney.bing.com",
        // Music, video, image generation and text/presentations
        "suno.ai",
        "suno.com",
        "udio.com",
        "runwayml.com",
        "lumalabs.ai",
        "cdn-luma.com",
        "pika.art",
        "heygen.com",
        "hedra.com",
        "hailuoai.com",
        "hailuoai.video",
        "higgsfield.ai",
        "synthesia.io",
        "synthesia-embeds.io",
        "bfl.ai",
        "bfl.ml",
        "ideogram.ai",
        "leonardo.ai",
        "krea.ai",
        "recraft.ai",
        "civitai.com",
        "deepai.org",
        "gamma.app",
        "grammarly.com",
        "grammarly.io",
        "quillbot.com",
        "writesonic.com",
        "undetectable.ai",
        "tabbit.ai",
        "deepl.com",
    ]
    .into_iter()
    .map(DomainRule::suffix)
    .collect()
}

/// Auxiliary Google hosts throttled/blocked by TSPU (OCSP, avatars, static assets)
/// that AI clients need over the local bridge without pulling YouTube/Drive/Storage.
pub fn default_tspu_assist_domains() -> Vec<DomainRule> {
    [
        "play.googleapis.com",
        "lh3.googleusercontent.com",
        "pki.goog",
        "ssl.gstatic.com",
        "www.gstatic.com",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_group_pins_auth_domains_to_provider() {
        assert_eq!(
            service_group_for_host("cloudcode-pa.googleapis.com"),
            Some(AiServiceGroup::Google)
        );
        assert_eq!(
            service_group_for_host("accounts.google.com"),
            Some(AiServiceGroup::Google)
        );
        assert_eq!(
            service_group_for_host("oauth2.googleapis.com"),
            Some(AiServiceGroup::Google)
        );
        assert_eq!(
            service_group_for_host("api.openai.com"),
            Some(AiServiceGroup::OpenAi)
        );
        assert_eq!(
            service_group_for_host("auth.openai.com"),
            Some(AiServiceGroup::OpenAi)
        );
        assert_eq!(
            service_group_for_host("chatgpt.com"),
            Some(AiServiceGroup::OpenAi)
        );
        assert_eq!(
            service_group_for_host("api.anthropic.com"),
            Some(AiServiceGroup::Anthropic)
        );
        assert_eq!(
            service_group_for_host("api2.cursor.sh"),
            Some(AiServiceGroup::Cursor)
        );
        assert_eq!(service_group_for_host("example.com"), None);
    }

    #[test]
    fn routing_config_service_overrides_serde_roundtrip_and_legacy_backcompat() {
        let mut cfg = RoutingConfig::default();
        cfg.service_dpi_overrides
            .insert(AiServiceGroup::OpenAi, DpiStrategy::TlsRecordSplit);
        cfg.service_dpi_overrides.insert(
            AiServiceGroup::Anthropic,
            DpiStrategy::TcpMultiSplit { delay_ms: 15 },
        );
        cfg.service_dns_overrides
            .insert(AiServiceGroup::OpenAi, "lunemi-doh".to_string());
        cfg.service_dns_overrides
            .insert(AiServiceGroup::Google, "geohide-doh".to_string());

        let json = serde_json::to_string(&cfg).expect("serialize RoutingConfig");
        let roundtripped: RoutingConfig =
            serde_json::from_str(&json).expect("deserialize RoutingConfig");
        assert_eq!(roundtripped, cfg);
        assert_eq!(
            roundtripped
                .service_dpi_overrides
                .get(&AiServiceGroup::OpenAi),
            Some(&DpiStrategy::TlsRecordSplit)
        );
        assert_eq!(
            roundtripped
                .service_dns_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("lunemi-doh")
        );

        // Legacy v0.7.0 JSON without service_dpi_overrides / service_dns_overrides must deserialize cleanly.
        let legacy_json = r#"{
            "ai_domains": [{"pattern": "openai.com", "kind": "suffix"}],
            "custom_proxy_domains": [],
            "direct_bypass_domains": [{"pattern": ".ru", "kind": "suffix"}],
            "smart_dns_domains": [],
            "updater_domains": [],
            "block_updater_domains": true,
            "proxy_all_foreign": false
        }"#;
        let legacy: RoutingConfig =
            serde_json::from_str(legacy_json).expect("deserialize legacy RoutingConfig");
        assert!(legacy.block_updater_domains);
        assert!(legacy.service_dpi_overrides.is_empty());
        assert!(legacy.service_dns_overrides.is_empty());
        assert_eq!(legacy.classify("api.openai.com"), RouteAction::Proxy);
    }
}

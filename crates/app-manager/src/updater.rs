use std::cmp::Ordering;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_core::{redact_secrets, verify_file_sha256};
use serde::{Deserialize, Serialize};

use crate::{AppManagerError, Result};

pub const DEFAULT_GITHUB_REPO: &str = "br1ckzzz/AgentAIProxy";
const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
const USER_AGENT: &str = "AgentAIProxy";
const GITHUB_API_VERSION: &str = "2022-11-28";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const ASSET_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_REDIRECT_HOPS: usize = 10;
const MAX_CHECKSUMS_BYTES: usize = 1024 * 1024;
const MAX_ASSET_BYTES: usize = 512 * 1024 * 1024;

static DOWNLOAD_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Result of checking GitHub Releases for a newer version of `AgentAIProxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_url: Option<String>,
    pub asset_url: Option<String>,
    #[serde(default)]
    pub asset_name: Option<String>,
    pub checksums_url: Option<String>,
    pub release_notes: Option<String>,
    pub checked_at_unix: i64,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<Vec<PreId>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Num(a), Self::Num(b)) => a.cmp(b),
            (Self::Num(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Num(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &[PreId], b: &[PreId]) -> Ordering {
    for (left, right) in a.iter().zip(b.iter()) {
        let ord = left.cmp(right);
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn parse_semver(raw: &str) -> Option<SemVer> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = stripped.split('+').next()?.trim();
    let (core, pre_raw) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }

    let pre = match pre_raw {
        Some(raw_pre) => {
            if raw_pre.is_empty() {
                return None;
            }
            let mut ids = Vec::new();
            for token in raw_pre.split('.') {
                if token.is_empty() {
                    return None;
                }
                if token.bytes().all(|b| b.is_ascii_digit()) {
                    let n = token.parse::<u64>().ok()?;
                    ids.push(PreId::Num(n));
                } else {
                    ids.push(PreId::Alpha(token.to_string()));
                }
            }
            Some(ids)
        }
        None => None,
    };

    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Returns `true` when `candidate` is strictly newer than `current` under SemVer 2.0.0 rules,
/// tolerating optional leading `v`/`V` prefixes and prerelease tags.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Parses standard `SHA256SUMS` lines (`<64-hex>  <name>` or `<64-hex> *./<name>`)
/// and returns the lowercase 64-character hex digest for `asset_name`.
pub fn lookup_checksum(checksums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    if target.is_empty() {
        return None;
    }

    for raw_line in checksums_text.trim_start_matches('\u{feff}').lines() {
        let line = raw_line.trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((hash_part, name_part)) = split_checksum_line(line) else {
            continue;
        };
        if hash_part.len() != 64 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let cleaned_name = name_part
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./")
            .trim_start_matches(".\\");
        if cleaned_name == target {
            return Some(hash_part.to_ascii_lowercase());
        }
    }
    None
}

fn split_checksum_line(line: &str) -> Option<(&str, &str)> {
    let idx = line.find(char::is_whitespace)?;
    let (hash, rest) = line.split_at(idx);
    let name = rest.trim_start();
    if name.is_empty() {
        None
    } else {
        Some((hash, name))
    }
}

/// Queries GitHub Releases for `repo` (default `br1ckzzz/AgentAIProxy`) and compares against
/// `current_version`. Never logs `pat` or Authorization headers.
pub async fn check_github_release(
    repo: &str,
    current_version: &str,
    include_prerelease: bool,
    pat: Option<&str>,
) -> UpdateStatus {
    check_github_release_with_base(
        DEFAULT_GITHUB_API_BASE,
        repo,
        current_version,
        include_prerelease,
        pat,
    )
    .await
}

/// Testable variant of `check_github_release` accepting a custom API `base_url`.
pub async fn check_github_release_with_base(
    base_url: &str,
    repo: &str,
    current_version: &str,
    include_prerelease: bool,
    pat: Option<&str>,
) -> UpdateStatus {
    let checked_at_unix = unix_seconds_i64();
    let mut status = UpdateStatus {
        current_version: current_version.to_string(),
        latest_version: None,
        update_available: false,
        release_url: None,
        asset_url: None,
        asset_name: None,
        checksums_url: None,
        release_notes: None,
        checked_at_unix,
        error: None,
    };

    let repo_slug = match validate_repo_slug(repo) {
        Ok(slug) => slug,
        Err(err) => {
            status.error = Some(err.to_string());
            return status;
        }
    };

    let base = base_url.trim_end_matches('/');
    let endpoint = if include_prerelease {
        format!("{base}/repos/{repo_slug}/releases?per_page=10")
    } else {
        format!("{base}/repos/{repo_slug}/releases/latest")
    };

    if let Err(err) = validate_http_url(&endpoint) {
        status.error = Some(err.to_string());
        return status;
    }

    let client = match build_updater_client() {
        Ok(c) => c,
        Err(err) => {
            status.error = Some(err.to_string());
            return status;
        }
    };

    let mut req = client
        .get(&endpoint)
        .timeout(REQUEST_TIMEOUT)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json");
    if is_github_api_host(&endpoint) {
        req = req.header("X-GitHub-Api-Version", GITHUB_API_VERSION);
    }
    if let Some(token) = sanitize_pat(pat)
        && is_github_auth_host(&endpoint)
    {
        req = req.bearer_auth(token);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            status.error = Some(format_reqwest_err("GitHub API request failed", &err));
            return status;
        }
    };

    if !resp.status().is_success() {
        status.error = Some(format!(
            "GitHub API returned HTTP {}",
            resp.status().as_u16()
        ));
        return status;
    }

    let body = match read_capped_bytes(resp, MAX_CHECKSUMS_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            status.error = Some(err.to_string());
            return status;
        }
    };

    let selected: Option<GitHubRelease> = if include_prerelease {
        match serde_json::from_slice::<Vec<GitHubRelease>>(&body) {
            Ok(list) => select_best_release(list, true),
            Err(err) => {
                status.error = Some(format!("Failed to parse GitHub releases list: {err}"));
                return status;
            }
        }
    } else {
        match serde_json::from_slice::<GitHubRelease>(&body) {
            Ok(rel) if !rel.draft => Some(rel),
            Ok(_) => None,
            Err(err) => {
                status.error = Some(format!("Failed to parse GitHub latest release: {err}"));
                return status;
            }
        }
    };

    let Some(release) = selected else {
        status.error = Some("No published GitHub release found".to_string());
        return status;
    };

    let use_api_asset_url = sanitize_pat(pat).is_some();
    let (asset_url, asset_name, checksums_url) =
        pick_release_assets(&release.assets, use_api_asset_url);

    status.update_available = is_newer_version(current_version, &release.tag_name);
    status.latest_version = Some(release.tag_name);
    status.release_url = non_empty_string(release.html_url);
    status.asset_url = asset_url;
    status.asset_name = asset_name;
    status.checksums_url = checksums_url;
    status.release_notes = release.body.and_then(non_empty_string);
    status
}

/// Downloads `checksums_url` and `asset_url`, verifies the downloaded file's SHA-256 against
/// `asset_name` in `SHA256SUMS`, and atomically writes the verified artifact to `dest_dir`.
/// Never logs `pat` or Authorization headers.
pub async fn download_and_verify_release(
    asset_url: &str,
    checksums_url: &str,
    asset_name: &str,
    dest_dir: &Path,
    pat: Option<&str>,
) -> Result<PathBuf> {
    let clean_name = validate_asset_name(asset_name)?;
    validate_http_url(asset_url)?;
    validate_http_url(checksums_url)?;

    let client = build_updater_client()?;
    let token = sanitize_pat(pat);

    let mut sums_req = client
        .get(checksums_url)
        .timeout(REQUEST_TIMEOUT)
        .header(reqwest::header::ACCEPT, "application/octet-stream");
    if is_github_api_host(checksums_url) {
        sums_req = sums_req.header("X-GitHub-Api-Version", GITHUB_API_VERSION);
    }
    if let Some(t) = token
        && is_github_auth_host(checksums_url)
    {
        sums_req = sums_req.bearer_auth(t);
    }
    let sums_resp = sums_req
        .send()
        .await
        .map_err(|e| AppManagerError::Http(format_reqwest_err("checksum fetch failed", &e)))?;
    if !sums_resp.status().is_success() {
        return Err(AppManagerError::Http(format!(
            "checksum download returned HTTP {}",
            sums_resp.status().as_u16()
        )));
    }
    let sums_bytes = read_capped_bytes(sums_resp, MAX_CHECKSUMS_BYTES).await?;
    let sums_text = String::from_utf8_lossy(&sums_bytes);

    let expected_hash = lookup_checksum(&sums_text, clean_name).ok_or_else(|| {
        AppManagerError::Update(format!(
            "SHA256SUMS does not contain an entry for `{clean_name}`"
        ))
    })?;

    std::fs::create_dir_all(dest_dir)?;
    let seq = DOWNLOAD_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_path = dest_dir.join(format!(".{clean_name}.part.{}.{seq}", std::process::id()));

    let mut asset_req = client
        .get(asset_url)
        .timeout(ASSET_DOWNLOAD_TIMEOUT)
        .header(reqwest::header::ACCEPT, "application/octet-stream");
    if is_github_api_host(asset_url) {
        asset_req = asset_req.header("X-GitHub-Api-Version", GITHUB_API_VERSION);
    }
    if let Some(t) = token
        && is_github_auth_host(asset_url)
    {
        asset_req = asset_req.bearer_auth(t);
    }
    let asset_resp = asset_req
        .send()
        .await
        .map_err(|e| AppManagerError::Http(format_reqwest_err("asset fetch failed", &e)))?;
    if !asset_resp.status().is_success() {
        return Err(AppManagerError::Http(format!(
            "asset download returned HTTP {}",
            asset_resp.status().as_u16()
        )));
    }

    if let Err(err) = stream_response_to_file(asset_resp, &tmp_path, MAX_ASSET_BYTES).await {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    let verified = match verify_file_sha256(&tmp_path, &expected_hash) {
        Ok(ok) => ok,
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AppManagerError::Core(err));
        }
    };
    if !verified {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AppManagerError::Update(format!(
            "SHA-256 checksum mismatch for `{clean_name}`"
        )));
    }

    let final_path = dest_dir.join(clean_name);
    if let Err(err) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(AppManagerError::Io(err));
    }
    Ok(final_path)
}

fn select_best_release(
    releases: Vec<GitHubRelease>,
    include_prerelease: bool,
) -> Option<GitHubRelease> {
    let mut candidates: Vec<GitHubRelease> = releases
        .into_iter()
        .filter(|r| !r.draft && (include_prerelease || !r.prerelease))
        .collect();
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by(
        |a, b| match (parse_semver(&a.tag_name), parse_semver(&b.tag_name)) {
            (Some(va), Some(vb)) => vb.cmp(&va),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        },
    );
    candidates.into_iter().next()
}

fn pick_release_assets(
    assets: &[GitHubAsset],
    prefer_api_url: bool,
) -> (Option<String>, Option<String>, Option<String>) {
    let pick_url = |asset: &GitHubAsset| -> Option<String> {
        if prefer_api_url && !asset.url.trim().is_empty() {
            return Some(asset.url.clone());
        }
        non_empty_string(asset.browser_download_url.clone())
            .or_else(|| non_empty_string(asset.url.clone()))
    };

    let checksums_url = assets
        .iter()
        .find(|a| is_checksums_asset_name(&a.name))
        .and_then(pick_url);

    let selected_asset = assets
        .iter()
        .filter(|a| !is_checksums_asset_name(&a.name))
        .max_by_key(|a| score_release_asset(&a.name));

    let asset_url = selected_asset.and_then(pick_url);
    let asset_name = selected_asset
        .filter(|_| asset_url.is_some())
        .and_then(|a| non_empty_string(a.name.clone()));

    (asset_url, asset_name, checksums_url)
}

fn is_checksums_asset_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower == "sha256sums"
        || lower == "sha256sums.txt"
        || lower == "checksums.txt"
        || lower.ends_with(".sha256sums")
        || lower.ends_with(".sha256")
}

fn score_release_asset(name: &str) -> u8 {
    let lower = name.trim().to_ascii_lowercase();
    let is_windows = lower.contains("windows") || lower.contains("win64") || lower.contains("x64");
    if lower.ends_with(".zip") && is_windows {
        4
    } else if lower.ends_with(".msi") || lower.ends_with(".exe") {
        3
    } else if lower.ends_with(".zip") {
        2
    } else {
        1
    }
}

fn build_updater_client() -> Result<reqwest::Client> {
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_REDIRECT_HOPS {
            return attempt.error(AppManagerError::Http(format!(
                "too many redirects (limit {MAX_REDIRECT_HOPS})"
            )));
        }
        if let Err(err) = validate_http_url(attempt.url().as_str()) {
            return attempt.error(err);
        }
        attempt.follow()
    });

    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(REQUEST_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .redirect(redirect_policy)
        .build()
        .map_err(|e| AppManagerError::Http(format!("failed to construct HTTP client: {e}")))
}

async fn read_capped_bytes(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AppManagerError::Http(redact_secrets(&format!("response read error: {e}"))))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(AppManagerError::Update(format!(
                "response exceeded maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn stream_response_to_file(
    mut resp: reqwest::Response,
    path: &Path,
    max_bytes: usize,
) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let mut total: usize = 0;

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AppManagerError::Http(redact_secrets(&format!("asset read error: {e}"))))?
    {
        total = total.saturating_add(chunk.len());
        if total > max_bytes {
            return Err(AppManagerError::Update(format!(
                "release asset exceeded maximum size ({max_bytes} bytes)"
            )));
        }
        file.write_all(&chunk)?;
    }

    file.sync_all()?;
    Ok(())
}

fn validate_repo_slug(repo: &str) -> Result<&str> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(AppManagerError::InvalidInput(
            "invalid GitHub repository; expected `owner/name`".to_string(),
        ));
    };
    if name.contains('/') || !is_valid_slug_part(owner) || !is_valid_slug_part(name) {
        return Err(AppManagerError::InvalidInput(
            "invalid GitHub repository; expected `owner/name`".to_string(),
        ));
    }
    Ok(trimmed)
}

fn is_valid_slug_part(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && !part.contains("..")
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_asset_name(asset_name: &str) -> Result<&str> {
    let trimmed = asset_name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
    {
        return Err(AppManagerError::InvalidInput(format!(
            "invalid release asset name `{asset_name}`"
        )));
    }
    Ok(trimmed)
}

fn validate_http_url(raw: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(raw)
        .map_err(|e| AppManagerError::InvalidInput(format!("invalid URL: {e}")))?;
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(parsed.host_str()) => Ok(()),
        "http" => Err(AppManagerError::InvalidInput(
            "insecure HTTP is only allowed for loopback test URLs".to_string(),
        )),
        other => Err(AppManagerError::InvalidInput(format!(
            "unsupported URL scheme `{other}`"
        ))),
    }
}

/// Returns `true` only when `raw_url` targets a trusted GitHub HTTPS host
/// (`api.github.com` or `github.com`, default port, no userinfo) or a local loopback host for tests.
pub fn is_github_auth_host(raw_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if is_loopback_host(Some(host)) {
        return matches!(parsed.scheme(), "http" | "https");
    }
    parsed.scheme() == "https"
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && (host.eq_ignore_ascii_case("api.github.com") || host.eq_ignore_ascii_case("github.com"))
}

fn is_github_api_host(raw_url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if is_loopback_host(Some(host)) {
        return matches!(parsed.scheme(), "http" | "https");
    }
    parsed.scheme() == "https"
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && host.eq_ignore_ascii_case("api.github.com")
}

fn format_reqwest_err(context: &str, err: &reqwest::Error) -> String {
    let mut msg = format!("{context}: {err}");
    let mut cur = std::error::Error::source(err);
    while let Some(src) = cur {
        msg.push_str(&format!(": {src}"));
        cur = src.source();
    }
    redact_secrets(&msg)
}

fn is_loopback_host(host: Option<&str>) -> bool {
    match host {
        Some(h) => {
            h == "127.0.0.1" || h.eq_ignore_ascii_case("localhost") || h == "[::1]" || h == "::1"
        }
        None => false,
    }
}

fn sanitize_pat(pat: Option<&str>) -> Option<&str> {
    pat.map(str::trim).filter(|s| !s.is_empty())
}

fn non_empty_string(s: String) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn unix_seconds_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

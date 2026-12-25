use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(windows)]
use std::ffi::OsString;
#[cfg(windows)]
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_core::{AntigravityModelQuota, AntigravityQuotaGroup, AntigravityQuotaSnapshot};
use base64::Engine as _;
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_NOT_FOUND, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
#[cfg(windows)]
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredFree, CredReadW, CredWriteW,
};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
    TerminateProcess,
};

use crate::{AppEntry, AppManagerError, Result, launch_via_proxy};

const CLASSIC_CRED_TARGET: &str = "gemini:antigravity";
const CLASSIC_UNIFIED_CRED_TARGET: &str = "gemini:antigravity-unified";
const CLASSIC_CRED_USER: &str = "antigravity";
const CLASSIC_UNIFIED_CRED_USER: &str = "antigravity-unified";
#[cfg(windows)]
const ANTIGRAVITY_API_USER_AGENT: &str = "antigravity/2.41.1 windows/amd64";
#[cfg(not(windows))]
const ANTIGRAVITY_API_USER_AGENT: &str = "antigravity/2.41.1 linux/amd64";
const DEFAULT_QUOTA_BASES: &[&str] = &[
    "https://daily-cloudcode-pa.googleapis.com",
    "https://cloudcode-pa.googleapis.com",
];
const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const IDE_OAUTH_KEY: &str = "antigravityUnifiedStateSync.oauthToken";
const IDE_AUTH_STATUS_KEY: &str = "antigravityAuthStatus";
const IDE_OAUTH_SENTINEL_KEY: &str = "oauthTokenInfoSentinelKey";
const SWITCH_TIMEOUT: Duration = Duration::from_secs(5);
const SWITCH_POLL: Duration = Duration::from_millis(200);
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Secret OAuth token payload persisted ONLY inside DPAPI `SecretStore` (never `config.v1.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntigravityTokenSecret {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expiry: Option<String>,
    pub expires_in: Option<i64>,
    pub id_token: Option<String>,
    pub writer_id: Option<String>,
    pub auth_method: Option<String>,
}

impl Default for AntigravityTokenSecret {
    fn default() -> Self {
        Self {
            access_token: String::new(),
            refresh_token: String::new(),
            token_type: "Bearer".to_string(),
            expiry: None,
            expires_in: None,
            id_token: None,
            writer_id: None,
            auth_method: None,
        }
    }
}

/// Inner `token` object stored in Windows Credential Manager (`gemini:antigravity-unified` / `gemini:antigravity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicTokenInner {
    pub access_token: String,
    pub token_type: String,
    pub refresh_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
}

/// UTF-8 JSON contract stored under Windows Generic Credentials
/// `gemini:antigravity-unified` (Antigravity 2.41+) and legacy `gemini:antigravity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicCredentialPayload {
    pub token: ClassicTokenInner,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_id: Option<String>,
}

fn normalize_classic_auth_method(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => "consumer".to_string(),
        Some(v) if v.eq_ignore_ascii_case("personal") || v.eq_ignore_ascii_case("ide") => {
            "consumer".to_string()
        }
        Some(v) => v.to_string(),
    }
}

fn extract_email_from_jwt(jwt: &str) -> Option<String> {
    let mut parts = jwt.trim().split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    if payload_b64.is_empty() {
        return None;
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .ok()?;
    let val: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    val.get("email")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

impl ClassicCredentialPayload {
    pub fn from_account(email: &str, secret: &AntigravityTokenSecret) -> Self {
        Self {
            token: ClassicTokenInner {
                access_token: secret.access_token.clone(),
                token_type: if secret.token_type.trim().is_empty() {
                    "Bearer".to_string()
                } else {
                    secret.token_type.clone()
                },
                refresh_token: secret.refresh_token.clone(),
                expiry: secret.expiry.clone(),
                expires_in: secret.expires_in.or(Some(3599)),
                id_token: secret.id_token.clone(),
                project_id: None,
            },
            auth_method: Some(normalize_classic_auth_method(secret.auth_method.as_deref())),
            unified: None,
            id_token_email: Some(email.trim().to_string()),
            writer_id: Some("AgentAIProxy".to_string()),
        }
    }

    /// Returns a copy formatted for Antigravity 2.41+'s `gemini:antigravity-unified` target.
    pub fn as_unified(&self) -> Self {
        let mut out = self.clone();
        out.unified = Some(true);
        out.auth_method = Some(normalize_classic_auth_method(self.auth_method.as_deref()));
        if out
            .id_token_email
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            out.id_token_email = self.resolved_email();
        }
        if out
            .writer_id
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            out.writer_id = Some("AgentAIProxy".to_string());
        }
        out
    }

    /// Resolves the account email from `id_token_email`, falling back to the JWT `token.id_token`.
    pub fn resolved_email(&self) -> Option<String> {
        if let Some(email) = self
            .id_token_email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(email.to_string());
        }
        self.token
            .id_token
            .as_deref()
            .and_then(extract_email_from_jwt)
    }
}

/// Captured or imported account bundle including secret tokens (kept in memory / DPAPI only).
#[derive(Debug, Clone)]
pub struct CapturedAntigravityAccount {
    pub email: String,
    pub name: Option<String>,
    pub project_id: Option<String>,
    pub source: String,
    pub token: AntigravityTokenSecret,
    pub quota: Option<AntigravityQuotaSnapshot>,
}

/// Target Antigravity client(s) for account switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchTarget {
    Classic,
    Ide,
    Both,
}

impl SwitchTarget {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "classic" => Ok(Self::Classic),
            "ide" => Ok(Self::Ide),
            "both" => Ok(Self::Both),
            other => Err(AppManagerError::InvalidInput(format!(
                "unknown switch target `{other}` (expected classic, ide, or both)"
            ))),
        }
    }
}

/// Result status for a single Antigravity client switch step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSwitchStatus {
    pub mode: String,
    pub restarted_client: bool,
    pub detail: String,
}

/// Snapshot of running Antigravity Classic / IDE processes and Classic `language_server` children.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AntigravityProcessStatus {
    pub classic_pids: Vec<u32>,
    pub classic_language_server_pids: Vec<u32>,
    pub ide_pids: Vec<u32>,
}

/// Decoded OAuth token entry stored in `antigravityUnifiedStateSync.oauthToken`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdeOAuthProto {
    pub access_token: String,
    pub token_type: String,
    pub refresh_token: String,
    pub expiry_unix_secs: Option<i64>,
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn read_classic_credential_target(target: &str) -> Result<Option<ClassicCredentialPayload>> {
    let target_w = to_wide_null(target);
    let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();

    // SAFETY: `target_w` is NUL-terminated UTF-16 and `cred_ptr` receives a heap allocation freed via `CredFree`.
    let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
    if ok == 0 {
        // SAFETY: `GetLastError` reads thread-local Win32 error code immediately after `CredReadW` failure.
        let err = unsafe { GetLastError() };
        if err == ERROR_NOT_FOUND {
            return Ok(None);
        }
        return Err(AppManagerError::Win32 {
            op: "CredReadW",
            code: err,
        });
    }

    if cred_ptr.is_null() {
        return Ok(None);
    }

    // SAFETY: `cred_ptr` was validated non-null on `CredReadW` success and freed unconditionally before return.
    let bytes = unsafe {
        let cred = &*cred_ptr;
        let len = cred.CredentialBlobSize as usize;
        let slice = if len == 0 || cred.CredentialBlob.is_null() {
            &[]
        } else {
            std::slice::from_raw_parts(cred.CredentialBlob, len)
        };
        let out = slice.to_vec();
        CredFree(cred_ptr.cast());
        out
    };

    if bytes.is_empty() {
        return Ok(None);
    }
    let text = String::from_utf8(bytes)
        .map_err(|e| AppManagerError::InvalidInput(format!("invalid UTF-8 in `{target}`: {e}")))?;
    let payload: ClassicCredentialPayload = serde_json::from_str(&text)?;
    Ok(Some(payload))
}

/// Reads the live Windows Generic Credential used by Antigravity Classic,
/// preferring `gemini:antigravity-unified` (Antigravity 2.41+) and falling back to `gemini:antigravity`.
/// Reads the Classic Antigravity credential from Windows Credential Manager.
#[cfg(windows)]
pub fn read_classic_credential() -> Result<Option<ClassicCredentialPayload>> {
    if let Ok(Some(unified)) = read_classic_credential_target(CLASSIC_UNIFIED_CRED_TARGET) {
        return Ok(Some(unified));
    }
    read_classic_credential_target(CLASSIC_CRED_TARGET)
}

#[cfg(windows)]
fn read_all_classic_credentials() -> Vec<ClassicCredentialPayload> {
    let mut out = Vec::new();
    for target in [CLASSIC_UNIFIED_CRED_TARGET, CLASSIC_CRED_TARGET] {
        if let Ok(Some(cred)) = read_classic_credential_target(target) {
            out.push(cred);
        }
    }
    out
}

#[cfg(not(windows))]
fn secret_tool_lookup(attrs: &[(&str, &str)]) -> Result<Option<String>> {
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("secret-tool");
    cmd.arg("lookup");
    for (k, v) in attrs {
        cmd.arg(k).arg(v);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let out = match cmd.output() {
        Ok(o) => o,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AppManagerError::Io(err)),
    };
    if !out.status.success() || out.stdout.is_empty() {
        return Ok(None);
    }
    let text = String::from_utf8(out.stdout).map_err(|e| {
        AppManagerError::InvalidInput(format!("invalid UTF-8 from secret-tool lookup: {e}"))
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

#[cfg(not(windows))]
fn read_classic_credential_target(
    target: &str,
    default_user: &str,
) -> Result<Option<ClassicCredentialPayload>> {
    let lookups: [&[(&str, &str)]; 3] = [
        &[("service", target), ("username", default_user)],
        &[("service", target), ("account", default_user)],
        &[("service", target)],
    ];
    for attrs in lookups {
        if let Some(text) = secret_tool_lookup(attrs)?
            && let Ok(payload) = serde_json::from_str::<ClassicCredentialPayload>(&text)
        {
            return Ok(Some(payload));
        }
    }
    Ok(None)
}

#[cfg(not(windows))]
fn read_all_classic_credentials() -> Vec<ClassicCredentialPayload> {
    let mut out = Vec::new();
    for (target, user) in [
        (CLASSIC_UNIFIED_CRED_TARGET, CLASSIC_UNIFIED_CRED_USER),
        (CLASSIC_CRED_TARGET, CLASSIC_CRED_USER),
    ] {
        if let Ok(Some(cred)) = read_classic_credential_target(target, user) {
            out.push(cred);
        }
    }
    out
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn write_classic_credential_target(
    target: &str,
    default_user: &str,
    payload: &ClassicCredentialPayload,
) -> Result<()> {
    let json = serde_json::to_string(payload)?;
    let mut blob = json.into_bytes();
    let blob_len = u32::try_from(blob.len()).map_err(|_| {
        AppManagerError::InvalidInput("credential JSON exceeds u32 length".to_string())
    })?;

    let mut target_w = to_wide_null(target);
    let user_str = if !default_user.is_empty() {
        default_user
    } else {
        payload.id_token_email.as_deref().unwrap_or("")
    };
    let mut user_w = to_wide_null(user_str);

    let cred = CREDENTIALW {
        Flags: 0,
        Type: CRED_TYPE_GENERIC,
        TargetName: target_w.as_mut_ptr(),
        Comment: std::ptr::null_mut(),
        LastWritten: windows_sys::Win32::Foundation::FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        },
        CredentialBlobSize: blob_len,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        AttributeCount: 0,
        Attributes: std::ptr::null_mut(),
        TargetAlias: std::ptr::null_mut(),
        UserName: if user_str.is_empty() {
            std::ptr::null_mut()
        } else {
            user_w.as_mut_ptr()
        },
    };

    // SAFETY: Pointers in `cred` remain valid and aligned for the synchronous duration of `CredWriteW`.
    let ok = unsafe { CredWriteW(&cred, 0) };
    if ok == 0 {
        // SAFETY: Reads immediate thread-local Win32 error code after failed `CredWriteW`.
        let err = unsafe { GetLastError() };
        return Err(AppManagerError::Win32 {
            op: "CredWriteW",
            code: err,
        });
    }

    let readback = read_classic_credential_target(target)?;
    let matches = readback.as_ref().is_some_and(|got| {
        got.token.access_token == payload.token.access_token
            && got.token.refresh_token == payload.token.refresh_token
            && got.id_token_email == payload.id_token_email
            && got.unified == payload.unified
    });
    if !matches {
        return Err(AppManagerError::BackupIntegrity(format!(
            "Windows Credential Manager readback mismatch after CredWriteW for `{target}`"
        )));
    }

    Ok(())
}

/// Writes both `gemini:antigravity-unified` (Antigravity 2.41+) and legacy `gemini:antigravity`
/// Windows Generic Credentials and verifies readback for both.
#[cfg(windows)]
pub fn write_classic_credential(payload: &ClassicCredentialPayload) -> Result<()> {
    let unified = payload.as_unified();
    write_classic_credential_target(
        CLASSIC_UNIFIED_CRED_TARGET,
        CLASSIC_UNIFIED_CRED_USER,
        &unified,
    )?;
    write_classic_credential_target(CLASSIC_CRED_TARGET, CLASSIC_CRED_USER, payload)?;
    Ok(())
}

#[cfg(not(windows))]
pub fn read_classic_credential() -> Result<Option<ClassicCredentialPayload>> {
    if let Ok(Some(unified)) =
        read_classic_credential_target(CLASSIC_UNIFIED_CRED_TARGET, CLASSIC_UNIFIED_CRED_USER)
    {
        return Ok(Some(unified));
    }
    read_classic_credential_target(CLASSIC_CRED_TARGET, CLASSIC_CRED_USER)
}

#[cfg(not(windows))]
fn write_classic_credential_target(
    target: &str,
    default_user: &str,
    payload: &ClassicCredentialPayload,
) -> Result<()> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let json = serde_json::to_string(payload)?;
    let label = format!("AgentAIProxy ({target})");
    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label",
            &label,
            "service",
            target,
            "username",
            default_user,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                AppManagerError::Process(
                    "Утилита `secret-tool` (libsecret-tools) не найдена — установите пакет `libsecret-tools` или переключите аккаунт через Antigravity IDE (`state.vscdb`).".to_string(),
                )
            } else {
                AppManagerError::Io(e)
            }
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(json.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(AppManagerError::Process(format!(
            "secret-tool store failed for `{target}` (проверьте, что GNOME Keyring / KWallet разблокирован): {}",
            stderr.trim()
        )));
    }

    let readback = read_classic_credential_target(target, default_user)?;
    let matches = readback.as_ref().is_some_and(|got| {
        got.token.access_token == payload.token.access_token
            && got.token.refresh_token == payload.token.refresh_token
            && got.id_token_email == payload.id_token_email
            && got.unified == payload.unified
    });
    if !matches {
        return Err(AppManagerError::BackupIntegrity(format!(
            "Secret Service readback mismatch after secret-tool store for `{target}`"
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn write_classic_credential(payload: &ClassicCredentialPayload) -> Result<()> {
    let unified = payload.as_unified();
    write_classic_credential_target(
        CLASSIC_UNIFIED_CRED_TARGET,
        CLASSIC_UNIFIED_CRED_USER,
        &unified,
    )?;
    write_classic_credential_target(CLASSIC_CRED_TARGET, CLASSIC_CRED_USER, payload)?;
    Ok(())
}

#[derive(Debug, Clone)]
struct SnapProc {
    pid: u32,
    ppid: u32,
    exe_name_lower: String,
    full_path_lower: Option<String>,
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn query_process_full_path_lower(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: Handle opened with `PROCESS_QUERY_LIMITED_INFORMATION` is closed unconditionally below.
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` points to writable `len` UTF-16 code units for `QueryFullProcessImageNameW`.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    // SAFETY: `handle` is valid and non-null.
    unsafe { CloseHandle(handle) };
    if ok == 0 || len == 0 {
        return None;
    }
    let os = OsString::from_wide(&buf[..(len as usize).min(buf.len())]);
    Some(os.to_string_lossy().to_ascii_lowercase())
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn snapshot_processes() -> Vec<SnapProc> {
    let mut out = Vec::new();
    // SAFETY: Snapshot handle is checked for invalid/null and closed unconditionally before returning.
    let snap: HANDLE = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }

    // SAFETY: `PROCESSENTRY32W` is POD and initialized with exact `dwSize`.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    // SAFETY: `snap` is valid and `entry` has valid `dwSize`.
    let mut has_row = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    while has_row {
        let raw_len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = OsString::from_wide(&entry.szExeFile[..raw_len])
            .to_string_lossy()
            .to_ascii_lowercase();
        let full_path_lower = if name.contains("antigravity") || name.starts_with("language_server")
        {
            query_process_full_path_lower(entry.th32ProcessID)
        } else {
            None
        };
        out.push(SnapProc {
            pid: entry.th32ProcessID,
            ppid: entry.th32ParentProcessID,
            exe_name_lower: name,
            full_path_lower,
        });
        // SAFETY: Iterating snapshot with initialized `PROCESSENTRY32W`.
        has_row = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }

    // SAFETY: Closing snapshot handle acquired above.
    unsafe { CloseHandle(snap) };
    out
}

#[cfg(not(windows))]
fn snapshot_processes() -> Vec<SnapProc> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let stat = std::fs::read_to_string(entry.path().join("stat")).unwrap_or_default();
        let ppid = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let exe_path = std::fs::read_link(entry.path().join("exe")).ok();
        let exe_name_lower = exe_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .or_else(|| {
                std::fs::read_to_string(entry.path().join("comm"))
                    .ok()
                    .map(|c| c.trim().to_ascii_lowercase())
            })
            .unwrap_or_default();
        if exe_name_lower.is_empty() {
            continue;
        }
        let full_path_lower = exe_path.map(|p| p.to_string_lossy().to_ascii_lowercase());
        out.push(SnapProc {
            pid,
            ppid,
            exe_name_lower,
            full_path_lower,
        });
    }
    out
}

/// Inspects running Antigravity Classic, IDE, and Classic-owned `language_server` processes.
pub fn list_antigravity_process_status() -> AntigravityProcessStatus {
    let procs = snapshot_processes();
    let by_pid: HashMap<u32, &SnapProc> = procs.iter().map(|p| (p.pid, p)).collect();

    let mut classic_set = HashSet::new();
    let mut ide_set = HashSet::new();

    for proc in &procs {
        let path = proc.full_path_lower.as_deref().unwrap_or("");
        let is_ide = proc.exe_name_lower == "antigravity ide.exe"
            || proc.exe_name_lower == "antigravity-ide"
            || ((proc.exe_name_lower == "antigravity.exe" || proc.exe_name_lower == "antigravity")
                && (path.contains("\\antigravity ide\\")
                    || path.contains("/antigravity ide/")
                    || path.contains("/antigravity-ide/")));
        if is_ide {
            ide_set.insert(proc.pid);
        } else if proc.exe_name_lower == "antigravity.exe" || proc.exe_name_lower == "antigravity" {
            classic_set.insert(proc.pid);
        }
    }

    let mut lang_servers = Vec::new();
    for proc in &procs {
        if !proc.exe_name_lower.starts_with("language_server") {
            continue;
        }
        // Walk up to 4 parent hops to associate helper language_server with Classic `Antigravity.exe`.
        let mut cursor = proc.ppid;
        let mut belongs_to_classic = false;
        for _ in 0..4 {
            if classic_set.contains(&cursor) {
                belongs_to_classic = true;
                break;
            }
            match by_pid.get(&cursor) {
                Some(parent) if parent.pid != parent.ppid && parent.ppid != 0 => {
                    cursor = parent.ppid;
                }
                _ => break,
            }
        }
        if belongs_to_classic {
            lang_servers.push(proc.pid);
        }
    }

    let mut classic_pids: Vec<u32> = classic_set.into_iter().collect();
    classic_pids.sort_unstable();
    lang_servers.sort_unstable();
    let mut ide_pids: Vec<u32> = ide_set.into_iter().collect();
    ide_pids.sort_unstable();

    AntigravityProcessStatus {
        classic_pids,
        classic_language_server_pids: lang_servers,
        ide_pids,
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn terminate_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: Process handle is opened solely for `PROCESS_TERMINATE` and closed immediately below.
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return false;
    }
    // SAFETY: Valid `PROCESS_TERMINATE` handle acquired above.
    let ok = unsafe { TerminateProcess(handle, 1) } != 0;
    // SAFETY: Handle closed unconditionally.
    unsafe { CloseHandle(handle) };
    ok
}

#[cfg(not(windows))]
#[allow(unsafe_code)]
fn terminate_pid(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if let Ok(raw) = i32::try_from(pid)
            && raw > 0
        {
            // SAFETY: Sending SIGTERM to the target Antigravity process PID during account switch.
            return unsafe { libc::kill(raw, libc::SIGTERM) } == 0;
        }
    }
    false
}

fn wait_until_pids_gone(target_pids: &[u32], timeout: Duration) -> bool {
    let target: HashSet<u32> = target_pids.iter().copied().collect();
    let deadline = Instant::now() + timeout;
    loop {
        let alive: HashSet<u32> = snapshot_processes().into_iter().map(|p| p.pid).collect();
        if target.iter().all(|pid| !alive.contains(pid)) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(SWITCH_POLL);
    }
}

/// Switches the active Google account in Antigravity Classic (`gemini:antigravity`).
///
/// When Classic is running with its `language_server` subprocess(es), performs a hot-switch
/// by recycling only `language_server` so the Antigravity Classic window stays open.
/// Falls back to closing & relaunching Classic only if `allow_restart_fallback` is `true`
/// and hot-switch did not confirm replacement within the deadline.
pub fn hot_switch_classic(
    payload: &ClassicCredentialPayload,
    classic_app: Option<&AppEntry>,
    bridge_port: u16,
    allow_restart_fallback: bool,
) -> Result<ClientSwitchStatus> {
    write_classic_credential(payload)?;

    let initial = list_antigravity_process_status();
    if initial.classic_pids.is_empty() {
        let store_name = if cfg!(windows) {
            "Windows Credential Manager"
        } else {
            "Secret Service (Keyring)"
        };
        return Ok(ClientSwitchStatus {
            mode: "written_offline".to_string(),
            restarted_client: false,
            detail: format!(
                "Учётная запись записана в {store_name} (Antigravity Classic не запущен)."
            ),
        });
    }

    if !initial.classic_language_server_pids.is_empty() {
        let old_ls: HashSet<u32> = initial
            .classic_language_server_pids
            .iter()
            .copied()
            .collect();
        for &pid in &initial.classic_language_server_pids {
            let _ = terminate_pid(pid);
        }

        let deadline = Instant::now() + SWITCH_TIMEOUT;
        while Instant::now() < deadline {
            let now = list_antigravity_process_status();
            let old_gone = old_ls
                .iter()
                .all(|pid| !now.classic_language_server_pids.contains(pid));
            let new_spawned = now
                .classic_language_server_pids
                .iter()
                .any(|pid| !old_ls.contains(pid));
            if !now.classic_pids.is_empty() && old_gone && new_spawned {
                return Ok(ClientSwitchStatus {
                    mode: "hot_switched".to_string(),
                    restarted_client: false,
                    detail: "Аккаунт переключён на лету: language_server обновлён без закрытия окна Antigravity Classic.".to_string(),
                });
            }
            std::thread::sleep(SWITCH_POLL);
        }
    }

    if !allow_restart_fallback {
        return Ok(ClientSwitchStatus {
            mode: "written_offline".to_string(),
            restarted_client: false,
            detail: "Учётная запись обновлена, но language_server не перезапустился автоматически за 5 с; перезапустите Antigravity вручную при необходимости.".to_string(),
        });
    }

    let current = list_antigravity_process_status();
    for &pid in &current.classic_pids {
        let _ = terminate_pid(pid);
    }
    if !current.classic_pids.is_empty()
        && !wait_until_pids_gone(&current.classic_pids, SWITCH_TIMEOUT)
    {
        return Err(AppManagerError::Process(
            "Antigravity Classic did not exit in time; close it manually and retry".to_string(),
        ));
    }
    write_classic_credential(payload)?;

    if let Some(app) = classic_app
        && app.exe_path.as_ref().is_some_and(|p| p.is_file())
        && bridge_port > 0
    {
        launch_via_proxy(app, bridge_port)?;
        return Ok(ClientSwitchStatus {
            mode: "restarted".to_string(),
            restarted_client: true,
            detail: "Antigravity Classic перезапущен через прокси-мост с новым аккаунтом."
                .to_string(),
        });
    }

    Ok(ClientSwitchStatus {
        mode: "written_offline".to_string(),
        restarted_client: false,
        detail: "Antigravity Classic закрыт и профиль обновлён (путь к exe не задан для автоперезапуска).".to_string(),
    })
}

/// Candidate paths to Antigravity VS Code `state.vscdb` (both Antigravity IDE and Antigravity).
pub fn default_ide_state_db_paths() -> Vec<PathBuf> {
    #[cfg(windows)]
    let base_opt = std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    #[cfg(not(windows))]
    let base_opt = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        });
    let Some(base) = base_opt else {
        return Vec::new();
    };
    ["Antigravity IDE", "Antigravity"]
        .into_iter()
        .map(|dir| {
            base.join(dir)
                .join("User")
                .join("globalStorage")
                .join("state.vscdb")
        })
        .collect()
}

/// Default path to Antigravity IDE's VS Code `state.vscdb`.
/// Returns the first existing path from [`default_ide_state_db_paths`], or the first default path.
pub fn default_ide_state_db_path() -> Option<PathBuf> {
    let paths = default_ide_state_db_paths();
    paths
        .iter()
        .find(|p| p.is_file())
        .cloned()
        .or_else(|| paths.into_iter().next())
}

/// Reads the live signed-in account email (`agy.onboarding.lastLoginUsername`) from
/// `%APPDATA%\Antigravity\app_storage.json` if present and containing a non-empty email.
pub fn read_live_antigravity_login_email() -> Option<String> {
    #[cfg(windows)]
    let base = PathBuf::from(std::env::var_os("APPDATA").filter(|v| !v.is_empty())?);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })?;
    let path = base.join("Antigravity").join("app_storage.json");
    let raw = std::fs::read_to_string(path).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("agy.onboarding.lastLoginUsername")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.contains('@'))
        .map(str::to_string)
}

/// Default path to `~/.antigravity-agent/cloud_accounts.db` used by newer AntigravityManager versions.
pub fn default_cloud_accounts_db_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty())?;
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".antigravity-agent")
            .join("cloud_accounts.db"),
    )
}

/// Default path to `%APPDATA%\AntigravityManager\profiles` (or XDG config on Linux).
pub fn default_manager_profiles_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let base = PathBuf::from(std::env::var_os("APPDATA").filter(|v| !v.is_empty())?);
    #[cfg(not(windows))]
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })?;
    Some(base.join("AntigravityManager").join("profiles"))
}

/// Default path to `~/.antigravity_tools/accounts` for one-click migration/import.
pub fn default_antigravity_tools_accounts_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty())?;
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".antigravity_tools")
            .join("accounts"),
    )
}

fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        } else {
            out.push(byte | 0x80);
        }
    }
}

fn push_len_field(out: &mut Vec<u8>, field_no: u32, payload: &[u8]) {
    push_varint(out, ((field_no as u64) << 3) | 2);
    push_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

fn read_varint(buf: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *cursor < buf.len() {
        let b = buf[*cursor];
        *cursor += 1;
        if shift >= 64 {
            return Err(AppManagerError::InvalidInput(
                "protobuf varint overflow".to_string(),
            ));
        }
        val |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err(AppManagerError::InvalidInput(
        "truncated protobuf varint".to_string(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawProtoField {
    field_no: u32,
    wire_type: u8,
    bytes: Vec<u8>,
    varint: u64,
}

fn parse_raw_proto_fields(buf: &[u8]) -> Result<Vec<RawProtoField>> {
    let mut cursor = 0usize;
    let mut out = Vec::new();
    while cursor < buf.len() {
        let tag = read_varint(buf, &mut cursor)?;
        let field_no = (tag >> 3) as u32;
        let wire_type = (tag & 7) as u8;
        match wire_type {
            0 => {
                let varint = read_varint(buf, &mut cursor)?;
                out.push(RawProtoField {
                    field_no,
                    wire_type,
                    bytes: Vec::new(),
                    varint,
                });
            }
            2 => {
                let len = read_varint(buf, &mut cursor)? as usize;
                let end = cursor.checked_add(len).ok_or_else(|| {
                    AppManagerError::InvalidInput("protobuf length overflow".to_string())
                })?;
                if end > buf.len() {
                    return Err(AppManagerError::InvalidInput(
                        "truncated protobuf length-delimited field".to_string(),
                    ));
                }
                let bytes = buf[cursor..end].to_vec();
                cursor = end;
                out.push(RawProtoField {
                    field_no,
                    wire_type,
                    bytes,
                    varint: 0,
                });
            }
            other => {
                return Err(AppManagerError::InvalidInput(format!(
                    "unsupported protobuf wire type {other}"
                )));
            }
        }
    }
    Ok(out)
}

fn encode_raw_proto_fields(fields: &[RawProtoField]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        let tag = ((f.field_no as u64) << 3) | (f.wire_type as u64);
        push_varint(&mut out, tag);
        match f.wire_type {
            0 => push_varint(&mut out, f.varint),
            2 => {
                push_varint(&mut out, f.bytes.len() as u64);
                out.extend_from_slice(&f.bytes);
            }
            _ => {}
        }
    }
    out
}

fn encode_ide_oauth_sentinel_value(info: &IdeOAuthProto) -> String {
    let mut inner = Vec::new();
    push_len_field(&mut inner, 1, info.access_token.as_bytes());
    let token_type = if info.token_type.trim().is_empty() {
        "Bearer"
    } else {
        info.token_type.trim()
    };
    push_len_field(&mut inner, 2, token_type.as_bytes());
    if !info.refresh_token.is_empty() {
        push_len_field(&mut inner, 3, info.refresh_token.as_bytes());
    }
    if let Some(secs) = info.expiry_unix_secs
        && secs > 0
    {
        let mut ts = Vec::new();
        push_varint(&mut ts, 1 << 3);
        push_varint(&mut ts, secs as u64);
        push_len_field(&mut inner, 4, &ts);
    }
    base64::engine::general_purpose::STANDARD.encode(inner)
}

fn decode_ide_oauth_sentinel_value(b64_val: &str) -> Result<IdeOAuthProto> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64_val.trim())
        .map_err(|e| AppManagerError::InvalidInput(format!("invalid sentinel base64: {e}")))?;
    let fields = parse_raw_proto_fields(&raw)?;
    let mut access_token = String::new();
    let mut token_type = "Bearer".to_string();
    let mut refresh_token = String::new();
    let mut expiry_unix_secs = None;
    for f in fields {
        match (f.field_no, f.wire_type) {
            (1, 2) => access_token = String::from_utf8_lossy(&f.bytes).into_owned(),
            (2, 2) => token_type = String::from_utf8_lossy(&f.bytes).into_owned(),
            (3, 2) => refresh_token = String::from_utf8_lossy(&f.bytes).into_owned(),
            (4, 2) => {
                if let Ok(ts_fields) = parse_raw_proto_fields(&f.bytes)
                    && let Some(sec_field) = ts_fields
                        .iter()
                        .find(|sf| sf.field_no == 1 && sf.wire_type == 0)
                {
                    expiry_unix_secs = i64::try_from(sec_field.varint).ok();
                }
            }
            _ => {}
        }
    }
    Ok(IdeOAuthProto {
        access_token,
        token_type,
        refresh_token,
        expiry_unix_secs,
    })
}

fn build_sentinel_entry_bytes(key: &str, value_str: &str) -> Vec<u8> {
    let mut val_msg = Vec::new();
    push_len_field(&mut val_msg, 1, value_str.as_bytes());
    let mut entry = Vec::new();
    push_len_field(&mut entry, 1, key.as_bytes());
    push_len_field(&mut entry, 2, &val_msg);
    entry
}

fn extract_sentinel_kv(entry_bytes: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let fields = parse_raw_proto_fields(entry_bytes)?;
    let mut key = None;
    let mut val = None;
    for f in fields {
        if f.field_no == 1 && f.wire_type == 2 {
            key = Some(String::from_utf8_lossy(&f.bytes).into_owned());
        } else if f.field_no == 2 && f.wire_type == 2 {
            let sub = parse_raw_proto_fields(&f.bytes)?;
            if let Some(vf) = sub.iter().find(|sf| sf.field_no == 1 && sf.wire_type == 2) {
                val = Some(String::from_utf8_lossy(&vf.bytes).into_owned());
            }
        }
    }
    Ok((key, val))
}

/// Decodes the `oauthTokenInfoSentinelKey` entry from Antigravity IDE's base64 protobuf blob.
pub fn decode_ide_oauth_proto(b64: &str) -> Result<Option<IdeOAuthProto>> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| AppManagerError::InvalidInput(format!("invalid oauthToken base64: {e}")))?;
    let outer = parse_raw_proto_fields(&raw)?;
    for entry in outer {
        if entry.field_no == 1 && entry.wire_type == 2 {
            let (key, val) = extract_sentinel_kv(&entry.bytes)?;
            if key.as_deref() == Some(IDE_OAUTH_SENTINEL_KEY)
                && let Some(v) = val
            {
                return decode_ide_oauth_sentinel_value(&v).map(Some);
            }
        }
    }
    Ok(None)
}

/// Upserts `oauthTokenInfoSentinelKey` inside Antigravity IDE's base64 protobuf blob while
/// preserving every other sentinel entry (such as `authStateWithContextSentinelKey`).
pub fn upsert_ide_oauth_proto(existing_b64: Option<&str>, info: &IdeOAuthProto) -> Result<String> {
    let encoded_sentinel = encode_ide_oauth_sentinel_value(info);
    let new_entry = build_sentinel_entry_bytes(IDE_OAUTH_SENTINEL_KEY, &encoded_sentinel);

    let mut fields = if let Some(b64) = existing_b64.filter(|s| !s.trim().is_empty()) {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| {
                AppManagerError::InvalidInput(format!("invalid oauthToken base64: {e}"))
            })?;
        parse_raw_proto_fields(&raw)?
    } else {
        Vec::new()
    };

    let mut replaced = false;
    for f in &mut fields {
        if f.field_no == 1 && f.wire_type == 2 {
            let (key, _) = extract_sentinel_kv(&f.bytes)?;
            if key.as_deref() == Some(IDE_OAUTH_SENTINEL_KEY) {
                f.bytes = new_entry.clone();
                replaced = true;
                break;
            }
        }
    }
    if !replaced {
        fields.push(RawProtoField {
            field_no: 1,
            wire_type: 2,
            bytes: new_entry,
            varint: 0,
        });
    }

    let serialized = encode_raw_proto_fields(&fields);
    Ok(base64::engine::general_purpose::STANDARD.encode(serialized))
}

/// Reads the currently signed-in account from Antigravity IDE's `state.vscdb`.
pub fn read_ide_account_from_db(db_path: &Path) -> Result<Option<CapturedAntigravityAccount>> {
    if !db_path.is_file() {
        return Ok(None);
    }
    let conn =
        Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| {
            AppManagerError::Process(format!("failed opening `{}`: {e}", db_path.display()))
        })?;

    let auth_raw: Option<String> = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            [IDE_AUTH_STATUS_KEY],
            |r| r.get(0),
        )
        .ok();
    let oauth_raw: Option<String> = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            [IDE_OAUTH_KEY],
            |r| r.get(0),
        )
        .ok();

    let Some(auth_str) = auth_raw else {
        return Ok(None);
    };
    let auth_json: serde_json::Value = serde_json::from_str(&auth_str)?;
    let email = auth_json
        .get("email")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let Some(email) = email else {
        return Ok(None);
    };
    let name = auth_json
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let api_key = auth_json
        .get("apiKey")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    let decoded_oauth = oauth_raw
        .as_deref()
        .and_then(|b64| decode_ide_oauth_proto(b64).ok())
        .flatten();

    let (access_token, token_type, refresh_token, expiry) = match decoded_oauth {
        Some(proto) => (
            if proto.access_token.is_empty() {
                api_key
            } else {
                proto.access_token
            },
            proto.token_type,
            proto.refresh_token,
            proto.expiry_unix_secs.map(unix_secs_to_iso_utc),
        ),
        None => (api_key, "Bearer".to_string(), String::new(), None),
    };

    if access_token.is_empty() && refresh_token.is_empty() {
        return Ok(None);
    }

    Ok(Some(CapturedAntigravityAccount {
        email,
        name,
        project_id: None,
        source: "ide".to_string(),
        token: AntigravityTokenSecret {
            access_token,
            refresh_token,
            token_type,
            expiry,
            expires_in: None,
            id_token: None,
            writer_id: None,
            auth_method: Some("ide".to_string()),
        },
        quota: None,
    }))
}

/// Writes the target account into Antigravity IDE's `state.vscdb` inside one SQLite transaction,
/// saving a pre-write `.agproxy.bak` backup and verifying the written tokens via readback.
pub fn write_ide_account_to_db(
    db_path: &Path,
    email: &str,
    name: Option<&str>,
    token: &AntigravityTokenSecret,
) -> Result<()> {
    if !db_path.is_file() {
        return Err(AppManagerError::InvalidInput(format!(
            "Antigravity IDE database not found at `{}`",
            db_path.display()
        )));
    }

    let backup_path = db_path.with_extension("vscdb.agproxy.bak");
    std::fs::copy(db_path, &backup_path)?;

    let mut conn = Connection::open(db_path).map_err(|e| {
        AppManagerError::Process(format!("failed opening `{}`: {e}", db_path.display()))
    })?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| AppManagerError::Process(format!("sqlite busy_timeout error: {e}")))?;

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| AppManagerError::Process(format!("sqlite transaction start error: {e}")))?;

    let existing_auth: Option<String> = tx
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            [IDE_AUTH_STATUS_KEY],
            |r| r.get(0),
        )
        .ok();
    let mut auth_obj = existing_auth
        .as_deref()
        .and_then(|s| serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(s).ok())
        .unwrap_or_default();
    auth_obj.insert(
        "email".to_string(),
        serde_json::Value::String(email.trim().to_string()),
    );
    auth_obj.insert(
        "apiKey".to_string(),
        serde_json::Value::String(token.access_token.clone()),
    );
    if let Some(display_name) = name.map(str::trim).filter(|s| !s.is_empty()) {
        auth_obj.insert(
            "name".to_string(),
            serde_json::Value::String(display_name.to_string()),
        );
    } else if !auth_obj.contains_key("name") {
        auth_obj.insert(
            "name".to_string(),
            serde_json::Value::String(email.trim().to_string()),
        );
    }
    let auth_json_str = serde_json::Value::Object(auth_obj).to_string();

    let existing_oauth: Option<String> = tx
        .query_row(
            "SELECT value FROM ItemTable WHERE key = ?",
            [IDE_OAUTH_KEY],
            |r| r.get(0),
        )
        .ok();
    let expiry_unix_secs = token
        .expiry
        .as_deref()
        .and_then(parse_iso_to_unix_secs)
        .or_else(|| {
            token
                .expires_in
                .map(|d| (unix_now_secs() as i64).saturating_add(d))
        });
    let updated_oauth = upsert_ide_oauth_proto(
        existing_oauth.as_deref(),
        &IdeOAuthProto {
            access_token: token.access_token.clone(),
            token_type: token.token_type.clone(),
            refresh_token: token.refresh_token.clone(),
            expiry_unix_secs,
        },
    )?;

    tx.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?1, ?2)",
        params![IDE_AUTH_STATUS_KEY, auth_json_str],
    )
    .map_err(|e| AppManagerError::Process(format!("sqlite update auth status failed: {e}")))?;
    tx.execute(
        "INSERT OR REPLACE INTO ItemTable (key, value) VALUES (?1, ?2)",
        params![IDE_OAUTH_KEY, updated_oauth],
    )
    .map_err(|e| AppManagerError::Process(format!("sqlite update oauthToken failed: {e}")))?;

    tx.commit()
        .map_err(|e| AppManagerError::Process(format!("sqlite commit failed: {e}")))?;

    // Mandatory readback check
    let readback = read_ide_account_from_db(db_path)?;
    let matches = readback.as_ref().is_some_and(|got| {
        got.email.eq_ignore_ascii_case(email.trim()) && got.token.access_token == token.access_token
    });
    if !matches {
        return Err(AppManagerError::BackupIntegrity(
            "SQLite readback verification failed after writing Antigravity IDE credentials"
                .to_string(),
        ));
    }
    Ok(())
}

/// Switches Antigravity IDE safely: closes running IDE processes before writing `state.vscdb`,
/// writes & verifies SQLite credentials, then relaunches IDE via the local proxy if it was open.
pub fn switch_ide_account(
    db_path: &Path,
    email: &str,
    name: Option<&str>,
    token: &AntigravityTokenSecret,
    ide_app: Option<&AppEntry>,
    bridge_port: u16,
) -> Result<ClientSwitchStatus> {
    let status = list_antigravity_process_status();
    let was_running = !status.ide_pids.is_empty();
    if was_running {
        for &pid in &status.ide_pids {
            let _ = terminate_pid(pid);
        }
        if !wait_until_pids_gone(&status.ide_pids, SWITCH_TIMEOUT) {
            return Err(AppManagerError::Process(
                "Antigravity IDE did not exit within 5 seconds; close IDE manually before switching its database".to_string(),
            ));
        }
    }

    write_ide_account_to_db(db_path, email, name, token)?;

    if was_running
        && let Some(app) = ide_app
        && app.exe_path.as_ref().is_some_and(|p| p.is_file())
        && bridge_port > 0
    {
        launch_via_proxy(app, bridge_port)?;
        return Ok(ClientSwitchStatus {
            mode: "restarted".to_string(),
            restarted_client: true,
            detail: "Antigravity IDE закрыт, state.vscdb обновлён и IDE перезапущена через прокси."
                .to_string(),
        });
    }

    Ok(ClientSwitchStatus {
        mode: "written_offline".to_string(),
        restarted_client: false,
        detail: "База Antigravity IDE (state.vscdb) обновлена (IDE была закрыта).".to_string(),
    })
}

/// Imports portable JSON account snapshots from `~/.antigravity_tools/accounts/*.json`.
pub fn import_accounts_from_dir(dir: &Path) -> Result<Vec<CapturedAntigravityAccount>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .collect();
    paths.sort();

    let mut out = Vec::new();
    for path in paths {
        if let Some(acc) = parse_account_json_file(&path) {
            out.push(acc);
        }
    }
    Ok(out)
}

fn parse_account_json_file(path: &Path) -> Option<CapturedAntigravityAccount> {
    let raw = std::fs::read_to_string(path).ok()?;
    let val = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    let email = val
        .get("email")
        .and_then(|v| v.as_str())
        .or_else(|| val.pointer("/token/email").and_then(|v| v.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let token_val = val.get("token")?;
    let quota = val.get("quota").and_then(parse_imported_quota_value);
    build_captured_from_token_json(email, name, token_val, quota, "antigravity_tools")
}

fn build_captured_from_token_json(
    email: &str,
    name: Option<String>,
    token_val: &serde_json::Value,
    quota: Option<AntigravityQuotaSnapshot>,
    source: &str,
) -> Option<CapturedAntigravityAccount> {
    let access_token = token_val
        .get("access_token")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    let refresh_token = token_val
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    if access_token.is_empty() && refresh_token.is_empty() {
        return None;
    }
    let expiry_ts = token_val.get("expiry_timestamp").and_then(|v| v.as_i64());
    let expires_in = token_val.get("expires_in").and_then(|v| v.as_i64());
    let expiry = token_val
        .get("expiry")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| expiry_ts.map(unix_secs_to_iso_utc));

    Some(CapturedAntigravityAccount {
        email: email.trim().to_string(),
        name,
        project_id: token_val
            .get("project_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        source: source.to_string(),
        token: AntigravityTokenSecret {
            access_token,
            refresh_token,
            token_type: token_val
                .get("token_type")
                .and_then(|v| v.as_str())
                .unwrap_or("Bearer")
                .to_string(),
            expiry,
            expires_in,
            id_token: token_val
                .get("id_token")
                .and_then(|v| v.as_str())
                .map(str::to_string),
            writer_id: Some("AgentAIProxy".to_string()),
            auth_method: Some("consumer".to_string()),
        },
        quota,
    })
}

/// Imports accounts stored in AntigravityManager's SQLite database (`~/.antigravity-agent/cloud_accounts.db`).
pub fn import_accounts_from_sqlite_db(db_path: &Path) -> Result<Vec<CapturedAntigravityAccount>> {
    if !db_path.is_file() {
        return Ok(Vec::new());
    }
    let conn =
        Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| {
            AppManagerError::Process(format!("failed opening `{}`: {e}", db_path.display()))
        })?;

    let has_accounts: bool = conn
        .query_row(
            "SELECT count(*) > 0 FROM sqlite_master WHERE type='table' AND name='accounts'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !has_accounts {
        return Ok(Vec::new());
    }

    let mut stmt = conn
        .prepare("SELECT email, name, token_json, quota_json, last_used FROM accounts")
        .map_err(|e| AppManagerError::Process(format!("failed querying accounts table: {e}")))?;

    let rows = stmt
        .query_map([], |row| {
            let email: String = row.get(0)?;
            let name: Option<String> = row.get(1).ok();
            let token_json: String = row.get(2)?;
            let quota_json: Option<String> = row.get(3).ok();
            let last_used: Option<u64> = row.get(4).ok();
            Ok((email, name, token_json, quota_json, last_used))
        })
        .map_err(|e| AppManagerError::Process(format!("failed iterating accounts table: {e}")))?;

    let mut out = Vec::new();
    for item in rows.flatten() {
        let (email, name, token_str, quota_str, last_used) = item;
        let email_clean = email.trim();
        if email_clean.is_empty() {
            continue;
        }
        let Ok(token_val) = serde_json::from_str::<serde_json::Value>(&token_str) else {
            continue;
        };
        let mut quota = quota_str
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| parse_imported_quota_value(&v));
        if let Some(ref mut q) = quota
            && let Some(lu) = last_used
            && lu > 0
            && q.fetched_at_ms == 0
        {
            q.fetched_at_ms = if lu < 10_000_000_000 { lu * 1000 } else { lu };
        }
        if let Some(acc) = build_captured_from_token_json(
            email_clean,
            name.filter(|s| !s.trim().is_empty()),
            &token_val,
            quota,
            "antigravity_manager_db",
        ) {
            out.push(acc);
        }
    }
    Ok(out)
}

fn push_model_from_json(
    models: &mut Vec<AntigravityModelQuota>,
    model_id: &str,
    item: &serde_json::Value,
) {
    let display_name = item
        .get("display_name")
        .or_else(|| item.get("displayName"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(model_id)
        .to_string();
    let pct = item
        .get("percentage")
        .and_then(|v| v.as_i64())
        .or_else(|| {
            item.get("remaining_fraction")
                .or_else(|| item.get("remainingFraction"))
                .and_then(|v| v.as_f64())
                .map(|f| (f * 100.0).round() as i64)
        })
        .unwrap_or(0)
        .clamp(0, 100) as u8;
    let reset_time = item
        .get("reset_time")
        .or_else(|| item.get("resetTime"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    models.push(AntigravityModelQuota {
        model_id: model_id.to_string(),
        display_name,
        remaining_percent: pct,
        reset_time,
    });
}

fn parse_imported_quota_value(q: &serde_json::Value) -> Option<AntigravityQuotaSnapshot> {
    let mut models = Vec::new();
    match q.get("models") {
        Some(serde_json::Value::Array(arr)) => {
            for item in arr {
                let model_id = item
                    .get("name")
                    .or_else(|| item.get("model"))
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .trim();
                if !model_id.is_empty() {
                    push_model_from_json(&mut models, model_id, item);
                }
            }
        }
        Some(serde_json::Value::Object(map)) => {
            for (model_id, item) in map {
                if !model_id.trim().is_empty() {
                    push_model_from_json(&mut models, model_id.trim(), item);
                }
            }
        }
        _ => {}
    }
    models.sort_by(|a, b| a.model_id.cmp(&b.model_id));

    let mut groups = Vec::new();
    let mut latest_bucket_ms = 0u64;
    if let Some(arr) = q
        .get("quota_groups")
        .or_else(|| q.get("quotaGroups"))
        .and_then(|v| v.as_array())
    {
        for g in arr {
            let group_name = g
                .get("display_name")
                .or_else(|| g.get("displayName"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim();
            if group_name.is_empty() {
                continue;
            }
            if let Some(buckets) = g.get("buckets").and_then(|v| v.as_array()) {
                for b in buckets {
                    if let Some(obs) = b
                        .get("observed_at")
                        .or_else(|| b.get("observedAt"))
                        .and_then(|v| v.as_u64())
                    {
                        let obs_ms = if obs < 10_000_000_000 {
                            obs * 1000
                        } else {
                            obs
                        };
                        latest_bucket_ms = latest_bucket_ms.max(obs_ms);
                    }
                    let window_label = b
                        .get("window")
                        .and_then(|v| v.as_str())
                        .or_else(|| {
                            b.get("display_name")
                                .or_else(|| b.get("displayName"))
                                .and_then(|v| v.as_str())
                        })
                        .unwrap_or("limit")
                        .to_string();
                    let pct = b
                        .get("remaining_fraction")
                        .or_else(|| b.get("remainingFraction"))
                        .and_then(|v| v.as_f64())
                        .map(|f| (f * 100.0).round().clamp(0.0, 100.0) as u8)
                        .unwrap_or(0);
                    let reset_time = b
                        .get("reset_time")
                        .or_else(|| b.get("resetTime"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    groups.push(AntigravityQuotaGroup {
                        group_name: group_name.to_string(),
                        window_label,
                        remaining_percent: pct,
                        reset_time,
                    });
                }
            }
        }
    }

    let base_fetched_ms = q
        .get("last_updated")
        .or_else(|| q.pointer("/subscription/checked_at"))
        .and_then(|v| v.as_u64())
        .map(|s| if s < 10_000_000_000 { s * 1000 } else { s })
        .unwrap_or(0);
    let fetched_ms = match base_fetched_ms.max(latest_bucket_ms) {
        0 => unix_now_ms(),
        ts => ts,
    };
    let tier = q
        .get("subscription_tier")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let error = if q.get("is_forbidden").and_then(|v| v.as_bool()) == Some(true) {
        q.get("forbidden_reason")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| Some("forbidden".to_string()))
    } else {
        None
    };

    Some(AntigravityQuotaSnapshot {
        tier,
        models,
        groups,
        fetched_at_ms: fetched_ms,
        error,
        token_expired: false,
    })
}

fn collect_accounts_recursive(dir: &Path, depth: usize, out: &mut Vec<CapturedAntigravityAccount>) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if path.is_dir() {
            let skip = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                matches!(
                    n.to_ascii_lowercase().as_str(),
                    "node_modules"
                        | ".git"
                        | "target"
                        | "cache"
                        | "code cache"
                        | "gpucache"
                        | "blob_storage"
                        | "shadercache"
                        | "dawngraphitecache"
                        | "dawnwebgpucache"
                )
            });
            if !skip {
                collect_accounts_recursive(&path, depth + 1, out);
            }
        } else if path.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            match ext.as_deref() {
                Some("json") => {
                    if let Some(acc) = parse_account_json_file(&path) {
                        out.push(acc);
                    }
                }
                Some("db" | "sqlite") => {
                    if let Ok(accs) = import_accounts_from_sqlite_db(&path) {
                        out.extend(accs);
                    }
                }
                Some("vscdb") => {
                    if let Ok(Some(acc)) = read_ide_account_from_db(&path) {
                        out.push(acc);
                    }
                }
                _ => {}
            }
        }
    }
}

fn merge_discovered_accounts(
    items: Vec<CapturedAntigravityAccount>,
) -> Vec<CapturedAntigravityAccount> {
    let mut by_email: BTreeMap<String, CapturedAntigravityAccount> = BTreeMap::new();
    for item in items {
        let key = item.email.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        match by_email.get_mut(&key) {
            Some(prev) => {
                // Prefer newer / richer token and richer quota snapshot
                let new_exp = item
                    .token
                    .expiry
                    .as_deref()
                    .and_then(parse_iso_to_unix_secs)
                    .unwrap_or(0);
                let prev_exp = prev
                    .token
                    .expiry
                    .as_deref()
                    .and_then(parse_iso_to_unix_secs)
                    .unwrap_or(0);
                if new_exp > prev_exp
                    || (prev.token.access_token.is_empty() && !item.token.access_token.is_empty())
                {
                    let keep_refresh = if item.token.refresh_token.is_empty() {
                        prev.token.refresh_token.clone()
                    } else {
                        item.token.refresh_token.clone()
                    };
                    prev.token = item.token;
                    prev.token.refresh_token = keep_refresh;
                    prev.source = item.source;
                }
                if prev.name.is_none() {
                    prev.name = item.name;
                }
                if prev.project_id.is_none() {
                    prev.project_id = item.project_id;
                }
                let item_has_better_quota = match (&prev.quota, &item.quota) {
                    (None, Some(_)) => true,
                    (Some(pq), Some(nq)) => {
                        if nq.error.is_none() && pq.error.is_some() {
                            true
                        } else if nq.fetched_at_ms != pq.fetched_at_ms {
                            nq.fetched_at_ms > pq.fetched_at_ms
                        } else {
                            nq.groups.len() > pq.groups.len() || nq.models.len() > pq.models.len()
                        }
                    }
                    _ => false,
                };
                if item_has_better_quota {
                    prev.quota = item.quota;
                }
            }
            None => {
                by_email.insert(key, item);
            }
        }
    }
    by_email.into_values().collect()
}

/// Scans an arbitrary file or folder (up to depth 3) for Antigravity accounts
/// (`*.json` exports, `cloud_accounts.db`, or IDE `state.vscdb`).
pub fn import_accounts_from_path(root: &Path) -> Result<Vec<CapturedAntigravityAccount>> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut collected = Vec::new();
    if root.is_file() {
        let ext = root
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("json") => {
                if let Some(acc) = parse_account_json_file(root) {
                    collected.push(acc);
                }
            }
            Some("db" | "sqlite") => {
                collected.extend(import_accounts_from_sqlite_db(root)?);
            }
            Some("vscdb") => {
                if let Some(acc) = read_ide_account_from_db(root)? {
                    collected.push(acc);
                }
            }
            _ => {}
        }
    } else if root.is_dir() {
        collect_accounts_recursive(root, 0, &mut collected);
    }
    Ok(merge_discovered_accounts(collected))
}

/// Scans all standard Antigravity locations on this PC (`cloud_accounts.db`,
/// `.antigravity_tools/accounts`, `AntigravityManager/profiles`, IDE `state.vscdb`,
/// and Windows Credential Manager `gemini:antigravity`).
pub fn discover_all_local_accounts() -> Vec<CapturedAntigravityAccount> {
    let mut collected = Vec::new();

    if let Some(db) = default_cloud_accounts_db_path()
        && db.is_file()
        && let Ok(accs) = import_accounts_from_sqlite_db(&db)
    {
        collected.extend(accs);
    }

    if let Some(tools_dir) = default_antigravity_tools_accounts_dir()
        && tools_dir.is_dir()
        && let Ok(accs) = import_accounts_from_dir(&tools_dir)
    {
        collected.extend(accs);
    }

    if let Some(profiles_dir) = default_manager_profiles_dir()
        && profiles_dir.is_dir()
        && let Ok(accs) = import_accounts_from_path(&profiles_dir)
    {
        collected.extend(accs);
    }

    for ide_db in default_ide_state_db_paths() {
        if let Ok(Some(acc)) = read_ide_account_from_db(&ide_db) {
            collected.push(acc);
        }
    }

    for cred in read_all_classic_credentials() {
        if let Some(email) = cred.resolved_email() {
            collected.push(CapturedAntigravityAccount {
                email,
                name: None,
                project_id: cred.token.project_id,
                source: "classic".to_string(),
                token: AntigravityTokenSecret {
                    access_token: cred.token.access_token,
                    refresh_token: cred.token.refresh_token,
                    token_type: cred.token.token_type,
                    expiry: cred.token.expiry,
                    expires_in: cred.token.expires_in,
                    id_token: cred.token.id_token,
                    writer_id: cred.writer_id,
                    auth_method: cred.auth_method,
                },
                quota: None,
            });
        }
    }

    merge_discovered_accounts(collected)
}

fn build_http_client(bridge_port: Option<u16>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(ANTIGRAVITY_API_USER_AGENT)
        .timeout(HTTP_TIMEOUT);
    if let Some(port) = bridge_port.filter(|&p| p > 0) {
        let proxy = reqwest::Proxy::https(format!("http://127.0.0.1:{port}"))
            .map_err(|e| AppManagerError::Http(format!("invalid proxy port {port}: {e}")))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| AppManagerError::Http(format!("failed building HTTP client: {e}")))
}

/// Refreshes a Google OAuth `access_token` using user-supplied OAuth Client ID / Client Secret.
pub async fn refresh_google_access_token(
    refresh_token: &str,
    client_id: &str,
    client_secret: &str,
    bridge_port: Option<u16>,
) -> Result<(String, Option<i64>, Option<String>)> {
    let client = build_http_client(bridge_port)?;
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];
    let resp = client
        .post(GOOGLE_TOKEN_ENDPOINT)
        .form(&form)
        .send()
        .await
        .map_err(|e| AppManagerError::Http(format!("OAuth refresh request failed: {e}")))?;
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| AppManagerError::Http(format!("OAuth refresh JSON parse error: {e}")))?;
    if !status.is_success() {
        let desc = body
            .get("error_description")
            .or_else(|| body.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("OAuth refresh rejected");
        return Err(AppManagerError::Http(format!("HTTP {status}: {desc}")));
    }
    let access_token = body
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppManagerError::Http("OAuth response missing access_token".to_string()))?
        .to_string();
    let expires_in = body.get("expires_in").and_then(|v| v.as_i64());
    let expiry_iso = expires_in.map(|secs| unix_secs_to_iso_utc((unix_now_secs() as i64) + secs));
    Ok((access_token, expires_in, expiry_iso))
}

/// Fetches real-time per-model quotas from Google Cloud Code Assist (`loadCodeAssist` + `fetchAvailableModels`).
pub async fn fetch_antigravity_quota(
    access_token: &str,
    project_id: Option<&str>,
    bridge_port: Option<u16>,
) -> Result<(Option<String>, AntigravityQuotaSnapshot)> {
    fetch_quota_with_base(DEFAULT_QUOTA_BASES, access_token, project_id, bridge_port).await
}

/// Same as [`fetch_antigravity_quota`], parameterized by base URLs for offline mock testing.
pub async fn fetch_quota_with_base(
    base_urls: &[&str],
    access_token: &str,
    project_id: Option<&str>,
    bridge_port: Option<u16>,
) -> Result<(Option<String>, AntigravityQuotaSnapshot)> {
    if access_token.trim().is_empty() {
        return Err(AppManagerError::InvalidInput(
            "access_token is empty".to_string(),
        ));
    }
    let client = build_http_client(bridge_port)?;
    let mut last_err = None;

    for &raw_base in base_urls {
        let base = raw_base.trim_end_matches('/');
        let load_url = format!("{base}/v1internal:loadCodeAssist");
        let load_res = client
            .post(&load_url)
            .bearer_auth(access_token)
            .header("User-Agent", ANTIGRAVITY_API_USER_AGENT)
            .json(&serde_json::json!({ "metadata": { "ideType": "ANTIGRAVITY" } }))
            .send()
            .await;

        let mut resolved_project = project_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut tier: Option<String> = None;
        let mut degraded_tos_fallback = false;

        match load_res {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(json) = resp.json::<serde_json::Value>().await {
                    if resolved_project.is_none() {
                        resolved_project = json
                            .get("cloudaicompanionProject")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                    }
                    tier = json
                        .pointer("/paidTier/id")
                        .or_else(|| json.pointer("/currentTier/id"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    if tier.is_none()
                        && resolved_project.is_none()
                        && json
                            .get("ineligibleTiers")
                            .and_then(|v| v.as_array())
                            .is_some_and(|arr| {
                                arr.iter().any(|item| {
                                    item.get("reasonCode").and_then(|v| v.as_str()).is_some_and(
                                        |code| code == "GOOGLE_TOS_NOT_SUPPORTED_BY_CLIENT",
                                    )
                                })
                            })
                    {
                        degraded_tos_fallback = true;
                    }
                }
            }
            Ok(resp) if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 => {
                return Err(AppManagerError::Http(format!(
                    "HTTP {}: token expired or unauthorized",
                    resp.status().as_u16()
                )));
            }
            Ok(resp) => {
                last_err = Some(format!("loadCodeAssist HTTP {}", resp.status().as_u16()));
                continue;
            }
            Err(e) => {
                last_err = Some(format!("loadCodeAssist error: {e}"));
                continue;
            }
        }

        let models_url = format!("{base}/v1internal:fetchAvailableModels");
        let req_body = match &resolved_project {
            Some(p) => serde_json::json!({ "project": p }),
            None => serde_json::json!({}),
        };
        let models_resp = match client
            .post(&models_url)
            .bearer_auth(access_token)
            .header("User-Agent", ANTIGRAVITY_API_USER_AGENT)
            .json(&req_body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(format!("fetchAvailableModels error: {e}"));
                continue;
            }
        };

        if !models_resp.status().is_success() {
            let status = models_resp.status().as_u16();
            if status == 401 || status == 403 {
                return Err(AppManagerError::Http(format!(
                    "HTTP {status}: token expired or unauthorized"
                )));
            }
            last_err = Some(format!("fetchAvailableModels HTTP {status}"));
            continue;
        }

        let json: serde_json::Value = models_resp.json().await.map_err(|e| {
            AppManagerError::Http(format!("fetchAvailableModels JSON parse error: {e}"))
        })?;

        let mut models = Vec::new();
        if let Some(map) = json.get("models").and_then(|v| v.as_object()) {
            let mut sorted: BTreeMap<&str, &serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), v);
            }
            for (model_id, info) in sorted {
                let qi_opt = info.get("quotaInfo");
                let rem_frac = qi_opt
                    .and_then(|qi| qi.get("remainingFraction"))
                    .and_then(|v| v.as_f64());
                let reset_time = qi_opt
                    .and_then(|qi| qi.get("resetTime"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                // Keep models with quota metadata as well as recommended / Gemini-4 / Orchestrator entries
                // even when Google omits quotaInfo on specific models (e.g. Hydrogen or Orchestrator modes).
                let is_active_model = rem_frac.is_some()
                    || reset_time.is_some()
                    || info.get("recommended").and_then(|v| v.as_bool()) == Some(true)
                    || info.get("maxTokens").is_some()
                    || model_id.starts_with("gemini-4-")
                    || model_id.contains("orchestrator");
                if !is_active_model {
                    continue;
                }
                let pct = rem_frac
                    .map(|f| (f * 100.0).round().clamp(0.0, 100.0) as u8)
                    .unwrap_or(0);
                let display_name = info
                    .get("displayName")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(model_id)
                    .to_string();
                models.push(AntigravityModelQuota {
                    model_id: model_id.to_string(),
                    display_name,
                    remaining_percent: pct,
                    reset_time,
                });
            }
        }

        let groups = if degraded_tos_fallback {
            Vec::new()
        } else {
            let direct_groups = parse_imported_quota_value(&json)
                .map(|s| s.groups)
                .unwrap_or_default();
            if !direct_groups.is_empty() {
                direct_groups
            } else {
                synthesize_live_quota_groups(&models)
            }
        };

        return Ok((
            resolved_project,
            AntigravityQuotaSnapshot {
                tier,
                models,
                groups,
                fetched_at_ms: unix_now_ms(),
                error: None,
                token_expired: false,
            },
        ));
    }

    Err(AppManagerError::Http(last_err.unwrap_or_else(|| {
        "all quota endpoints failed".to_string()
    })))
}

fn synthesize_live_quota_groups(models: &[AntigravityModelQuota]) -> Vec<AntigravityQuotaGroup> {
    let mut groups = Vec::new();

    let mut gemini_min: Option<(u8, Option<String>)> = None;
    let mut claude_min: Option<(u8, Option<String>)> = None;

    for m in models {
        let id_low = m.model_id.to_ascii_lowercase();
        if id_low.starts_with("tab_") || id_low.contains("image") || m.reset_time.is_none() {
            continue;
        }
        if id_low.starts_with("claude-") {
            let replace = match &claude_min {
                None => true,
                Some((pct, _)) => m.remaining_percent < *pct,
            };
            if replace {
                claude_min = Some((m.remaining_percent, m.reset_time.clone()));
            }
        } else if id_low.starts_with("gemini-") {
            let replace = match &gemini_min {
                None => true,
                Some((pct, _)) => m.remaining_percent < *pct,
            };
            if replace {
                gemini_min = Some((m.remaining_percent, m.reset_time.clone()));
            }
        }
    }

    if let Some((pct, reset_time)) = gemini_min {
        groups.push(AntigravityQuotaGroup {
            group_name: "Gemini Models".to_string(),
            window_label: "5h".to_string(),
            remaining_percent: pct,
            reset_time,
        });
    }
    if let Some((pct, reset_time)) = claude_min {
        groups.push(AntigravityQuotaGroup {
            group_name: "Claude and GPT models".to_string(),
            window_label: "5h".to_string(),
            remaining_percent: pct,
            reset_time,
        });
    }

    groups
}

fn has_modern_flagship_models(models: &[AntigravityModelQuota]) -> bool {
    models.iter().any(|m| {
        let id = m.model_id.to_ascii_lowercase();
        id.starts_with("gemini-4-carbon")
            || id.starts_with("gemini-4-neon")
            || id.starts_with("orchestrator")
    })
}

fn is_degraded_vertex_fallback(snap: &AntigravityQuotaSnapshot) -> bool {
    snap.tier.is_none()
        && snap.groups.is_empty()
        && !snap.models.is_empty()
        && snap.models.iter().all(|m| m.reset_time.is_none())
}

/// Merges an incoming quota snapshot into an existing cached snapshot without wiping out
/// weekly quota buckets, paid tier metadata, or richer Gemini 4 model lists when a live
/// REST refresh returns partial or degraded fallback data.
pub fn merge_quota_snapshots(
    existing: Option<&AntigravityQuotaSnapshot>,
    incoming: AntigravityQuotaSnapshot,
) -> AntigravityQuotaSnapshot {
    let Some(prev) = existing else {
        return incoming;
    };

    if incoming.error.is_none()
        && is_degraded_vertex_fallback(&incoming)
        && (prev.tier.is_some()
            || !prev.groups.is_empty()
            || has_modern_flagship_models(&prev.models))
    {
        let mut preserved = prev.clone();
        preserved.error = None;
        preserved.token_expired = false;
        return preserved;
    }

    let tier = incoming.tier.or_else(|| prev.tier.clone());

    let models = if incoming.models.is_empty() {
        prev.models.clone()
    } else if has_modern_flagship_models(&prev.models)
        && !has_modern_flagship_models(&incoming.models)
    {
        let incoming_map: HashMap<String, &AntigravityModelQuota> = incoming
            .models
            .iter()
            .map(|m| (m.model_id.to_ascii_lowercase(), m))
            .collect();
        let mut merged = Vec::with_capacity(prev.models.len().max(incoming.models.len()));
        let mut seen = HashSet::new();
        for old in &prev.models {
            let key = old.model_id.to_ascii_lowercase();
            seen.insert(key.clone());
            if let Some(fresh) = incoming_map.get(&key) {
                merged.push((*fresh).clone());
            } else {
                merged.push(old.clone());
            }
        }
        for fresh in &incoming.models {
            if seen.insert(fresh.model_id.to_ascii_lowercase()) {
                merged.push(fresh.clone());
            }
        }
        merged.sort_by(|a, b| a.model_id.cmp(&b.model_id));
        merged
    } else {
        incoming.models
    };

    let mut groups = prev.groups.clone();
    for inc in incoming.groups {
        let inc_group_key = inc.group_name.trim().to_ascii_lowercase();
        let inc_win_key = inc.window_label.trim().to_ascii_lowercase();
        if let Some(slot) = groups.iter_mut().find(|g| {
            g.group_name.trim().to_ascii_lowercase() == inc_group_key
                && g.window_label.trim().to_ascii_lowercase() == inc_win_key
        }) {
            slot.remaining_percent = inc.remaining_percent;
            if inc.reset_time.is_some() {
                slot.reset_time = inc.reset_time;
            }
        } else {
            groups.push(inc);
        }
    }

    AntigravityQuotaSnapshot {
        tier,
        models,
        groups,
        fetched_at_ms: incoming.fetched_at_ms.max(prev.fetched_at_ms),
        error: incoming.error,
        token_expired: incoming.token_expired,
    }
}

/// Returns `true` if `expiry_iso` is missing/unparseable or expires within the next 120 seconds.
pub fn is_token_expiring_soon(expiry_iso: Option<&str>) -> bool {
    let Some(secs) = expiry_iso.and_then(parse_iso_to_unix_secs) else {
        return true;
    };
    let now = unix_now_secs() as i64;
    secs <= now + 120
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn unix_secs_to_iso_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Parses RFC-3339 / ISO-8601 UTC or numeric `+HH:MM`/`-HH:MM` timestamps into Unix seconds.
pub fn parse_iso_to_unix_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (date_part, rest) = s.split_once('T').or_else(|| s.split_once(' '))?;
    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: u32 = d_parts.next()?.parse().ok()?;
    let day: u32 = d_parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (time_and_frac, tz_offset_secs) = if let Some(stripped) = rest.strip_suffix('Z') {
        (stripped, 0i64)
    } else if let Some(idx) = rest.rfind(['+', '-']) {
        let (t, off) = rest.split_at(idx);
        let sign = if off.starts_with('-') { -1i64 } else { 1i64 };
        let oh_om = &off[1..];
        let (oh, om) = oh_om.split_once(':')?;
        let h: i64 = oh.parse().ok()?;
        let m: i64 = om.parse().ok()?;
        (t, sign * (h * 3600 + m * 60))
    } else {
        (rest, 0i64)
    };

    let time_core = time_and_frac
        .split_once('.')
        .map(|(l, _)| l)
        .unwrap_or(time_and_frac);
    let mut t_parts = time_core.split(':');
    let hour: i64 = t_parts.next()?.parse().ok()?;
    let minute: i64 = t_parts.next()?.parse().ok()?;
    let second: i64 = t_parts.next()?.parse().ok()?;

    // Howard Hinnant days_from_civil
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;

    Some(days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs)
}

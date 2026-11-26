use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::RwLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

use crate::config::write_atomic_bytes;
use crate::{CoreError, Result};

const SECRETS_STORE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretsFile {
    version: u32,
    entries: BTreeMap<String, String>,
}

impl Default for SecretsFile {
    fn default() -> Self {
        Self {
            version: SECRETS_STORE_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

/// Encrypted-at-rest secret store backed by Windows DPAPI (`CryptProtectData` with
/// `CRYPTPROTECT_UI_FORBIDDEN`, current-user scope).
#[derive(Debug)]
pub struct SecretStore {
    path: PathBuf,
    entries: RwLock<BTreeMap<String, String>>,
}

impl SecretStore {
    /// Opens an existing `secrets.dpapi.json` or initializes an empty store in memory.
    pub fn open(path: PathBuf) -> Result<Self> {
        let entries = match std::fs::read_to_string(&path) {
            Ok(raw) => {
                let parsed: SecretsFile = serde_json::from_str(&raw)?;
                parsed.entries
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(err) => return Err(CoreError::Io(err)),
        };

        Ok(Self {
            path,
            entries: RwLock::new(entries),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Encrypts `plaintext` with Windows DPAPI, stores the base64 ciphertext at `key`,
    /// atomically flushes to disk, and returns the `secret_ref` key.
    pub fn put(&self, key: &str, plaintext: &str) -> Result<String> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "Secret key must not be empty".to_string(),
            ));
        }

        let protected = dpapi_protect(plaintext.as_bytes())?;
        let encoded = BASE64.encode(protected);

        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::InvalidInput("SecretStore lock poisoned".to_string()))?;
        let mut staged = guard.clone();
        staged.insert(trimmed.to_string(), encoded);
        self.persist_locked(&staged)?;
        *guard = staged;
        Ok(trimmed.to_string())
    }

    /// Decrypts and returns the plaintext for `secret_ref`, or `Ok(None)` if not present.
    pub fn get(&self, secret_ref: &str) -> Result<Option<String>> {
        let guard = self
            .entries
            .read()
            .map_err(|_| CoreError::InvalidInput("SecretStore lock poisoned".to_string()))?;
        let Some(encoded) = guard.get(secret_ref) else {
            return Ok(None);
        };
        let encrypted = BASE64.decode(encoded)?;
        let plaintext_bytes = dpapi_unprotect(&encrypted)?;
        let plaintext = String::from_utf8(plaintext_bytes)?;
        Ok(Some(plaintext))
    }

    /// Deletes `secret_ref` if present and atomically updates disk.
    pub fn delete(&self, secret_ref: &str) -> Result<()> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::InvalidInput("SecretStore lock poisoned".to_string()))?;
        if guard.contains_key(secret_ref) {
            let mut staged = guard.clone();
            staged.remove(secret_ref);
            self.persist_locked(&staged)?;
            *guard = staged;
        }
        Ok(())
    }

    fn persist_locked(&self, entries: &BTreeMap<String, String>) -> Result<()> {
        let payload = SecretsFile {
            version: SECRETS_STORE_VERSION,
            entries: entries.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)?;
        write_atomic_bytes(&self.path, &bytes)
    }
}

#[allow(unsafe_code)]
fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len())
            .map_err(|_| CoreError::InvalidInput("Secret exceeds u32 DPAPI limit".to_string()))?,
        pbData: if plaintext.is_empty() {
            null_mut()
        } else {
            plaintext.as_ptr().cast_mut()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: `in_blob` points to valid `plaintext` slice for the duration of the synchronous Win32 call;
    // `out_blob` receives a LocalAlloc-allocated buffer freed below via `LocalFree`.
    let ok = unsafe {
        CryptProtectData(
            &raw mut in_blob,
            null(),
            null(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(CoreError::Win32 {
            op: "CryptProtectData",
            code,
        });
    }

    let result = if !out_blob.pbData.is_null() && out_blob.cbData > 0 {
        // SAFETY: `CryptProtectData` succeeded and returned a valid buffer of `cbData` bytes.
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec()
    } else {
        Vec::new()
    };

    if !out_blob.pbData.is_null() {
        // SAFETY: `out_blob.pbData` was allocated by `CryptProtectData` and must be freed via `LocalFree`.
        unsafe {
            LocalFree(out_blob.pbData.cast());
        }
    }

    Ok(result)
}

#[allow(unsafe_code)]
fn dpapi_unprotect(ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len()).map_err(|_| {
            CoreError::InvalidInput("Ciphertext exceeds u32 DPAPI limit".to_string())
        })?,
        pbData: if ciphertext.is_empty() {
            null_mut()
        } else {
            ciphertext.as_ptr().cast_mut()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };

    // SAFETY: `in_blob` points to `ciphertext` for the duration of the synchronous call;
    // `out_blob` receives a LocalAlloc-allocated buffer freed below via `LocalFree`.
    let ok = unsafe {
        CryptUnprotectData(
            &raw mut in_blob,
            null_mut(),
            null(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &raw mut out_blob,
        )
    };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        return Err(CoreError::Win32 {
            op: "CryptUnprotectData",
            code,
        });
    }

    let result = if !out_blob.pbData.is_null() && out_blob.cbData > 0 {
        // SAFETY: `CryptUnprotectData` succeeded and returned a valid buffer of `cbData` bytes.
        unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec()
    } else {
        Vec::new()
    };

    if !out_blob.pbData.is_null() {
        // SAFETY: `out_blob.pbData` was allocated by `CryptUnprotectData` and must be freed via `LocalFree`.
        unsafe {
            LocalFree(out_blob.pbData.cast());
        }
    }

    Ok(result)
}

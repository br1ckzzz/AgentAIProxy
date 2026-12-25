use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::ptr::{null, null_mut};
use std::sync::RwLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};

use crate::config::write_atomic_bytes_with_mode;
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
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                BTreeMap::new()
            }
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

    /// Encrypts `plaintext` with Windows DPAPI (or local key on non-Windows), stores the base64
    /// ciphertext at `key`, atomically flushes to disk, and returns the `secret_ref` key.
    pub fn put(&self, key: &str, plaintext: &str) -> Result<String> {
        let trimmed = key.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "Secret key must not be empty".to_string(),
            ));
        }

        // Acquire the write lock BEFORE encrypting so concurrent `put()` calls cannot race
        // creating `.secret.key` on non-Windows platforms.
        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::InvalidInput("SecretStore lock poisoned".to_string()))?;
        let protected = secret_protect(&self.path, plaintext.as_bytes())?;
        let encoded = BASE64.encode(protected);

        let mut staged = guard.clone();
        staged.insert(trimmed.to_string(), encoded);
        self.persist_locked(&staged)?;
        *guard = staged;
        Ok(trimmed.to_string())
    }

    /// Applies multiple secret writes and deletions in a single atomic disk flush (`1 fsync`).
    pub fn apply_batch(&self, puts: &[(String, String)], deletes: &[String]) -> Result<()> {
        if puts.is_empty() && deletes.is_empty() {
            return Ok(());
        }
        for (key, _) in puts {
            if key.trim().is_empty() {
                return Err(CoreError::InvalidInput(
                    "Secret key must not be empty".to_string(),
                ));
            }
        }

        let mut guard = self
            .entries
            .write()
            .map_err(|_| CoreError::InvalidInput("SecretStore lock poisoned".to_string()))?;
        let mut staged = guard.clone();
        let mut changed = false;

        for key in deletes {
            if staged.remove(key).is_some() {
                changed = true;
            }
        }
        for (key, plaintext) in puts {
            let trimmed = key.trim();
            let protected = secret_protect(&self.path, plaintext.as_bytes())?;
            let encoded = BASE64.encode(protected);
            staged.insert(trimmed.to_string(), encoded);
            changed = true;
        }

        if changed {
            self.persist_locked(&staged)?;
            *guard = staged;
        }
        Ok(())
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
        let plaintext_bytes = secret_unprotect(&self.path, &encrypted)?;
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
        write_atomic_bytes_with_mode(&self.path, &bytes, Some(0o600))?;
        Ok(())
    }
}

#[cfg(windows)]
fn secret_protect(_store_path: &Path, plaintext: &[u8]) -> Result<Vec<u8>> {
    dpapi_protect(plaintext)
}

#[cfg(windows)]
fn secret_unprotect(_store_path: &Path, ciphertext: &[u8]) -> Result<Vec<u8>> {
    dpapi_unprotect(ciphertext)
}

#[cfg(not(windows))]
fn secret_key_path(store_path: &Path) -> PathBuf {
    let dir = store_path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(".secret.key")
}

#[cfg(not(windows))]
fn load_or_create_secret_key(store_path: &Path) -> Result<[u8; 32]> {
    let key_path = secret_key_path(store_path);
    match std::fs::read(&key_path) {
        Ok(bytes) if bytes.len() == 32 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        Ok(_) => Err(CoreError::InvalidInput(format!(
            "secret key file `{}` has invalid length (expected 32 bytes)",
            key_path.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut key = [0u8; 32];
            getrandom::getrandom(&mut key).map_err(|e| {
                CoreError::InvalidInput(format!("failed to generate secret key: {e}"))
            })?;
            write_atomic_bytes_with_mode(&key_path, &key, Some(0o600))?;
            Ok(key)
        }
        Err(err) => Err(CoreError::Io(err)),
    }
}

#[cfg(not(windows))]
fn secret_protect(store_path: &Path, plaintext: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};

    let key = load_or_create_secret_key(store_path)?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| CoreError::InvalidInput(format!("failed to generate secret nonce: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| CoreError::InvalidInput("secret encryption failed".to_string()))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

#[cfg(not(windows))]
fn secret_unprotect(store_path: &Path, blob: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};

    if blob.len() < 12 {
        return Err(CoreError::InvalidInput(
            "secret ciphertext is truncated".to_string(),
        ));
    }
    let key = load_or_create_secret_key(store_path)?;
    let cipher = ChaCha20Poly1305::new((&key).into());
    let (nonce_bytes, ciphertext) = blob.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| CoreError::InvalidInput("secret decryption failed".to_string()))
}

#[cfg(unix)]
fn set_owner_only_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(windows)]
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

#[cfg(windows)]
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

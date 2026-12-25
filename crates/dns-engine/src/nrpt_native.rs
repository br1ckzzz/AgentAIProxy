/// Read-only snapshot of a third-party Windows NRPT rule (`DnsPolicyConfig`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignNrptRule {
    pub key_name: String,
    pub comment: Option<String>,
    pub namespaces: Vec<String>,
    pub dns_servers: Vec<String>,
    pub is_group_policy: bool,
}

/// Evaluates whether a Windows NRPT namespace (`.` wildcard, `.suffix.tld`, or exact FQDN)
/// intercepts a given target domain at label boundaries.
pub fn nrpt_namespace_overlaps_domain(namespace: &str, domain: &str) -> bool {
    let ns = namespace.trim().to_ascii_lowercase();
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if ns.is_empty() || dom.is_empty() {
        return false;
    }
    if ns == "." {
        return true;
    }
    if let Some(suffix) = ns.strip_prefix('.') {
        let suffix = suffix.trim_end_matches('.');
        if suffix.is_empty() {
            return true;
        }
        dom == suffix
            || (dom.len() > suffix.len()
                && dom.ends_with(suffix)
                && dom.as_bytes()[dom.len() - suffix.len() - 1] == b'.')
    } else {
        dom == ns.trim_end_matches('.')
    }
}

#[cfg(windows)]
mod imp {
    #![allow(unsafe_code)]

    use std::path::PathBuf;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FreeLibrary,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
        RegCloseKey, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    };

    use super::ForeignNrptRule;
    use crate::{DnsError, Result};

    const NRPT_SUBKEY: &str =
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    const NRPT_POLICIES_SUBKEY: &str =
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
    const NRPT_COMMENT_OWNER: &str = "AgentAIProxy";
    const MAX_ENUM_SUBKEYS: u32 = 4096;

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned registry handle opened via `RegOpenKeyExW`/`RegCreateKeyExW`.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16()
            .filter(|&u| u != 0)
            .chain(std::iter::once(0))
            .collect()
    }

    fn read_reg_sz_value(hkey: HKEY, value_name: &str) -> Result<Option<String>> {
        let name_w = to_wide_null(value_name);
        let mut val_type: u32 = 0;
        let mut byte_len: u32 = 0;

        // SAFETY: Querying size only (`lpData = null_mut()`).
        let size_status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null_mut(),
                &raw mut val_type,
                null_mut(),
                &raw mut byte_len,
            )
        };
        if size_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if size_status != ERROR_SUCCESS && size_status != ERROR_MORE_DATA {
            return Err(DnsError::WindowsDns(format!(
                "RegQueryValueExW(size) failed with error code {size_status}"
            )));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }

        let word_len = (byte_len as usize).div_ceil(2).max(1);
        let mut buf = vec![0u16; word_len];
        let mut actual_bytes = u32::try_from(buf.len() * std::mem::size_of::<u16>())
            .map_err(|_| DnsError::WindowsDns("NRPT Comment value too large".to_string()))?;

        // SAFETY: `buf` is allocated with `actual_bytes` capacity for `hkey` and `name_w`.
        let read_status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null_mut(),
                &raw mut val_type,
                buf.as_mut_ptr().cast::<u8>(),
                &raw mut actual_bytes,
            )
        };
        if read_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if read_status != ERROR_SUCCESS {
            return Err(DnsError::WindowsDns(format!(
                "RegQueryValueExW failed with error code {read_status}"
            )));
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(None);
        }

        let used_words = (actual_bytes as usize) / 2;
        let slice = &buf[..used_words.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        Ok(Some(String::from_utf16_lossy(&slice[..end])))
    }

    fn read_reg_multi_sz_value(hkey: HKEY, value_name: &str) -> Result<Vec<String>> {
        let name_w = to_wide_null(value_name);
        let mut val_type: u32 = 0;
        let mut byte_len: u32 = 0;

        // SAFETY: Querying size only (`lpData = null_mut()`).
        let size_status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null_mut(),
                &raw mut val_type,
                null_mut(),
                &raw mut byte_len,
            )
        };
        if size_status == ERROR_FILE_NOT_FOUND {
            return Ok(Vec::new());
        }
        if size_status != ERROR_SUCCESS && size_status != ERROR_MORE_DATA {
            return Err(DnsError::WindowsDns(format!(
                "RegQueryValueExW(multi size) failed with error code {size_status}"
            )));
        }
        if val_type != REG_MULTI_SZ && val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            return Ok(Vec::new());
        }

        let word_len = (byte_len as usize).div_ceil(2).max(1);
        let mut buf = vec![0u16; word_len];
        let mut actual_bytes = u32::try_from(buf.len() * std::mem::size_of::<u16>())
            .map_err(|_| DnsError::WindowsDns("NRPT multi-string value too large".to_string()))?;

        // SAFETY: `buf` is allocated with `actual_bytes` capacity for `hkey` and `name_w`.
        let read_status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null_mut(),
                &raw mut val_type,
                buf.as_mut_ptr().cast::<u8>(),
                &raw mut actual_bytes,
            )
        };
        if read_status == ERROR_FILE_NOT_FOUND {
            return Ok(Vec::new());
        }
        if read_status != ERROR_SUCCESS {
            return Err(DnsError::WindowsDns(format!(
                "RegQueryValueExW(multi) failed with error code {read_status}"
            )));
        }

        let used_words = (actual_bytes as usize) / 2;
        let slice = &buf[..used_words.min(buf.len())];
        if val_type == REG_SZ || val_type == REG_EXPAND_SZ {
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            let s = String::from_utf16_lossy(&slice[..end]);
            return Ok(s
                .split([';', ',', '\r', '\n'])
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
                .collect());
        }
        if val_type != REG_MULTI_SZ {
            return Ok(Vec::new());
        }

        let mut items = Vec::new();
        for part in slice.split(|&c| c == 0) {
            if part.is_empty() {
                continue;
            }
            let s = String::from_utf16_lossy(part).trim().to_string();
            if !s.is_empty() {
                items.push(s);
            }
        }
        Ok(items)
    }

    /// Lists all non-AgentAIProxy NRPT rules from both local `DnsPolicyConfig` and Group Policy
    /// `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig` (read-only, no elevation).
    pub fn list_foreign_nrpt_rules() -> Vec<ForeignNrptRule> {
        let mut out =
            list_foreign_nrpt_at(HKEY_LOCAL_MACHINE, NRPT_SUBKEY, NRPT_COMMENT_OWNER, false)
                .unwrap_or_default();
        out.extend(
            list_foreign_nrpt_at(
                HKEY_LOCAL_MACHINE,
                NRPT_POLICIES_SUBKEY,
                NRPT_COMMENT_OWNER,
                true,
            )
            .unwrap_or_default(),
        );
        out
    }

    fn list_foreign_nrpt_at(
        root: HKEY,
        subkey: &str,
        owner_comment: &str,
        is_group_policy: bool,
    ) -> Result<Vec<ForeignNrptRule>> {
        let subkey_w = to_wide_null(subkey);
        let mut parent: HKEY = null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16 under `root`.
        let status =
            unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &raw mut parent) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(Vec::new());
        }
        if status != ERROR_SUCCESS {
            return Err(DnsError::WindowsDns(format!(
                "RegOpenKeyExW(DnsPolicyConfig, READ) failed with error code {status}"
            )));
        }
        let _guard = RegKeyGuard(parent);

        let mut rules = Vec::new();
        for idx in 0..MAX_ENUM_SUBKEYS {
            let mut name_buf = [0u16; 260];
            let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
            // SAFETY: `name_buf` is a writable UTF-16 buffer of length `name_len`.
            let enum_status = unsafe {
                RegEnumKeyExW(
                    parent,
                    idx,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if enum_status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if enum_status != ERROR_SUCCESS {
                break;
            }
            let len = (name_len as usize).min(name_buf.len().saturating_sub(1));
            let key_name = String::from_utf16_lossy(&name_buf[..len]);
            let mut sub_w = Vec::with_capacity(len + 1);
            sub_w.extend_from_slice(&name_buf[..len]);
            sub_w.push(0);

            let mut child: HKEY = null_mut();
            // SAFETY: `sub_w` is NUL-terminated UTF-16 under `parent`.
            let open_status =
                unsafe { RegOpenKeyExW(parent, sub_w.as_ptr(), 0, KEY_READ, &raw mut child) };
            if open_status != ERROR_SUCCESS {
                continue;
            }
            let _child_guard = RegKeyGuard(child);
            let comment = read_reg_sz_value(child, "Comment")
                .ok()
                .flatten()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if !is_group_policy && comment.as_deref() == Some(owner_comment) {
                continue;
            }
            let namespaces = read_reg_multi_sz_value(child, "Name").unwrap_or_default();
            if namespaces.is_empty() {
                continue;
            }
            let dns_servers: Vec<String> = read_reg_sz_value(child, "GenericDNSServers")
                .ok()
                .flatten()
                .unwrap_or_default()
                .split([';', ',', ' '])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();

            rules.push(ForeignNrptRule {
                key_name,
                comment,
                namespaces,
                dns_servers,
                is_group_policy,
            });
        }
        Ok(rules)
    }

    fn collect_owned_subkeys(parent: HKEY, owner_comment: &str) -> Result<Vec<Vec<u16>>> {
        let mut owned = Vec::new();
        for idx in 0..MAX_ENUM_SUBKEYS {
            let mut name_buf = [0u16; 260];
            let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
            // SAFETY: `name_buf` is a writable UTF-16 buffer of length `name_len`.
            let status = unsafe {
                RegEnumKeyExW(
                    parent,
                    idx,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status != ERROR_SUCCESS {
                return Err(DnsError::WindowsDns(format!(
                    "RegEnumKeyExW failed with error code {status}"
                )));
            }

            let len = (name_len as usize).min(name_buf.len().saturating_sub(1));
            let mut sub_w = Vec::with_capacity(len + 1);
            sub_w.extend_from_slice(&name_buf[..len]);
            sub_w.push(0);

            let mut child: HKEY = null_mut();
            // SAFETY: `sub_w` is NUL-terminated UTF-16 under `parent`.
            let open_status =
                unsafe { RegOpenKeyExW(parent, sub_w.as_ptr(), 0, KEY_READ, &raw mut child) };
            if open_status != ERROR_SUCCESS {
                continue;
            }
            let _child_guard = RegKeyGuard(child);
            if let Ok(Some(comment)) = read_reg_sz_value(child, "Comment")
                && comment == owner_comment
            {
                owned.push(sub_w);
            }
        }
        Ok(owned)
    }

    /// Checks (read-only, no Administrator privileges required) whether any `AgentAIProxy`-owned
    /// NRPT rules currently exist in Windows `DnsPolicyConfig`.
    pub fn has_owned_nrpt_rules() -> Result<bool> {
        has_owned_nrpt_rules_at(HKEY_LOCAL_MACHINE, NRPT_SUBKEY, NRPT_COMMENT_OWNER)
    }

    /// Counts (read-only, no Administrator privileges required) NRPT rule subkeys under the group
    /// policy key `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`.
    /// Returns `0` if the key does not exist or cannot be opened.
    pub fn count_policy_nrpt_rules() -> usize {
        count_subkeys_at(HKEY_LOCAL_MACHINE, NRPT_POLICIES_SUBKEY).unwrap_or(0)
    }

    fn count_subkeys_at(root: HKEY, subkey: &str) -> Result<usize> {
        let subkey_w = to_wide_null(subkey);
        let mut parent: HKEY = null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16 under `root`.
        let status =
            unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &raw mut parent) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(0);
        }
        if status != ERROR_SUCCESS {
            return Err(DnsError::WindowsDns(format!(
                "RegOpenKeyExW(Policies DnsPolicyConfig, READ) failed with error code {status}"
            )));
        }
        let _guard = RegKeyGuard(parent);

        let mut count = 0usize;
        for idx in 0..MAX_ENUM_SUBKEYS {
            let mut name_buf = [0u16; 260];
            let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
            // SAFETY: `name_buf` is a writable UTF-16 buffer of length `name_len`.
            let enum_status = unsafe {
                RegEnumKeyExW(
                    parent,
                    idx,
                    name_buf.as_mut_ptr(),
                    &raw mut name_len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if enum_status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if enum_status != ERROR_SUCCESS {
                return Err(DnsError::WindowsDns(format!(
                    "RegEnumKeyExW(Policies DnsPolicyConfig) failed with error code {enum_status}"
                )));
            }
            count += 1;
        }
        Ok(count)
    }

    fn has_owned_nrpt_rules_at(root: HKEY, subkey: &str, owner_comment: &str) -> Result<bool> {
        let subkey_w = to_wide_null(subkey);
        let mut parent: HKEY = null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16 under `root`.
        let status =
            unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &raw mut parent) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if status != ERROR_SUCCESS {
            return Err(DnsError::WindowsDns(format!(
                "RegOpenKeyExW(DnsPolicyConfig, READ) failed with error code {status}"
            )));
        }
        let _guard = RegKeyGuard(parent);
        Ok(!collect_owned_subkeys(parent, owner_comment)?.is_empty())
    }

    /// Instantly deletes all `AgentAIProxy`-owned NRPT rules (`Comment == "AgentAIProxy"`) directly
    /// from `HKLM\...\DnsPolicyConfig` via native Win32 Registry APIs (~1 ms, no PowerShell spawn)
    /// and optionally flushes the Windows DNS resolver cache via `dnsapi.dll`.
    ///
    /// Safe to execute during Windows `WM_ENDSESSION` / `CTRL_SHUTDOWN_EVENT` teardown.
    pub fn remove_owned_nrpt_native(flush_cache: bool) -> Result<usize> {
        let removed = remove_owned_nrpt_at(HKEY_LOCAL_MACHINE, NRPT_SUBKEY, NRPT_COMMENT_OWNER)?;
        if flush_cache || removed > 0 {
            let _ = flush_dns_resolver_cache_native();
        }
        Ok(removed)
    }

    fn remove_owned_nrpt_at(root: HKEY, subkey: &str, owner_comment: &str) -> Result<usize> {
        let subkey_w = to_wide_null(subkey);
        let mut parent: HKEY = null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16 under `root`.
        let status = unsafe {
            RegOpenKeyExW(
                root,
                subkey_w.as_ptr(),
                0,
                KEY_READ | KEY_WRITE,
                &raw mut parent,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(0);
        }
        if status != ERROR_SUCCESS {
            return Err(DnsError::WindowsDns(format!(
                "RegOpenKeyExW(DnsPolicyConfig, WRITE) failed with error code {status}"
            )));
        }
        let _guard = RegKeyGuard(parent);

        let targets = collect_owned_subkeys(parent, owner_comment)?;
        let mut removed = 0usize;
        for child_w in targets {
            // SAFETY: `parent` is open with `KEY_WRITE` and `child_w` is a NUL-terminated subkey name.
            let del_status = unsafe { RegDeleteTreeW(parent, child_w.as_ptr()) };
            if del_status == ERROR_SUCCESS || del_status == ERROR_FILE_NOT_FOUND {
                removed += 1;
            } else {
                return Err(DnsError::WindowsDns(format!(
                    "RegDeleteTreeW(NRPT rule) failed with error code {del_status}"
                )));
            }
        }
        Ok(removed)
    }

    /// Flushes the Windows DNS client resolver cache in-process via `System32\dnsapi.dll`
    /// (`DnsFlushResolverCache`), avoiding spawning `ipconfig.exe` during OS shutdown.
    pub fn flush_dns_resolver_cache_native() -> bool {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let dll_path = root.join("System32").join("dnsapi.dll");
        let dll_w = to_wide_null(&dll_path.to_string_lossy());

        // SAFETY: Loading the trusted system library `System32\dnsapi.dll` by absolute path.
        let module = unsafe { LoadLibraryW(dll_w.as_ptr()) };
        if module.is_null() {
            return false;
        }

        let ok = {
            // SAFETY: `module` is a valid loaded HMODULE and symbol name is NUL-terminated ASCII.
            let proc = unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) };
            if let Some(func) = proc {
                // SAFETY: `DnsFlushResolverCache` has signature `extern "system" fn() -> i32` (`BOOL`).
                let flush_fn: unsafe extern "system" fn() -> i32 =
                    unsafe { std::mem::transmute(func) };
                unsafe { flush_fn() != 0 }
            } else {
                false
            }
        };

        // SAFETY: `module` was returned by `LoadLibraryW` above and is freed once.
        unsafe {
            let _ = FreeLibrary(module);
        }
        ok
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::ptr::null;
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, REG_OPTION_NON_VOLATILE, RegCreateKeyExW, RegSetValueExW,
        };

        fn create_rule_subkey(root_subkey: &str, rule_name: &str, comment: &str) {
            let full = format!("{root_subkey}\\{rule_name}");
            let full_w = to_wide_null(&full);
            let mut hkey: HKEY = null_mut();
            let status = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    full_w.as_ptr(),
                    0,
                    null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_WRITE,
                    null(),
                    &raw mut hkey,
                    null_mut(),
                )
            };
            assert_eq!(status, ERROR_SUCCESS);
            let _guard = RegKeyGuard(hkey);

            let name_w = to_wide_null("Comment");
            let data_w = to_wide_null(comment);
            let byte_len = u32::try_from(data_w.len() * std::mem::size_of::<u16>()).unwrap();
            let set_status = unsafe {
                RegSetValueExW(
                    hkey,
                    name_w.as_ptr(),
                    0,
                    REG_SZ,
                    data_w.as_ptr().cast::<u8>(),
                    byte_len,
                )
            };
            assert_eq!(set_status, ERROR_SUCCESS);
        }

        #[test]
        fn native_nrpt_detects_and_removes_only_owned_rules() {
            let subkey = format!(r"Software\AgentAIProxy\TestNrpt-{}", std::process::id());
            let subkey_w = to_wide_null(&subkey);

            create_rule_subkey(&subkey, "{owned-1}", NRPT_COMMENT_OWNER);
            create_rule_subkey(&subkey, "{owned-2}", NRPT_COMMENT_OWNER);
            create_rule_subkey(&subkey, "{foreign-1}", "CorporateVPN");

            assert!(
                has_owned_nrpt_rules_at(HKEY_CURRENT_USER, &subkey, NRPT_COMMENT_OWNER).unwrap()
            );

            let removed =
                remove_owned_nrpt_at(HKEY_CURRENT_USER, &subkey, NRPT_COMMENT_OWNER).unwrap();
            assert_eq!(removed, 2);
            assert!(
                !has_owned_nrpt_rules_at(HKEY_CURRENT_USER, &subkey, NRPT_COMMENT_OWNER).unwrap()
            );
            // Foreign corporate rule must remain intact
            assert!(has_owned_nrpt_rules_at(HKEY_CURRENT_USER, &subkey, "CorporateVPN").unwrap());

            unsafe {
                let _ = RegDeleteTreeW(HKEY_CURRENT_USER, subkey_w.as_ptr());
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::process::{Command, Stdio};

    use super::ForeignNrptRule;
    use crate::Result;

    pub fn list_foreign_nrpt_rules() -> Vec<ForeignNrptRule> {
        Vec::new()
    }

    pub fn has_owned_nrpt_rules() -> Result<bool> {
        Ok(crate::windows_dns::has_owned_linux_split_dns())
    }

    pub fn count_policy_nrpt_rules() -> usize {
        0
    }

    pub fn remove_owned_nrpt_native(flush_cache: bool) -> Result<usize> {
        let had = crate::windows_dns::remove_owned_linux_split_dns_sync(flush_cache);
        Ok(usize::from(had))
    }

    pub fn flush_dns_resolver_cache_native() -> bool {
        Command::new("resolvectl")
            .arg("flush-caches")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

pub use imp::{
    count_policy_nrpt_rules, flush_dns_resolver_cache_native, has_owned_nrpt_rules,
    list_foreign_nrpt_rules, remove_owned_nrpt_native,
};

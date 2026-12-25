#[cfg(windows)]
mod imp {
    use std::path::Path;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, LPARAM, WPARAM,
    };
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW,
        RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
    };

    use crate::{AppManagerError, Result};

    const INTERNET_SETTINGS_SUBKEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const USER_ENV_SUBKEY: &str = r"Environment";
    const OWNERSHIP_STATE_SUBKEY: &str = r"Software\AgentAIProxy\State";

    const VAL_AUTO_CONFIG_URL: &str = "AutoConfigURL";
    const VAL_OWNED_PAC_URL: &str = "OwnedPacUrl";
    const VAL_OWNED_PROXY_ENV: &str = "OwnedProxyEnv";
    const VAL_OWNED_NODE_USE_ENV_PROXY: &str = "OwnedNodeUseEnvProxy";
    const OWNED_NO_PROXY: &str = "localhost,127.0.0.1,::1";
    const OWNED_NODE_USE_ENV_PROXY: &str = "1";
    const PROXY_ENV_VARS: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"];

    /// Enables selective PAC in `HKCU\...\Internet Settings\AutoConfigURL` pointing to
    /// `http://127.0.0.1:<port>/proxy.pac` and marks ownership so `disable_owned_pac` never
    /// removes third-party/corporate PAC configurations.
    pub fn enable_selective_pac(port: u16) -> Result<()> {
        enable_selective_pac_at(INTERNET_SETTINGS_SUBKEY, OWNERSHIP_STATE_SUBKEY, port, true)
    }

    /// Disables `AutoConfigURL` ONLY if it is currently owned by `AgentAIProxy`.
    /// Returns `true` if an owned PAC entry was removed.
    pub fn disable_owned_pac() -> Result<bool> {
        disable_owned_pac_at(INTERNET_SETTINGS_SUBKEY, OWNERSHIP_STATE_SUBKEY, true)
    }

    /// Fast, non-broadcast variant of [`disable_owned_pac`] safe to call synchronously inside
    /// Windows `WM_ENDSESSION` shutdown handlers where `InternetSetOptionW` may stall.
    pub fn disable_owned_pac_no_notify() -> Result<bool> {
        disable_owned_pac_at(INTERNET_SETTINGS_SUBKEY, OWNERSHIP_STATE_SUBKEY, false)
    }

    /// Returns the active `AutoConfigURL` if and only if it is currently owned by `AgentAIProxy`.
    pub fn active_owned_pac() -> Result<Option<String>> {
        active_owned_pac_at(INTERNET_SETTINGS_SUBKEY, OWNERSHIP_STATE_SUBKEY)
    }

    /// Sets per-user `HKCU\Environment` proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
    /// `NO_PROXY`, and `NODE_USE_ENV_PROXY=1` when not already set by the user) and broadcasts `WM_SETTINGCHANGE`.
    pub fn set_user_proxy_env(port: u16) -> Result<()> {
        set_user_proxy_env_at(USER_ENV_SUBKEY, OWNERSHIP_STATE_SUBKEY, port, true)
    }

    /// Removes `HKCU\Environment` proxy variables ONLY if their values are owned by `AgentAIProxy`.
    /// Returns `true` if any owned variable was removed.
    pub fn clear_owned_proxy_env() -> Result<bool> {
        clear_owned_proxy_env_at(USER_ENV_SUBKEY, OWNERSHIP_STATE_SUBKEY, true)
    }

    /// Fast, non-broadcast variant of [`clear_owned_proxy_env`] safe to call synchronously inside
    /// Windows `WM_ENDSESSION` shutdown handlers where `HWND_BROADCAST` may stall.
    pub fn clear_owned_proxy_env_no_notify() -> Result<bool> {
        clear_owned_proxy_env_at(USER_ENV_SUBKEY, OWNERSHIP_STATE_SUBKEY, false)
    }

    /// Adds or removes `shims_dir` in per-user `HKCU\Environment\Path` using native Win32 Registry APIs
    /// (preserving `REG_EXPAND_SZ` / `REG_SZ`, without invoking `powershell.exe`) and broadcasts `WM_SETTINGCHANGE`.
    pub fn update_user_path(shims_dir: &Path, prepend: bool) -> Result<bool> {
        update_user_path_at(USER_ENV_SUBKEY, shims_dir, prepend, true)
    }

    #[doc(hidden)]
    #[allow(unsafe_code)]
    pub fn update_user_path_at(
        env_subkey: &str,
        shims_dir: &Path,
        prepend: bool,
        notify: bool,
    ) -> Result<bool> {
        let dir_str = shims_dir.to_string_lossy();
        if dir_str.trim().is_empty() {
            return Ok(false);
        }

        let subkey_w = to_wide_null_checked(env_subkey)?;
        let name_w = to_wide_null_checked("Path")?;
        let mut hkey: HKEY = null_mut();
        let access = KEY_READ | KEY_WRITE;

        let open_status = if prepend {
            // SAFETY: `subkey_w` is NUL-terminated UTF-16 under `HKEY_CURRENT_USER`; `hkey` receives
            // an owned handle immediately wrapped in `RegKeyGuard`.
            unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    subkey_w.as_ptr(),
                    0,
                    null(),
                    REG_OPTION_NON_VOLATILE,
                    access,
                    null(),
                    &raw mut hkey,
                    null_mut(),
                )
            }
        } else {
            // SAFETY: `subkey_w` is NUL-terminated UTF-16 under `HKEY_CURRENT_USER`.
            unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    subkey_w.as_ptr(),
                    0,
                    access,
                    &raw mut hkey,
                )
            }
        };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if open_status != ERROR_SUCCESS {
            return Err(AppManagerError::Win32 {
                op: if prepend {
                    "RegCreateKeyExW(Path)"
                } else {
                    "RegOpenKeyExW(Path)"
                },
                code: open_status,
            });
        }

        let changed = {
            let _guard = RegKeyGuard(hkey);
            let existing = reg_read_sz_from_handle(hkey, &name_w, true)?;
            let (current, val_type) = match existing {
                Some((s, kind)) => (s, kind),
                None => {
                    if !prepend {
                        return Ok(false);
                    }
                    (String::new(), REG_EXPAND_SZ)
                }
            };

            let updated = if prepend {
                crate::configurator::prepend_dir_to_path_value(&current, shims_dir)
            } else {
                crate::configurator::remove_dir_from_path_value(&current, shims_dir)
            };
            if updated == current {
                false
            } else {
                let data_w = to_wide_null_checked(&updated)?;
                let byte_len =
                    u32::try_from(data_w.len() * std::mem::size_of::<u16>()).map_err(|_| {
                        AppManagerError::InvalidInput("Path registry value too long".to_string())
                    })?;
                // SAFETY: `hkey` is open with `KEY_WRITE`, `name_w` and `data_w` are NUL-terminated UTF-16
                // with exact byte length `byte_len`, preserving `val_type` (`REG_EXPAND_SZ` / `REG_SZ`).
                let set_status = unsafe {
                    RegSetValueExW(
                        hkey,
                        name_w.as_ptr(),
                        0,
                        val_type,
                        data_w.as_ptr().cast::<u8>(),
                        byte_len,
                    )
                };
                if set_status != ERROR_SUCCESS {
                    return Err(AppManagerError::Win32 {
                        op: "RegSetValueExW(Path)",
                        code: set_status,
                    });
                }
                true
            }
        };

        if changed && notify {
            broadcast_environment_change();
        }
        Ok(changed)
    }

    /// Returns `true` if `AgentAIProxy` currently owns proxy variables in `HKCU\Environment`.
    pub fn has_owned_proxy_env() -> Result<bool> {
        has_owned_proxy_env_at(USER_ENV_SUBKEY, OWNERSHIP_STATE_SUBKEY)
    }

    #[doc(hidden)]
    pub fn enable_selective_pac_at(
        internet_subkey: &str,
        state_subkey: &str,
        port: u16,
        notify: bool,
    ) -> Result<()> {
        if port == 0 {
            return Err(AppManagerError::InvalidInput(
                "PAC port must be non-zero".to_string(),
            ));
        }
        let pac_url = format!("http://127.0.0.1:{port}/proxy.pac");
        reg_write_sz(internet_subkey, VAL_AUTO_CONFIG_URL, &pac_url)?;
        reg_write_sz(state_subkey, VAL_OWNED_PAC_URL, &pac_url)?;
        if notify {
            notify_wininet_changed();
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn active_owned_pac_at(
        internet_subkey: &str,
        state_subkey: &str,
    ) -> Result<Option<String>> {
        let Some(owned) = reg_read_sz(state_subkey, VAL_OWNED_PAC_URL)? else {
            return Ok(None);
        };
        let Some(current) = reg_read_sz(internet_subkey, VAL_AUTO_CONFIG_URL)? else {
            return Ok(None);
        };
        if current == owned {
            Ok(Some(current))
        } else {
            Ok(None)
        }
    }

    #[doc(hidden)]
    pub fn disable_owned_pac_at(
        internet_subkey: &str,
        state_subkey: &str,
        notify: bool,
    ) -> Result<bool> {
        let Some(owned) = reg_read_sz(state_subkey, VAL_OWNED_PAC_URL)? else {
            return Ok(false);
        };
        let current = reg_read_sz(internet_subkey, VAL_AUTO_CONFIG_URL)?;
        let mut removed = false;
        if current.as_deref() == Some(owned.as_str()) {
            reg_delete_value(internet_subkey, VAL_AUTO_CONFIG_URL)?;
            removed = true;
        }
        reg_delete_value(state_subkey, VAL_OWNED_PAC_URL)?;
        if removed && notify {
            notify_wininet_changed();
        }
        Ok(removed)
    }

    #[doc(hidden)]
    pub fn set_user_proxy_env_at(
        env_subkey: &str,
        state_subkey: &str,
        port: u16,
        notify: bool,
    ) -> Result<()> {
        if port == 0 {
            return Err(AppManagerError::InvalidInput(
                "proxy env port must be non-zero".to_string(),
            ));
        }
        let proxy_val = format!("http://127.0.0.1:{port}");
        for var in PROXY_ENV_VARS {
            reg_write_sz(env_subkey, var, &proxy_val)?;
        }
        reg_write_sz(env_subkey, "NO_PROXY", OWNED_NO_PROXY)?;
        let already_owned_node_proxy = reg_read_sz(state_subkey, VAL_OWNED_NODE_USE_ENV_PROXY)?
            .as_deref()
            == Some(OWNED_NODE_USE_ENV_PROXY);
        if reg_read_sz(env_subkey, "NODE_USE_ENV_PROXY")?.is_none() || already_owned_node_proxy {
            reg_write_sz(env_subkey, "NODE_USE_ENV_PROXY", OWNED_NODE_USE_ENV_PROXY)?;
            reg_write_sz(
                state_subkey,
                VAL_OWNED_NODE_USE_ENV_PROXY,
                OWNED_NODE_USE_ENV_PROXY,
            )?;
        }
        reg_write_sz(state_subkey, VAL_OWNED_PROXY_ENV, &proxy_val)?;
        if notify {
            broadcast_environment_change();
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn has_owned_proxy_env_at(env_subkey: &str, state_subkey: &str) -> Result<bool> {
        let owned_proxy = reg_read_sz(state_subkey, VAL_OWNED_PROXY_ENV)?;
        let owned_node_proxy = reg_read_sz(state_subkey, VAL_OWNED_NODE_USE_ENV_PROXY)?;
        if owned_proxy.is_none() && owned_node_proxy.is_none() {
            return Ok(false);
        }
        if let Some(ref owned) = owned_proxy {
            for var in PROXY_ENV_VARS {
                if let Some(cur) = reg_read_sz(env_subkey, var)?
                    && cur == *owned
                {
                    return Ok(true);
                }
            }
            if let Some(cur_no_proxy) = reg_read_sz(env_subkey, "NO_PROXY")?
                && cur_no_proxy == OWNED_NO_PROXY
            {
                return Ok(true);
            }
        }
        Ok(
            owned_node_proxy.as_deref() == Some(OWNED_NODE_USE_ENV_PROXY)
                && reg_read_sz(env_subkey, "NODE_USE_ENV_PROXY")?.as_deref()
                    == Some(OWNED_NODE_USE_ENV_PROXY),
        )
    }

    #[doc(hidden)]
    pub fn clear_owned_proxy_env_at(
        env_subkey: &str,
        state_subkey: &str,
        notify: bool,
    ) -> Result<bool> {
        let owned_proxy = reg_read_sz(state_subkey, VAL_OWNED_PROXY_ENV)?;
        let owned_node_proxy = reg_read_sz(state_subkey, VAL_OWNED_NODE_USE_ENV_PROXY)?;
        if owned_proxy.is_none() && owned_node_proxy.is_none() {
            return Ok(false);
        }

        let mut removed_any = false;
        if let Some(ref owned) = owned_proxy {
            for var in PROXY_ENV_VARS {
                if let Some(cur) = reg_read_sz(env_subkey, var)?
                    && cur == *owned
                {
                    reg_delete_value(env_subkey, var)?;
                    removed_any = true;
                }
            }
            if let Some(cur_no_proxy) = reg_read_sz(env_subkey, "NO_PROXY")?
                && cur_no_proxy == OWNED_NO_PROXY
            {
                reg_delete_value(env_subkey, "NO_PROXY")?;
                removed_any = true;
            }
            reg_delete_value(state_subkey, VAL_OWNED_PROXY_ENV)?;
        }
        if let Some(owned_node) = owned_node_proxy {
            if owned_node == OWNED_NODE_USE_ENV_PROXY
                && reg_read_sz(env_subkey, "NODE_USE_ENV_PROXY")?.as_deref()
                    == Some(OWNED_NODE_USE_ENV_PROXY)
            {
                reg_delete_value(env_subkey, "NODE_USE_ENV_PROXY")?;
                removed_any = true;
            }
            reg_delete_value(state_subkey, VAL_OWNED_NODE_USE_ENV_PROXY)?;
        }

        if removed_any && notify {
            broadcast_environment_change();
        }
        Ok(removed_any)
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16()
            .filter(|&u| u != 0)
            .chain(std::iter::once(0))
            .collect()
    }

    fn to_wide_null_checked(s: &str) -> Result<Vec<u16>> {
        if s.contains('\0') {
            return Err(AppManagerError::InvalidInput(
                "registry string must not contain interior NUL bytes".to_string(),
            ));
        }
        Ok(s.encode_utf16().chain(std::iter::once(0)).collect())
    }

    const MAX_REG_READ_RETRIES: usize = 4;

    #[allow(unsafe_code)]
    fn reg_read_sz_from_handle(
        hkey: HKEY,
        name_w: &[u16],
        strict_string_type: bool,
    ) -> Result<Option<(String, u32)>> {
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
            return Err(AppManagerError::Win32 {
                op: "RegQueryValueExW(size)",
                code: size_status,
            });
        }
        if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
            if strict_string_type {
                return Err(AppManagerError::InvalidInput(format!(
                    "unexpected registry value type {val_type} (expected REG_SZ or REG_EXPAND_SZ)"
                )));
            }
            return Ok(None);
        }

        let mut cur_bytes = byte_len.max(2);
        for attempt in 0..MAX_REG_READ_RETRIES {
            let word_len = (cur_bytes as usize).div_ceil(2).max(1);
            let mut buf = vec![0u16; word_len];
            let mut actual_bytes =
                u32::try_from(buf.len() * std::mem::size_of::<u16>()).map_err(|_| {
                    AppManagerError::InvalidInput("registry value too large".to_string())
                })?;

            // SAFETY: `buf` is allocated with `actual_bytes` capacity matching `hkey` and `name_w`.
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
            if read_status == ERROR_MORE_DATA && attempt + 1 < MAX_REG_READ_RETRIES {
                cur_bytes = actual_bytes.max(cur_bytes.saturating_mul(2));
                continue;
            }
            if read_status != ERROR_SUCCESS {
                return Err(AppManagerError::Win32 {
                    op: "RegQueryValueExW",
                    code: read_status,
                });
            }
            if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
                if strict_string_type {
                    return Err(AppManagerError::InvalidInput(format!(
                        "unexpected registry value type {val_type} after read"
                    )));
                }
                return Ok(None);
            }

            let used_words = (actual_bytes as usize) / 2;
            let slice = &buf[..used_words.min(buf.len())];
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            return Ok(Some((String::from_utf16_lossy(&slice[..end]), val_type)));
        }

        Err(AppManagerError::Win32 {
            op: "RegQueryValueExW(ERROR_MORE_DATA)",
            code: ERROR_MORE_DATA,
        })
    }

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                close_reg_key(self.0);
            }
        }
    }

    #[allow(unsafe_code)]
    fn close_reg_key(hkey: HKEY) {
        // SAFETY: `hkey` is an owned handle opened by `RegOpenKeyExW` or `RegCreateKeyExW`.
        unsafe {
            let _ = RegCloseKey(hkey);
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn reg_write_sz(subkey: &str, value_name: &str, data: &str) -> Result<()> {
        let subkey_w = to_wide_null(subkey);
        let name_w = to_wide_null(value_name);
        let data_w = to_wide_null(data);
        let byte_len = u32::try_from(data_w.len() * std::mem::size_of::<u16>())
            .map_err(|_| AppManagerError::InvalidInput("registry string too long".to_string()))?;

        let mut hkey: HKEY = null_mut();
        // SAFETY: Null-terminated UTF-16 subkey under `HKEY_CURRENT_USER`; `hkey` receives
        // an owned registry key handle wrapped immediately in `RegKeyGuard`.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &raw mut hkey,
                null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            return Err(AppManagerError::Win32 {
                op: "RegCreateKeyExW",
                code: status,
            });
        }
        let _guard = RegKeyGuard(hkey);

        // SAFETY: `hkey` is open with `KEY_WRITE`, `name_w` is null-terminated UTF-16, and
        // `data_w` is valid for `byte_len` bytes including its null terminator.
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
        if set_status != ERROR_SUCCESS {
            return Err(AppManagerError::Win32 {
                op: "RegSetValueExW",
                code: set_status,
            });
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(crate) fn reg_read_sz(subkey: &str, value_name: &str) -> Result<Option<String>> {
        let subkey_w = to_wide_null_checked(subkey)?;
        let name_w = to_wide_null_checked(value_name)?;

        let mut hkey: HKEY = null_mut();
        // SAFETY: `subkey_w` is null-terminated UTF-16; `hkey` receives an owned handle wrapped in `RegKeyGuard`.
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_READ,
                &raw mut hkey,
            )
        };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_status != ERROR_SUCCESS {
            return Err(AppManagerError::Win32 {
                op: "RegOpenKeyExW",
                code: open_status,
            });
        }
        let _guard = RegKeyGuard(hkey);
        Ok(reg_read_sz_from_handle(hkey, &name_w, false)?.map(|(val, _)| val))
    }

    #[allow(unsafe_code)]
    pub(crate) fn reg_read_dword(subkey: &str, value_name: &str) -> Result<Option<u32>> {
        let subkey_w = to_wide_null(subkey);
        let name_w = to_wide_null(value_name);

        let mut hkey: HKEY = null_mut();
        // SAFETY: `subkey_w` is null-terminated UTF-16; `hkey` receives an owned handle wrapped in `RegKeyGuard`.
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_READ,
                &raw mut hkey,
            )
        };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if open_status != ERROR_SUCCESS {
            return Err(AppManagerError::Win32 {
                op: "RegOpenKeyExW",
                code: open_status,
            });
        }
        let _guard = RegKeyGuard(hkey);

        let mut val_type: u32 = 0;
        let mut value: u32 = 0;
        let mut byte_len: u32 = u32::try_from(std::mem::size_of::<u32>()).unwrap_or(4);
        // SAFETY: `value` is a 4-byte stack buffer sized to `byte_len`.
        let read_status = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null_mut(),
                &raw mut val_type,
                (&raw mut value).cast::<u8>(),
                &raw mut byte_len,
            )
        };
        if read_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if read_status != ERROR_SUCCESS {
            return Err(AppManagerError::Win32 {
                op: "RegQueryValueExW(dword)",
                code: read_status,
            });
        }
        if val_type != REG_DWORD || byte_len != 4 {
            return Ok(None);
        }
        Ok(Some(value))
    }

    #[allow(unsafe_code)]
    pub(crate) fn reg_delete_value(subkey: &str, value_name: &str) -> Result<()> {
        let subkey_w = to_wide_null(subkey);
        let name_w = to_wide_null(value_name);

        let mut hkey: HKEY = null_mut();
        // SAFETY: `subkey_w` is null-terminated UTF-16; `hkey` receives an owned handle wrapped in `RegKeyGuard`.
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_WRITE,
                &raw mut hkey,
            )
        };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if open_status != ERROR_SUCCESS {
            return Err(AppManagerError::Win32 {
                op: "RegOpenKeyExW",
                code: open_status,
            });
        }
        let _guard = RegKeyGuard(hkey);

        // SAFETY: `hkey` is open with `KEY_WRITE` and `name_w` is null-terminated UTF-16.
        let del_status = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
        if del_status != ERROR_SUCCESS && del_status != ERROR_FILE_NOT_FOUND {
            return Err(AppManagerError::Win32 {
                op: "RegDeleteValueW",
                code: del_status,
            });
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn notify_wininet_changed() {
        // SAFETY: `InternetSetOptionW` with `INTERNET_OPTION_SETTINGS_CHANGED` / `REFRESH`
        // takes null handle, null buffer, and zero length per WinINET documentation.
        unsafe {
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null(), 0);
        }
    }

    #[allow(unsafe_code)]
    fn broadcast_environment_change() {
        let env_w = to_wide_null("Environment");
        let mut result: usize = 0;
        // SAFETY: `env_w` is a valid null-terminated UTF-16 string pointer cast to `LPARAM`,
        // and `SendMessageTimeoutW` uses `SMTO_ABORTIFHUNG` with a short 150ms timeout so hung windows cannot stall recovery.
        unsafe {
            let _ = SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0 as WPARAM,
                env_w.as_ptr() as LPARAM,
                SMTO_ABORTIFHUNG,
                150,
                &raw mut result,
            );
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use serde::{Deserialize, Serialize};

    use crate::{AppManagerError, Result};

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    struct LinuxProxyState {
        owned_pac_url: Option<String>,
        owned_proxy_env: Option<String>,
        owned_gnome_mode: bool,
        #[serde(default)]
        prev_gnome_mode: Option<String>,
        #[serde(default)]
        prev_gnome_autoconfig_url: Option<String>,
        #[serde(default)]
        owned_kde_pac: bool,
    }

    fn state_path() -> Result<PathBuf> {
        let root = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            })
            .ok_or_else(|| AppManagerError::InvalidInput("HOME is not set".to_string()))?;
        Ok(root.join("AgentAIProxy").join("linux-proxy-state.json"))
    }

    fn load_state() -> LinuxProxyState {
        state_path()
            .ok()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    fn save_state(state: &LinuxProxyState) -> Result<()> {
        let path = state_path()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_vec_pretty(state)
            .map_err(|e| AppManagerError::InvalidInput(format!("state JSON error: {e}")))?;
        std::fs::write(&path, raw)?;
        Ok(())
    }

    fn env_d_dir() -> Result<PathBuf> {
        let root = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            })
            .ok_or_else(|| AppManagerError::InvalidInput("HOME is not set".to_string()))?;
        Ok(root.join("environment.d"))
    }

    fn gsettings_get(schema: &str, key: &str) -> Option<String> {
        let out = Command::new("gsettings")
            .args(["get", schema, key])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Some(raw.trim_matches('\'').to_string())
    }

    fn notify_kde_kio_reload() {
        let _ = Command::new("dbus-send")
            .args([
                "--type=signal",
                "/KIO/Scheduler",
                "org.kde.KIO.Scheduler.reparseSlaveConfiguration",
                "string:",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    pub fn enable_selective_pac(port: u16) -> Result<()> {
        if port == 0 {
            return Err(AppManagerError::InvalidInput(
                "port must be non-zero".into(),
            ));
        }
        let url = format!("http://127.0.0.1:{port}/proxy.pac");
        let mut st = load_state();
        if !st.owned_gnome_mode {
            st.prev_gnome_mode = gsettings_get("org.gnome.system.proxy", "mode");
            st.prev_gnome_autoconfig_url =
                gsettings_get("org.gnome.system.proxy", "autoconfig-url");
        }
        let gnome_ok = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", "auto"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if gnome_ok {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "autoconfig-url", &url])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            st.owned_gnome_mode = true;
        }
        // Best-effort KDE Plasma PAC config + DBus KIO reload
        for kw in ["kwriteconfig6", "kwriteconfig5"] {
            if Command::new(kw)
                .args([
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "ProxyType",
                    "2",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            {
                let _ = Command::new(kw)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "Proxy Config Script",
                        &url,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                st.owned_kde_pac = true;
                notify_kde_kio_reload();
                break;
            }
        }
        st.owned_pac_url = Some(url);
        save_state(&st)
    }

    pub fn disable_owned_pac() -> Result<bool> {
        disable_owned_pac_no_notify()
    }

    pub fn disable_owned_pac_no_notify() -> Result<bool> {
        let mut st = load_state();
        let owned_url = st.owned_pac_url.take();
        let had = owned_url.is_some();
        if st.owned_gnome_mode {
            let current_url = gsettings_get("org.gnome.system.proxy", "autoconfig-url");
            let still_ours = current_url.as_deref() == owned_url.as_deref()
                || current_url.as_deref().is_some_and(|u| {
                    u.starts_with("http://127.0.0.1:") && u.ends_with("/proxy.pac")
                });
            if still_ours {
                let restore_mode = st.prev_gnome_mode.as_deref().unwrap_or("none");
                let restore_url = st.prev_gnome_autoconfig_url.as_deref().unwrap_or("");
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy", "mode", restore_mode])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = Command::new("gsettings")
                    .args([
                        "set",
                        "org.gnome.system.proxy",
                        "autoconfig-url",
                        restore_url,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            st.owned_gnome_mode = false;
            st.prev_gnome_mode = None;
            st.prev_gnome_autoconfig_url = None;
        }
        if had || st.owned_kde_pac {
            for kw in ["kwriteconfig6", "kwriteconfig5"] {
                if Command::new(kw)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                        "0",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    notify_kde_kio_reload();
                    break;
                }
            }
            st.owned_kde_pac = false;
            let _ = save_state(&st);
        }
        Ok(had)
    }

    pub fn active_owned_pac() -> Result<Option<String>> {
        Ok(load_state().owned_pac_url)
    }

    pub fn set_user_proxy_env(port: u16) -> Result<()> {
        if port == 0 {
            return Err(AppManagerError::InvalidInput(
                "port must be non-zero".into(),
            ));
        }
        let url = format!("http://127.0.0.1:{port}");
        let dir = env_d_dir()?;
        std::fs::create_dir_all(&dir)?;
        let conf = dir.join("99-agentaiproxy.conf");
        let body = format!(
            "# Managed by AgentAIProxy\n\
             HTTP_PROXY={url}\n\
             HTTPS_PROXY={url}\n\
             ALL_PROXY={url}\n\
             http_proxy={url}\n\
             https_proxy={url}\n\
             all_proxy={url}\n\
             NO_PROXY=localhost,127.0.0.1,::1\n\
             no_proxy=localhost,127.0.0.1,::1\n\
             NODE_USE_ENV_PROXY=1\n"
        );
        std::fs::write(&conf, body)?;
        let mut st = load_state();
        st.owned_proxy_env = Some(url);
        save_state(&st)
    }

    pub fn clear_owned_proxy_env() -> Result<bool> {
        clear_owned_proxy_env_no_notify()
    }

    pub fn clear_owned_proxy_env_no_notify() -> Result<bool> {
        let mut st = load_state();
        let mut removed = st.owned_proxy_env.take().is_some();
        if let Ok(dir) = env_d_dir() {
            let conf = dir.join("99-agentaiproxy.conf");
            if conf.exists() {
                let _ = std::fs::remove_file(conf);
                removed = true;
            }
        }
        if removed {
            let _ = Command::new("systemctl")
                .args([
                    "--user",
                    "unset-environment",
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                    "NODE_USE_ENV_PROXY",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = save_state(&st);
        }
        Ok(removed)
    }

    pub fn has_owned_proxy_env() -> Result<bool> {
        Ok(load_state().owned_proxy_env.is_some())
    }

    pub fn update_user_path(shims_dir: &Path, prepend: bool) -> Result<bool> {
        let dir = env_d_dir()?;
        let conf = dir.join("98-agentaiproxy-path.conf");
        if prepend {
            std::fs::create_dir_all(&dir)?;
            let content = format!(
                "# Managed by AgentAIProxy\nPATH={}:$PATH\n",
                shims_dir.display()
            );
            std::fs::write(&conf, content)?;
            Ok(true)
        } else if conf.exists() {
            let _ = std::fs::remove_file(&conf);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(crate) fn reg_write_sz(_subkey: &str, _value_name: &str, _data: &str) -> Result<()> {
        Ok(())
    }

    pub(crate) fn reg_read_sz(_subkey: &str, _value_name: &str) -> Result<Option<String>> {
        Ok(None)
    }

    #[allow(dead_code)]
    pub(crate) fn reg_read_dword(_subkey: &str, _value_name: &str) -> Result<Option<u32>> {
        Ok(None)
    }

    pub(crate) fn reg_delete_value(_subkey: &str, _value_name: &str) -> Result<()> {
        Ok(())
    }
}

pub(crate) use imp::reg_read_dword;
pub use imp::{
    active_owned_pac, clear_owned_proxy_env, clear_owned_proxy_env_no_notify, disable_owned_pac,
    disable_owned_pac_no_notify, enable_selective_pac, has_owned_proxy_env, set_user_proxy_env,
    update_user_path,
};
#[cfg(windows)]
pub use imp::{
    active_owned_pac_at, clear_owned_proxy_env_at, disable_owned_pac_at, enable_selective_pac_at,
    has_owned_proxy_env_at, set_user_proxy_env_at, update_user_path_at,
};
pub(crate) use imp::{reg_delete_value, reg_read_sz, reg_write_sz};

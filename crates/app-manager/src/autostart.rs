use std::path::Path;

use crate::windows_pac::{reg_delete_value, reg_read_sz, reg_write_sz};
use crate::{AppManagerError, Result};

#[cfg(windows)]
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const RUN_VALUE_NAME: &str = "AgentAIProxy";
#[cfg(windows)]
const RUN_ONCE_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
#[cfg(windows)]
const BOOT_CLEANUP_VALUE_NAME: &str = "AgentAIProxyBootCleanup";

/// Builds the Windows Run command line for `AgentAIProxy.exe`.
pub fn build_autostart_command(exe_path: &Path, minimized: bool) -> Result<String> {
    let exe = exe_path.to_string_lossy();
    let trimmed = exe.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| matches!(c, '\0' | '\r' | '\n' | '"'))
    {
        return Err(AppManagerError::InvalidInput(
            "autostart executable path is empty or contains invalid characters".to_string(),
        ));
    }

    if minimized {
        Ok(format!("\"{trimmed}\" --autostart --minimized"))
    } else {
        Ok(format!("\"{trimmed}\" --autostart"))
    }
}

/// Enables or disables user autostart (Windows `HKCU\...\Run` or Linux `~/.config/autostart`).
#[cfg(windows)]
pub fn set_windows_autostart(enabled: bool, exe_path: &Path, minimized: bool) -> Result<bool> {
    set_windows_autostart_at(RUN_SUBKEY, RUN_VALUE_NAME, enabled, exe_path, minimized)
}

#[cfg(not(windows))]
pub fn set_windows_autostart(enabled: bool, exe_path: &Path, minimized: bool) -> Result<bool> {
    let dir = linux_autostart_dir()?;
    let desktop_path = dir.join("agentaiproxy.desktop");
    if enabled {
        let exec = build_autostart_command(exe_path, minimized)?;
        std::fs::create_dir_all(&dir)?;
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=AgentAIProxy\nExec={exec}\nX-GNOME-Autostart-enabled=true\nTerminal=false\n"
        );
        std::fs::write(&desktop_path, content)?;
        Ok(true)
    } else {
        if desktop_path.exists() {
            let _ = std::fs::remove_file(&desktop_path);
        }
        Ok(false)
    }
}

/// Checks whether user autostart is registered.
#[cfg(windows)]
pub fn is_windows_autostart_enabled() -> Result<bool> {
    is_windows_autostart_enabled_at(RUN_SUBKEY, RUN_VALUE_NAME)
}

#[cfg(not(windows))]
pub fn is_windows_autostart_enabled() -> Result<bool> {
    Ok(linux_autostart_dir()
        .map(|d| d.join("agentaiproxy.desktop").is_file())
        .unwrap_or(false))
}

#[cfg(not(windows))]
fn linux_autostart_dir() -> Result<std::path::PathBuf> {
    let root = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".config"))
        })
        .ok_or_else(|| AppManagerError::InvalidInput("HOME is not set".to_string()))?;
    Ok(root.join("autostart"))
}

/// Builds the `RunOnce` command line used to clean up stale system proxy settings after an
/// unclean shutdown (power loss, BSOD, or forced termination).
pub fn build_boot_proxy_cleanup_command(exe_path: &Path) -> Result<String> {
    let exe = exe_path.to_string_lossy();
    let trimmed = exe.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| matches!(c, '\0' | '\r' | '\n' | '"'))
    {
        return Err(AppManagerError::InvalidInput(
            "boot cleanup executable path is empty or contains invalid characters".to_string(),
        ));
    }
    Ok(format!("\"{trimmed}\" --recover-proxy-on-boot"))
}

/// Registers a per-user `HKCU\...\RunOnce` guard so stale `AgentAIProxy`-owned PAC or
/// `HKCU\Environment` proxy settings are automatically cleared on the next Windows login
/// if the system lost power or crashed before graceful shutdown ran.
#[cfg(windows)]
pub fn set_boot_proxy_cleanup_guard(exe_path: &Path) -> Result<()> {
    set_boot_proxy_cleanup_guard_at(RUN_ONCE_SUBKEY, BOOT_CLEANUP_VALUE_NAME, exe_path)
}

#[cfg(not(windows))]
pub fn set_boot_proxy_cleanup_guard(exe_path: &Path) -> Result<()> {
    let dir = linux_autostart_dir()?;
    std::fs::create_dir_all(&dir)?;
    let exec = build_boot_proxy_cleanup_command(exe_path)?;
    let content = format!(
        "[Desktop Entry]\nType=Application\nName=AgentAIProxy Boot Cleanup\nExec={exec}\nNoDisplay=true\nTerminal=false\n"
    );
    std::fs::write(dir.join("agentaiproxy-boot-cleanup.desktop"), content)?;
    Ok(())
}

/// Removes the per-user crash-recovery guard once system proxy settings have been cleanly disabled.
#[cfg(windows)]
pub fn clear_boot_proxy_cleanup_guard() -> Result<()> {
    clear_boot_proxy_cleanup_guard_at(RUN_ONCE_SUBKEY, BOOT_CLEANUP_VALUE_NAME)
}

#[cfg(not(windows))]
pub fn clear_boot_proxy_cleanup_guard() -> Result<()> {
    if let Ok(dir) = linux_autostart_dir() {
        let path = dir.join("agentaiproxy-boot-cleanup.desktop");
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn set_boot_proxy_cleanup_guard_at(
    subkey: &str,
    value_name: &str,
    exe_path: &Path,
) -> Result<()> {
    let cmd = build_boot_proxy_cleanup_command(exe_path)?;
    reg_write_sz(subkey, value_name, &cmd)
}

#[doc(hidden)]
pub fn clear_boot_proxy_cleanup_guard_at(subkey: &str, value_name: &str) -> Result<()> {
    reg_delete_value(subkey, value_name)
}

#[doc(hidden)]
pub fn set_windows_autostart_at(
    subkey: &str,
    value_name: &str,
    enabled: bool,
    exe_path: &Path,
    minimized: bool,
) -> Result<bool> {
    if enabled {
        let cmd = build_autostart_command(exe_path, minimized)?;
        reg_write_sz(subkey, value_name, &cmd)?;
        Ok(true)
    } else {
        reg_delete_value(subkey, value_name)?;
        Ok(false)
    }
}

#[doc(hidden)]
pub fn is_windows_autostart_enabled_at(subkey: &str, value_name: &str) -> Result<bool> {
    Ok(reg_read_sz(subkey, value_name)?.is_some_and(|val| !val.trim().is_empty()))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteKeyW};

    #[allow(unsafe_code)]
    fn delete_test_subkey(subkey: &str) {
        let w: Vec<u16> = OsStr::new(subkey)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `w` is NUL-terminated UTF-16 under `HKEY_CURRENT_USER` in test cleanup.
        unsafe {
            let _ = RegDeleteKeyW(HKEY_CURRENT_USER, w.as_ptr());
        }
    }

    #[test]
    fn build_autostart_command_formats_and_validates_paths() {
        let exe = Path::new(r"C:\Apps\AgentAIProxy\AgentAIProxy.exe");
        assert_eq!(
            build_autostart_command(exe, true).unwrap(),
            r#""C:\Apps\AgentAIProxy\AgentAIProxy.exe" --autostart --minimized"#
        );
        assert_eq!(
            build_autostart_command(exe, false).unwrap(),
            r#""C:\Apps\AgentAIProxy\AgentAIProxy.exe" --autostart"#
        );

        assert!(build_autostart_command(Path::new(""), true).is_err());
        assert!(build_autostart_command(Path::new("bad\"path.exe"), true).is_err());
        assert!(build_autostart_command(Path::new("bad\npath.exe"), false).is_err());
    }

    #[test]
    fn registry_autostart_roundtrips_on_isolated_subkey() {
        let subkey = format!(
            r"Software\AgentAIProxy\TestAutostart-{}",
            std::process::id()
        );
        let val_name = "AgentAIProxy";
        let exe = Path::new(r"C:\Apps\AgentAIProxy\AgentAIProxy.exe");

        assert!(!is_windows_autostart_enabled_at(&subkey, val_name).unwrap());

        assert!(set_windows_autostart_at(&subkey, val_name, true, exe, true).unwrap());
        assert!(is_windows_autostart_enabled_at(&subkey, val_name).unwrap());
        assert_eq!(
            reg_read_sz(&subkey, val_name).unwrap().as_deref(),
            Some(r#""C:\Apps\AgentAIProxy\AgentAIProxy.exe" --autostart --minimized"#)
        );

        assert!(set_windows_autostart_at(&subkey, val_name, true, exe, false).unwrap());
        assert_eq!(
            reg_read_sz(&subkey, val_name).unwrap().as_deref(),
            Some(r#""C:\Apps\AgentAIProxy\AgentAIProxy.exe" --autostart"#)
        );

        assert!(!set_windows_autostart_at(&subkey, val_name, false, exe, false).unwrap());
        assert!(!is_windows_autostart_enabled_at(&subkey, val_name).unwrap());

        delete_test_subkey(&subkey);
    }

    #[test]
    fn boot_proxy_cleanup_guard_roundtrips_on_isolated_subkey() {
        let subkey = format!(
            r"Software\AgentAIProxy\TestBootCleanup-{}",
            std::process::id()
        );
        let val_name = "AgentAIProxyBootCleanup";
        let exe = Path::new(r"C:\Apps\AgentAIProxy\AgentAIProxy.exe");

        assert!(reg_read_sz(&subkey, val_name).unwrap().is_none());

        set_boot_proxy_cleanup_guard_at(&subkey, val_name, exe).unwrap();
        assert_eq!(
            reg_read_sz(&subkey, val_name).unwrap().as_deref(),
            Some(r#""C:\Apps\AgentAIProxy\AgentAIProxy.exe" --recover-proxy-on-boot"#)
        );

        clear_boot_proxy_cleanup_guard_at(&subkey, val_name).unwrap();
        assert!(reg_read_sz(&subkey, val_name).unwrap().is_none());

        // Idempotent second clear
        clear_boot_proxy_cleanup_guard_at(&subkey, val_name).unwrap();
        delete_test_subkey(&subkey);
    }
}

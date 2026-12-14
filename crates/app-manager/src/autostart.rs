use std::path::Path;

use crate::windows_pac::{reg_delete_value, reg_read_sz, reg_write_sz};
use crate::{AppManagerError, Result};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "AgentAIProxy";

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

/// Enables or disables `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AgentAIProxy`
/// using native Win32 Registry APIs (without UAC).
pub fn set_windows_autostart(enabled: bool, exe_path: &Path, minimized: bool) -> Result<bool> {
    set_windows_autostart_at(RUN_SUBKEY, RUN_VALUE_NAME, enabled, exe_path, minimized)
}

/// Checks whether `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AgentAIProxy` is registered.
pub fn is_windows_autostart_enabled() -> Result<bool> {
    is_windows_autostart_enabled_at(RUN_SUBKEY, RUN_VALUE_NAME)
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

#[cfg(test)]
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
}

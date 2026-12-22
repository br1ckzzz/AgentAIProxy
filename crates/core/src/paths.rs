use std::path::PathBuf;

use crate::{CoreError, Result};

const APP_DIR_NAME: &str = "AgentAIProxy";

/// Canonical Windows directory layout for AgentAIProxy across user, local, and elevated boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    /// `%APPDATA%\AgentAIProxy` — user config, DPAPI secrets, tunnel cache, app backups, logs.
    pub config_dir: PathBuf,
    /// `%LOCALAPPDATA%\AgentAIProxy` — unprivileged sidecars (`xray.exe`) and console shims.
    pub data_dir: PathBuf,
    /// `%ProgramData%\AgentAIProxy` — Admin-ACL'd elevated binaries (`wintun.dll`, `winws`) & DNS backups.
    pub program_data_dir: PathBuf,
}

impl AppPaths {
    /// Resolves standard platform directories from environment variables.
    #[cfg(windows)]
    pub fn resolve() -> Result<Self> {
        let appdata = env_path("APPDATA")?;
        let local_appdata = env_path("LOCALAPPDATA")?;
        let program_data = std::env::var_os("ProgramData")
            .or_else(|| std::env::var_os("PROGRAMDATA"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));

        Ok(Self::from_roots(
            appdata.join(APP_DIR_NAME),
            local_appdata.join(APP_DIR_NAME),
            program_data.join(APP_DIR_NAME),
        ))
    }

    /// Resolves XDG Base Directory paths on Linux/Unix.
    #[cfg(not(windows))]
    pub fn resolve() -> Result<Self> {
        let home = env_path("HOME").unwrap_or_else(|_| PathBuf::from("/tmp"));
        let config_root = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let data_root = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local").join("share"));
        let program_data = PathBuf::from("/var/lib");

        Ok(Self::from_roots(
            config_root.join(APP_DIR_NAME),
            data_root.join(APP_DIR_NAME),
            program_data.join(APP_DIR_NAME),
        ))
    }

    /// Constructs `AppPaths` from explicit directory roots (useful in tests).
    pub fn from_roots(config_dir: PathBuf, data_dir: PathBuf, program_data_dir: PathBuf) -> Self {
        Self {
            config_dir,
            data_dir,
            program_data_dir,
        }
    }

    /// Ensures user-writable directories exist (`config_dir`, `data_dir`, `logs`, `app-backups`, `bin`, `shims`).
    pub fn ensure_user_dirs(&self) -> Result<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.logs_dir(),
            &self.app_backups_dir(),
            &self.local_bin_dir(),
            &self.shims_dir(),
        ] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(())
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(crate::config::CONFIG_FILE_NAME)
    }

    pub fn secrets_file(&self) -> PathBuf {
        self.config_dir.join("secrets.dpapi.json")
    }

    pub fn tunnel_cache_file(&self) -> PathBuf {
        self.config_dir.join("tunnel-cache.json")
    }

    pub fn dns_rules_file(&self) -> PathBuf {
        self.config_dir.join("dns-rules.json")
    }

    pub fn install_path_file(&self) -> PathBuf {
        self.config_dir.join("install-path.txt")
    }

    pub fn app_backups_dir(&self) -> PathBuf {
        self.config_dir.join("app-backups")
    }

    pub fn logs_dir(&self) -> PathBuf {
        self.config_dir.join("logs")
    }

    pub fn local_bin_dir(&self) -> PathBuf {
        self.data_dir.join("bin")
    }

    pub fn shims_dir(&self) -> PathBuf {
        self.data_dir.join("shims")
    }

    pub fn elevated_bin_dir(&self) -> PathBuf {
        self.program_data_dir.join("bin")
    }

    pub fn dns_backups_dir(&self) -> PathBuf {
        self.program_data_dir.join("dns-backups")
    }
}

fn env_path(key: &str) -> Result<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| CoreError::MissingEnv(key.to_string()))
}

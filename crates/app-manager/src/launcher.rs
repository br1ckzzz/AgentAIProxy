use std::collections::BTreeMap;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{AppEntry, AppFamily, AppManagerError, Result};

const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

/// Concrete command, arguments, and environment prepared for launching an app via the local bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<PathBuf>,
}

/// Result of launching an app via `launch_with_options`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchOutcome {
    pub pid: u32,
    pub exit_code: Option<i32>,
}

/// Returns `true` for Chromium/Electron/WebView2 desktop apps that accept `--proxy-server=...`.
pub fn uses_chromium_proxy_flag(app: &AppEntry) -> bool {
    if app.is_cli {
        return false;
    }
    matches!(
        app.family,
        AppFamily::Antigravity
            | AppFamily::VsCode
            | AppFamily::Cursor
            | AppFamily::Windsurf
            | AppFamily::Vscodium
            | AppFamily::Claude
            | AppFamily::Gemini
            | AppFamily::Codex
    )
}

/// Builds the exact command, proxy flags, and environment variables for launching `app`.
pub fn build_launch_spec(
    app: &AppEntry,
    bridge_port: u16,
    extra_args: &[String],
) -> Result<LaunchSpec> {
    if bridge_port == 0 {
        return Err(AppManagerError::InvalidInput(
            "bridge_port must be non-zero".to_string(),
        ));
    }

    let exe = app.exe_path.as_ref().ok_or_else(|| {
        AppManagerError::InvalidInput(format!("app `{}` has no executable path", app.id))
    })?;

    let proxy_url = format!("http://127.0.0.1:{bridge_port}");
    let no_proxy = "localhost,127.0.0.1,::1".to_string();

    let use_chromium_flag = uses_chromium_proxy_flag(app);
    let skip_env_proxy = app.chromium_flag_only && use_chromium_flag;

    let mut env = BTreeMap::new();
    if !skip_env_proxy {
        env.insert("HTTP_PROXY".to_string(), proxy_url.clone());
        env.insert("HTTPS_PROXY".to_string(), proxy_url.clone());
        env.insert("ALL_PROXY".to_string(), proxy_url.clone());
        env.insert("http_proxy".to_string(), proxy_url.clone());
        env.insert("https_proxy".to_string(), proxy_url.clone());
        env.insert("all_proxy".to_string(), proxy_url.clone());
        env.insert("NO_PROXY".to_string(), no_proxy.clone());
        env.insert("no_proxy".to_string(), no_proxy);
        env.insert("NODE_USE_ENV_PROXY".to_string(), "1".to_string());
    }

    let mut target_args = Vec::new();
    if use_chromium_flag {
        target_args.push(format!("--proxy-server={proxy_url}"));
    }
    target_args.extend(extra_args.iter().cloned());

    let is_batch = exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"));

    let (program, args) = if is_batch {
        let comspec = std::env::var_os("ComSpec")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let mut cmd_args = vec!["/c".to_string(), exe.to_string_lossy().into_owned()];
        cmd_args.extend(target_args);
        (comspec, cmd_args)
    } else {
        (exe.clone(), target_args)
    };

    // Preserve caller working directory for CLI shims; keep executable dir for GUI apps.
    let working_dir = if app.is_cli {
        None
    } else {
        exe.parent().map(PathBuf::from)
    };

    Ok(LaunchSpec {
        program,
        args,
        env,
        working_dir,
    })
}

/// Builds a quoted `cmd.exe /d /k` command string (`"call \"<exe>\" ..."`) so spaces
/// in paths/args work and the console window stays open if an interactive CLI errors out.
pub fn build_interactive_cli_console_command(exe: &Path, extra_args: &[String]) -> String {
    let mut inner = format!("call \"{}\"", exe.to_string_lossy());
    for arg in extra_args {
        inner.push(' ');
        if arg.is_empty()
            || arg
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '&' | '|' | '<' | '>' | '^'))
        {
            let escaped = arg.replace('"', "\\\"");
            inner.push('"');
            inner.push_str(&escaped);
            inner.push('"');
        } else {
            inner.push_str(arg);
        }
    }
    format!("\"{inner}\"")
}

/// Spawns `app` configured to route through `127.0.0.1:<bridge_port>`, returning its PID.
pub fn launch_via_proxy(app: &AppEntry, bridge_port: u16) -> Result<u32> {
    let outcome = launch_with_options(app, bridge_port, &[], false)?;
    Ok(outcome.pid)
}

/// Spawns `app` with optional forwarded CLI arguments and stdio inheritance.
///
/// When `wait_for_exit` is `true` (typically for interactive CLI tools), inherits stdio
/// and waits for the child process to exit, returning its exit code.
pub fn launch_with_options(
    app: &AppEntry,
    bridge_port: u16,
    extra_args: &[String],
    wait_for_exit: bool,
) -> Result<LaunchOutcome> {
    let spec = build_launch_spec(app, bridge_port, extra_args)?;

    if !wait_for_exit && app.is_cli {
        let exe = app.exe_path.as_ref().ok_or_else(|| {
            AppManagerError::InvalidInput(format!("app `{}` has no executable path", app.id))
        })?;
        let comspec = std::env::var_os("ComSpec")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let mut cmd = Command::new(&comspec);
        cmd.args(["/d", "/k"]);
        cmd.raw_arg(build_interactive_cli_console_command(exe, extra_args));
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if let Some(home) = std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
        {
            cmd.current_dir(home);
        }
        cmd.creation_flags(CREATE_NEW_CONSOLE);
        let child = cmd.spawn().map_err(|e| {
            AppManagerError::Process(format!(
                "failed to launch interactive console for `{}` via `{}`: {e}",
                app.id,
                comspec.display()
            ))
        })?;
        return Ok(LaunchOutcome {
            pid: child.id(),
            exit_code: None,
        });
    }

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    if let Some(dir) = &spec.working_dir
        && dir.is_dir()
    {
        cmd.current_dir(dir);
    }

    if wait_for_exit {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().map_err(|e| {
            AppManagerError::Process(format!(
                "failed to launch `{}`: {e}",
                spec.program.display()
            ))
        })?;
        let pid = child.id();
        let status = child.wait().map_err(|e| {
            AppManagerError::Process(format!("failed waiting for `{}`: {e}", app.id))
        })?;
        Ok(LaunchOutcome {
            pid,
            exit_code: status.code(),
        })
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn().map_err(|e| {
            AppManagerError::Process(format!(
                "failed to launch `{}`: {e}",
                spec.program.display()
            ))
        })?;
        Ok(LaunchOutcome {
            pid: child.id(),
            exit_code: None,
        })
    }
}

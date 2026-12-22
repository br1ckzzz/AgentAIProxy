use std::collections::BTreeMap;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{AppEntry, AppFamily, AppManagerError, Result};

#[cfg(windows)]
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
        if let Some((node_exe, script_path)) = resolve_npm_cmd_to_node(exe) {
            let mut node_args = Vec::with_capacity(1 + target_args.len());
            node_args.push(script_path.to_string_lossy().into_owned());
            node_args.extend(target_args);
            (node_exe, node_args)
        } else {
            validate_cmd_arg(&exe.to_string_lossy(), "batch executable path")?;
            for arg in &target_args {
                validate_cmd_arg(arg, "batch CLI argument")?;
            }
            let comspec = std::env::var_os("ComSpec")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
            let mut cmd_args = vec!["/c".to_string(), exe.to_string_lossy().into_owned()];
            cmd_args.extend(target_args);
            (comspec, cmd_args)
        }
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

fn has_unsafe_cmd_chars(value: &str) -> bool {
    value.chars().any(|c| {
        matches!(
            c,
            '\r' | '\n' | '\0' | '"' | '%' | '!' | '&' | '|' | '<' | '>' | '^'
        )
    })
}

fn validate_cmd_arg(value: &str, label: &str) -> Result<()> {
    if has_unsafe_cmd_chars(value) {
        return Err(AppManagerError::InvalidInput(format!(
            "{label} contains disallowed cmd.exe shell metacharacters or control characters"
        )));
    }
    Ok(())
}

fn sanitize_cmd_token(value: &str) -> String {
    value
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\r' | '\n' | '\0' | '"' | '%' | '!' | '&' | '|' | '<' | '>' | '^'
            )
        })
        .collect()
}

fn find_exe_in_path(exe_name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Resolves standard npm-generated `.cmd` shims (`"%dp0%\node_modules\...\cli.js"`) to
/// `(node.exe, script_path)` so they can be executed directly without `cmd.exe`.
fn resolve_npm_cmd_to_node(exe: &Path) -> Option<(PathBuf, PathBuf)> {
    let meta = std::fs::metadata(exe).ok()?;
    if !meta.is_file() || meta.len() > 16 * 1024 {
        return None;
    }
    let content = std::fs::read_to_string(exe).ok()?;
    let parent = exe.parent()?;

    let lower = content.to_ascii_lowercase();
    let mut search_from = 0usize;
    let mut script_rel: Option<String> = None;
    while let Some(pos) = lower[search_from..].find("dp0%\\") {
        let after_marker = search_from + pos + "dp0%\\".len();
        let rest = &content[after_marker..];
        let end = rest.find(['"', '\r', '\n']).unwrap_or(rest.len());
        let candidate = rest[..end].trim();
        let cand_lower = candidate.to_ascii_lowercase();
        if (cand_lower.ends_with(".js")
            || cand_lower.ends_with(".cjs")
            || cand_lower.ends_with(".mjs"))
            && !candidate.contains("..")
            && !candidate.contains('%')
            && !candidate.chars().any(|c| c.is_control())
        {
            script_rel = Some(candidate.to_string());
            break;
        }
        search_from = after_marker;
    }

    let script_path = parent.join(script_rel?);
    if !script_path.is_file() {
        return None;
    }
    let local_node = parent.join("node.exe");
    let node_exe = if local_node.is_file() {
        local_node
    } else {
        find_exe_in_path("node.exe")?
    };
    Some((node_exe, script_path))
}

/// Builds a quoted `cmd.exe /d /k` command string (`"call \"<exe>\" ..."`) so spaces
/// in paths/args work and the console window stays open if an interactive CLI errors out.
pub fn build_interactive_cli_console_command(exe: &Path, extra_args: &[String]) -> String {
    let clean_exe = sanitize_cmd_token(&exe.to_string_lossy());
    let mut inner = format!("call \"{clean_exe}\"");
    for arg in extra_args {
        let clean = sanitize_cmd_token(arg);
        inner.push(' ');
        if clean.is_empty() || clean.chars().any(char::is_whitespace) {
            inner.push('"');
            inner.push_str(&clean);
            inner.push('"');
        } else {
            inner.push_str(&clean);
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

    #[cfg(windows)]
    if !wait_for_exit && app.is_cli {
        let exe = app.exe_path.as_ref().ok_or_else(|| {
            AppManagerError::InvalidInput(format!("app `{}` has no executable path", app.id))
        })?;
        validate_cmd_arg(&exe.to_string_lossy(), "CLI executable path")?;
        for arg in extra_args {
            validate_cmd_arg(arg, "CLI argument")?;
        }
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

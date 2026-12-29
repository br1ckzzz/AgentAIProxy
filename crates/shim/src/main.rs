#![deny(unsafe_code)]

mod process_wait;

use std::fs::OpenOptions;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use agent_ai_proxy_app_manager::{
    AppEntry, apply_app_overrides, launch_with_options, load_app_overrides_file,
    load_custom_apps_file, scan_installed_apps,
};
use agent_ai_proxy_core::{AppPaths, ConfigStore};

const DEFAULT_BRIDGE_PORT: u16 = 18080;
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(3);
const BOOTSTRAP_POLL_INTERVAL: Duration = Duration::from_millis(100);
const PARENT_EXIT_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const GUI_BINARY_NAME: &str = "AgentAIProxy.exe";
#[cfg(not(windows))]
const GUI_BINARY_NAME: &str = "AgentAIProxy";

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ShimCommand {
    Launch {
        app_id: String,
        args: Vec<String>,
    },
    ApplyUpdate {
        staging_dir: PathBuf,
        install_dir: PathBuf,
        parent_pid: u32,
    },
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse_cli_args(&args) {
        Ok(ShimCommand::Launch { app_id, args }) => match run_launch(&app_id, &args) {
            Ok(code) => ExitCode::from(map_child_exit_code(code)),
            Err(err) => {
                eprintln!("agent-ai-shim launch error: {err}");
                ExitCode::from(1)
            }
        },
        Ok(ShimCommand::ApplyUpdate {
            staging_dir,
            install_dir,
            parent_pid,
        }) => match run_apply_update(&staging_dir, &install_dir, parent_pid) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("agent-ai-shim update error: {err}");
                ExitCode::from(1)
            }
        },
        Err(err) => {
            eprintln!("agent-ai-shim: {err}");
            eprintln!(
                "Usage:\n  agent-ai-shim --launch <app_id> [-- <args...>]\n  agent-ai-shim --apply-update <staging_dir> <install_dir> <parent_pid>"
            );
            ExitCode::from(2)
        }
    }
}

fn map_child_exit_code(code: i32) -> u8 {
    if code == 0 {
        0
    } else if (1..=255).contains(&code) {
        code as u8
    } else {
        1
    }
}

fn parse_cli_args(args: &[String]) -> Result<ShimCommand, String> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err("missing command flag".to_string());
    };

    match first {
        "--launch" => {
            let Some(app_id) = args.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()) else {
                return Err("missing <app_id> after --launch".to_string());
            };
            let rest = &args[2..];
            let forwarded = if rest.first().map(String::as_str) == Some("--") {
                rest[1..].to_vec()
            } else {
                rest.to_vec()
            };
            Ok(ShimCommand::Launch {
                app_id: app_id.to_string(),
                args: forwarded,
            })
        }
        "--apply-update" => {
            if args.len() != 4 {
                return Err(
                    "--apply-update requires <staging_dir> <install_dir> <parent_pid>".to_string(),
                );
            }
            let staging_dir = PathBuf::from(&args[1]);
            let install_dir = PathBuf::from(&args[2]);
            let parent_pid: u32 = args[3]
                .trim()
                .parse()
                .map_err(|_| format!("invalid parent_pid `{}`", args[3]))?;
            if parent_pid == 0 {
                return Err("parent_pid must be non-zero".to_string());
            }
            Ok(ShimCommand::ApplyUpdate {
                staging_dir,
                install_dir,
                parent_pid,
            })
        }
        other => Err(format!("unknown flag `{other}`")),
    }
}

fn run_launch(app_id: &str, forwarded_args: &[String]) -> Result<i32, String> {
    let paths = AppPaths::resolve().map_err(|e| format!("failed to resolve AppPaths: {e}"))?;
    let _ = ConfigStore::new(paths.config_dir.clone()).load_or_default();

    let bridge_port = resolve_bridge_port(&paths.config_dir);
    let install_dir = resolve_install_dir(&paths.install_path_file());
    ensure_bridge_running(bridge_port, install_dir.as_deref());

    let app = resolve_launch_app_entry(&paths.config_dir, app_id)?;

    let outcome = launch_with_options(&app, bridge_port, forwarded_args, app.is_cli)
        .map_err(|e| format!("failed to launch `{app_id}`: {e}"))?;

    Ok(outcome.exit_code.unwrap_or(0))
}

fn resolve_launch_app_entry(config_dir: &Path, app_id: &str) -> Result<AppEntry, String> {
    let custom_apps = load_custom_apps_file(&config_dir.join("custom-apps.json"));
    let overrides = load_app_overrides_file(&config_dir.join("app-overrides.json"));
    let apps = apply_app_overrides(scan_installed_apps(&custom_apps), &overrides);
    apps.into_iter()
        .find(|entry| entry.id.eq_ignore_ascii_case(app_id))
        .ok_or_else(|| format!("application `{app_id}` is not registered or installed"))
}

fn resolve_bridge_port(config_dir: &Path) -> u16 {
    let port_file = config_dir.join("bridge-port.txt");
    if let Ok(raw) = std::fs::read_to_string(&port_file)
        && let Ok(port) = raw.trim().parse::<u16>()
        && port > 0
    {
        return port;
    }
    DEFAULT_BRIDGE_PORT
}

fn resolve_install_dir(install_path_file: &Path) -> Option<PathBuf> {
    if let Ok(raw) = std::fs::read_to_string(install_path_file) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate.is_dir() {
                return Some(candidate);
            }
            if candidate.is_file()
                && let Some(parent) = candidate.parent()
            {
                return Some(parent.to_path_buf());
            }
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
}

fn is_bridge_listening(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
}

fn ensure_bridge_running(bridge_port: u16, install_dir: Option<&Path>) {
    if is_bridge_listening(bridge_port) {
        return;
    }

    let Some(dir) = install_dir else {
        return;
    };
    let gui_exe = dir.join(GUI_BINARY_NAME);
    if !gui_exe.is_file() {
        return;
    }

    let mut cmd = Command::new(&gui_exe);
    cmd.arg("--minimized")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    if cmd.spawn().is_err() {
        return;
    }

    let deadline = Instant::now() + BOOTSTRAP_TIMEOUT;
    while Instant::now() < deadline {
        if is_bridge_listening(bridge_port) {
            return;
        }
        std::thread::sleep(BOOTSTRAP_POLL_INTERVAL);
    }
}

fn run_apply_update(staging_dir: &Path, install_dir: &Path, parent_pid: u32) -> Result<(), String> {
    process_wait::wait_for_pid_exit(parent_pid, PARENT_EXIT_TIMEOUT)?;
    apply_staged_update(staging_dir, install_dir)?;
    cleanup_staging_dir(staging_dir);

    let relaunch_exe = install_dir.join(GUI_BINARY_NAME);
    if relaunch_exe.is_file() {
        let mut cmd = Command::new(&relaunch_exe);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = cmd.spawn();
    }

    Ok(())
}

fn cleanup_staging_dir(staging_dir: &Path) {
    let parent_is_staging = staging_dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.starts_with("staging-"));

    let _ = std::fs::remove_dir_all(staging_dir);
    if parent_is_staging && let Some(parent) = staging_dir.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

fn apply_staged_update(staging_dir: &Path, install_dir: &Path) -> Result<(), String> {
    if !staging_dir.is_dir() {
        return Err(format!(
            "staging directory `{}` does not exist",
            staging_dir.display()
        ));
    }
    if !install_dir.is_dir() {
        return Err(format!(
            "install directory `{}` does not exist",
            install_dir.display()
        ));
    }

    let mut rel_files = Vec::new();
    collect_relative_files(staging_dir, Path::new(""), &mut rel_files)?;
    if rel_files.is_empty() {
        return Err("staging directory contains no update files".to_string());
    }

    let pid = std::process::id();
    let mut swapped: Vec<(PathBuf, Option<PathBuf>)> = Vec::with_capacity(rel_files.len());

    for rel in &rel_files {
        validate_relative_path(rel)?;
        let src = staging_dir.join(rel);
        let dest = install_dir.join(rel);
        let Some(parent) = dest.parent() else {
            return Err(format!("invalid destination path `{}`", dest.display()));
        };
        std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = dest
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("update.bin");
        let tmp_new = parent.join(format!(".{file_name}.new.{pid}.{seq}"));

        if let Err(err) = copy_and_sync(&src, &tmp_new) {
            let _ = std::fs::remove_file(&tmp_new);
            rollback_swapped(&swapped);
            return Err(err);
        }

        let prev_backup = if dest.exists() {
            let backup_path = parent.join(format!(".{file_name}.prev.{pid}.{seq}"));
            if let Err(err) = std::fs::rename(&dest, &backup_path) {
                let _ = std::fs::remove_file(&tmp_new);
                rollback_swapped(&swapped);
                return Err(format!(
                    "failed to move existing `{}` aside: {err}",
                    dest.display()
                ));
            }
            Some(backup_path)
        } else {
            None
        };

        if let Err(err) = std::fs::rename(&tmp_new, &dest) {
            let _ = std::fs::remove_file(&tmp_new);
            if let Some(bak) = &prev_backup {
                let _ = std::fs::rename(bak, &dest);
            }
            rollback_swapped(&swapped);
            return Err(format!(
                "failed to place staged file `{}`: {err}",
                dest.display()
            ));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if is_unix_executable_name(file_name) {
                0o755
            } else {
                std::fs::metadata(&src)
                    .map(|m| m.permissions().mode() & 0o777)
                    .ok()
                    .filter(|&m| m != 0)
                    .unwrap_or(0o644)
            };
            let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(mode));
        }

        swapped.push((dest, prev_backup));
    }

    for (_dest, prev) in swapped {
        if let Some(bak) = prev {
            // Best-effort cleanup; if `agent-ai-shim.exe` itself was replaced while running,
            // Windows retains the renamed `.prev` file until process exit.
            let _ = std::fs::remove_file(bak);
        }
    }

    Ok(())
}

#[cfg(any(unix, test))]
fn is_unix_executable_name(file_name: &str) -> bool {
    matches!(
        file_name,
        "AgentAIProxy"
            | "AgentAIProxy-Recovery"
            | "agent-ai-proxy"
            | "agent-ai-shim"
            | "agent-ai-elevated-helper"
            | "agent-ai-recovery"
            | "xray"
            | "wireproxy"
            | "usque"
    ) || file_name.ends_with(".sh")
}

fn rollback_swapped(swapped: &[(PathBuf, Option<PathBuf>)]) {
    for (dest, prev) in swapped.iter().rev() {
        let _ = std::fs::remove_file(dest);
        if let Some(bak) = prev {
            let _ = std::fs::rename(bak, dest);
        }
    }
}

fn copy_and_sync(src: &Path, dest: &Path) -> Result<(), String> {
    let bytes = std::fs::read(src)
        .map_err(|e| format!("failed reading staged `{}`: {e}", src.display()))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| format!("failed creating temp `{}`: {e}", dest.display()))?;
    file.write_all(&bytes)
        .map_err(|e| format!("failed writing temp `{}`: {e}", dest.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed syncing temp `{}`: {e}", dest.display()))?;
    Ok(())
}

fn collect_relative_files(base: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let current = base.join(rel);
    let entries = std::fs::read_dir(&current)
        .map_err(|e| format!("failed reading `{}`: {e}", current.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry failed: {e}"))?;
        let next_rel = rel.join(entry.file_name());
        let path = entry.path();
        if path.is_dir() {
            collect_relative_files(base, &next_rel, out)?;
        } else if path.is_file() {
            out.push(next_rel);
        }
    }
    Ok(())
}

fn validate_relative_path(rel: &Path) -> Result<(), String> {
    if rel.as_os_str().is_empty() {
        return Err("empty relative path in staging directory".to_string());
    }
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "disallowed path component in staged path `{}`",
                    rel.display()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_launch_with_and_without_separator() {
        assert_eq!(
            parse_cli_args(&[
                "--launch".into(),
                "codex-cli".into(),
                "--".into(),
                "--model".into(),
                "gpt-5".into(),
            ])
            .unwrap(),
            ShimCommand::Launch {
                app_id: "codex-cli".into(),
                args: vec!["--model".into(), "gpt-5".into()],
            }
        );

        assert_eq!(
            parse_cli_args(&["--launch".into(), "vscode".into(), "--new-window".into()]).unwrap(),
            ShimCommand::Launch {
                app_id: "vscode".into(),
                args: vec!["--new-window".into()],
            }
        );
    }

    #[test]
    fn cli_parses_apply_update_and_rejects_invalid() {
        assert_eq!(
            parse_cli_args(&[
                "--apply-update".into(),
                r"C:\stage".into(),
                r"C:\app".into(),
                "4242".into(),
            ])
            .unwrap(),
            ShimCommand::ApplyUpdate {
                staging_dir: PathBuf::from(r"C:\stage"),
                install_dir: PathBuf::from(r"C:\app"),
                parent_pid: 4242,
            }
        );

        assert!(
            parse_cli_args(&["--apply-update".into(), "a".into(), "b".into(), "0".into()]).is_err()
        );
        assert!(parse_cli_args(&["--unknown".into()]).is_err());
    }

    #[test]
    fn resolve_bridge_port_reads_file_or_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(resolve_bridge_port(tmp.path()), DEFAULT_BRIDGE_PORT);

        std::fs::write(tmp.path().join("bridge-port.txt"), "19443\n").unwrap();
        assert_eq!(resolve_bridge_port(tmp.path()), 19443);

        std::fs::write(tmp.path().join("bridge-port.txt"), "not-a-port").unwrap();
        assert_eq!(resolve_bridge_port(tmp.path()), DEFAULT_BRIDGE_PORT);
    }

    #[test]
    fn apply_staged_update_swaps_files_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let install = tmp.path().join("install");
        std::fs::create_dir_all(staging.join("sub")).unwrap();
        std::fs::create_dir_all(&install).unwrap();

        std::fs::write(install.join("AgentAIProxy.exe"), b"old-gui").unwrap();
        std::fs::write(staging.join("AgentAIProxy.exe"), b"new-gui").unwrap();
        std::fs::write(staging.join("sub").join("helper.dll"), b"new-helper").unwrap();

        apply_staged_update(&staging, &install).unwrap();

        assert_eq!(
            std::fs::read(install.join("AgentAIProxy.exe")).unwrap(),
            b"new-gui"
        );
        assert_eq!(
            std::fs::read(install.join("sub").join("helper.dll")).unwrap(),
            b"new-helper"
        );
    }

    #[test]
    fn map_child_exit_code_never_clamps_negative_to_zero() {
        assert_eq!(map_child_exit_code(0), 0);
        assert_eq!(map_child_exit_code(1), 1);
        assert_eq!(map_child_exit_code(42), 42);
        assert_eq!(map_child_exit_code(255), 255);
        assert_eq!(map_child_exit_code(-1), 1);
        assert_eq!(map_child_exit_code(-1073741510), 1);
        assert_eq!(map_child_exit_code(256), 1);
        assert_eq!(map_child_exit_code(i32::MIN), 1);
    }

    #[test]
    fn resolve_launch_app_entry_applies_app_overrides() {
        let tmp = tempfile::tempdir().unwrap();
        let override_exe = tmp.path().join("CustomAg").join("Antigravity.exe");
        std::fs::create_dir_all(override_exe.parent().unwrap()).unwrap();
        std::fs::write(&override_exe, b"exe").unwrap();

        let overrides = vec![agent_ai_proxy_app_manager::AppPathOverride {
            id: "google-antigravity".to_string(),
            exe_path: Some(override_exe.clone()),
            config_path: None,
            clear_exe: false,
            clear_config: false,
            chromium_flag_only: None,
        }];
        std::fs::write(
            tmp.path().join("app-overrides.json"),
            serde_json::to_vec_pretty(&overrides).unwrap(),
        )
        .unwrap();

        let resolved = resolve_launch_app_entry(tmp.path(), "google-antigravity").unwrap();
        assert!(resolved.installed);
        assert_eq!(resolved.exe_path.as_deref(), Some(override_exe.as_path()));
    }

    #[test]
    fn cleanup_staging_dir_removes_direct_and_unwrapped_staging_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let keep_file = tmp.path().join("keep.txt");
        std::fs::write(&keep_file, b"keep").unwrap();

        let direct = tmp.path().join("staging-100");
        std::fs::create_dir_all(&direct).unwrap();
        std::fs::write(direct.join("a.exe"), b"1").unwrap();
        cleanup_staging_dir(&direct);
        assert!(!direct.exists());
        assert!(keep_file.is_file());

        let nested_parent = tmp.path().join("staging-200");
        let nested_child = nested_parent.join("AgentAIProxy");
        std::fs::create_dir_all(&nested_child).unwrap();
        std::fs::write(nested_child.join("b.exe"), b"2").unwrap();
        cleanup_staging_dir(&nested_child);
        assert!(!nested_parent.exists());
        assert!(keep_file.is_file());
    }

    #[test]
    fn unix_executable_list_includes_usque_and_all_binaries() {
        for name in [
            "AgentAIProxy",
            "AgentAIProxy-Recovery",
            "agent-ai-shim",
            "agent-ai-elevated-helper",
            "xray",
            "wireproxy",
            "usque",
            "restore-internet.sh",
        ] {
            assert!(
                is_unix_executable_name(name),
                "expected `{name}` to receive 0o755 during Unix --apply-update"
            );
        }
        assert!(!is_unix_executable_name("README-LINUX.txt"));
        assert!(!is_unix_executable_name("config.v1.json"));
    }
}

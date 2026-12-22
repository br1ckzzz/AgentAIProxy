use std::fs::OpenOptions;
use std::io::Write;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{PinnedArtifact, SidecarKind, pinned_artifacts, verify_file_sha256};

use crate::pipe_acl;
use crate::{HelperError, Result};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const ICACLS_TIMEOUT: Duration = Duration::from_secs(10);
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolves an executable strictly inside `%SystemRoot%\System32\` (never via relative `PATH`).
#[cfg(windows)]
pub fn system32_exe(exe_name: &str) -> Result<PathBuf> {
    if exe_name.is_empty()
        || exe_name.contains(['\\', '/', ':'])
        || exe_name == "."
        || exe_name == ".."
    {
        return Err(HelperError::InvalidInput(format!(
            "invalid System32 executable name `{exe_name}`"
        )));
    }
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    Ok(root.join("System32").join(exe_name))
}

/// Verifies `source_path` against release-pinned SHA-256 checksums in `pinned_artifacts()`,
/// applies Admin-only write ACLs to `dest_dir` and `dest_path` when running elevated, and
/// atomically stages the binary into `dest_dir`.
pub fn verify_and_stage_elevated(
    kind: SidecarKind,
    source_path: &Path,
    dest_dir: &Path,
) -> Result<PathBuf> {
    let artifact = find_elevated_artifact_by_kind(kind)?;
    if !source_path.is_file() {
        return Err(HelperError::Verification(format!(
            "elevated source binary `{}` does not exist or is not a file",
            source_path.display()
        )));
    }

    if !verify_file_sha256(source_path, artifact.sha256)? {
        return Err(HelperError::Verification(format!(
            "SHA-256 verification failed for `{}` (expected {})",
            artifact.file_name, artifact.sha256
        )));
    }

    if let Some(parent) = dest_dir.parent()
        && parent
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("AgentAIProxy"))
    {
        std::fs::create_dir_all(parent)?;
        reject_reparse_point(parent)?;
        ensure_admin_write_acl_if_elevated(parent)?;
    }

    std::fs::create_dir_all(dest_dir)?;
    reject_reparse_point(dest_dir)?;
    ensure_admin_write_acl_if_elevated(dest_dir)?;

    let dest_path = dest_dir.join(artifact.file_name);
    if dest_path.exists() {
        reject_reparse_point(&dest_path)?;
    }
    if dest_path.is_file() && verify_file_sha256(&dest_path, artifact.sha256).unwrap_or(false) {
        ensure_admin_write_acl_if_elevated(&dest_path)?;
        return Ok(dest_path);
    }

    let bytes = std::fs::read(source_path)?;
    write_atomic_in_dir(&dest_path, &bytes)?;
    reject_reparse_point(&dest_path)?;
    ensure_admin_write_acl_if_elevated(&dest_path)?;

    if !verify_file_sha256(&dest_path, artifact.sha256)? {
        let _ = std::fs::remove_file(&dest_path);
        return Err(HelperError::Verification(format!(
            "post-stage SHA-256 verification failed for `{}`",
            dest_path.display()
        )));
    }

    Ok(dest_path)
}

/// Verifies that `staged_dir/<file_name>` matches a release-pinned entry in `pinned_artifacts()`.
/// Unpinned filenames or SHA-256 mismatches are rejected.
pub fn verify_staged_by_filename(file_name: &str, staged_dir: &Path) -> Result<PathBuf> {
    let artifact = pinned_artifacts()
        .iter()
        .find(|a| a.file_name.eq_ignore_ascii_case(file_name))
        .ok_or_else(|| {
            HelperError::Verification(format!(
                "`{file_name}` is not pinned in core::sidecars::pinned_artifacts(); refusing elevated execution"
            ))
        })?;

    verify_staged_artifact(artifact, staged_dir)
}

/// Verifies that the staged `wintun.dll` inside `staged_dir` matches the pinned checksum.
pub fn verify_staged_wintun(staged_dir: &Path) -> Result<PathBuf> {
    let artifact = find_elevated_artifact_by_kind(SidecarKind::Wintun)?;
    verify_staged_artifact(artifact, staged_dir)
}

fn find_elevated_artifact_by_kind(kind: SidecarKind) -> Result<&'static PinnedArtifact> {
    match kind {
        SidecarKind::Xray | SidecarKind::Wireproxy => Err(HelperError::Verification(format!(
            "SidecarKind::{kind:?} is unprivileged and must not be staged for elevated execution"
        ))),
        SidecarKind::Wintun => pinned_artifacts()
            .iter()
            .find(|a| a.kind == kind)
            .ok_or_else(|| {
                HelperError::Verification(format!(
                    "sidecar kind {kind:?} is not pinned in core::sidecars::pinned_artifacts()"
                ))
            }),
    }
}

fn reject_reparse_point(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(HelperError::Verification(format!(
                "refusing symlink/junction reparse point at `{}`",
                path.display()
            )));
        }
    }
    #[cfg(not(windows))]
    {
        if meta.file_type().is_symlink() {
            return Err(HelperError::Verification(format!(
                "refusing symlink at `{}`",
                path.display()
            )));
        }
    }
    Ok(())
}

fn verify_staged_artifact(artifact: &PinnedArtifact, staged_dir: &Path) -> Result<PathBuf> {
    if staged_dir.exists() {
        reject_reparse_point(staged_dir)?;
    }
    let path = staged_dir.join(artifact.file_name);
    if !path.is_file() {
        return Err(HelperError::Verification(format!(
            "staged elevated binary `{}` not found at `{}`",
            artifact.file_name,
            path.display()
        )));
    }
    reject_reparse_point(&path)?;
    if !verify_file_sha256(&path, artifact.sha256)? {
        return Err(HelperError::Verification(format!(
            "staged elevated binary `{}` failed SHA-256 verification (expected {})",
            path.display(),
            artifact.sha256
        )));
    }
    Ok(path)
}

/// Resets pre-existing explicit ACEs and applies `SYSTEM` + `Administrators` full control
/// and `Users` read/execute ACLs on `target` when running inside an elevated helper process.
#[cfg(windows)]
pub fn ensure_admin_write_acl_if_elevated(target: &Path) -> Result<()> {
    if !pipe_acl::is_process_elevated().unwrap_or(false) {
        tracing::debug!(
            subsystem = "ElevatedStaging",
            path = %target.display(),
            "Skipping restrictive Admin-only icacls ACL in non-elevated context"
        );
        return Ok(());
    }

    let icacls = system32_exe("icacls.exe")?;
    let target_str = target.to_string_lossy().to_string();

    // First clear any pre-existing explicit ACEs (for example, on a user-created directory/file),
    // then strip inherited ACEs and grant ONLY SYSTEM, Administrators, and Users (RX).
    run_icacls_with_timeout(&icacls, &[&target_str, "/reset"], target)?;

    if target.is_dir() {
        run_icacls_with_timeout(
            &icacls,
            &[
                &target_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-5-32-545:(OI)(CI)RX",
            ],
            target,
        )?;
    } else {
        run_icacls_with_timeout(
            &icacls,
            &[
                &target_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:F",
                "*S-1-5-32-544:F",
                "*S-1-5-32-545:RX",
            ],
            target,
        )?;
    }

    Ok(())
}

#[cfg(windows)]
fn run_icacls_with_timeout(icacls: &Path, args: &[&str], target: &Path) -> Result<()> {
    let mut child = Command::new(icacls)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;

    let deadline = Instant::now() + ICACLS_TIMEOUT;
    loop {
        match child.try_wait()? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => {
                return Err(HelperError::Verification(format!(
                    "icacls failed on `{}` with exit status {status}",
                    target.display()
                )));
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HelperError::Timeout(format!(
                    "icacls timed out on `{}`",
                    target.display()
                )));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

#[cfg(not(windows))]
pub fn ensure_admin_write_acl_if_elevated(target: &Path) -> Result<()> {
    if !pipe_acl::is_process_elevated().unwrap_or(false) {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if target.is_dir() { 0o755 } else { 0o755 };
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `target` via a unique temporary file in the same directory.
pub fn write_atomic_in_dir(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target.parent().ok_or_else(|| {
        HelperError::InvalidInput(format!(
            "target path `{}` has no parent directory",
            target.display()
        ))
    })?;
    std::fs::create_dir_all(parent)?;

    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("staged.tmp");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    if let Err(err) = std::fs::rename(&tmp_path, target) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(HelperError::Io(err));
    }

    Ok(())
}

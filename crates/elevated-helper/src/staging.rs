use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{PinnedArtifact, SidecarKind, pinned_artifacts, verify_file_sha256};

use crate::pipe_acl;
use crate::{HelperError, Result};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ICACLS_TIMEOUT: Duration = Duration::from_secs(10);
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Verifies `source_path` against release-pinned SHA-256 checksums in `pinned_artifacts()`,
/// applies Admin-only write ACLs to `dest_dir` when running elevated, and atomically stages
/// the binary into `dest_dir`.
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

    std::fs::create_dir_all(dest_dir)?;
    ensure_admin_write_acl_if_elevated(dest_dir)?;

    let dest_path = dest_dir.join(artifact.file_name);
    if dest_path.is_file() && verify_file_sha256(&dest_path, artifact.sha256).unwrap_or(false) {
        return Ok(dest_path);
    }

    let bytes = std::fs::read(source_path)?;
    write_atomic_in_dir(&dest_path, &bytes)?;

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
        SidecarKind::Xray => Err(HelperError::Verification(
            "SidecarKind::Xray is unprivileged and must not be staged for elevated execution"
                .into(),
        )),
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

fn verify_staged_artifact(artifact: &PinnedArtifact, staged_dir: &Path) -> Result<PathBuf> {
    let path = staged_dir.join(artifact.file_name);
    if !path.is_file() {
        return Err(HelperError::Verification(format!(
            "staged elevated binary `{}` not found at `{}`",
            artifact.file_name,
            path.display()
        )));
    }
    if !verify_file_sha256(&path, artifact.sha256)? {
        return Err(HelperError::Verification(format!(
            "staged elevated binary `{}` failed SHA-256 verification (expected {})",
            path.display(),
            artifact.sha256
        )));
    }
    Ok(path)
}

/// Applies `Administrators` + `SYSTEM` full control and `Users` read/execute ACLs on `dir`
/// when running inside an elevated helper process.
pub fn ensure_admin_write_acl_if_elevated(dir: &Path) -> Result<()> {
    if !pipe_acl::is_process_elevated().unwrap_or(false) {
        tracing::debug!(
            subsystem = "ElevatedStaging",
            dir = %dir.display(),
            "Skipping restrictive Admin-only icacls ACL in non-elevated context"
        );
        return Ok(());
    }

    let dir_str = dir.to_string_lossy().to_string();
    let mut child = Command::new("icacls.exe")
        .args([
            &dir_str,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-32-545:(OI)(CI)RX",
        ])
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
                    dir.display()
                )));
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(HelperError::Timeout(format!(
                    "icacls timed out on `{}`",
                    dir.display()
                )));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    }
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

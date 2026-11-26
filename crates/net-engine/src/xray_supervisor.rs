use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{
    KillOnDropJob, LogLevel, LogRingBuffer, SidecarKind, pinned_artifacts, redact_secrets,
    verify_file_sha256,
};

use crate::xray_config::build_xray_json;
use crate::xray_uri::XrayOutboundConfig;
use crate::{NetError, Result};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const STARTUP_DEADLINE: Duration = Duration::from_secs(5);
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(100);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const MAX_LOG_LINE_BYTES: usize = 4096;

/// Supervised `xray-core` child process bound to a Windows Job Object and `127.0.0.1` SOCKS5 port.
///
/// Configuration is delivered strictly over stdin (`xray.exe run -c stdin:`) so secrets never
/// touch disk, and all stdout/stderr lines are scrubbed through `redact_secrets()`.
pub struct XraySupervisor {
    port: u16,
    child: Mutex<Option<Child>>,
    job: Option<KillOnDropJob>,
    drain_threads: Vec<JoinHandle<()>>,
}

impl XraySupervisor {
    /// Verifies `xray_bin` (unless `allow_unpinned`), starts `xray.exe run -c stdin:`, and waits
    /// up to 5 seconds for `127.0.0.1:<port>` to accept connections.
    pub fn start(
        xray_bin: &Path,
        outbound: &XrayOutboundConfig,
        allow_unpinned: bool,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Result<Self> {
        verify_xray_binary(xray_bin, allow_unpinned, logger.as_ref())?;

        let port = allocate_loopback_port()?;
        let cfg = build_xray_json(outbound, port)?;
        let cfg_bytes = serde_json::to_vec(&cfg)?;

        let job = KillOnDropJob::new()?;

        let mut cmd = Command::new(xray_bin);
        cmd.args(["run", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .map_err(|e| NetError::Xray(format!("failed to spawn xray binary: {e}")))?;

        if let Err(err) = job.assign_pid(child.id()) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err.into());
        }

        if let Some(mut stdin) = child.stdin.take()
            && let Err(err) = stdin.write_all(&cfg_bytes).and_then(|()| stdin.flush())
            && err.kind() != ErrorKind::BrokenPipe
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(NetError::Xray(format!(
                "failed to write Xray config to stdin: {err}"
            )));
        }
        // `stdin` is dropped above so Xray sees EOF and starts without touching disk.

        let mut drain_threads = Vec::with_capacity(2);
        if let Some(stdout) = child.stdout.take() {
            let log_ref = logger.clone();
            drain_threads.push(thread::spawn(move || {
                drain_pipe(stdout, LogLevel::Info, log_ref);
            }));
        }
        if let Some(stderr) = child.stderr.take() {
            let log_ref = logger.clone();
            drain_threads.push(thread::spawn(move || {
                drain_pipe(stderr, LogLevel::Warn, log_ref);
            }));
        }

        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let deadline = Instant::now() + STARTUP_DEADLINE;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    join_drainers(&mut drain_threads);
                    return Err(NetError::Xray(format!(
                        "xray sidecar exited prematurely with {status}"
                    )));
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    join_drainers(&mut drain_threads);
                    return Err(NetError::Xray(format!(
                        "failed to poll xray child status: {err}"
                    )));
                }
            }

            if let Ok(stream) = TcpStream::connect_timeout(&addr, PROBE_CONNECT_TIMEOUT) {
                drop(stream);
                log_line(
                    logger.as_ref(),
                    LogLevel::Info,
                    &format!("Xray sidecar ready on 127.0.0.1:{port}"),
                );
                return Ok(Self {
                    port,
                    child: Mutex::new(Some(child)),
                    job: Some(job),
                    drain_threads,
                });
            }

            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                join_drainers(&mut drain_threads);
                return Err(NetError::Xray(format!(
                    "xray sidecar did not open 127.0.0.1:{port} within 5s"
                )));
            }

            thread::sleep(POLL_INTERVAL);
        }
    }

    /// Returns the ephemeral `127.0.0.1` SOCKS5 port owned by this Xray instance.
    pub fn socks_port(&self) -> u16 {
        self.port
    }

    /// Returns `true` if the supervised Xray child process is still running.
    pub fn is_alive(&self) -> bool {
        let Ok(mut guard) = self.child.lock() else {
            return false;
        };
        let Some(child) = guard.as_mut() else {
            return false;
        };
        matches!(child.try_wait(), Ok(None))
    }

    /// Terminates the supervised Xray process, closes its Job Object, and joins log drainers.
    pub fn stop(&mut self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.job.take();
        join_drainers(&mut self.drain_threads);
    }
}

impl Drop for XraySupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn verify_xray_binary(
    xray_bin: &Path,
    allow_unpinned: bool,
    logger: Option<&Arc<LogRingBuffer>>,
) -> Result<()> {
    let meta = std::fs::metadata(xray_bin).map_err(|e| {
        NetError::Xray(format!(
            "xray binary unavailable at `{}`: {e}",
            xray_bin.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(NetError::Xray(format!(
            "xray binary path is not a file: `{}`",
            xray_bin.display()
        )));
    }

    let pinned = pinned_artifacts()
        .iter()
        .find(|a| a.kind == SidecarKind::Xray)
        .ok_or_else(|| NetError::Xray("no pinned Xray artifact found in manifest".to_string()))?;

    let matches = verify_file_sha256(xray_bin, pinned.sha256)?;
    if !matches {
        if allow_unpinned {
            log_line(
                logger,
                LogLevel::Warn,
                "Running unpinned xray binary because allow_unpinned=true",
            );
        } else {
            return Err(NetError::Xray(format!(
                "xray binary SHA-256 verification failed (expected pinned {} {})",
                pinned.version, pinned.sha256
            )));
        }
    }
    Ok(())
}

fn allocate_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    if port == 0 {
        return Err(NetError::Xray(
            "failed to allocate non-zero loopback port".to_string(),
        ));
    }
    Ok(port)
}

fn drain_pipe<R: Read>(mut reader: R, level: LogLevel, logger: Option<Arc<LogRingBuffer>>) {
    let mut line_buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\n' {
                        emit_pipe_line(&line_buf, level, logger.as_ref());
                        line_buf.clear();
                    } else if b != b'\r' {
                        if line_buf.len() < MAX_LOG_LINE_BYTES {
                            line_buf.push(b);
                        } else {
                            emit_pipe_line(&line_buf, level, logger.as_ref());
                            line_buf.clear();
                            line_buf.push(b);
                        }
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    if !line_buf.is_empty() {
        emit_pipe_line(&line_buf, level, logger.as_ref());
    }
}

fn emit_pipe_line(bytes: &[u8], level: LogLevel, logger: Option<&Arc<LogRingBuffer>>) {
    let raw = String::from_utf8_lossy(bytes);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    log_line(logger, level, trimmed);
}

fn log_line(logger: Option<&Arc<LogRingBuffer>>, level: LogLevel, raw_msg: &str) {
    let redacted = redact_secrets(raw_msg);
    match level {
        LogLevel::Error => tracing::error!(subsystem = "Xray", "{redacted}"),
        LogLevel::Warn => tracing::warn!(subsystem = "Xray", "{redacted}"),
        LogLevel::Debug => tracing::debug!(subsystem = "Xray", "{redacted}"),
        LogLevel::Trace => tracing::trace!(subsystem = "Xray", "{redacted}"),
        LogLevel::Info => tracing::info!(subsystem = "Xray", "{redacted}"),
    }
    if let Some(buf) = logger {
        buf.push(level, "Xray", &redacted);
    }
}

fn join_drainers(threads: &mut Vec<JoinHandle<()>>) {
    for handle in threads.drain(..) {
        let _ = handle.join();
    }
}

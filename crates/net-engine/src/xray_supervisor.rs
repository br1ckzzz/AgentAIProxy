use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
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
static TEMP_CONF_SEQ: AtomicU64 = AtomicU64::new(0);

/// Supervised sidecar child process (`xray.exe` or `wireproxy.exe`) bound to a Windows Job Object
/// and a `127.0.0.1` SOCKS5 port.
///
/// Xray configuration is delivered strictly over stdin (`xray.exe run -c stdin:`). Wireproxy
/// configuration is written to an isolated temp file that is zero-wiped and deleted on stop/drop.
/// All stdout/stderr lines are scrubbed through `redact_secrets()`.
pub struct XraySupervisor {
    port: u16,
    child: Mutex<Option<Child>>,
    job: Option<KillOnDropJob>,
    drain_threads: Vec<JoinHandle<()>>,
    temp_config_path: Option<PathBuf>,
    companion: Option<Box<XraySupervisor>>,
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
        Self::start_raw_json_with_companion(
            xray_bin,
            |port| build_xray_json(outbound, port),
            None,
            allow_unpinned,
            logger,
        )
    }

    /// Starts `xray run -c stdin:` from a raw JSON config builder and optionally attaches a
    /// `companion` supervisor (such as Hop 1 `awg-wireproxy` for 2-hop `WARP-in-WARP`) so both
    /// processes live and stop atomically under a single `XraySupervisor`.
    pub fn start_raw_json_with_companion<F>(
        xray_bin: &Path,
        build_json: F,
        mut companion: Option<XraySupervisor>,
        allow_unpinned: bool,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Result<Self>
    where
        F: FnOnce(u16) -> Result<serde_json::Value>,
    {
        let start_res = (|| -> Result<Self> {
            verify_sidecar_binary(xray_bin, SidecarKind::Xray, allow_unpinned, logger.as_ref())?;

            let port = allocate_loopback_port()?;
            let cfg = build_json(port)?;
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

            let mut drain_threads = spawn_drainers(&mut child, logger.clone());
            wait_for_loopback_ready(
                &mut child,
                port,
                "Xray",
                &mut drain_threads,
                logger.as_ref(),
            )?;

            Ok(Self {
                port,
                child: Mutex::new(Some(child)),
                job: Some(job),
                drain_threads,
                temp_config_path: None,
                companion: None,
            })
        })();

        match start_res {
            Ok(mut sup) => {
                sup.companion = companion.take().map(Box::new);
                Ok(sup)
            }
            Err(err) => {
                if let Some(mut c) = companion {
                    c.stop();
                }
                Err(err)
            }
        }
    }

    /// Verifies `wireproxy_bin` (unless `allow_unpinned`), writes an ephemeral INI file with
    /// `[Socks5] BindAddress = 127.0.0.1:<port>`, starts `wireproxy.exe -s -c <file>`, and waits
    /// up to 5 seconds for `127.0.0.1:<port>` to accept connections.
    pub fn start_wireproxy<F>(
        wireproxy_bin: &Path,
        build_ini: F,
        allow_unpinned: bool,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Result<Self>
    where
        F: FnOnce(u16) -> Result<String>,
    {
        verify_sidecar_binary(
            wireproxy_bin,
            SidecarKind::Wireproxy,
            allow_unpinned,
            logger.as_ref(),
        )?;

        let port = allocate_loopback_port()?;
        let ini = build_ini(port)?;
        let seq = TEMP_CONF_SEQ.fetch_add(1, Ordering::Relaxed);
        let conf_path =
            std::env::temp_dir().join(format!(".agp-awg-{}-{seq}.conf", std::process::id()));
        {
            let mut file = {
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                opts.open(&conf_path).map_err(|e| {
                    NetError::Xray(format!("failed to create temp wireproxy config: {e}"))
                })?
            };
            if let Err(err) = file.write_all(ini.as_bytes()).and_then(|()| file.flush()) {
                drop(file);
                wipe_and_remove_file(&conf_path);
                return Err(NetError::Xray(format!(
                    "failed to write temp wireproxy config: {err}"
                )));
            }
        }

        let job = match KillOnDropJob::new() {
            Ok(j) => j,
            Err(err) => {
                wipe_and_remove_file(&conf_path);
                return Err(err.into());
            }
        };

        let mut cmd = Command::new(wireproxy_bin);
        cmd.arg("-s")
            .arg("-c")
            .arg(&conf_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                wipe_and_remove_file(&conf_path);
                return Err(NetError::Xray(format!(
                    "failed to spawn wireproxy binary: {err}"
                )));
            }
        };

        if let Err(err) = job.assign_pid(child.id()) {
            let _ = child.kill();
            let _ = child.wait();
            wipe_and_remove_file(&conf_path);
            return Err(err.into());
        }

        let mut drain_threads = spawn_drainers(&mut child, logger.clone());
        if let Err(err) = wait_for_loopback_ready(
            &mut child,
            port,
            "AmneziaWG/wireproxy",
            &mut drain_threads,
            logger.as_ref(),
        ) {
            wipe_and_remove_file(&conf_path);
            return Err(err);
        }

        Ok(Self {
            port,
            child: Mutex::new(Some(child)),
            job: Some(job),
            drain_threads,
            temp_config_path: Some(conf_path),
            companion: None,
        })
    }

    /// Wraps an already-running loopback SOCKS5 sidecar (such as `usque l4-socks`) so it can
    /// be stored and stopped uniformly in existing `XraySupervisor` slots.
    pub(crate) fn from_running_sidecar(
        port: u16,
        child: Child,
        job: Option<KillOnDropJob>,
        drain_threads: Vec<JoinHandle<()>>,
    ) -> Self {
        Self {
            port,
            child: Mutex::new(Some(child)),
            job,
            drain_threads,
            temp_config_path: None,
            companion: None,
        }
    }

    /// Returns the ephemeral `127.0.0.1` SOCKS5 port owned by this Xray instance.
    pub fn socks_port(&self) -> u16 {
        self.port
    }

    /// Returns `true` if this supervisor owns a companion Hop-1 process (e.g. 2-hop WARP-in-WARP).
    pub fn has_companion(&self) -> bool {
        self.companion.is_some()
    }

    /// Returns `true` if the supervised sidecar (and any attached companion) is still running.
    pub fn is_alive(&self) -> bool {
        let self_alive = self
            .child
            .lock()
            .ok()
            .and_then(|mut guard| guard.as_mut().map(|c| matches!(c.try_wait(), Ok(None))))
            .unwrap_or(false);
        if !self_alive {
            return false;
        }
        self.companion.as_deref().is_none_or(Self::is_alive)
    }

    /// Terminates the supervised sidecar process (and any companion), wipes any temp config,
    /// closes its Job Object, and joins log drainers.
    pub fn stop(&mut self) {
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut child) = guard.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.job.take();
        join_drainers(&mut self.drain_threads);
        if let Some(conf_path) = self.temp_config_path.take() {
            wipe_and_remove_file(&conf_path);
        }
        if let Some(mut comp) = self.companion.take() {
            comp.stop();
        }
    }
}

impl Drop for XraySupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_drainers(child: &mut Child, logger: Option<Arc<LogRingBuffer>>) -> Vec<JoinHandle<()>> {
    let mut drain_threads = Vec::with_capacity(2);
    if let Some(stdout) = child.stdout.take() {
        let log_ref = logger.clone();
        drain_threads.push(thread::spawn(move || {
            drain_pipe(stdout, LogLevel::Info, log_ref);
        }));
    }
    if let Some(stderr) = child.stderr.take() {
        let log_ref = logger;
        drain_threads.push(thread::spawn(move || {
            drain_pipe(stderr, LogLevel::Warn, log_ref);
        }));
    }
    drain_threads
}

fn wait_for_loopback_ready(
    child: &mut Child,
    port: u16,
    label: &str,
    drain_threads: &mut Vec<JoinHandle<()>>,
    logger: Option<&Arc<LogRingBuffer>>,
) -> Result<()> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let deadline = Instant::now() + STARTUP_DEADLINE;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                join_drainers(drain_threads);
                return Err(NetError::Xray(format!(
                    "{label} sidecar exited prematurely with {status}"
                )));
            }
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                join_drainers(drain_threads);
                return Err(NetError::Xray(format!(
                    "failed to poll {label} child status: {err}"
                )));
            }
        }

        if let Ok(stream) = TcpStream::connect_timeout(&addr, PROBE_CONNECT_TIMEOUT) {
            drop(stream);
            log_line(
                logger,
                LogLevel::Info,
                &format!("{label} sidecar ready on 127.0.0.1:{port}"),
            );
            return Ok(());
        }

        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            join_drainers(drain_threads);
            return Err(NetError::Xray(format!(
                "{label} sidecar did not open 127.0.0.1:{port} within 5s"
            )));
        }

        thread::sleep(POLL_INTERVAL);
    }
}

fn wipe_and_remove_file(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = usize::try_from(meta.len()).unwrap_or(0).min(1024 * 1024);
        if len > 0
            && let Ok(mut file) = OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len];
            let _ = file.write_all(&zeros);
            let _ = file.flush();
        }
    }
    let _ = std::fs::remove_file(path);
}

fn verify_sidecar_binary(
    bin_path: &Path,
    kind: SidecarKind,
    allow_unpinned: bool,
    logger: Option<&Arc<LogRingBuffer>>,
) -> Result<()> {
    let meta = std::fs::metadata(bin_path).map_err(|e| {
        NetError::Xray(format!(
            "{kind:?} binary unavailable at `{}`: {e}",
            bin_path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(NetError::Xray(format!(
            "{kind:?} binary path is not a file: `{}`",
            bin_path.display()
        )));
    }

    let pinned = pinned_artifacts()
        .iter()
        .find(|a| a.kind == kind)
        .ok_or_else(|| NetError::Xray(format!("no pinned {kind:?} artifact found in manifest")))?;

    let matches = verify_file_sha256(bin_path, pinned.sha256)?;
    if !matches {
        if allow_unpinned {
            log_line(
                logger,
                LogLevel::Warn,
                &format!(
                    "Running unpinned {} binary because allow_unpinned=true",
                    pinned.file_name
                ),
            );
        } else {
            return Err(NetError::Xray(format!(
                "{} binary SHA-256 verification failed (expected pinned {} {})",
                pinned.file_name, pinned.version, pinned.sha256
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
    if let Some(buf) = logger {
        // Avoid double-logging when `RedactingLogLayer` forwards `tracing::*` into the same ring buffer.
        buf.push(level, "Xray", &redacted);
        return;
    }
    match level {
        LogLevel::Error => tracing::error!(subsystem = "Xray", "{redacted}"),
        LogLevel::Warn => tracing::warn!(subsystem = "Xray", "{redacted}"),
        LogLevel::Debug => tracing::debug!(subsystem = "Xray", "{redacted}"),
        LogLevel::Trace => tracing::trace!(subsystem = "Xray", "{redacted}"),
        LogLevel::Info => tracing::info!(subsystem = "Xray", "{redacted}"),
    }
}

fn join_drainers(threads: &mut Vec<JoinHandle<()>>) {
    for handle in threads.drain(..) {
        let _ = handle.join();
    }
}

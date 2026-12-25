use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{DnsServerConfig, DpiStrategy, RoutingConfig, SidecarKind};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, watch};
use tokio::time::timeout;

use crate::pipe_acl;
use crate::{HelperError, Result};

#[cfg(windows)]
const ERROR_PIPE_BUSY_CODE: i32 = 231;
const MAX_IPC_LINE_BYTES: usize = 1024 * 1024;
const LAUNCH_READY_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(windows)]
const CONNECT_BUSY_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Returns the deterministic per-GUI-PID IPC endpoint path.
#[cfg(windows)]
pub fn pipe_name(gui_pid: u32) -> String {
    format!(r"\\.\pipe\AgentAIProxy.Elevated.{gui_pid}")
}

#[cfg(not(windows))]
pub fn pipe_name(gui_pid: u32) -> String {
    #[cfg(unix)]
    {
        #[allow(unsafe_code)]
        // SAFETY: `geteuid()` is always safe and infallible on Unix.
        let uid = unsafe { libc::geteuid() };
        pipe_name_for_caller(gui_pid, uid)
    }
    #[cfg(not(unix))]
    {
        format!("/tmp/agent-ai-proxy-elevated-{gui_pid}.sock")
    }
}

/// Resolves the deterministic Unix socket path for `gui_pid` and `caller_uid`, preferring the
/// private per-user runtime directory `/run/user/<uid>` (mode 0700) when available.
#[cfg(not(windows))]
pub fn pipe_name_for_caller(gui_pid: u32, caller_uid: u32) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let runtime_dir = PathBuf::from(format!("/run/user/{caller_uid}"));
        if let Ok(meta) = std::fs::symlink_metadata(&runtime_dir)
            && meta.is_dir()
            && meta.uid() == caller_uid
        {
            return runtime_dir
                .join(format!("agent-ai-proxy-elevated-{gui_pid}.sock"))
                .to_string_lossy()
                .into_owned();
        }
    }
    format!("/tmp/agent-ai-proxy-elevated-{caller_uid}-{gui_pid}.sock")
}

/// JSON-line RPC request sent from the unprivileged GUI/CLI to the resident elevated helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    Ping,
    StageBinary {
        kind: SidecarKind,
        source_path: PathBuf,
    },
    EnableSessionNrpt {
        domains: Vec<String>,
        dns_servers: Vec<DnsServerConfig>,
        #[serde(default)]
        active_dns_id: Option<String>,
        routing: RoutingConfig,
        dpi: DpiStrategy,
    },
    DisableSessionNrpt,
    ApplyManualAdapterDns {
        adapters: Vec<String>,
        v4: Vec<Ipv4Addr>,
        v6: Vec<Ipv6Addr>,
    },
    RestoreDns,
    FullResetDns,
    StartSplitTun {
        bridge_port: u16,
        domains: Vec<String>,
        dns_servers: Vec<DnsServerConfig>,
        #[serde(default)]
        active_dns_id: Option<String>,
        routing: RoutingConfig,
        dpi: DpiStrategy,
        allowed_exes: Option<Vec<String>>,
    },
    StopSplitTun,
    StartWinws {
        preset: String,
        hosts: Vec<String>,
    },
    StopWinws,
    Shutdown,
}

/// JSON-line RPC response returned by the resident elevated helper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HelperResponse {
    Ok {
        message: String,
        #[serde(default)]
        data: serde_json::Value,
    },
    Err {
        message: String,
    },
}

impl HelperResponse {
    pub fn ok(message: impl Into<String>) -> Self {
        Self::Ok {
            message: message.into(),
            data: serde_json::Value::Null,
        }
    }

    pub fn ok_data(message: impl Into<String>, data: serde_json::Value) -> Self {
        Self::Ok {
            message: message.into(),
            data,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self::Err {
            message: message.into(),
        }
    }
}

#[cfg(windows)]
type IpcStream = NamedPipeClient;
#[cfg(unix)]
type IpcStream = UnixStream;

struct PipeConn {
    reader: BufReader<ReadHalf<IpcStream>>,
    writer: WriteHalf<IpcStream>,
}

struct SpawnedProcessGuard(Option<usize>);

impl Drop for SpawnedProcessGuard {
    fn drop(&mut self) {
        if let Some(raw) = self.0.take() {
            pipe_acl::close_process_handle(raw);
        }
    }
}

/// Client for communicating with the resident elevated helper over its ACL-protected named pipe.
pub struct ElevatedClient {
    gui_pid: u32,
    conn: Mutex<Option<PipeConn>>,
    alive: AtomicBool,
}

impl ElevatedClient {
    /// Connects to an already-running helper for `gui_pid`, or launches `helper_exe` elevated
    /// via UAC (`ShellExecuteExW` `"runas"`) and waits up to 15 seconds for its ACL pipe.
    pub async fn ensure_running(helper_exe: &Path, gui_pid: u32) -> Result<Self> {
        if gui_pid == 0 {
            return Err(HelperError::InvalidInput("gui_pid must be non-zero".into()));
        }
        if !helper_exe.is_file() {
            return Err(HelperError::InvalidInput(format!(
                "elevated helper binary `{}` does not exist",
                helper_exe.display()
            )));
        }

        if let Ok(client) = Self::connect_existing(gui_pid).await {
            return Ok(client);
        }

        let caller_sid = pipe_acl::current_user_sid_string()?;
        let exe_owned = helper_exe.to_path_buf();
        #[cfg(windows)]
        let spawned = {
            let args = format!("--parent-pid {gui_pid} --caller-sid {caller_sid}");
            tokio::task::spawn_blocking(move || pipe_acl::shell_execute_runas(&exe_owned, &args))
                .await
                .map_err(|e| HelperError::Ipc(format!("elevation launch task failed: {e}")))??
        };
        #[cfg(not(windows))]
        let spawned = {
            tokio::task::spawn_blocking(move || {
                pipe_acl::spawn_elevated_unix(&exe_owned, gui_pid, &caller_sid)
            })
            .await
            .map_err(|e| HelperError::Ipc(format!("elevation launch task failed: {e}")))??
        };
        let proc_guard = SpawnedProcessGuard(spawned);

        let deadline = Instant::now() + LAUNCH_READY_TIMEOUT;
        loop {
            if let Ok(client) = Self::connect_existing(gui_pid).await {
                return Ok(client);
            }
            if let Some(raw) = proc_guard.0
                && pipe_acl::process_has_exited(raw)
            {
                return Err(HelperError::Ipc(
                    "elevated helper process exited before named pipe became ready".into(),
                ));
            }
            if Instant::now() >= deadline {
                return Err(HelperError::Timeout(format!(
                    "timed out waiting {}s for elevated helper pipe `{}`",
                    LAUNCH_READY_TIMEOUT.as_secs(),
                    pipe_name(gui_pid)
                )));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Connects to an existing resident elevated helper for `gui_pid` and verifies responsiveness.
    pub async fn connect_existing(gui_pid: u32) -> Result<Self> {
        if gui_pid == 0 {
            return Err(HelperError::InvalidInput("gui_pid must be non-zero".into()));
        }

        let addr = pipe_name(gui_pid);
        #[cfg(windows)]
        let pipe = {
            let p = open_pipe_with_busy_retry(&addr).await?;
            pipe_acl::verify_pipe_server_elevated_or_self(p.as_raw_handle())?;
            p
        };
        #[cfg(unix)]
        let pipe = {
            let p = UnixStream::connect(&addr).await?;
            let cred = p.peer_cred()?;
            #[allow(unsafe_code)]
            // SAFETY: `geteuid()` is always safe and infallible on Unix.
            let my_uid = unsafe { libc::geteuid() };
            if cred.uid() != 0 && cred.uid() != my_uid {
                return Err(HelperError::Ipc(format!(
                    "refusing helper socket owned by unexpected uid {}",
                    cred.uid()
                )));
            }
            p
        };
        let (r, w) = tokio::io::split(pipe);
        let client = Self {
            gui_pid,
            conn: Mutex::new(Some(PipeConn {
                reader: BufReader::new(r),
                writer: w,
            })),
            alive: AtomicBool::new(false),
        };

        match client.send(HelperRequest::Ping).await? {
            HelperResponse::Ok { .. } => {
                client.alive.store(true, Ordering::Release);
                Ok(client)
            }
            HelperResponse::Err { message } => Err(HelperError::Ipc(format!(
                "helper rejected ping on `{addr}`: {message}"
            ))),
        }
    }

    /// Sends one JSON-line request and awaits the JSON-line response.
    pub async fn send(&self, req: HelperRequest) -> Result<HelperResponse> {
        let mut encoded = serde_json::to_string(&req)?;
        encoded.push('\n');
        let is_shutdown = matches!(req, HelperRequest::Shutdown);

        let mut guard = self.conn.lock().await;
        let Some(conn) = guard.as_mut() else {
            self.alive.store(false, Ordering::Release);
            return Err(HelperError::Ipc(format!(
                "elevated helper pipe `{}` is closed",
                pipe_name(self.gui_pid)
            )));
        };

        let io_res = timeout(REQUEST_TIMEOUT, async {
            conn.writer.write_all(encoded.as_bytes()).await?;
            conn.writer.flush().await?;
            read_bounded_line(&mut conn.reader).await
        })
        .await;

        let line = match io_res {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => {
                *guard = None;
                self.alive.store(false, Ordering::Release);
                return Err(HelperError::Ipc(
                    "elevated helper closed pipe before sending response".into(),
                ));
            }
            Ok(Err(err)) => {
                *guard = None;
                self.alive.store(false, Ordering::Release);
                return Err(err);
            }
            Err(_) => {
                *guard = None;
                self.alive.store(false, Ordering::Release);
                return Err(HelperError::Timeout(
                    "timed out waiting for elevated helper RPC response".into(),
                ));
            }
        };

        let resp: HelperResponse = serde_json::from_str(&line)?;
        if is_shutdown && matches!(resp, HelperResponse::Ok { .. }) {
            *guard = None;
            self.alive.store(false, Ordering::Release);
        }
        Ok(resp)
    }

    /// Requests graceful helper shutdown and teardown of all elevated state.
    pub async fn shutdown(&self) -> Result<()> {
        match self.send(HelperRequest::Shutdown).await? {
            HelperResponse::Ok { .. } => Ok(()),
            HelperResponse::Err { message } => Err(HelperError::Ipc(message)),
        }
    }

    /// Returns `true` if the helper connection has not observed a disconnect or shutdown.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

/// Runs an ACL-protected named-pipe accept and JSON-line dispatch loop until `shutdown_rx`
/// signals `true`.
#[cfg(windows)]
pub async fn serve_acl_pipe_loop<F, Fut>(
    mut first_server: NamedPipeServer,
    pipe_addr: String,
    caller_sid: String,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: F,
) -> Result<()>
where
    F: Fn(HelperRequest) -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = HelperResponse> + Send,
{
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            conn_res = first_server.connect() => {
                match conn_res {
                    Ok(()) => {
                        let next = pipe_acl::create_acl_named_pipe_server(&pipe_addr, &caller_sid, false)?;
                        let active = std::mem::replace(&mut first_server, next);
                        let h = handler.clone();
                        let sd_tx = shutdown_tx.clone();
                        let mut sd_rx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_pipe_client(active, h, sd_tx, &mut sd_rx).await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(
                            subsystem = "ElevatedPipe",
                            error = %err,
                            "Named pipe connect() error"
                        );
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
#[allow(unsafe_code)]
pub async fn serve_unix_socket_loop<F, Fut>(
    socket_path: String,
    caller_uid: u32,
    shutdown_tx: watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: F,
) -> Result<()>
where
    F: Fn(HelperRequest) -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = HelperResponse> + Send,
{
    if let Ok(meta) = std::fs::symlink_metadata(&socket_path)
        && meta.file_type().is_symlink()
    {
        return Err(HelperError::Ipc(format!(
            "refusing to replace symlink at Unix socket path `{socket_path}`"
        )));
    }
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path)?;
    {
        use std::ffi::CString;
        use std::os::unix::fs::PermissionsExt;
        // Restrict socket to owner only (`0o600`) and assign ownership to `caller_uid` so
        // only `caller_uid` and `root` can connect (plus `peer_cred()` verification below).
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));
        if let Ok(c_path) = CString::new(socket_path.as_bytes()) {
            // SAFETY: `c_path` is a valid NUL-terminated path; `u32::MAX` leaves GID unchanged.
            unsafe {
                let _ = libc::chown(c_path.as_ptr(), caller_uid, libc::gid_t::MAX);
            }
        }
    }

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let cred = match stream.peer_cred() {
                            Ok(c) => c,
                            Err(_) => continue,
                        };
                        if cred.uid() != caller_uid && cred.uid() != 0 {
                            tracing::warn!(
                                subsystem = "ElevatedSock",
                                peer_uid = cred.uid(),
                                expected_uid = caller_uid,
                                "Rejecting unauthorized Unix socket peer"
                            );
                            continue;
                        }
                        let h = handler.clone();
                        let sd_tx = shutdown_tx.clone();
                        let mut sd_rx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_pipe_client(stream, h, sd_tx, &mut sd_rx).await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(
                            subsystem = "ElevatedSock",
                            error = %err,
                            "Unix socket accept() error"
                        );
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_file(&socket_path);
    Ok(())
}

async fn handle_pipe_client<S, F, Fut>(
    pipe: S,
    handler: F,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: Fn(HelperRequest) -> Fut + Send + Sync,
    Fut: Future<Output = HelperResponse> + Send,
{
    let (r, mut w) = tokio::io::split(pipe);
    let mut reader = BufReader::new(r);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let line_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            line = read_bounded_line(&mut reader) => line,
        };

        let line = match line_res {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(err) => {
                let resp = HelperResponse::err(err.to_string());
                if let Ok(mut raw) = serde_json::to_string(&resp) {
                    raw.push('\n');
                    let _ = w.write_all(raw.as_bytes()).await;
                    let _ = w.flush().await;
                }
                break;
            }
        };

        if line.trim().is_empty() {
            continue;
        }

        let (resp, is_shutdown) = match serde_json::from_str::<HelperRequest>(&line) {
            Ok(req) => {
                let is_sd = matches!(req, HelperRequest::Shutdown);
                let resp = handler(req).await;
                (resp, is_sd)
            }
            Err(err) => (
                HelperResponse::err(format!("invalid RPC request JSON: {err}")),
                false,
            ),
        };

        if let Ok(mut out) = serde_json::to_string(&resp) {
            out.push('\n');
            if w.write_all(out.as_bytes()).await.is_err() || w.flush().await.is_err() {
                break;
            }
        }

        if is_shutdown {
            let _ = shutdown_tx.send(true);
            break;
        }
    }
}

#[cfg(windows)]
async fn open_pipe_with_busy_retry(addr: &str) -> Result<NamedPipeClient> {
    let deadline = Instant::now() + CONNECT_BUSY_TIMEOUT;
    loop {
        match ClientOptions::new().open(addr) {
            Ok(client) => return Ok(client),
            Err(err)
                if err.raw_os_error() == Some(ERROR_PIPE_BUSY_CODE)
                    && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => return Err(HelperError::Io(err)),
        }
    }
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let read = reader
        .take((MAX_IPC_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_IPC_LINE_BYTES {
        return Err(HelperError::Ipc(format!(
            "RPC message exceeded {MAX_IPC_LINE_BYTES} byte limit"
        )));
    }
    let text = String::from_utf8(buf)
        .map_err(|e| HelperError::Ipc(format!("RPC line is not valid UTF-8: {e}")))?;
    Ok(Some(text))
}

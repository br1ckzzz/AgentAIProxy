use std::collections::VecDeque;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

static NEXT_LOG_ID: AtomicU64 = AtomicU64::new(1);

static RE_URL_USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/]+)@")
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_SS_BARE_URI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bss://([A-Za-z0-9+/=_-]{8,})(\s|#|\?|$)")
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_VMESS_URI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"vmess://[A-Za-z0-9+/=_-]+")
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_VPN_URI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bvpn://[A-Za-z0-9+/=_-]+")
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_WG_KV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(PrivateKey|PresharedKey|private_key|preshared_key)\s*[=:]\s*([^\s&#"']+)"#)
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_SENSITIVE_KV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(^|[?&;\s,"'])(pbk|sid|spx|password|pass|token|access_token|refresh_token|auth_token|id_token|secret|client_secret|auth|api_key|apikey)=([^\s&;"']+)"#)
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_AUTH_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(Proxy-Authorization|Authorization)\s*:\s*(?:(?:Basic|Bearer|Digest|Token)\s+)?[^\s,;]+")
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});
static RE_GITHUB_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b")
        .unwrap_or_else(|e| unreachable!("valid static regex: {e}"))
});

/// Strips credentials, UUIDs, Reality `pbk`/`sid`/`spx`, `Authorization`/`Proxy-Authorization`
/// headers, and GitHub tokens from arbitrary log/diagnostic strings.
pub fn redact_secrets(input: &str) -> String {
    let s = RE_VMESS_URI.replace_all(input, "vmess://[REDACTED]");
    let s = RE_VPN_URI.replace_all(&s, "vpn://[REDACTED]");
    let s = RE_URL_USERINFO.replace_all(&s, "${1}[REDACTED]@");
    let s = RE_SS_BARE_URI.replace_all(&s, "ss://[REDACTED]${2}");
    let s = RE_UUID.replace_all(&s, "[REDACTED_UUID]");
    let s = RE_WG_KV.replace_all(&s, "${1}=[REDACTED]");
    let s = RE_SENSITIVE_KV.replace_all(&s, "${1}${2}=[REDACTED]");
    let s = RE_AUTH_HEADER.replace_all(&s, "${1}: [REDACTED]");
    RE_GITHUB_TOKEN
        .replace_all(&s, "[REDACTED_TOKEN]")
        .into_owned()
}

/// Structured log severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl From<Level> for LogLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warn,
            Level::ERROR => Self::Error,
        }
    }
}

/// A single redacted log entry stored in `LogRingBuffer` and streamed to the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub level: LogLevel,
    pub subsystem: String,
    pub message: String,
}

/// Thread-safe, bounded in-memory ring buffer with live broadcast subscription.
///
/// Every entry is scrubbed with `redact_secrets()` before being stored or broadcast.
#[derive(Debug, Clone)]
pub struct LogRingBuffer {
    inner: Arc<Mutex<RingState>>,
    tx: broadcast::Sender<LogEntry>,
}

#[derive(Debug)]
struct RingState {
    capacity: usize,
    entries: VecDeque<LogEntry>,
}

impl LogRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let (tx, _) = broadcast::channel(cap.clamp(64, 4096));
        Self {
            inner: Arc::new(Mutex::new(RingState {
                capacity: cap,
                entries: VecDeque::with_capacity(cap),
            })),
            tx,
        }
    }

    /// Redacts `message`, stores the entry in the ring buffer, and broadcasts it to subscribers.
    pub fn push(&self, level: LogLevel, subsystem: impl Into<String>, message: impl AsRef<str>) {
        let entry = LogEntry {
            id: NEXT_LOG_ID.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: unix_millis_u64(),
            level,
            subsystem: subsystem.into(),
            message: redact_secrets(message.as_ref()),
        };
        self.push_redacted_entry(entry);
    }

    /// Stores a pre-built `LogEntry` after enforcing `redact_secrets()` on its message.
    pub fn push_entry(&self, mut entry: LogEntry) {
        entry.message = redact_secrets(&entry.message);
        self.push_redacted_entry(entry);
    }

    fn push_redacted_entry(&self, entry: LogEntry) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.entries.len() == guard.capacity {
                guard.entries.pop_front();
            }
            guard.entries.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    /// Returns a point-in-time copy of all retained log entries (oldest first).
    pub fn snapshot(&self) -> Vec<LogEntry> {
        self.inner
            .lock()
            .map(|guard| guard.entries.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Clears all buffered entries.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.entries.clear();
        }
    }

    /// Subscribes to live redacted `LogEntry` events.
    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

/// `tracing_subscriber::Layer` that scrubs all events through `redact_secrets()`,
/// feeds `LogRingBuffer`, and optionally appends daily-rotated log lines to disk.
pub struct RedactingLogLayer {
    ring: LogRingBuffer,
    file_sink: Option<Mutex<DailyFileSink>>,
}

struct DailyFileSink {
    dir: PathBuf,
    current_day: u64,
    file: Option<File>,
}

impl DailyFileSink {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            current_day: u64::MAX,
            file: None,
        }
    }

    fn write_line(&mut self, ts_ms: u64, line: &str) {
        let day = ts_ms / 86_400_000;
        if day != self.current_day || self.file.is_none() {
            if std::fs::create_dir_all(&self.dir).is_ok() {
                let path = self.dir.join(format!("agent-ai-proxy-{day}.log"));
                self.file = OpenOptions::new().create(true).append(true).open(path).ok();
                self.current_day = day;
            } else {
                self.file = None;
            }
        }
        if let Some(file) = &mut self.file {
            let _ = writeln!(file, "{line}");
        }
    }
}

impl RedactingLogLayer {
    pub fn new(ring: LogRingBuffer, logs_dir: Option<PathBuf>) -> Self {
        Self {
            ring,
            file_sink: logs_dir.map(|d| Mutex::new(DailyFileSink::new(d))),
        }
    }
}

impl<S: Subscriber> Layer<S> for RedactingLogLayer {
    fn enabled(&self, metadata: &tracing::Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        if metadata.target().starts_with("agent_ai_proxy") {
            matches!(
                *metadata.level(),
                Level::ERROR | Level::WARN | Level::INFO | Level::DEBUG
            )
        } else {
            matches!(*metadata.level(), Level::ERROR | Level::WARN | Level::INFO)
        }
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);

        let level = LogLevel::from(*event.metadata().level());
        let subsystem = visitor
            .subsystem
            .take()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if event.metadata().target() == "log" {
                    visitor.log_target.take().filter(|s| !s.is_empty())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| event.metadata().target().to_string());
        let raw_message = visitor.into_message();
        let redacted = redact_secrets(&raw_message);
        let ts_ms = unix_millis_u64();

        self.ring.push_redacted_entry(LogEntry {
            id: NEXT_LOG_ID.fetch_add(1, Ordering::Relaxed),
            timestamp_ms: ts_ms,
            level,
            subsystem: subsystem.clone(),
            message: redacted.clone(),
        });

        if let Some(sink) = &self.file_sink
            && let Ok(mut guard) = sink.lock()
        {
            let line = format!("[{ts_ms}] [{level:?}] [{subsystem}] {redacted}");
            guard.write_line(ts_ms, &line);
        }
    }
}

#[derive(Default)]
struct FieldVisitor {
    subsystem: Option<String>,
    log_target: Option<String>,
    message: Option<String>,
    extra: Vec<String>,
}

impl FieldVisitor {
    fn into_message(self) -> String {
        match (self.message, self.extra.is_empty()) {
            (Some(msg), true) => msg,
            (Some(msg), false) => format!("{msg} {}", self.extra.join(" ")),
            (None, true) => String::new(),
            (None, false) => self.extra.join(" "),
        }
    }
}

impl tracing::field::Visit for FieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        match field.name() {
            "message" => self.message = Some(format!("{value:?}")),
            "subsystem" => {
                self.subsystem = Some(format!("{value:?}").trim_matches('"').to_string());
            }
            "log.target" => {
                self.log_target = Some(format!("{value:?}").trim_matches('"').to_string());
            }
            "log.module_path" | "log.file" | "log.line" => {}
            name => self.extra.push(format!("{name}={value:?}")),
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "message" => self.message = Some(value.to_string()),
            "subsystem" => self.subsystem = Some(value.to_string()),
            "log.target" => self.log_target = Some(value.to_string()),
            "log.module_path" | "log.file" | "log.line" => {}
            name => self.extra.push(format!("{name}={value}")),
        }
    }
}

fn unix_millis_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

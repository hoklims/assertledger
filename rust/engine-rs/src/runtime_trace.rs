//! Non-blocking operator runtime trace writer (`src/engine/runtime-trace.ts`).
//!
//! Operator diagnostics only: never included in evidence or decision inputs.

#![forbid(unsafe_code)]

use crate::common::{node_realpath, rfc3339_now};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::sync::mpsc;

const MAX_PENDING_RECORDS: usize = 512;
const MAX_RECORD_BYTES: usize = 4096;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeTraceContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub world_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_id: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

fn warn(code: &str) {
    let mut stderr = std::io::stderr();
    let _ = writeln!(stderr, "{code}");
}

/// Bounded, nonblocking handoff; acknowledgements release occupied slots.
pub struct RuntimeTraceQueue {
    pending: AtomicUsize,
    warned: AtomicBool,
    publish: Box<dyn Fn(String) -> Result<(), ()> + Send + Sync>,
}

impl RuntimeTraceQueue {
    pub fn new<F>(publish: F) -> Self
    where
        F: Fn(String) -> Result<(), ()> + Send + Sync + 'static,
    {
        Self {
            pending: AtomicUsize::new(0),
            warned: AtomicBool::new(false),
            publish: Box::new(publish),
        }
    }

    pub fn enqueue(&self, record: String) {
        if self.pending.load(Ordering::Acquire) >= MAX_PENDING_RECORDS
            || record.len() > MAX_RECORD_BYTES
        {
            if !self.warned.swap(true, Ordering::AcqRel) {
                warn("ASSERTLEDGER_RUNTIME_TRACE_DROPPED");
            }
            return;
        }
        self.pending.fetch_add(1, Ordering::AcqRel);
        if (self.publish)(record).is_err() {
            self.acknowledge();
        }
    }

    pub fn acknowledge(&self) {
        let _ = self
            .pending
            .try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                Some(v.saturating_sub(1))
            });
    }

    pub fn pending_count(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }
}

fn canonical_path(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| "unresolvable path".to_string())?
            .join(path)
    };
    if let Ok(resolved) = node_realpath(&abs) {
        return Ok(resolved);
    }
    let parent = abs
        .parent()
        .ok_or_else(|| "unresolvable path".to_string())?;
    if parent == abs {
        return Err("unresolvable path".to_string());
    }
    let name = abs
        .file_name()
        .ok_or_else(|| "unresolvable path".to_string())?;
    Ok(canonical_path(parent)?.join(name))
}

fn is_path_within(candidate: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let c = candidate.to_string_lossy().to_lowercase();
        let r = root.to_string_lossy().to_lowercase();
        if c == r {
            return true;
        }
        let prefix = if r.ends_with('\\') || r.ends_with('/') {
            r
        } else {
            format!("{r}\\")
        };
        c.starts_with(&prefix)
    }
    #[cfg(not(windows))]
    {
        candidate == root || candidate.starts_with(root)
    }
}

pub fn safe_destination(destination: &str, forbidden_roots: &[String]) -> Result<PathBuf, String> {
    let dest_path = Path::new(destination);
    let abs = if dest_path.is_absolute() {
        dest_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| "unresolvable path".to_string())?
            .join(dest_path)
    };
    let parent = abs
        .parent()
        .ok_or_else(|| "unresolvable path".to_string())?;
    let file_name = abs
        .file_name()
        .ok_or_else(|| "unresolvable path".to_string())?;
    let resolved_parent = node_realpath(parent).map_err(|_| "unresolvable path".to_string())?;
    let target = resolved_parent.join(file_name);
    for root in forbidden_roots {
        let canon_root = canonical_path(Path::new(root))?;
        if is_path_within(&target, &canon_root) {
            return Err("reserved destination".to_string());
        }
    }
    Ok(target)
}

#[derive(Clone)]
struct TraceSession {
    destination: PathBuf,
    queue: Arc<RuntimeTraceQueue>,
}

enum TraceScope {
    Disabled,
    Active(TraceSession),
}

tokio::task_local! {
    static TRACE_SCOPE: TraceScope;
}

fn open_exclusive_trace_file(target: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc_o_nofollow());
    }
    let file = opts.open(target)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not regular"));
    }
    Ok(file)
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    #[cfg(target_os = "linux")]
    {
        0o400_000
    }
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

/// Reserve a fresh diagnostic sink outside proof inputs and output reservations.
pub async fn with_runtime_trace<T, Fut>(
    forbidden_roots: &[String],
    operation: impl FnOnce() -> Fut,
) -> T
where
    Fut: Future<Output = T>,
{
    let existing = TRACE_SCOPE
        .try_with(|scope| match scope {
            TraceScope::Disabled => Some(None),
            TraceScope::Active(s) => Some(Some(s.destination.clone())),
        })
        .ok()
        .flatten();

    if let Some(None) = existing {
        return operation().await;
    }

    let destination = match existing {
        Some(Some(ref dest)) => dest.to_string_lossy().into_owned(),
        None => match std::env::var("ASSERTLEDGER_RUNTIME_TRACE") {
            Ok(val) if !val.is_empty() => val,
            _ => return operation().await,
        },
        _ => return operation().await,
    };

    let target = match safe_destination(&destination, forbidden_roots) {
        Ok(t) => t,
        Err(_) => {
            warn("ASSERTLEDGER_RUNTIME_TRACE_UNSAFE_DESTINATION");
            return TRACE_SCOPE.scope(TraceScope::Disabled, operation()).await;
        }
    };

    if existing.is_some() {
        return operation().await;
    }

    let file = match open_exclusive_trace_file(&target) {
        Ok(f) => f,
        Err(_) => {
            warn("ASSERTLEDGER_RUNTIME_TRACE_WRITE_FAILED");
            return TRACE_SCOPE.scope(TraceScope::Disabled, operation()).await;
        }
    };

    let (tx, mut rx) = mpsc::unbounded_channel::<Option<String>>();
    let failed = Arc::new(AtomicBool::new(false));
    let failed_pub = Arc::clone(&failed);
    let tx_pub = tx.clone();
    let queue = Arc::new(RuntimeTraceQueue::new(move |record| {
        if failed_pub.load(Ordering::Acquire) {
            return Err(());
        }
        tx_pub.send(Some(record)).map_err(|_| ())
    }));
    let queue_ack = Arc::clone(&queue);
    let failed_writer = Arc::clone(&failed);

    let writer_handle = tokio::task::spawn_blocking(move || {
        let mut file = file;
        while let Some(msg) = rx.blocking_recv() {
            match msg {
                None => {
                    let _ = file.flush();
                    break;
                }
                Some(record) => {
                    if file.write_all(record.as_bytes()).is_err() {
                        if !failed_writer.swap(true, Ordering::AcqRel) {
                            warn("ASSERTLEDGER_RUNTIME_TRACE_WRITE_FAILED");
                        }
                        break;
                    }
                    queue_ack.acknowledge();
                }
            }
        }
    });

    let session = TraceSession {
        destination: target,
        queue,
    };

    let result = TRACE_SCOPE
        .scope(TraceScope::Active(session), operation())
        .await;

    if !failed.load(Ordering::Acquire) {
        let _ = tx.send(None);
        let _ = tokio::time::timeout(std::time::Duration::from_millis(250), writer_handle).await;
    }
    result
}

pub async fn trace_operation<T, Fut, F>(
    phase: &str,
    context: RuntimeTraceContext,
    operation: impl FnOnce() -> Fut,
    facts: F,
) -> T
where
    Fut: Future<Output = T>,
    F: FnOnce(Option<&T>) -> Map<String, Value>,
{
    let active = TRACE_SCOPE
        .try_with(|scope| match scope {
            TraceScope::Active(s) => Some(s.clone()),
            TraceScope::Disabled => None,
        })
        .ok()
        .flatten();

    let Some(session) = active else {
        return operation().await;
    };

    let started_at = rfc3339_now();
    let start = Instant::now();
    let result = operation().await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    let mut event = Map::new();
    event.insert("phase".to_string(), Value::String(phase.to_string()));
    event.insert(
        "container".to_string(),
        context.container.map(Value::String).unwrap_or(Value::Null),
    );
    if let Some(kind) = context.kind {
        event.insert("kind".to_string(), Value::String(kind));
    }
    if let Some(probe) = context.probe {
        event.insert("probe".to_string(), Value::String(probe));
    }
    if let Some(world_id) = context.world_id {
        event.insert("worldId".to_string(), Value::String(world_id));
    }
    if let Some(candidate_id) = context.candidate_id {
        event.insert(
            "candidateId".to_string(),
            candidate_id.map(Value::String).unwrap_or(Value::Null),
        );
    }
    if let Some(attempt) = context.attempt {
        event.insert("attempt".to_string(), Value::from(attempt));
    }
    if let Some(timeout_ms) = context.timeout_ms {
        event.insert("timeoutMs".to_string(), Value::from(timeout_ms));
    }
    if let Some(transport) = context.transport {
        event.insert("transport".to_string(), Value::String(transport));
    }
    event.insert("startedAt".to_string(), Value::String(started_at));
    event.insert("durationMs".to_string(), Value::from(duration_ms));
    event.insert("threw".to_string(), Value::Bool(false));
    for (k, v) in facts(Some(&result)) {
        event.insert(k, v);
    }
    if let Ok(mut line) = serde_json::to_string(&Value::Object(event)) {
        line.push('\n');
        session.queue.enqueue(line);
    }
    result
}

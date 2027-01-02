//! In-memory log ring shared by the engine and any front-end (GUI/CLI).
//! Port of `snibypass/log.py`, plus a broadcast channel so a GUI can stream
//! entries instead of polling. Entries are `Serialize` for Tauri/egui binding.

use serde::Serialize;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use tokio::sync::broadcast;

pub const RING_CAPACITY: usize = 240;

#[derive(Clone, Debug, Serialize)]
pub struct LogEntry {
    /// Unix timestamp (seconds).
    pub ts: f64,
    pub level: String,
    pub message: String,
}

struct Inner {
    ring: VecDeque<LogEntry>,
    level: u8,
    file_path: String,
    tx: broadcast::Sender<LogEntry>,
}

fn inner() -> &'static Mutex<Inner> {
    static INNER: OnceLock<Mutex<Inner>> = OnceLock::new();
    INNER.get_or_init(|| {
        let (tx, _) = broadcast::channel(512);
        Mutex::new(Inner {
            ring: VecDeque::with_capacity(RING_CAPACITY),
            level: 20,
            file_path: String::new(),
            tx,
        })
    })
}

fn level_value(level: &str) -> u8 {
    match level {
        "debug" => 10,
        "info" | "ok" => 20,
        "warn" => 30,
        "error" => 40,
        _ => 20,
    }
}

pub fn configure(level: &str, file_path: &str) {
    let mut g = inner().lock().unwrap();
    g.level = level_value(&level.to_ascii_lowercase());
    g.file_path = file_path.to_string();
}

/// Subscribe to live log entries (GUI log pane). Lagging receivers get
/// `RecvError::Lagged` and can re-read [`recent`].
pub fn subscribe() -> broadcast::Receiver<LogEntry> {
    inner().lock().unwrap().tx.subscribe()
}

pub fn log(level: &str, message: impl Into<String>) {
    let level = level.to_ascii_lowercase();
    let message = message.into();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    let entry = LogEntry { ts, level, message };
    let (file_path, tx) = {
        let mut g = inner().lock().unwrap();
        if level_value(&entry.level) < g.level {
            return;
        }
        if g.ring.len() >= RING_CAPACITY {
            g.ring.pop_front();
        }
        g.ring.push_back(entry.clone());
        (g.file_path.clone(), g.tx.clone())
    };
    let _ = tx.send(entry.clone());
    if !file_path.is_empty() {
        if let Ok(mut fh) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file_path)
        {
            let _ = writeln!(
                fh,
                "{} [{:5}] {}",
                entry.ts as i64,
                entry.level.to_uppercase(),
                entry.message
            );
        }
    }
}

pub fn recent(count: usize) -> Vec<LogEntry> {
    let g = inner().lock().unwrap();
    if count == 0 || count >= g.ring.len() {
        g.ring.iter().cloned().collect()
    } else {
        g.ring.iter().skip(g.ring.len() - count).cloned().collect()
    }
}

pub fn clear() {
    inner().lock().unwrap().ring.clear();
}

#[macro_export]
macro_rules! slog {
    ($level:expr, $($arg:tt)*) => { $crate::log::log($level, format!($($arg)*)) };
}

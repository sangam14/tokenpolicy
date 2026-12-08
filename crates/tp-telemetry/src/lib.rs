//! `tp-telemetry` — Structured audit events and atomic verdict counters.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const DEFAULT_EVENT_CAPACITY: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TelemetryVerdict {
    Allow,
    Warn,
    Sanitize,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub request_id: String,
    pub verdict: TelemetryVerdict,
    pub token_count: usize,
    pub detector_score: f64,
    pub findings_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub total_requests: u64,
    pub allow_count: u64,
    pub warn_count: u64,
    pub sanitize_count: u64,
    pub block_count: u64,
    pub total_tokens: u64,
}

pub struct TelemetrySink {
    total_requests: AtomicU64,
    allow_count: AtomicU64,
    warn_count: AtomicU64,
    sanitize_count: AtomicU64,
    block_count: AtomicU64,
    total_tokens: AtomicU64,
    event_capacity: usize,
    events: Mutex<VecDeque<AuditEvent>>,
}

impl TelemetrySink {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_EVENT_CAPACITY)
    }

    /// Create a sink retaining at most `event_capacity` recent events.
    /// A capacity of zero disables event retention while preserving counters.
    pub fn with_capacity(event_capacity: usize) -> Self {
        Self {
            total_requests: AtomicU64::new(0),
            allow_count: AtomicU64::new(0),
            warn_count: AtomicU64::new(0),
            sanitize_count: AtomicU64::new(0),
            block_count: AtomicU64::new(0),
            total_tokens: AtomicU64::new(0),
            event_capacity,
            events: Mutex::new(VecDeque::with_capacity(event_capacity)),
        }
    }

    pub fn record(&self, event: AuditEvent) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.total_tokens
            .fetch_add(event.token_count as u64, Ordering::Relaxed);
        match event.verdict {
            TelemetryVerdict::Allow => {
                self.allow_count.fetch_add(1, Ordering::Relaxed);
            }
            TelemetryVerdict::Warn => {
                self.warn_count.fetch_add(1, Ordering::Relaxed);
            }
            TelemetryVerdict::Sanitize => {
                self.sanitize_count.fetch_add(1, Ordering::Relaxed);
            }
            TelemetryVerdict::Block => {
                self.block_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        if self.event_capacity > 0 {
            let mut events = self
                .events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if events.len() == self.event_capacity {
                events.pop_front();
            }
            events.push_back(event);
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        TelemetrySnapshot {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            allow_count: self.allow_count.load(Ordering::Relaxed),
            warn_count: self.warn_count.load(Ordering::Relaxed),
            sanitize_count: self.sanitize_count.load(Ordering::Relaxed),
            block_count: self.block_count.load(Ordering::Relaxed),
            total_tokens: self.total_tokens.load(Ordering::Relaxed),
        }
    }

    pub fn recent_events(&self) -> Vec<AuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }
}

impl Default for TelemetrySink {
    fn default() -> Self {
        Self::new()
    }
}

//! `tp-telemetry` — Structured audit events and consistent verdict counters.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub total_requests: u64,
    pub allow_count: u64,
    pub warn_count: u64,
    pub sanitize_count: u64,
    pub block_count: u64,
    pub total_tokens: u64,
}

struct TelemetryState {
    counters: TelemetrySnapshot,
    events: VecDeque<AuditEvent>,
}

pub struct TelemetrySink {
    event_capacity: usize,
    state: Mutex<TelemetryState>,
}

impl TelemetrySink {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_EVENT_CAPACITY)
    }

    /// Create a sink retaining at most `event_capacity` recent events.
    /// A capacity of zero disables event retention while preserving counters.
    pub fn with_capacity(event_capacity: usize) -> Self {
        Self {
            event_capacity,
            state: Mutex::new(TelemetryState {
                counters: TelemetrySnapshot::default(),
                events: VecDeque::with_capacity(event_capacity),
            }),
        }
    }

    pub fn record(&self, event: AuditEvent) {
        let mut state = self.lock_state();
        let counters = &mut state.counters;
        counters.total_requests = counters.total_requests.wrapping_add(1);
        counters.total_tokens = counters.total_tokens.wrapping_add(event.token_count as u64);

        let verdict_count = match event.verdict {
            TelemetryVerdict::Allow => &mut counters.allow_count,
            TelemetryVerdict::Warn => &mut counters.warn_count,
            TelemetryVerdict::Sanitize => &mut counters.sanitize_count,
            TelemetryVerdict::Block => &mut counters.block_count,
        };
        *verdict_count = verdict_count.wrapping_add(1);

        if self.event_capacity > 0 {
            if state.events.len() == self.event_capacity {
                state.events.pop_front();
            }
            state.events.push_back(event);
        }
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        self.lock_state().counters.clone()
    }

    pub fn recent_events(&self) -> Vec<AuditEvent> {
        self.lock_state().events.iter().cloned().collect()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, TelemetryState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Default for TelemetrySink {
    fn default() -> Self {
        Self::new()
    }
}

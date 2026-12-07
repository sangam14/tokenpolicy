//! `tp-provenance` — Span and token-level trust provenance tracking.

use serde::{Deserialize, Serialize};
use tp_tokenizer::{Tokenizer, TokenizerError};

/// Ordered trust levels (higher discriminant = less trusted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    System = 0,
    Developer = 1,
    User = 2,
    Retrieved = 3,
    ToolOutput = 4,
}

impl TrustLevel {
    pub fn is_trusted(self) -> bool {
        matches!(self, TrustLevel::System | TrustLevel::Developer)
    }

    pub fn is_at_least(self, required: TrustLevel) -> bool {
        self <= required
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanTag {
    pub start: usize,
    pub end: usize,
    pub trust: TrustLevel,
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProvenanceMap {
    spans: Vec<SpanTag>,
}

impl ProvenanceMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, start: usize, end: usize, trust: TrustLevel, source: impl Into<String>) {
        self.spans.push(SpanTag {
            start,
            end,
            trust,
            source: source.into(),
        });
    }

    pub fn spans(&self) -> &[SpanTag] {
        &self.spans
    }

    /// Return the lowest-trust (highest enum value) level overlapping `[start, end)`.
    pub fn trust_for_range(&self, start: usize, end: usize) -> Option<TrustLevel> {
        self.spans
            .iter()
            .filter(|s| s.start < end && start < s.end)
            .map(|s| s.trust)
            .max()
    }

    /// Map encoded tokens (via `encode_with_offsets`) to their overlapping `TrustLevel`.
    pub fn token_trusts<T: Tokenizer>(
        &self,
        tokenizer: &T,
        text: &str,
        add_special_tokens: bool,
    ) -> Result<Vec<(u32, Option<TrustLevel>)>, TokenizerError> {
        let (ids, offsets) = tokenizer.encode_with_offsets(text, add_special_tokens)?;
        Ok(ids
            .into_iter()
            .zip(offsets)
            .map(|(id, (s, e))| (id, self.trust_for_range(s, e)))
            .collect())
    }
}

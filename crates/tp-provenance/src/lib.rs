//! `tp-provenance` — Span and token-level trust provenance tracking.

use serde::{Deserialize, Serialize};
pub use tp_ir::TrustLevel;
use tp_ir::{ByteSpan, SecurityTokenInput, SecurityTokenStream, SpanAnnotation};
use tp_tokenizer::{Tokenizer, TokenizerError};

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

    /// True if `[start, end)` overlaps two or more tags with distinct `TrustLevel`s.
    pub fn crosses_trust_boundary(&self, start: usize, end: usize) -> bool {
        let mut first: Option<TrustLevel> = None;
        for s in &self.spans {
            if s.start < end && start < s.end {
                match first {
                    None => first = Some(s.trust),
                    Some(prev) if prev != s.trust => return true,
                    _ => {}
                }
            }
        }
        false
    }

    /// Shift and clamp provenance tags across single-pass sorted edits `(old_s, old_e, new_s, new_e)`.
    pub fn remap_after_edits(&mut self, edits: &[(usize, usize, usize, usize)]) {
        if edits.is_empty() {
            return;
        }
        for tag in &mut self.spans {
            let mapped = tp_ir::remap_span(ByteSpan::new(tag.start, tag.end), edits);
            tag.start = mapped.start;
            tag.end = mapped.end;
        }
        self.spans.retain(|s| s.start < s.end);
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

/// Build a `SecurityTokenStream` from text, optional provenance, and span annotations.
/// Falls back to whole-text `(0, text.len())` spans if the tokenizer does not support offsets.
pub fn build_security_token_stream<T: Tokenizer>(
    tokenizer: &T,
    text: &str,
    add_special_tokens: bool,
    provenance: Option<&ProvenanceMap>,
    annotations: &[SpanAnnotation],
) -> Result<SecurityTokenStream, TokenizerError> {
    let (ids, offsets) = match tokenizer.encode_with_offsets(text, add_special_tokens) {
        Ok((ids, offsets)) => {
            if ids.len() != offsets.len() {
                return Err(TokenizerError::Backend(format!(
                    "encode_with_offsets returned mismatched lengths ({} ids vs {} offsets)",
                    ids.len(),
                    offsets.len()
                )));
            }
            (ids, offsets)
        }
        Err(_) => {
            let ids = tokenizer.encode(text, add_special_tokens)?;
            let offsets = vec![(0, text.len()); ids.len()];
            (ids, offsets)
        }
    };

    let mut inputs = Vec::with_capacity(ids.len());
    for (id, (start, end)) in ids.into_iter().zip(offsets) {
        let surface = tokenizer
            .id_to_token(id)
            .map(str::to_string)
            .unwrap_or_else(|| {
                text.get(start..end)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("<id:{id}>"))
            });
        let trust = provenance
            .and_then(|p| p.trust_for_range(start, end))
            .unwrap_or(TrustLevel::User);
        let crosses_boundary = provenance
            .map(|p| p.crosses_trust_boundary(start, end))
            .unwrap_or(false);
        inputs.push(SecurityTokenInput {
            id,
            surface,
            span: ByteSpan::new(start, end),
            trust,
            is_special: tokenizer.is_special_token(id),
            crosses_boundary,
        });
    }

    Ok(SecurityTokenStream::build(text.len(), &inputs, annotations))
}

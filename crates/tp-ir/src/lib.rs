//! `tp-ir` — Security-aware Token IR (`SecurityTokenStream`) and Policy Program IR (`PolicyProgram`).

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::ops::{BitOr, BitOrAssign};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap},
};
use thiserror::Error;
use tp_unicode::{Action, GuardConfig};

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

/// Half-open UTF-8 byte span `[start, end)` in text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteSpan {
    pub start: usize,
    pub end: usize,
}

impl ByteSpan {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    /// Half-open overlap check (`self.start < other.end && other.start < self.end`).
    pub fn overlaps(&self, other: &Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    /// True if `self` completely contains `other`.
    pub fn contains(&self, other: &Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    /// Deterministic match check for zero-length sanitized deletions `(pos, pos)`.
    /// Attaches to the token containing `pos` (`start <= pos && pos < end`), or
    /// the trailing token (`end == text_len`) when `pos == text_len`.
    pub fn matches_edit_point(&self, pos: usize, text_len: usize) -> bool {
        (self.start <= pos && pos < self.end) || (pos == text_len && self.end == text_len)
    }

    pub fn matches_annotation(&self, ann: &ByteSpan, text_len: usize) -> bool {
        if ann.start == ann.end {
            self.matches_edit_point(ann.start, text_len)
        } else {
            self.overlaps(ann)
        }
    }
}

/// Security annotation bitflags attached to each token in `SecurityTokenStream`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenFlags(u16);

impl TokenFlags {
    pub const NONE: Self = Self(0);
    pub const SPECIAL: Self = Self(1 << 0);
    pub const UNICODE_OBFUSCATED: Self = Self(1 << 1);
    pub const PATTERN_MATCHED: Self = Self(1 << 2);
    pub const SANITIZED: Self = Self(1 << 3);
    pub const CROSSES_TRUST_BOUNDARY: Self = Self(1 << 4);

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn labels(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.contains(Self::SPECIAL) {
            out.push("SPECIAL");
        }
        if self.contains(Self::UNICODE_OBFUSCATED) {
            out.push("UNICODE_OBFUSCATED");
        }
        if self.contains(Self::PATTERN_MATCHED) {
            out.push("PATTERN_MATCHED");
        }
        if self.contains(Self::SANITIZED) {
            out.push("SANITIZED");
        }
        if self.contains(Self::CROSSES_TRUST_BOUNDARY) {
            out.push("CROSSES_TRUST_BOUNDARY");
        }
        out
    }
}

impl BitOr for TokenFlags {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for TokenFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl Serialize for TokenFlags {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.labels().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TokenFlags {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let labels = Vec::<String>::deserialize(deserializer)?;
        let mut flags = TokenFlags::NONE;
        for label in labels {
            match label.as_str() {
                "SPECIAL" => flags.insert(TokenFlags::SPECIAL),
                "UNICODE_OBFUSCATED" => flags.insert(TokenFlags::UNICODE_OBFUSCATED),
                "PATTERN_MATCHED" => flags.insert(TokenFlags::PATTERN_MATCHED),
                "SANITIZED" => flags.insert(TokenFlags::SANITIZED),
                "CROSSES_TRUST_BOUNDARY" => flags.insert(TokenFlags::CROSSES_TRUST_BOUNDARY),
                other => {
                    return Err(serde::de::Error::unknown_variant(
                        other,
                        &[
                            "SPECIAL",
                            "UNICODE_OBFUSCATED",
                            "PATTERN_MATCHED",
                            "SANITIZED",
                            "CROSSES_TRUST_BOUNDARY",
                        ],
                    ));
                }
            }
        }
        Ok(flags)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanAnnotation {
    pub span: ByteSpan,
    pub flags: TokenFlags,
    pub rule_id: Option<String>,
}

/// Remap a single half-open `ByteSpan` through a sorted, non-overlapping list
/// of single-pass replacements `(old_start, old_end, new_start, new_end)`.
pub fn remap_span(span: ByteSpan, edits: &[(usize, usize, usize, usize)]) -> ByteSpan {
    if edits.is_empty() {
        return span;
    }
    let remap_pos = |pos: usize, is_end: bool| -> usize {
        let index = edits.partition_point(|&(old_s, old_e, _, _)| {
            if is_end {
                old_e < pos
            } else {
                old_e <= pos && old_s < pos
            }
        });
        if let Some(&(old_s, _, new_s, new_e)) = edits.get(index) {
            if pos > old_s {
                return if is_end { new_e } else { new_s };
            }
        }

        let shift = index.checked_sub(1).map_or(0, |previous| {
            let (_, old_e, _, new_e) = edits[previous];
            new_e as isize - old_e as isize
        });
        (pos as isize + shift).max(0) as usize
    };

    let ns = remap_pos(span.start, false);
    let ne = remap_pos(span.end, true).max(ns);
    ByteSpan::new(ns, ne)
}

/// Shift and clamp existing annotations through a sorted, non-overlapping list of
/// single-pass replacements `(old_start, old_end, new_start, new_end)`.
pub fn remap_annotations_after_edits(
    annotations: &mut [SpanAnnotation],
    edits: &[(usize, usize, usize, usize)],
) {
    if edits.is_empty() {
        return;
    }
    for ann in annotations {
        ann.span = remap_span(ann.span, edits);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityTokenInput {
    pub id: u32,
    pub surface: String,
    pub span: ByteSpan,
    pub trust: TrustLevel,
    pub is_special: bool,
    pub crosses_boundary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityToken {
    pub id: u32,
    pub surface: String,
    pub span: ByteSpan,
    pub trust: TrustLevel,
    pub flags: TokenFlags,
    pub rule_hits: Vec<String>,
}

/// Security-aware Token IR stream pairing every token ID with span, trust, flags, and hits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityTokenStream {
    pub tokens: Vec<SecurityToken>,
    pub text_len: usize,
    pub max_trust_risk: TrustLevel,
}

impl Default for SecurityTokenStream {
    fn default() -> Self {
        Self {
            tokens: Vec::new(),
            text_len: 0,
            max_trust_risk: TrustLevel::System,
        }
    }
}

impl SecurityTokenStream {
    pub fn build(
        text_len: usize,
        inputs: &[SecurityTokenInput],
        annotations: &[SpanAnnotation],
    ) -> Self {
        let mut tokens = Vec::with_capacity(inputs.len());
        let mut max_trust_risk = TrustLevel::System;

        for inp in inputs {
            if inp.trust > max_trust_risk {
                max_trust_risk = inp.trust;
            }
            let mut flags = TokenFlags::NONE;
            if inp.is_special {
                flags.insert(TokenFlags::SPECIAL);
            }
            if inp.crosses_boundary {
                flags.insert(TokenFlags::CROSSES_TRUST_BOUNDARY);
            }
            tokens.push(SecurityToken {
                id: inp.id,
                surface: inp.surface.clone(),
                span: inp.span,
                trust: inp.trust,
                flags,
                rule_hits: Vec::new(),
            });
        }

        if !annotations.is_empty() {
            Self::attach_annotations(&mut tokens, text_len, annotations);
        }

        Self {
            tokens,
            text_len,
            max_trust_risk,
        }
    }

    fn attach_annotations(
        tokens: &mut [SecurityToken],
        text_len: usize,
        annotations: &[SpanAnnotation],
    ) {
        let mut token_order: Vec<_> = (0..tokens.len()).collect();
        token_order.sort_unstable_by_key(|&index| tokens[index].span.start);
        let mut annotation_order: Vec<_> = (0..annotations.len()).collect();
        annotation_order.sort_unstable_by_key(|&index| annotations[index].span.start);
        let mut pending = annotation_order.into_iter().peekable();
        let mut active: BTreeSet<(usize, usize)> = BTreeSet::new();
        let mut expiry: BinaryHeap<Reverse<(usize, usize)>> = BinaryHeap::new();
        let mut matches = Vec::new();

        // Retain spans whose ends can still overlap a later token. A second
        // ordering by start keeps longer, earlier tokens from widening later queries.
        for index in token_order {
            let token = &mut tokens[index];
            while let Some(&ann_index) = pending.peek() {
                let span = annotations[ann_index].span;
                if span.start > token.span.end {
                    break;
                }
                pending.next();
                active.insert((span.start, ann_index));
                let end = if span.start == span.end {
                    span.end.saturating_add(1)
                } else {
                    span.end
                };
                expiry.push(Reverse((end, ann_index)));
            }
            while let Some(&Reverse((end, ann_index))) = expiry.peek() {
                if end > token.span.start {
                    break;
                }
                expiry.pop();
                active.remove(&(annotations[ann_index].span.start, ann_index));
            }

            let last = if token.span.end == text_len {
                (token.span.end, usize::MAX)
            } else {
                (token.span.end, 0)
            };
            matches.extend(active.range(..last).filter_map(|&(_, ann_index)| {
                token
                    .span
                    .matches_annotation(&annotations[ann_index].span, text_len)
                    .then_some(ann_index)
            }));
            // Keep rule IDs in their original annotation order.
            matches.sort_unstable();
            for ann_index in matches.drain(..) {
                let annotation = &annotations[ann_index];
                token.flags |= annotation.flags;
                if let Some(rule_id) = &annotation.rule_id {
                    if !token.rule_hits.contains(rule_id) {
                        token.rule_hits.push(rule_id.clone());
                    }
                }
            }
        }
    }

    pub fn to_ids(&self) -> Vec<u32> {
        self.tokens.iter().map(|t| t.id).collect()
    }

    pub fn tokens_with_flag(&self, flag: TokenFlags) -> Vec<&SecurityToken> {
        self.tokens
            .iter()
            .filter(|t| t.flags.contains(flag))
            .collect()
    }

    pub fn cross_boundary_tokens(&self) -> Vec<&SecurityToken> {
        self.tokens_with_flag(TokenFlags::CROSSES_TRUST_BOUNDARY)
    }

    pub fn flagged_tokens(&self) -> Vec<&SecurityToken> {
        self.tokens
            .iter()
            .filter(|t| !t.flags.is_empty() || !t.rule_hits.is_empty())
            .collect()
    }
}

#[derive(Debug, Error)]
pub enum IrError {
    #[error("max_steps must be greater than zero")]
    InvalidStepBudget,
    #[error("program must contain at least one instruction")]
    EmptyProgram,
    #[error("jump target {target} out of bounds (program len {len}) at pc {pc}")]
    InvalidJumpTarget {
        pc: usize,
        target: usize,
        len: usize,
    },
    #[error("budget instruction cannot use 'sanitize' action")]
    InvalidBudgetAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleMeta {
    pub id: String,
    pub pattern: String,
    pub action: Action,
    pub replacement: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Instruction {
    RunGuards(GuardConfig),
    CheckMaxBytes { limit: usize, action: Action },
    CheckMaxTokens { limit: usize, action: Action },
    CheckSpecialTokens,
    MatchLiteralSet,
    MatchRegexSet,
    ReEvaluateIfSanitized,
    JumpIfBlocked { target: usize },
    Halt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProgram {
    pub name: String,
    pub max_steps: usize,
    #[serde(default)]
    pub block_cross_boundary_tokens: bool,
    pub instructions: Vec<Instruction>,
    pub literal_rules: Vec<RuleMeta>,
    pub regex_rules: Vec<RuleMeta>,
    pub restricted_specials: Vec<String>,
    pub allowed_specials: Vec<String>,
    pub special_tokens_action: Action,
}

impl PolicyProgram {
    pub fn validate(&self) -> Result<(), IrError> {
        if self.max_steps == 0 {
            return Err(IrError::InvalidStepBudget);
        }
        if self.instructions.is_empty() {
            return Err(IrError::EmptyProgram);
        }
        let len = self.instructions.len();
        for (pc, instr) in self.instructions.iter().enumerate() {
            match instr {
                Instruction::JumpIfBlocked { target } if *target >= len => {
                    return Err(IrError::InvalidJumpTarget {
                        pc,
                        target: *target,
                        len,
                    });
                }
                Instruction::CheckMaxBytes { action, .. }
                | Instruction::CheckMaxTokens { action, .. }
                    if *action == Action::Sanitize =>
                {
                    return Err(IrError::InvalidBudgetAction);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

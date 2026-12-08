use serde::{Deserialize, Serialize};
use tp_automata::{AutomataError, LiteralAutomaton, RegexAutomaton};
use tp_ir::{
    remap_annotations_after_edits, ByteSpan, SecurityTokenStream, SpanAnnotation, TokenFlags,
};
use tp_provenance::{build_security_token_stream, ProvenanceMap};
use tp_tokenizer::Tokenizer;
use tp_unicode::{run_guards, Action};

use crate::policy::{PolicyConfig, PolicyError, Rule, Verdict};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub stage: u8,
    pub rule_id: String,
    pub action: Action,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationResult {
    pub verdict: Verdict,
    pub sanitized_text: Option<String>,
    pub token_count: usize,
    pub byte_count: usize,
    pub findings: Vec<Finding>,
    pub token_ir: SecurityTokenStream,
}

#[derive(Default)]
struct StageChecks {
    token_count: usize,
    modified: bool,
    blocked: bool,
    warned: bool,
    budget_blocked: bool,
}

pub struct PolicyEngine<T: Tokenizer> {
    policy: PolicyConfig,
    tokenizer: T,
    literal_rules: Vec<Rule>,
    literal_auto: LiteralAutomaton,
    regex_rules: Vec<Rule>,
    regex_auto: RegexAutomaton,
    restricted_specials: Vec<String>,
    special_auto: LiteralAutomaton,
}

impl<T: Tokenizer> PolicyEngine<T> {
    pub fn new(policy: PolicyConfig, tokenizer: T) -> Result<Self, PolicyError> {
        let effective = policy.effective_rules();
        let mut literal_rules = Vec::new();
        let mut regex_rules = Vec::new();

        for rule in effective {
            if rule.action == Action::Allow {
                continue;
            }
            if rule.is_regex {
                regex_rules.push(rule);
            } else if !rule.pattern.is_empty() {
                literal_rules.push(rule);
            }
        }

        let literal_auto =
            LiteralAutomaton::new_with_overlaps(literal_rules.iter().map(|r| r.pattern.as_str()))?;
        let regex_auto = RegexAutomaton::new(regex_rules.iter().map(|r| r.pattern.as_str()))
            .map_err(|err| match err {
                AutomataError::InvalidRegex { index, source } => PolicyError::InvalidRegex {
                    rule_id: regex_rules[index].id.clone(),
                    source,
                },
                other => PolicyError::Automata(other),
            })?;

        let restricted_specials: Vec<String> = if policy.special_tokens.action == Action::Allow {
            Vec::new()
        } else {
            tokenizer
                .special_tokens()
                .iter()
                .filter(|st| {
                    !st.is_empty() && !policy.special_tokens.allowed.iter().any(|a| a == *st)
                })
                .cloned()
                .collect()
        };
        let special_auto = LiteralAutomaton::new(&restricted_specials)?;

        Ok(Self {
            policy,
            tokenizer,
            literal_rules,
            literal_auto,
            regex_rules,
            regex_auto,
            restricted_specials,
            special_auto,
        })
    }

    pub fn tokenizer(&self) -> &T {
        &self.tokenizer
    }

    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    pub fn evaluate(&self, input: &str) -> Result<EvaluationResult, PolicyError> {
        self.evaluate_with_provenance(input, None)
    }

    pub fn evaluate_with_provenance(
        &self,
        input: &str,
        provenance: Option<&ProvenanceMap>,
    ) -> Result<EvaluationResult, PolicyError> {
        let mut findings = Vec::new();
        let mut annotations = Vec::new();
        let mut working_prov = provenance.cloned();
        let mut blocked = false;
        let mut warned = false;

        // Stage 1: Unicode and obfuscation guards.
        let guard_report = run_guards(input, &self.policy.guards);
        let mut working = guard_report.text;
        let sanitized_s1 = guard_report.modified;
        if let Some(ref mut prov) = working_prov {
            prov.remap_after_edits(&guard_report.edits);
        }
        if guard_report.blocked {
            blocked = true;
        }
        for gf in guard_report.findings {
            if gf.action == Action::Warn {
                warned = true;
            }
            let suffix = gf.kind.rule_id_suffix();
            let rule_id = format!("guard.{suffix}");
            let mut flags = TokenFlags::UNICODE_OBFUSCATED;
            if gf.action == Action::Sanitize {
                flags.insert(TokenFlags::SANITIZED);
            }
            for &(s, e) in &gf.spans {
                annotations.push(SpanAnnotation {
                    span: ByteSpan::new(s, e),
                    flags,
                    rule_id: Some(rule_id.clone()),
                });
            }
            findings.push(Finding {
                stage: 1,
                rule_id,
                action: gf.action,
                message: gf.message,
            });
        }

        // Stage 2 & 3 (skipped when Stage 1 already blocked, matching VM JumpIfBlocked).
        let mut modified_s2 = false;
        let mut stage_token_count = None;
        let mut budget_blocked = false;
        if !blocked {
            let stage = self.run_checks(
                2,
                true,
                &mut working,
                &mut working_prov,
                &mut findings,
                &mut annotations,
            )?;
            stage_token_count = Some(stage.token_count);
            modified_s2 = stage.modified;
            blocked |= stage.blocked;
            warned |= stage.warned;
            budget_blocked = stage.budget_blocked;

            if modified_s2 && !blocked {
                let stage = self.run_checks(
                    3,
                    false,
                    &mut working,
                    &mut working_prov,
                    &mut findings,
                    &mut annotations,
                )?;
                stage_token_count = Some(stage.token_count);
                blocked |= stage.blocked;
                warned |= stage.warned;
                budget_blocked = stage.budget_blocked;
            }
        }

        let token_ir = if budget_blocked {
            SecurityTokenStream {
                text_len: working.len(),
                ..Default::default()
            }
        } else {
            build_security_token_stream(
                &self.tokenizer,
                &working,
                false,
                working_prov.as_ref(),
                &annotations,
            )?
        };
        let token_count = stage_token_count.unwrap_or(token_ir.tokens.len());

        if self.policy.block_cross_boundary_tokens && !token_ir.cross_boundary_tokens().is_empty() {
            blocked = true;
            findings.push(Finding {
                stage: 3,
                rule_id: "boundary.cross_trust".into(),
                action: Action::Block,
                message: format!(
                    "Detected {} token(s) crossing trust boundaries",
                    token_ir.cross_boundary_tokens().len()
                ),
            });
        }

        let any_sanitized = sanitized_s1 || modified_s2;
        let verdict = if blocked {
            Verdict::Block
        } else if any_sanitized {
            Verdict::Sanitize
        } else if warned {
            Verdict::Warn
        } else {
            Verdict::Allow
        };

        Ok(EvaluationResult {
            verdict,
            sanitized_text: if any_sanitized && verdict != Verdict::Block {
                Some(working.clone())
            } else {
                None
            },
            token_count,
            byte_count: working.len(),
            findings,
            token_ir,
        })
    }

    fn run_checks(
        &self,
        stage: u8,
        allow_sanitize: bool,
        working: &mut String,
        working_prov: &mut Option<ProvenanceMap>,
        findings: &mut Vec<Finding>,
        annotations: &mut Vec<SpanAnnotation>,
    ) -> Result<StageChecks, PolicyError> {
        let mut modified = false;
        let mut blocked = false;
        let mut warned = false;

        if let Some(max_b) = self.policy.max_bytes {
            let b = working.len();
            if b > max_b && self.policy.max_bytes_action != Action::Allow {
                let act = self.policy.max_bytes_action;
                if act == Action::Warn {
                    warned = true;
                } else {
                    blocked = true;
                }
                findings.push(Finding {
                    stage,
                    rule_id: "budget.max_bytes".into(),
                    action: act,
                    message: format!("Byte count {b} exceeds max_bytes {max_b}"),
                });
            }
        }

        if blocked {
            return Ok(StageChecks {
                blocked,
                warned,
                budget_blocked: true,
                ..Default::default()
            });
        }

        let ids = self.tokenizer.encode(working, false)?;
        let token_count = ids.len();

        if let Some(max_t) = self.policy.max_tokens {
            if token_count > max_t && self.policy.max_tokens_action != Action::Allow {
                let act = self.policy.max_tokens_action;
                if act == Action::Warn {
                    warned = true;
                } else {
                    blocked = true;
                }
                findings.push(Finding {
                    stage,
                    rule_id: "budget.max_tokens".into(),
                    action: act,
                    message: format!("Token count {token_count} exceeds max_tokens {max_t}"),
                });
            }
        }

        if blocked {
            return Ok(StageChecks {
                token_count,
                blocked,
                warned,
                budget_blocked: true,
                ..Default::default()
            });
        }

        let st_policy = &self.policy.special_tokens;
        if st_policy.action != Action::Allow {
            let span_hits = self.special_auto.matched_spans(working);
            let mut hit_tokens: Vec<String> = Vec::new();
            for &(idx, _, _) in &span_hits {
                let label = &self.restricted_specials[idx];
                if !hit_tokens.iter().any(|h| h == label) {
                    hit_tokens.push(label.clone());
                }
            }

            for &id in &ids {
                if self.tokenizer.is_special_token(id) {
                    let label = self
                        .tokenizer
                        .id_to_token(id)
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("<id:{id}>"));
                    if !st_policy.allowed.iter().any(|a| a == &label)
                        && !hit_tokens.iter().any(|h| h == &label)
                    {
                        hit_tokens.push(label);
                    }
                }
            }

            if !hit_tokens.is_empty() {
                match st_policy.action {
                    Action::Sanitize if allow_sanitize && !blocked => {
                        let (stripped, edits) =
                            self.special_auto.replace_all_with_edits(working, |_| "");
                        if stripped != *working {
                            let shift_edits: Vec<_> = edits
                                .iter()
                                .map(|&(_, os, oe, ns, ne)| (os, oe, ns, ne))
                                .collect();
                            remap_annotations_after_edits(annotations, &shift_edits);
                            if let Some(ref mut prov) = working_prov {
                                prov.remap_after_edits(&shift_edits);
                            }
                            for (_, _, _, ns, ne) in edits {
                                annotations.push(SpanAnnotation {
                                    span: ByteSpan::new(ns, ne),
                                    flags: TokenFlags::SPECIAL | TokenFlags::SANITIZED,
                                    rule_id: Some("special_tokens".into()),
                                });
                            }
                            *working = stripped;
                            modified = true;
                        } else {
                            blocked = true;
                        }
                    }
                    Action::Sanitize | Action::Block => {
                        blocked = true;
                        for (_, s, e) in span_hits {
                            annotations.push(SpanAnnotation {
                                span: ByteSpan::new(s, e),
                                flags: TokenFlags::SPECIAL | TokenFlags::PATTERN_MATCHED,
                                rule_id: Some("special_tokens".into()),
                            });
                        }
                    }
                    Action::Warn => {
                        warned = true;
                        for (_, s, e) in span_hits {
                            annotations.push(SpanAnnotation {
                                span: ByteSpan::new(s, e),
                                flags: TokenFlags::SPECIAL | TokenFlags::PATTERN_MATCHED,
                                rule_id: Some("special_tokens".into()),
                            });
                        }
                    }
                    Action::Allow => {}
                }
                findings.push(Finding {
                    stage,
                    rule_id: "special_tokens".into(),
                    action: st_policy.action,
                    message: format!(
                        "Detected restricted special token(s): {}",
                        hit_tokens.join(", ")
                    ),
                });
            }
        }

        // Literal rules via AhoCorasick automaton (order-independent Block detection).
        let lit_span_hits = self.literal_auto.policy_spans(working);
        if !lit_span_hits.is_empty() {
            let any_lit_block = lit_span_hits.iter().any(|&(idx, _, _)| {
                let act = self.literal_rules[idx].action;
                act == Action::Block || (act == Action::Sanitize && (!allow_sanitize || blocked))
            });
            let can_lit_sanitize = allow_sanitize && !blocked && !any_lit_block;

            let mut seen_indices = vec![false; self.literal_rules.len()];
            let mut any_lit_sanitize = false;
            for &(idx, s, e) in &lit_span_hits {
                let rule = &self.literal_rules[idx];
                if !seen_indices[idx] {
                    seen_indices[idx] = true;
                    match rule.action {
                        Action::Sanitize if can_lit_sanitize => any_lit_sanitize = true,
                        Action::Sanitize | Action::Block => blocked = true,
                        Action::Warn => warned = true,
                        Action::Allow => {}
                    }
                    findings.push(Finding {
                        stage,
                        rule_id: rule.id.clone(),
                        action: rule.action,
                        message: rule
                            .description
                            .clone()
                            .unwrap_or_else(|| format!("Matched rule '{}'", rule.id)),
                    });
                }
                if !can_lit_sanitize || rule.action != Action::Sanitize {
                    annotations.push(SpanAnnotation {
                        span: ByteSpan::new(s, e),
                        flags: TokenFlags::PATTERN_MATCHED,
                        rule_id: Some(rule.id.clone()),
                    });
                }
            }
            if any_lit_sanitize {
                let spans = lit_span_hits
                    .iter()
                    .copied()
                    .filter(|&(idx, _, _)| self.literal_rules[idx].action == Action::Sanitize);
                let (next, edits) =
                    LiteralAutomaton::replace_spans_with_edits(working, spans, |idx| {
                        self.literal_rules[idx]
                            .replacement
                            .as_deref()
                            .unwrap_or("[REDACTED]")
                    });
                if next == *working {
                    blocked = true;
                } else {
                    let shift_edits: Vec<_> = edits
                        .iter()
                        .map(|&(_, os, oe, ns, ne)| (os, oe, ns, ne))
                        .collect();
                    remap_annotations_after_edits(annotations, &shift_edits);
                    if let Some(ref mut prov) = working_prov {
                        prov.remap_after_edits(&shift_edits);
                    }
                    for (idx, _, _, ns, ne) in edits {
                        let rule = &self.literal_rules[idx];
                        annotations.push(SpanAnnotation {
                            span: ByteSpan::new(ns, ne),
                            flags: TokenFlags::PATTERN_MATCHED | TokenFlags::SANITIZED,
                            rule_id: Some(rule.id.clone()),
                        });
                    }
                    *working = next;
                    modified = true;
                }
            }
        }

        // Regex rules via RegexSet automaton (order-independent Block detection).
        let regex_hits = self.regex_auto.matched_indices(working);
        if !regex_hits.is_empty() {
            let any_regex_block = regex_hits.iter().any(|&idx| {
                let act = self.regex_rules[idx].action;
                act == Action::Block || (act == Action::Sanitize && (!allow_sanitize || blocked))
            });
            let can_regex_sanitize = allow_sanitize && !blocked && !any_regex_block;

            for idx in regex_hits {
                let rule = &self.regex_rules[idx];
                match rule.action {
                    Action::Sanitize if can_regex_sanitize => {
                        let repl = rule.replacement.as_deref().unwrap_or("[REDACTED]");
                        let (next, edits) =
                            self.regex_auto.replace_index_with_edits(working, idx, repl);
                        if next != *working {
                            remap_annotations_after_edits(annotations, &edits);
                            if let Some(ref mut prov) = working_prov {
                                prov.remap_after_edits(&edits);
                            }
                            for (_, _, ns, ne) in edits {
                                annotations.push(SpanAnnotation {
                                    span: ByteSpan::new(ns, ne),
                                    flags: TokenFlags::PATTERN_MATCHED | TokenFlags::SANITIZED,
                                    rule_id: Some(rule.id.clone()),
                                });
                            }
                            *working = next;
                            modified = true;
                        }
                    }
                    Action::Sanitize | Action::Block => {
                        blocked = true;
                        for (pat_idx, s, e) in self.regex_auto.matched_spans(working) {
                            if pat_idx == idx {
                                annotations.push(SpanAnnotation {
                                    span: ByteSpan::new(s, e),
                                    flags: TokenFlags::PATTERN_MATCHED,
                                    rule_id: Some(rule.id.clone()),
                                });
                            }
                        }
                    }
                    Action::Warn => {
                        warned = true;
                        for (pat_idx, s, e) in self.regex_auto.matched_spans(working) {
                            if pat_idx == idx {
                                annotations.push(SpanAnnotation {
                                    span: ByteSpan::new(s, e),
                                    flags: TokenFlags::PATTERN_MATCHED,
                                    rule_id: Some(rule.id.clone()),
                                });
                            }
                        }
                    }
                    Action::Allow => {}
                }
                findings.push(Finding {
                    stage,
                    rule_id: rule.id.clone(),
                    action: rule.action,
                    message: rule
                        .description
                        .clone()
                        .unwrap_or_else(|| format!("Matched rule '{}'", rule.id)),
                });
            }
        }

        Ok(StageChecks {
            token_count,
            modified,
            blocked,
            warned,
            budget_blocked: false,
        })
    }
}

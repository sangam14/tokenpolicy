//! `tp-vm` — Deterministic bounded-step bytecode VM for TokenPolicy.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tp_automata::{AutomataError, LiteralAutomaton, RegexAutomaton};
use tp_ir::{
    remap_annotations_after_edits, ByteSpan, Instruction, IrError, PolicyProgram,
    SecurityTokenStream, SpanAnnotation, TokenFlags,
};
use tp_provenance::{build_security_token_stream, ProvenanceMap};
use tp_tokenizer::{Tokenizer, TokenizerError};
use tp_unicode::{run_guards, Action};

#[derive(Debug, Error)]
pub enum VmError {
    #[error("IR validation error: {0}")]
    Ir(#[from] IrError),
    #[error("automata build error: {0}")]
    Automata(#[from] AutomataError),
    #[error("tokenizer error: {0}")]
    Tokenizer(#[from] TokenizerError),
    #[error("VM step budget exceeded ({steps} > {max_steps})")]
    StepBudgetExceeded { steps: usize, max_steps: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VmVerdict {
    Allow,
    Warn,
    Sanitize,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmFinding {
    pub stage: u8,
    pub rule_id: String,
    pub action: Action,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmResult {
    pub verdict: VmVerdict,
    pub sanitized_text: Option<String>,
    pub token_count: usize,
    pub byte_count: usize,
    pub steps_executed: usize,
    pub findings: Vec<VmFinding>,
    pub token_ir: SecurityTokenStream,
}

pub struct CompiledProgram {
    pub program: PolicyProgram,
    literal_auto: LiteralAutomaton,
    regex_auto: RegexAutomaton,
    special_auto: LiteralAutomaton,
}

impl CompiledProgram {
    pub fn from_program(program: PolicyProgram) -> Result<Self, VmError> {
        program.validate()?;
        let literal_auto = LiteralAutomaton::new_with_overlaps(
            program.literal_rules.iter().map(|r| r.pattern.as_str()),
        )?;
        let regex_auto =
            RegexAutomaton::new(program.regex_rules.iter().map(|r| r.pattern.as_str()))?;
        let special_auto = LiteralAutomaton::new(&program.restricted_specials)?;
        Ok(Self {
            program,
            literal_auto,
            regex_auto,
            special_auto,
        })
    }
}

pub struct Vm;

impl Vm {
    pub fn execute<T: Tokenizer>(
        compiled: &CompiledProgram,
        tokenizer: &T,
        input: &str,
    ) -> Result<VmResult, VmError> {
        Self::execute_with_provenance(compiled, tokenizer, input, None)
    }

    pub fn execute_with_provenance<T: Tokenizer>(
        compiled: &CompiledProgram,
        tokenizer: &T,
        input: &str,
        provenance: Option<&ProvenanceMap>,
    ) -> Result<VmResult, VmError> {
        let prog = &compiled.program;
        let mut working = input.to_string();
        let mut working_prov = provenance.cloned();
        let mut sanitized_s1 = false;
        let mut modified_s2 = false;
        let mut blocked = false;
        let mut budget_blocked = false;
        let mut warned = false;
        let mut findings = Vec::new();
        let mut annotations = Vec::new();
        let mut cached_ids: Option<Vec<u32>> = None;
        let mut last_token_count: Option<usize> = None;
        let mut pc = 0usize;
        let mut steps = 0usize;

        'execute: while pc < prog.instructions.len() {
            steps += 1;
            if steps > prog.max_steps {
                return Err(VmError::StepBudgetExceeded {
                    steps,
                    max_steps: prog.max_steps,
                });
            }

            match &prog.instructions[pc] {
                Instruction::RunGuards(cfg) => {
                    let report = run_guards(&working, cfg);
                    working = report.text;
                    if let Some(ref mut prov) = working_prov {
                        prov.remap_after_edits(&report.edits);
                    }
                    if report.modified {
                        sanitized_s1 = true;
                        cached_ids = None;
                    }
                    if report.blocked {
                        blocked = true;
                    }
                    for gf in report.findings {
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
                        findings.push(VmFinding {
                            stage: 1,
                            rule_id,
                            action: gf.action,
                            message: gf.message,
                        });
                    }
                    pc += 1;
                }
                Instruction::JumpIfBlocked { target } => {
                    if blocked {
                        pc = *target;
                    } else {
                        pc += 1;
                    }
                }
                Instruction::CheckMaxBytes { limit, action } => {
                    Self::check_max_bytes(
                        2,
                        &working,
                        *limit,
                        *action,
                        &mut blocked,
                        &mut warned,
                        &mut findings,
                    );
                    if *action == Action::Block && working.len() > *limit {
                        budget_blocked = true;
                        last_token_count = None;
                        cached_ids = None;
                        break;
                    }
                    pc += 1;
                }
                Instruction::CheckMaxTokens { limit, action } => {
                    let ids = match cached_ids {
                        Some(ref v) => v,
                        None => {
                            cached_ids = Some(tokenizer.encode(&working, false)?);
                            cached_ids.as_ref().unwrap()
                        }
                    };
                    last_token_count = Some(ids.len());
                    Self::check_max_tokens(
                        2,
                        ids.len(),
                        *limit,
                        *action,
                        &mut blocked,
                        &mut warned,
                        &mut findings,
                    );
                    if *action == Action::Block && ids.len() > *limit {
                        budget_blocked = true;
                        break;
                    }
                    pc += 1;
                }
                Instruction::CheckSpecialTokens => {
                    let ids = match cached_ids {
                        Some(ref v) => v,
                        None => {
                            cached_ids = Some(tokenizer.encode(&working, false)?);
                            cached_ids.as_ref().unwrap()
                        }
                    };
                    last_token_count = Some(ids.len());
                    if Self::check_special_tokens(
                        2,
                        !blocked,
                        compiled,
                        tokenizer,
                        ids,
                        &mut working,
                        &mut working_prov,
                        &mut blocked,
                        &mut warned,
                        &mut findings,
                        &mut annotations,
                    ) {
                        modified_s2 = true;
                        cached_ids = None;
                    }
                    pc += 1;
                }
                Instruction::MatchLiteralSet => {
                    if Self::match_literals(
                        2,
                        !blocked,
                        compiled,
                        &mut working,
                        &mut working_prov,
                        &mut blocked,
                        &mut warned,
                        &mut findings,
                        &mut annotations,
                    ) {
                        modified_s2 = true;
                        cached_ids = None;
                    }
                    pc += 1;
                }
                Instruction::MatchRegexSet => {
                    if Self::match_regexes(
                        2,
                        !blocked,
                        compiled,
                        &mut working,
                        &mut working_prov,
                        &mut blocked,
                        &mut warned,
                        &mut findings,
                        &mut annotations,
                    ) {
                        modified_s2 = true;
                        cached_ids = None;
                    }
                    pc += 1;
                }
                Instruction::ReEvaluateIfSanitized => {
                    if modified_s2 && !blocked {
                        for instr in &prog.instructions {
                            if let Instruction::CheckMaxBytes { limit, action } = instr {
                                Self::check_max_bytes(
                                    3,
                                    &working,
                                    *limit,
                                    *action,
                                    &mut blocked,
                                    &mut warned,
                                    &mut findings,
                                );
                                if *action == Action::Block && working.len() > *limit {
                                    budget_blocked = true;
                                    last_token_count = None;
                                    cached_ids = None;
                                    break 'execute;
                                }
                            }
                        }
                        let re_ids = tokenizer.encode(&working, false)?;
                        last_token_count = Some(re_ids.len());
                        cached_ids = Some(re_ids);
                        for instr in &prog.instructions {
                            match instr {
                                Instruction::CheckMaxTokens { limit, action } => {
                                    let len = cached_ids.as_ref().map(|v| v.len()).unwrap_or(0);
                                    Self::check_max_tokens(
                                        3,
                                        len,
                                        *limit,
                                        *action,
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
                                    );
                                    if *action == Action::Block && len > *limit {
                                        budget_blocked = true;
                                        break 'execute;
                                    }
                                }
                                Instruction::CheckSpecialTokens => {
                                    let ids = cached_ids.as_ref().unwrap();
                                    let _ = Self::check_special_tokens(
                                        3,
                                        false,
                                        compiled,
                                        tokenizer,
                                        ids,
                                        &mut working,
                                        &mut working_prov,
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
                                        &mut annotations,
                                    );
                                }
                                Instruction::MatchLiteralSet => {
                                    let _ = Self::match_literals(
                                        3,
                                        false,
                                        compiled,
                                        &mut working,
                                        &mut working_prov,
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
                                        &mut annotations,
                                    );
                                }
                                Instruction::MatchRegexSet => {
                                    let _ = Self::match_regexes(
                                        3,
                                        false,
                                        compiled,
                                        &mut working,
                                        &mut working_prov,
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
                                        &mut annotations,
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                    pc += 1;
                }
                Instruction::Halt => break,
            }
        }

        let token_ir = if budget_blocked {
            SecurityTokenStream {
                text_len: working.len(),
                ..Default::default()
            }
        } else {
            build_security_token_stream(
                tokenizer,
                &working,
                false,
                working_prov.as_ref(),
                &annotations,
            )?
        };

        let token_count = match cached_ids.as_ref().map(|v| v.len()).or(last_token_count) {
            Some(n) => n,
            None => token_ir.tokens.len(),
        };

        if prog.block_cross_boundary_tokens && !token_ir.cross_boundary_tokens().is_empty() {
            blocked = true;
            findings.push(VmFinding {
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
            VmVerdict::Block
        } else if any_sanitized {
            VmVerdict::Sanitize
        } else if warned {
            VmVerdict::Warn
        } else {
            VmVerdict::Allow
        };

        Ok(VmResult {
            verdict,
            sanitized_text: if any_sanitized && verdict != VmVerdict::Block {
                Some(working.clone())
            } else {
                None
            },
            token_count,
            byte_count: working.len(),
            steps_executed: steps,
            findings,
            token_ir,
        })
    }

    fn check_max_bytes(
        stage: u8,
        working: &str,
        limit: usize,
        action: Action,
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
    ) {
        let b = working.len();
        if b > limit && action != Action::Allow {
            if action == Action::Warn {
                *warned = true;
            } else {
                *blocked = true;
            }
            findings.push(VmFinding {
                stage,
                rule_id: "budget.max_bytes".into(),
                action,
                message: format!("Byte count {b} exceeds max_bytes {limit}"),
            });
        }
    }

    fn check_max_tokens(
        stage: u8,
        token_count: usize,
        limit: usize,
        action: Action,
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
    ) {
        if token_count > limit && action != Action::Allow {
            if action == Action::Warn {
                *warned = true;
            } else {
                *blocked = true;
            }
            findings.push(VmFinding {
                stage,
                rule_id: "budget.max_tokens".into(),
                action,
                message: format!("Token count {token_count} exceeds max_tokens {limit}"),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_special_tokens<T: Tokenizer>(
        stage: u8,
        allow_sanitize: bool,
        compiled: &CompiledProgram,
        tokenizer: &T,
        ids: &[u32],
        working: &mut String,
        working_prov: &mut Option<ProvenanceMap>,
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
        annotations: &mut Vec<SpanAnnotation>,
    ) -> bool {
        let prog = &compiled.program;
        if prog.special_tokens_action == Action::Allow {
            return false;
        }
        let mut modified = false;
        let span_hits = compiled.special_auto.matched_spans(working);
        let mut hit_tokens: Vec<String> = Vec::new();
        for &(idx, _, _) in &span_hits {
            let label = &prog.restricted_specials[idx];
            if !hit_tokens.iter().any(|h| h == label) {
                hit_tokens.push(label.clone());
            }
        }

        for &id in ids {
            if tokenizer.is_special_token(id) {
                let label = tokenizer
                    .id_to_token(id)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("<id:{id}>"));
                if !prog.allowed_specials.iter().any(|a| a == &label)
                    && !hit_tokens.iter().any(|h| h == &label)
                {
                    hit_tokens.push(label);
                }
            }
        }

        if !hit_tokens.is_empty() {
            match prog.special_tokens_action {
                Action::Sanitize if allow_sanitize && !*blocked => {
                    let (stripped, edits) = compiled
                        .special_auto
                        .replace_all_with_edits(working, |_| "");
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
                        *blocked = true;
                    }
                }
                Action::Sanitize | Action::Block => {
                    *blocked = true;
                    for (_, s, e) in span_hits {
                        annotations.push(SpanAnnotation {
                            span: ByteSpan::new(s, e),
                            flags: TokenFlags::SPECIAL | TokenFlags::PATTERN_MATCHED,
                            rule_id: Some("special_tokens".into()),
                        });
                    }
                }
                Action::Warn => {
                    *warned = true;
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
            findings.push(VmFinding {
                stage,
                rule_id: "special_tokens".into(),
                action: prog.special_tokens_action,
                message: format!(
                    "Detected restricted special token(s): {}",
                    hit_tokens.join(", ")
                ),
            });
        }
        modified
    }

    #[allow(clippy::too_many_arguments)]
    fn match_literals(
        stage: u8,
        allow_sanitize: bool,
        compiled: &CompiledProgram,
        working: &mut String,
        working_prov: &mut Option<ProvenanceMap>,
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
        annotations: &mut Vec<SpanAnnotation>,
    ) -> bool {
        let prog = &compiled.program;
        let lit_span_hits = compiled.literal_auto.policy_spans(working);
        if lit_span_hits.is_empty() {
            return false;
        }
        let any_lit_block = lit_span_hits.iter().any(|&(idx, _, _)| {
            let act = prog.literal_rules[idx].action;
            act == Action::Block || (act == Action::Sanitize && (!allow_sanitize || *blocked))
        });
        let can_lit_sanitize = allow_sanitize && !*blocked && !any_lit_block;

        let mut modified = false;
        let mut seen_indices = vec![false; prog.literal_rules.len()];
        let mut any_sanitize = false;
        for &(idx, s, e) in &lit_span_hits {
            let rule = &prog.literal_rules[idx];
            if !seen_indices[idx] {
                seen_indices[idx] = true;
                match rule.action {
                    Action::Sanitize if can_lit_sanitize => any_sanitize = true,
                    Action::Sanitize | Action::Block => *blocked = true,
                    Action::Warn => *warned = true,
                    Action::Allow => {}
                }
                findings.push(VmFinding {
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
        if any_sanitize {
            let spans = lit_span_hits
                .iter()
                .copied()
                .filter(|&(idx, _, _)| prog.literal_rules[idx].action == Action::Sanitize);
            let (next, edits) = LiteralAutomaton::replace_spans_with_edits(working, spans, |idx| {
                prog.literal_rules[idx]
                    .replacement
                    .as_deref()
                    .unwrap_or("[REDACTED]")
            });
            if next == *working {
                *blocked = true;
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
                    let rule = &prog.literal_rules[idx];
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
        modified
    }

    #[allow(clippy::too_many_arguments)]
    fn match_regexes(
        stage: u8,
        allow_sanitize: bool,
        compiled: &CompiledProgram,
        working: &mut String,
        working_prov: &mut Option<ProvenanceMap>,
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
        annotations: &mut Vec<SpanAnnotation>,
    ) -> bool {
        let prog = &compiled.program;
        let hits = compiled.regex_auto.matched_indices(working);
        if hits.is_empty() {
            return false;
        }
        let any_regex_block = hits.iter().any(|&idx| {
            let act = prog.regex_rules[idx].action;
            act == Action::Block || (act == Action::Sanitize && (!allow_sanitize || *blocked))
        });
        let can_regex_sanitize = allow_sanitize && !*blocked && !any_regex_block;

        let mut modified = false;
        for idx in hits {
            let rule = &prog.regex_rules[idx];
            match rule.action {
                Action::Sanitize if can_regex_sanitize => {
                    let repl = rule.replacement.as_deref().unwrap_or("[REDACTED]");
                    let (next, edits) = compiled
                        .regex_auto
                        .replace_index_with_edits(working, idx, repl);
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
                    *blocked = true;
                    for (pat_idx, s, e) in compiled.regex_auto.matched_spans(working) {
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
                    *warned = true;
                    for (pat_idx, s, e) in compiled.regex_auto.matched_spans(working) {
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
            findings.push(VmFinding {
                stage,
                rule_id: rule.id.clone(),
                action: rule.action,
                message: rule
                    .description
                    .clone()
                    .unwrap_or_else(|| format!("Matched rule '{}'", rule.id)),
            });
        }
        modified
    }
}

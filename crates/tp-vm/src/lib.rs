//! `tp-vm` — Deterministic bounded-step bytecode VM for TokenPolicy.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tp_automata::{AutomataError, LiteralAutomaton, RegexAutomaton};
use tp_ir::{Instruction, IrError, PolicyProgram};
use tp_tokenizer::{Tokenizer, TokenizerError};
use tp_unicode::{run_guards, Action, GuardKind};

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
        let literal_auto =
            LiteralAutomaton::new(program.literal_rules.iter().map(|r| r.pattern.as_str()))?;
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
        let prog = &compiled.program;
        let mut working = input.to_string();
        let mut sanitized_s1 = false;
        let mut modified_s2 = false;
        let mut blocked = false;
        let mut warned = false;
        let mut findings = Vec::new();
        let mut cached_ids: Option<Vec<u32>> = None;
        let mut last_token_count: Option<usize> = None;
        let mut pc = 0usize;
        let mut steps = 0usize;

        while pc < prog.instructions.len() {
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
                        let suffix = match gf.kind {
                            GuardKind::ZeroWidth => "zero_width",
                            GuardKind::BidiOverride => "bidi_override",
                            GuardKind::ControlChar => "control_char",
                            GuardKind::ExcessiveCombining => "excessive_combining",
                        };
                        findings.push(VmFinding {
                            stage: 1,
                            rule_id: format!("guard.{suffix}"),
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
                    Self::check_max_bytes(2, &working, *limit, *action, &mut blocked, &mut warned, &mut findings);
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
                    Self::check_max_tokens(2, ids.len(), *limit, *action, &mut blocked, &mut warned, &mut findings);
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
                        &mut blocked,
                        &mut warned,
                        &mut findings,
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
                        &mut blocked,
                        &mut warned,
                        &mut findings,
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
                        &mut blocked,
                        &mut warned,
                        &mut findings,
                    ) {
                        modified_s2 = true;
                        cached_ids = None;
                    }
                    pc += 1;
                }
                Instruction::ReEvaluateIfSanitized => {
                    if modified_s2 && !blocked {
                        let re_ids = tokenizer.encode(&working, false)?;
                        last_token_count = Some(re_ids.len());
                        cached_ids = Some(re_ids);
                        for instr in &prog.instructions {
                            match instr {
                                Instruction::CheckMaxBytes { limit, action } => {
                                    Self::check_max_bytes(
                                        3,
                                        &working,
                                        *limit,
                                        *action,
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
                                    );
                                }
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
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
                                    );
                                }
                                Instruction::MatchLiteralSet => {
                                    let _ = Self::match_literals(
                                        3,
                                        false,
                                        compiled,
                                        &mut working,
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
                                    );
                                }
                                Instruction::MatchRegexSet => {
                                    let _ = Self::match_regexes(
                                        3,
                                        false,
                                        compiled,
                                        &mut working,
                                        &mut blocked,
                                        &mut warned,
                                        &mut findings,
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

        let token_count = match cached_ids.as_ref().map(|v| v.len()).or(last_token_count) {
            Some(n) => n,
            None => tokenizer.encode(&working, false)?.len(),
        };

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
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
    ) -> bool {
        let prog = &compiled.program;
        if prog.special_tokens_action == Action::Allow {
            return false;
        }
        let mut modified = false;
        let mut hit_tokens: Vec<String> = compiled
            .special_auto
            .matched_indices(working)
            .into_iter()
            .map(|i| prog.restricted_specials[i].clone())
            .collect();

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
                Action::Sanitize if allow_sanitize => {
                    let stripped = compiled.special_auto.strip_all(working);
                    if stripped != *working {
                        *working = stripped;
                        modified = true;
                    } else {
                        *blocked = true;
                    }
                }
                Action::Sanitize | Action::Block => {
                    *blocked = true;
                }
                Action::Warn => {
                    *warned = true;
                }
                Action::Allow => {}
            }
            findings.push(VmFinding {
                stage,
                rule_id: "special_tokens".into(),
                action: prog.special_tokens_action,
                message: format!("Detected restricted special token(s): {}", hit_tokens.join(", ")),
            });
        }
        modified
    }

    fn match_literals(
        stage: u8,
        allow_sanitize: bool,
        compiled: &CompiledProgram,
        working: &mut String,
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
    ) -> bool {
        let prog = &compiled.program;
        let lit_hits = compiled.literal_auto.matched_indices(working);
        if lit_hits.is_empty() {
            return false;
        }
        let mut modified = false;
        let mut any_sanitize = false;
        for &idx in &lit_hits {
            let rule = &prog.literal_rules[idx];
            match rule.action {
                Action::Sanitize if allow_sanitize => any_sanitize = true,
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
        if any_sanitize {
            let next = compiled.literal_auto.replace_all_with(working, |idx| {
                let rule = &prog.literal_rules[idx];
                if rule.action == Action::Sanitize {
                    rule.replacement.as_deref().unwrap_or("[REDACTED]")
                } else {
                    rule.pattern.as_str()
                }
            });
            if next != *working {
                *working = next;
                modified = true;
            }
        }
        modified
    }

    fn match_regexes(
        stage: u8,
        allow_sanitize: bool,
        compiled: &CompiledProgram,
        working: &mut String,
        blocked: &mut bool,
        warned: &mut bool,
        findings: &mut Vec<VmFinding>,
    ) -> bool {
        let prog = &compiled.program;
        let hits = compiled.regex_auto.matched_indices(working);
        let mut modified = false;
        for idx in hits {
            let rule = &prog.regex_rules[idx];
            match rule.action {
                Action::Sanitize if allow_sanitize => {
                    let repl = rule.replacement.as_deref().unwrap_or("[REDACTED]");
                    let next = compiled.regex_auto.replace_index(working, idx, repl);
                    if next != *working {
                        *working = next;
                        modified = true;
                    }
                }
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
        modified
    }
}

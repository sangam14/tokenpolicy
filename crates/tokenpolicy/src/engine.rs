use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::guards::{run_guards, GuardKind};
use crate::policy::{Action, PolicyConfig, PolicyError, Rule, Verdict};
use crate::tokenizer::Tokenizer;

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
}

struct CompiledRule {
    rule: Rule,
    regex: Option<Regex>,
}

pub struct PolicyEngine<T: Tokenizer> {
    policy: PolicyConfig,
    tokenizer: T,
    compiled_rules: Vec<CompiledRule>,
}

impl<T: Tokenizer> PolicyEngine<T> {
    pub fn new(policy: PolicyConfig, tokenizer: T) -> Result<Self, PolicyError> {
        let effective = policy.effective_rules();
        let mut compiled_rules = Vec::with_capacity(effective.len());
        for rule in effective {
            let regex = if rule.is_regex {
                Some(
                    Regex::new(&rule.pattern).map_err(|source| PolicyError::InvalidRegex {
                        rule_id: rule.id.clone(),
                        source,
                    })?,
                )
            } else {
                None
            };
            compiled_rules.push(CompiledRule { rule, regex });
        }
        Ok(Self {
            policy,
            tokenizer,
            compiled_rules,
        })
    }

    pub fn tokenizer(&self) -> &T {
        &self.tokenizer
    }

    pub fn policy(&self) -> &PolicyConfig {
        &self.policy
    }

    pub fn evaluate(&self, input: &str) -> Result<EvaluationResult, PolicyError> {
        let mut findings = Vec::new();
        let mut blocked = false;
        let mut warned = false;

        // Stage 1: Unicode and obfuscation guards.
        let guard_report = run_guards(input, &self.policy.guards);
        let mut working = guard_report.text;
        let sanitized_s1 = guard_report.modified;
        if guard_report.blocked {
            blocked = true;
        }
        for gf in guard_report.findings {
            if gf.action == Action::Warn {
                warned = true;
            }
            let suffix = match gf.kind {
                GuardKind::ZeroWidth => "zero_width",
                GuardKind::BidiOverride => "bidi_override",
                GuardKind::ControlChar => "control_char",
                GuardKind::ExcessiveCombining => "excessive_combining",
            };
            findings.push(Finding {
                stage: 1,
                rule_id: format!("guard.{suffix}"),
                action: gf.action,
                message: gf.message,
            });
        }

        // Stage 2: Budgets, special tokens, and rules.
        let (mut token_count, modified_s2, s2_blocked, s2_warned) =
            self.run_checks(2, true, &mut working, &mut findings)?;
        blocked |= s2_blocked;
        warned |= s2_warned;

        // Stage 3: Post-sanitization re-evaluation (bounded to one pass).
        if modified_s2 && !blocked {
            let (re_tokens, _modified_s3, s3_blocked, s3_warned) =
                self.run_checks(3, false, &mut working, &mut findings)?;
            token_count = re_tokens;
            blocked |= s3_blocked;
            warned |= s3_warned;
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
            sanitized_text: if any_sanitized { Some(working.clone()) } else { None },
            token_count,
            byte_count: working.len(),
            findings,
        })
    }

    fn run_checks(
        &self,
        stage: u8,
        allow_sanitize: bool,
        working: &mut String,
        findings: &mut Vec<Finding>,
    ) -> Result<(usize, bool, bool, bool), PolicyError> {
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

        let st_policy = &self.policy.special_tokens;
        if st_policy.action != Action::Allow {
            let mut hit_tokens = Vec::new();
            for st in self.tokenizer.special_tokens() {
                if !st_policy.allowed.iter().any(|a| a == st) && working.contains(st.as_str()) {
                    hit_tokens.push(st.clone());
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
                hit_tokens.sort_by(|a, b| b.len().cmp(&a.len()));
                match st_policy.action {
                    Action::Sanitize if allow_sanitize => {
                        for tok in &hit_tokens {
                            *working = working.replace(tok, "");
                        }
                        modified = true;
                    }
                    Action::Sanitize | Action::Block => {
                        blocked = true;
                    }
                    Action::Warn => {
                        warned = true;
                    }
                    Action::Allow => {}
                }
                findings.push(Finding {
                    stage,
                    rule_id: "special_tokens".into(),
                    action: st_policy.action,
                    message: format!("Detected restricted special token(s): {}", hit_tokens.join(", ")),
                });
            }
        }

        for cr in &self.compiled_rules {
            if cr.rule.action == Action::Allow {
                continue;
            }
            let matched = if let Some(ref re) = cr.regex {
                re.is_match(working)
            } else {
                !cr.rule.pattern.is_empty() && working.contains(&cr.rule.pattern)
            };

            if matched {
                match cr.rule.action {
                    Action::Sanitize if allow_sanitize => {
                        let repl = cr.rule.replacement.as_deref().unwrap_or("[REDACTED]");
                        let next = if let Some(ref re) = cr.regex {
                            re.replace_all(working, repl).into_owned()
                        } else {
                            working.replace(&cr.rule.pattern, repl)
                        };
                        if next != *working {
                            *working = next;
                            modified = true;
                        }
                    }
                    Action::Sanitize | Action::Block => {
                        blocked = true;
                    }
                    Action::Warn => {
                        warned = true;
                    }
                    Action::Allow => {}
                }
                findings.push(Finding {
                    stage,
                    rule_id: cr.rule.id.clone(),
                    action: cr.rule.action,
                    message: cr
                        .rule
                        .description
                        .clone()
                        .unwrap_or_else(|| format!("Matched rule '{}'", cr.rule.id)),
                });
            }
        }

        Ok((token_count, modified, blocked, warned))
    }
}

use serde::{Deserialize, Serialize};
use tp_automata::{AutomataError, LiteralAutomaton, RegexAutomaton};
use tp_tokenizer::Tokenizer;
use tp_unicode::{run_guards, Action, GuardKind};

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
            LiteralAutomaton::new(literal_rules.iter().map(|r| r.pattern.as_str()))?;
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
                .filter(|st| !st.is_empty() && !policy.special_tokens.allowed.iter().any(|a| a == *st))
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

        // Stage 2: Budgets, special tokens, and multi-pattern automata rules.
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
            sanitized_text: if any_sanitized && verdict != Verdict::Block {
                Some(working.clone())
            } else {
                None
            },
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
            let mut hit_tokens: Vec<String> = self
                .special_auto
                .matched_indices(working)
                .into_iter()
                .map(|i| self.restricted_specials[i].clone())
                .collect();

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
                    Action::Sanitize if allow_sanitize => {
                        let stripped = self.special_auto.strip_all(working);
                        if stripped != *working {
                            *working = stripped;
                            modified = true;
                        } else {
                            blocked = true;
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
                    rule_id: "special_tokens".into(),
                    action: st_policy.action,
                    message: format!("Detected restricted special token(s): {}", hit_tokens.join(", ")),
                });
            }
        }

        // Literal rules via AhoCorasick automaton.
        let lit_hits = self.literal_auto.matched_indices(working);
        if !lit_hits.is_empty() {
            let mut any_lit_sanitize = false;
            for &idx in &lit_hits {
                let rule = &self.literal_rules[idx];
                match rule.action {
                    Action::Sanitize if allow_sanitize => {
                        any_lit_sanitize = true;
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
                    rule_id: rule.id.clone(),
                    action: rule.action,
                    message: rule
                        .description
                        .clone()
                        .unwrap_or_else(|| format!("Matched rule '{}'", rule.id)),
                });
            }
            if any_lit_sanitize {
                let next = self.literal_auto.replace_all_with(working, |idx| {
                    let rule = &self.literal_rules[idx];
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
        }

        // Regex rules via RegexSet automaton.
        let regex_hits = self.regex_auto.matched_indices(working);
        for idx in regex_hits {
            let rule = &self.regex_rules[idx];
            match rule.action {
                Action::Sanitize if allow_sanitize => {
                    let repl = rule.replacement.as_deref().unwrap_or("[REDACTED]");
                    let next = self.regex_auto.replace_index(working, idx, repl);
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
                rule_id: rule.id.clone(),
                action: rule.action,
                message: rule
                    .description
                    .clone()
                    .unwrap_or_else(|| format!("Matched rule '{}'", rule.id)),
            });
        }

        Ok((token_count, modified, blocked, warned))
    }
}

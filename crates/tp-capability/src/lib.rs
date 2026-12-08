//! `tp-capability` — Capability-based tool-call and action authorization.

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tp_provenance::TrustLevel;

#[derive(Debug, Error)]
pub enum CapabilityError {
    #[error("invalid argument regex for tool '{tool}': {source}")]
    InvalidRegex {
        tool: String,
        #[source]
        source: regex::Error,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRule {
    pub tool: String,
    pub min_trust: TrustLevel,
    #[serde(default)]
    pub denied_arg_patterns: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilityPolicy {
    pub default_allow: bool,
    pub rules: Vec<ToolRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub tool: String,
    pub arguments_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityDecision {
    Allow,
    Deny { reason: String },
}

pub struct CapabilityGuard {
    default_allow: bool,
    compiled: Vec<(ToolRule, Vec<Regex>)>,
}

impl CapabilityGuard {
    pub fn new(policy: CapabilityPolicy) -> Result<Self, CapabilityError> {
        let mut compiled = Vec::with_capacity(policy.rules.len());
        for rule in policy.rules {
            let mut regexes = Vec::with_capacity(rule.denied_arg_patterns.len());
            for pat in &rule.denied_arg_patterns {
                let re = Regex::new(pat).map_err(|source| CapabilityError::InvalidRegex {
                    tool: rule.tool.clone(),
                    source,
                })?;
                regexes.push(re);
            }
            compiled.push((rule, regexes));
        }
        Ok(Self {
            default_allow: policy.default_allow,
            compiled,
        })
    }

    /// Authorize using trust derived by the application, never from untrusted
    /// tool-call JSON.
    pub fn authorize(&self, call: &ToolCall, caller_trust: TrustLevel) -> CapabilityDecision {
        let Some((rule, regexes)) = self.compiled.iter().find(|(r, _)| r.tool == call.tool) else {
            return if self.default_allow {
                CapabilityDecision::Allow
            } else {
                CapabilityDecision::Deny {
                    reason: format!("tool '{}' is not in capability allowlist", call.tool),
                }
            };
        };

        if !caller_trust.is_at_least(rule.min_trust) {
            return CapabilityDecision::Deny {
                reason: format!(
                    "caller trust {:?} insufficient for tool '{}' (requires {:?})",
                    caller_trust, call.tool, rule.min_trust
                ),
            };
        }

        for re in regexes {
            if re.is_match(&call.arguments_json) {
                return CapabilityDecision::Deny {
                    reason: format!("arguments for '{}' matched denied pattern", call.tool),
                };
            }
        }

        CapabilityDecision::Allow
    }
}

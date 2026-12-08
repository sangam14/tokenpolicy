//! `tp-capability` — Capability-based tool-call and action authorization.

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use tp_provenance::TrustLevel;

pub type ToolArguments = Map<String, Value>;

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

impl ToolCall {
    pub fn parse_arguments(&self) -> Result<ToolArguments, serde_json::Error> {
        serde_json::from_str(&self.arguments_json)
    }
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
        let Ok(arguments) = call.parse_arguments() else {
            return CapabilityDecision::Deny {
                reason: "tool arguments must be a valid JSON object".into(),
            };
        };
        self.authorize_arguments_inner(
            &call.tool,
            &arguments,
            caller_trust,
            Some(&call.arguments_json),
        )
    }

    /// Check the parsed, schema-validated arguments the application will execute.
    /// Caller trust must come from verified application context.
    pub fn authorize_arguments(
        &self,
        tool: &str,
        arguments: &ToolArguments,
        caller_trust: TrustLevel,
    ) -> CapabilityDecision {
        self.authorize_arguments_inner(tool, arguments, caller_trust, None)
    }

    fn authorize_arguments_inner(
        &self,
        tool: &str,
        arguments: &ToolArguments,
        caller_trust: TrustLevel,
        raw_json: Option<&str>,
    ) -> CapabilityDecision {
        let Some((rule, regexes)) = self.compiled.iter().find(|(r, _)| r.tool == tool) else {
            return if self.default_allow {
                CapabilityDecision::Allow
            } else {
                CapabilityDecision::Deny {
                    reason: format!("tool '{}' is not in capability allowlist", tool),
                }
            };
        };

        if !caller_trust.is_at_least(rule.min_trust) {
            return CapabilityDecision::Deny {
                reason: format!(
                    "caller trust {:?} insufficient for tool '{}' (requires {:?})",
                    caller_trust, tool, rule.min_trust
                ),
            };
        }

        if !regexes.is_empty() {
            let Ok(canonical) = serde_json::to_string(arguments) else {
                return CapabilityDecision::Deny {
                    reason: "tool arguments could not be serialized".into(),
                };
            };
            for regex in regexes {
                if regex.is_match(&canonical) || raw_json.is_some_and(|raw| regex.is_match(raw)) {
                    return CapabilityDecision::Deny {
                        reason: format!("arguments for '{tool}' matched denied pattern"),
                    };
                }
            }
        }

        CapabilityDecision::Allow
    }
}

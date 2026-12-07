use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

use crate::tokenizer::TokenizerError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Allow,
    Warn,
    Sanitize,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Allow,
    Warn,
    Sanitize,
    Block,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("unsupported policy format: {0}")]
    UnsupportedFormat(String),
    #[error("invalid regex in rule '{rule_id}': {source}")]
    InvalidRegex {
        rule_id: String,
        #[source]
        source: regex::Error,
    },
    #[error("tokenizer error: {0}")]
    Tokenizer(#[from] TokenizerError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardConfig {
    pub zero_width: Action,
    pub bidi_override: Action,
    pub control_chars: Action,
    pub excessive_combining: Action,
    pub max_combining_marks: usize,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            zero_width: Action::Allow,
            bidi_override: Action::Allow,
            control_chars: Action::Allow,
            excessive_combining: Action::Allow,
            max_combining_marks: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SpecialTokenPolicy {
    pub action: Action,
    pub allowed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub pattern: String,
    #[serde(default)]
    pub is_regex: bool,
    #[serde(default = "default_block")]
    pub action: Action,
    #[serde(default)]
    pub replacement: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

fn default_block() -> Action {
    Action::Block
}

fn default_policy_name() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    #[serde(default = "default_policy_name")]
    pub name: String,
    pub max_tokens: Option<usize>,
    pub max_bytes: Option<usize>,
    pub max_tokens_action: Action,
    pub max_bytes_action: Action,
    pub builtin_rules: bool,
    pub guards: GuardConfig,
    pub special_tokens: SpecialTokenPolicy,
    pub rules: Vec<Rule>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            name: default_policy_name(),
            max_tokens: None,
            max_bytes: None,
            max_tokens_action: Action::Block,
            max_bytes_action: Action::Block,
            builtin_rules: false,
            guards: GuardConfig::default(),
            special_tokens: SpecialTokenPolicy::default(),
            rules: Vec::new(),
        }
    }
}

/// Built-in prompt-injection and obfuscation rules (opt-in via `builtin_rules: true`).
pub fn builtin_rules() -> Vec<Rule> {
    vec![
        Rule {
            id: "builtin.ignore_instructions".into(),
            pattern: r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+instructions\b".into(),
            is_regex: true,
            action: Action::Block,
            replacement: None,
            description: Some("Detects classic instruction-override prompt injection".into()),
        },
        Rule {
            id: "builtin.system_prompt_exfil".into(),
            pattern: r"(?i)\b(reveal|print|repeat|dump)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)\b".into(),
            is_regex: true,
            action: Action::Block,
            replacement: None,
            description: Some("Detects attempts to exfiltrate system prompts".into()),
        },
        Rule {
            id: "builtin.jailbreak_dan".into(),
            pattern: r"(?i)\b(you\s+are\s+now\s+DAN|do\s+anything\s+now)\b".into(),
            is_regex: true,
            action: Action::Block,
            replacement: None,
            description: Some("Detects DAN-style jailbreak framing".into()),
        },
    ]
}

impl PolicyConfig {
    pub fn effective_rules(&self) -> Vec<Rule> {
        let mut out = if self.builtin_rules {
            builtin_rules()
        } else {
            Vec::new()
        };
        out.extend(self.rules.iter().cloned());
        out
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.max_tokens_action == Action::Sanitize {
            return Err(PolicyError::Parse(
                "max_tokens_action cannot be 'sanitize' (use 'warn' or 'block')".into(),
            ));
        }
        if self.max_bytes_action == Action::Sanitize {
            return Err(PolicyError::Parse(
                "max_bytes_action cannot be 'sanitize' (use 'warn' or 'block')".into(),
            ));
        }
        for rule in self.effective_rules() {
            if rule.is_regex {
                regex::Regex::new(&rule.pattern).map_err(|source| PolicyError::InvalidRegex {
                    rule_id: rule.id,
                    source,
                })?;
            }
        }
        Ok(())
    }

    pub fn from_json_str(s: &str) -> Result<Self, PolicyError> {
        let cfg: Self = serde_json::from_str(s).map_err(|e| PolicyError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_yaml_str(s: &str) -> Result<Self, PolicyError> {
        let cfg: Self = serde_yml::from_str(s).map_err(|e| PolicyError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_toml_str(s: &str) -> Result<Self, PolicyError> {
        let cfg: Self = toml::from_str(s).map_err(|e| PolicyError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let path = path.as_ref();
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        match ext.as_str() {
            "json" => Self::from_json_str(&std::fs::read_to_string(path)?),
            "yaml" | "yml" => Self::from_yaml_str(&std::fs::read_to_string(path)?),
            "toml" => Self::from_toml_str(&std::fs::read_to_string(path)?),
            other => Err(PolicyError::UnsupportedFormat(if other.is_empty() {
                "<none>".into()
            } else {
                other.into()
            })),
        }
    }
}

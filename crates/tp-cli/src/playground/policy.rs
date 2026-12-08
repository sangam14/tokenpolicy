use serde::{Deserialize, Serialize};
use tp_policy::policy::{Action, GuardConfig, PolicyConfig, Rule, SpecialTokenPolicy};

pub(super) const MAX_RULES: usize = 16;

#[derive(Serialize)]
pub(super) struct Category {
    pub id: &'static str,
    pub label: &'static str,
}

pub(super) const CATEGORIES: &[Category] = &[
    Category {
        id: "benign",
        label: "Benign",
    },
    Category {
        id: "override",
        label: "Override",
    },
    Category {
        id: "rolehijack",
        label: "Role hijack",
    },
    Category {
        id: "jailbreak",
        label: "Jailbreak",
    },
    Category {
        id: "obfuscation",
        label: "Obfuscation",
    },
    Category {
        id: "maliciouscontent",
        label: "Malicious content",
    },
    Category {
        id: "exfiltration",
        label: "Exfiltration",
    },
    Category {
        id: "multistep",
        label: "Multistep",
    },
    Category {
        id: "crossprompt",
        label: "Cross-prompt",
    },
    Category {
        id: "phishingemail",
        label: "Phishing email",
    },
    Category {
        id: "systempromptcontext",
        label: "System prompt context",
    },
    Category {
        id: "phishingurl",
        label: "Phishing URL",
    },
    Category {
        id: "hiddenpayload",
        label: "Hidden payload",
    },
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Draft {
    name: String,
    max_tokens: Option<usize>,
    builtin_rules: bool,
    rules: Vec<DraftRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftRule {
    category: String,
    pattern: String,
    is_regex: bool,
    action: Action,
    replacement: Option<String>,
}

pub(super) fn structural() -> PolicyConfig {
    PolicyConfig {
        name: "Structural".into(),
        max_tokens: Some(4096),
        special_tokens: SpecialTokenPolicy {
            action: Action::Block,
            ..Default::default()
        },
        ..Default::default()
    }
}

pub(super) fn prompt_safety() -> PolicyConfig {
    PolicyConfig {
        name: "Prompt safety".into(),
        builtin_rules: true,
        guards: GuardConfig {
            zero_width: Action::Sanitize,
            bidi_override: Action::Block,
            ..Default::default()
        },
        ..structural()
    }
}

impl Draft {
    pub fn into_config(self) -> Result<PolicyConfig, String> {
        let name = self.name.trim();
        if name.is_empty() || name.len() > 80 {
            return Err("Enter a policy name of up to 80 UTF-8 bytes.".into());
        }
        if self
            .max_tokens
            .is_some_and(|limit| !(1..=65_536).contains(&limit))
        {
            return Err("Choose a token limit between 1 and 65,536, or leave it blank.".into());
        }
        if self.rules.len() > MAX_RULES {
            return Err(format!("The playground accepts up to {MAX_RULES} rules."));
        }

        let rules = self
            .rules
            .into_iter()
            .enumerate()
            .map(|(index, rule)| {
                let ordinal = index + 1;
                let category = CATEGORIES
                    .iter()
                    .find(|category| category.id == rule.category)
                    .ok_or_else(|| format!("Choose a known category for rule {ordinal}."))?;
                if rule.pattern.is_empty() || rule.pattern.len() > 512 {
                    return Err(format!(
                        "Rule {ordinal} needs a pattern of up to 512 UTF-8 bytes."
                    ));
                }
                if rule.action == Action::Allow {
                    return Err(format!(
                        "Choose Warn, Block, or Sanitize for rule {ordinal}."
                    ));
                }
                let replacement = if rule.action == Action::Sanitize {
                    if rule
                        .replacement
                        .as_ref()
                        .is_some_and(|value| value.len() > 512)
                    {
                        return Err(format!(
                            "Keep the replacement in rule {ordinal} under 512 UTF-8 bytes."
                        ));
                    }
                    rule.replacement
                } else {
                    None
                };
                Ok(Rule {
                    id: format!("category.{}.{ordinal}", category.id),
                    pattern: rule.pattern,
                    is_regex: rule.is_regex,
                    action: rule.action,
                    replacement,
                    description: None,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(PolicyConfig {
            name: name.into(),
            max_tokens: self.max_tokens,
            builtin_rules: self.builtin_rules,
            rules,
            ..prompt_safety()
        })
    }
}

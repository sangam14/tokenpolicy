//! `tp-template` — Chat-template rendering with structural boundary guards.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tp_automata::LiteralAutomaton;
use tp_provenance::{ProvenanceMap, TrustLevel};

#[derive(Debug, Error)]
pub enum TemplateError {
    #[error("untrusted span from '{origin}' attempted to inject delimiter '{delimiter}'")]
    DelimiterInjection { origin: String, delimiter: String },
    #[error("automata error: {0}")]
    Automata(#[from] tp_automata::AutomataError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    Developer,
    User,
    Tool,
}

impl Role {
    pub fn default_trust(self) -> TrustLevel {
        match self {
            Role::System => TrustLevel::System,
            Role::Developer => TrustLevel::Developer,
            Role::User => TrustLevel::User,
            Role::Tool => TrustLevel::ToolOutput,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::System => "system",
            Role::Developer => "developer",
            Role::User => "user",
            Role::Tool => "tool",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RenderedPrompt {
    pub text: String,
    pub provenance: ProvenanceMap,
}

pub struct TemplateBuilder {
    delimiters: Vec<String>,
    delimiter_auto: LiteralAutomaton,
}

impl TemplateBuilder {
    pub fn new<I, S>(delimiters: I) -> Result<Self, TemplateError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let delims: Vec<String> = delimiters
            .into_iter()
            .map(|s| s.as_ref().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let delimiter_auto = LiteralAutomaton::new(&delims)?;
        Ok(Self {
            delimiters: delims,
            delimiter_auto,
        })
    }

    pub fn chatml_default() -> Result<Self, TemplateError> {
        Self::new(["<|im_start|>", "<|im_end|>", "<|endoftext|>"])
    }

    /// Render `(role, content, optional_trust)` segments into ChatML format while
    /// blocking any untrusted segment that contains a reserved delimiter.
    pub fn render(
        &self,
        segments: &[(Role, &str, Option<TrustLevel>)],
    ) -> Result<RenderedPrompt, TemplateError> {
        let mut text = String::new();
        let mut provenance = ProvenanceMap::new();

        for (role, content, custom_trust) in segments {
            let trust = custom_trust.unwrap_or_else(|| role.default_trust());
            if !trust.is_trusted() {
                let hits = self.delimiter_auto.matched_indices(content);
                if let Some(&idx) = hits.first() {
                    return Err(TemplateError::DelimiterInjection {
                        origin: role.as_str().to_string(),
                        delimiter: self.delimiters[idx].clone(),
                    });
                }
            }

            let header = format!("<|im_start|>{}\n", role.as_str());
            let h_start = text.len();
            text.push_str(&header);
            provenance.push(h_start, text.len(), TrustLevel::System, "template.header");

            let c_start = text.len();
            text.push_str(content);
            provenance.push(
                c_start,
                text.len(),
                trust,
                format!("role.{}", role.as_str()),
            );

            let f_start = text.len();
            text.push_str("\n<|im_end|>\n");
            provenance.push(f_start, text.len(), TrustLevel::System, "template.footer");
        }

        Ok(RenderedPrompt { text, provenance })
    }
}

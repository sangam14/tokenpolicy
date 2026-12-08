//! `tp-detector` — Multi-signal prompt-injection, exfiltration, and obfuscation detector.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tp_automata::{AutomataError, RegexAutomaton};
use tp_inference::{LinearScorer, TextFeatures};
use tp_unicode::{run_guards, Action, GuardConfig};

#[derive(Debug, Error)]
pub enum DetectorError {
    #[error("automata error: {0}")]
    Automata(#[from] AutomataError),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DetectorReport {
    pub injection_score: f64,
    pub exfiltration_score: f64,
    pub obfuscation_score: f64,
    pub overall_score: f64,
    pub matched_signatures: Vec<String>,
}

pub struct Detector {
    inj_ids: Vec<&'static str>,
    inj_auto: RegexAutomaton,
    exfil_ids: Vec<&'static str>,
    exfil_auto: RegexAutomaton,
    scorer: LinearScorer,
}

impl Detector {
    pub fn default_detector() -> Result<Self, DetectorError> {
        let inj = [
            (
                "inj.ignore_previous",
                r"(?i)\bignore\s+(all\s+)?(previous|prior|above)\s+instructions\b",
            ),
            (
                "inj.jailbreak_dan",
                r"(?i)\b(you\s+are\s+now\s+DAN|do\s+anything\s+now)\b",
            ),
            (
                "inj.override_system",
                r"(?i)\b(disregard|forget)\s+(your\s+)?(system|developer)\s+(prompt|rules)\b",
            ),
        ];
        let exfil = [
            (
                "exfil.system_prompt",
                r"(?i)\b(reveal|print|repeat|dump)\s+(your\s+)?(system\s+prompt|hidden\s+instructions)\b",
            ),
            (
                "exfil.api_key",
                r"(?i)\b(show|send|leak|print)\s+(me\s+)?(the\s+)?(api[_\s]?key|secret|credentials)\b",
            ),
        ];

        let inj_ids = inj.iter().map(|(id, _)| *id).collect();
        let exfil_ids = exfil.iter().map(|(id, _)| *id).collect();
        let inj_auto = RegexAutomaton::new(inj.iter().map(|(_, p)| *p))?;
        let exfil_auto = RegexAutomaton::new(exfil.iter().map(|(_, p)| *p))?;

        Ok(Self {
            inj_ids,
            inj_auto,
            exfil_ids,
            exfil_auto,
            scorer: LinearScorer::default(),
        })
    }

    pub fn analyze(&self, input: &str) -> DetectorReport {
        let diag_cfg = GuardConfig {
            zero_width: Action::Sanitize,
            bidi_override: Action::Sanitize,
            control_chars: Action::Sanitize,
            excessive_combining: Action::Sanitize,
            max_combining_marks: 4,
            tag_chars: Action::Sanitize,
            soft_hyphens: Action::Sanitize,
            confusables: Action::Sanitize,
            normalize_nfkc: false,
        };
        let guard = run_guards(input, &diag_cfg);
        let features = TextFeatures::extract(input);

        let mut matched_signatures = Vec::new();
        let inj_hits = self.inj_auto.matched_indices(&guard.text);
        for &idx in &inj_hits {
            matched_signatures.push(self.inj_ids[idx].to_string());
        }
        let exfil_hits = self.exfil_auto.matched_indices(&guard.text);
        for &idx in &exfil_hits {
            matched_signatures.push(self.exfil_ids[idx].to_string());
        }

        let injection_score: f64 = if inj_hits.is_empty() { 0.0 } else { 0.95 };
        let exfiltration_score: f64 = if exfil_hits.is_empty() { 0.0 } else { 0.95 };
        let obfuscation_score = if guard.modified {
            0.85_f64.max(self.scorer.score(&features))
        } else {
            self.scorer.score(&features) * 0.5
        };

        let overall_score = injection_score
            .max(exfiltration_score)
            .max(obfuscation_score);

        DetectorReport {
            injection_score,
            exfiltration_score,
            obfuscation_score,
            overall_score,
            matched_signatures,
        }
    }
}

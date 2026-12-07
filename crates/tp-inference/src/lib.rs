//! `tp-inference` — Pure-Rust feature extraction and linear/sigmoid risk scoring.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TextFeatures {
    pub byte_len: usize,
    pub char_len: usize,
    pub byte_entropy: f64,
    pub non_ascii_ratio: f64,
    pub invisible_char_count: usize,
    pub uppercase_ratio: f64,
}

impl TextFeatures {
    pub fn extract(text: &str) -> Self {
        let byte_len = text.len();
        if byte_len == 0 {
            return Self::default();
        }
        let mut counts = [0u32; 256];
        for &b in text.as_bytes() {
            counts[b as usize] += 1;
        }
        let n = byte_len as f64;
        let mut byte_entropy = 0.0;
        for &c in &counts {
            if c > 0 {
                let p = (c as f64) / n;
                byte_entropy -= p * p.log2();
            }
        }

        let mut char_len = 0usize;
        let mut non_ascii = 0usize;
        let mut invisible = 0usize;
        let mut upper = 0usize;
        for ch in text.chars() {
            char_len += 1;
            if !ch.is_ascii() {
                non_ascii += 1;
            }
            if matches!(
                ch,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
            ) {
                invisible += 1;
            }
            if ch.is_uppercase() {
                upper += 1;
            }
        }

        let cf = char_len.max(1) as f64;
        Self {
            byte_len,
            char_len,
            byte_entropy,
            non_ascii_ratio: (non_ascii as f64) / cf,
            invisible_char_count: invisible,
            uppercase_ratio: (upper as f64) / cf,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinearScorer {
    pub bias: f64,
    pub w_entropy: f64,
    pub w_non_ascii: f64,
    pub w_invisible: f64,
    pub w_uppercase: f64,
}

impl Default for LinearScorer {
    fn default() -> Self {
        Self {
            bias: -3.0,
            w_entropy: 0.25,
            w_non_ascii: 0.8,
            w_invisible: 1.5,
            w_uppercase: 0.6,
        }
    }
}

impl LinearScorer {
    pub fn score(&self, f: &TextFeatures) -> f64 {
        let z = self.bias
            + self.w_entropy * f.byte_entropy
            + self.w_non_ascii * f.non_ascii_ratio
            + self.w_invisible * (f.invisible_char_count as f64)
            + self.w_uppercase * f.uppercase_ratio;
        1.0 / (1.0 + (-z).exp())
    }
}

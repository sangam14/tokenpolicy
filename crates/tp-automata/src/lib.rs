//! `tp-automata` — Multi-pattern Aho-Corasick and RegexSet automata for TokenPolicy.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{NoExpand, Regex, RegexSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AutomataError {
    #[error("invalid regex at index {index}: {source}")]
    InvalidRegex {
        index: usize,
        #[source]
        source: regex::Error,
    },
    #[error("automaton build error: {0}")]
    Build(String),
}

/// Multi-pattern literal matcher/replacer using leftmost-longest Aho-Corasick.
#[derive(Debug, Clone)]
pub struct LiteralAutomaton {
    ac: Option<AhoCorasick>,
    pattern_count: usize,
}

impl LiteralAutomaton {
    pub fn new<I, S>(patterns: I) -> Result<Self, AutomataError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let pats: Vec<String> = patterns
            .into_iter()
            .map(|s| s.as_ref().to_string())
            .collect();
        let pattern_count = pats.len();
        if pats.is_empty() {
            return Ok(Self {
                ac: None,
                pattern_count: 0,
            });
        }
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&pats)
            .map_err(|e| AutomataError::Build(e.to_string()))?;
        Ok(Self {
            ac: Some(ac),
            pattern_count,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.pattern_count == 0
    }

    /// Return distinct matched pattern indices in first-occurrence order.
    pub fn matched_indices(&self, text: &str) -> Vec<usize> {
        let Some(ref ac) = self.ac else {
            return Vec::new();
        };
        let mut seen = vec![false; self.pattern_count];
        let mut out = Vec::new();
        for m in ac.find_iter(text) {
            let idx = m.pattern().as_usize();
            if !seen[idx] {
                seen[idx] = true;
                out.push(idx);
            }
        }
        out
    }

    /// Single-pass leftmost-longest replacement using `replacer(pattern_index)`.
    pub fn replace_all_with<'a, F>(&self, text: &str, mut replacer: F) -> String
    where
        F: FnMut(usize) -> &'a str,
    {
        let Some(ref ac) = self.ac else {
            return text.to_string();
        };
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for m in ac.find_iter(text) {
            out.push_str(&text[last..m.start()]);
            out.push_str(replacer(m.pattern().as_usize()));
            last = m.end();
        }
        if last == 0 {
            return text.to_string();
        }
        out.push_str(&text[last..]);
        out
    }

    /// Single-pass leftmost-longest removal of all matched literals.
    pub fn strip_all(&self, text: &str) -> String {
        self.replace_all_with(text, |_| "")
    }
}

/// Multi-pattern regex matcher using `RegexSet` for single-pass detection and
/// compiled `Regex` instances for literal-replacement sanitization.
#[derive(Debug, Clone)]
pub struct RegexAutomaton {
    set: Option<RegexSet>,
    regexes: Vec<Regex>,
}

impl RegexAutomaton {
    pub fn new<I, S>(patterns: I) -> Result<Self, AutomataError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let pats: Vec<String> = patterns
            .into_iter()
            .map(|s| s.as_ref().to_string())
            .collect();
        if pats.is_empty() {
            return Ok(Self {
                set: None,
                regexes: Vec::new(),
            });
        }
        let mut regexes = Vec::with_capacity(pats.len());
        for (index, pat) in pats.iter().enumerate() {
            let re = Regex::new(pat).map_err(|source| AutomataError::InvalidRegex { index, source })?;
            regexes.push(re);
        }
        let set = RegexSet::new(&pats).map_err(|e| AutomataError::Build(e.to_string()))?;
        Ok(Self {
            set: Some(set),
            regexes,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.regexes.is_empty()
    }

    /// Return all matching pattern indices in a single pass.
    pub fn matched_indices(&self, text: &str) -> Vec<usize> {
        let Some(ref set) = self.set else {
            return Vec::new();
        };
        set.matches(text).into_iter().collect()
    }

    /// Replace all matches of pattern `idx` with `replacement` treated literally (`NoExpand`).
    pub fn replace_index(&self, text: &str, idx: usize, replacement: &str) -> String {
        self.regexes[idx]
            .replace_all(text, NoExpand(replacement))
            .into_owned()
    }
}

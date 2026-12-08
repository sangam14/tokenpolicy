//! `tp-automata` — Multi-pattern Aho-Corasick and RegexSet automata for TokenPolicy.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexSet};
use thiserror::Error;

/// `(pattern_index, old_start, old_end, new_start, new_end)` recorded during single-pass edits.
pub type LiteralEdit = (usize, usize, usize, usize, usize);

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
    overlapping: Option<AhoCorasick>,
    pattern_count: usize,
}

impl LiteralAutomaton {
    pub fn new<I, S>(patterns: I) -> Result<Self, AutomataError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::build(patterns, false)
    }

    /// Also compile a matcher that can report overlapping policy hits.
    pub fn new_with_overlaps<I, S>(patterns: I) -> Result<Self, AutomataError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::build(patterns, true)
    }

    fn build<I, S>(patterns: I, report_overlaps: bool) -> Result<Self, AutomataError>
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
                overlapping: None,
                pattern_count: 0,
            });
        }
        let ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&pats)
            .map_err(|e| AutomataError::Build(e.to_string()))?;
        let overlapping = if report_overlaps {
            Some(AhoCorasick::new(&pats).map_err(|e| AutomataError::Build(e.to_string()))?)
        } else {
            None
        };
        Ok(Self {
            ac: Some(ac),
            overlapping,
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

    /// Return `(pattern_index, start, end)` for every leftmost-longest match in `text`.
    pub fn matched_spans(&self, text: &str) -> Vec<(usize, usize, usize)> {
        let Some(ref ac) = self.ac else {
            return Vec::new();
        };
        ac.find_iter(text)
            .map(|m| (m.pattern().as_usize(), m.start(), m.end()))
            .collect()
    }

    /// Return all policy hits when overlapping detection was enabled.
    pub fn policy_spans(&self, text: &str) -> Vec<(usize, usize, usize)> {
        let Some(ac) = &self.overlapping else {
            return self.matched_spans(text);
        };
        let mut hits: Vec<_> = ac
            .find_overlapping_iter(text)
            .map(|m| (m.pattern().as_usize(), m.start(), m.end()))
            .collect();
        hits.sort_unstable_by_key(|&(index, start, end)| (start, std::cmp::Reverse(end), index));
        hits
    }

    /// Single-pass leftmost-longest replacement returning `(new_text, Vec<LiteralEdit>)`.
    pub fn replace_all_with_edits<'a, F>(
        &self,
        text: &str,
        replacer: F,
    ) -> (String, Vec<LiteralEdit>)
    where
        F: FnMut(usize) -> &'a str,
    {
        let Some(ref ac) = self.ac else {
            return (text.to_string(), Vec::new());
        };
        Self::replace_spans_with_edits(
            text,
            ac.find_iter(text)
                .map(|m| (m.pattern().as_usize(), m.start(), m.end())),
            replacer,
        )
    }

    /// Apply selected matches in leftmost-longest order, skipping overlaps.
    pub fn replace_spans_with_edits<'a, F>(
        text: &str,
        spans: impl IntoIterator<Item = (usize, usize, usize)>,
        mut replacer: F,
    ) -> (String, Vec<LiteralEdit>)
    where
        F: FnMut(usize) -> &'a str,
    {
        let mut out = String::with_capacity(text.len());
        let mut edits = Vec::new();
        let mut last = 0;
        for (pattern_index, start, end) in spans {
            if start < last {
                continue;
            }
            out.push_str(&text[last..start]);
            let new_start = out.len();
            out.push_str(replacer(pattern_index));
            edits.push((pattern_index, start, end, new_start, out.len()));
            last = end;
        }
        out.push_str(&text[last..]);
        (out, edits)
    }

    /// Single-pass leftmost-longest replacement returning `(new_text, Vec<(pattern_index, new_start, new_end)>)`.
    pub fn replace_all_with_spans<'a, F>(
        &self,
        text: &str,
        replacer: F,
    ) -> (String, Vec<(usize, usize, usize)>)
    where
        F: FnMut(usize) -> &'a str,
    {
        let (out, edits) = self.replace_all_with_edits(text, replacer);
        let spans = edits
            .into_iter()
            .map(|(pat, _, _, ns, ne)| (pat, ns, ne))
            .collect();
        (out, spans)
    }

    /// Single-pass leftmost-longest replacement using `replacer(pattern_index)`.
    pub fn replace_all_with<'a, F>(&self, text: &str, replacer: F) -> String
    where
        F: FnMut(usize) -> &'a str,
    {
        self.replace_all_with_spans(text, replacer).0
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
            let re =
                Regex::new(pat).map_err(|source| AutomataError::InvalidRegex { index, source })?;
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

    /// Return `(pattern_index, start, end)` for every match across all matching patterns.
    pub fn matched_spans(&self, text: &str) -> Vec<(usize, usize, usize)> {
        let mut spans = Vec::new();
        for idx in self.matched_indices(text) {
            for m in self.regexes[idx].find_iter(text) {
                spans.push((idx, m.start(), m.end()));
            }
        }
        spans
    }

    /// Replace all matches of pattern `idx` with `replacement` treated literally,
    /// returning `(new_text, Vec<(old_start, old_end, new_start, new_end)>)`.
    pub fn replace_index_with_edits(
        &self,
        text: &str,
        idx: usize,
        replacement: &str,
    ) -> (String, Vec<(usize, usize, usize, usize)>) {
        let mut out = String::with_capacity(text.len());
        let mut edits = Vec::new();
        let mut last = 0usize;
        for m in self.regexes[idx].find_iter(text) {
            out.push_str(&text[last..m.start()]);
            let new_start = out.len();
            out.push_str(replacement);
            let new_end = out.len();
            edits.push((m.start(), m.end(), new_start, new_end));
            last = m.end();
        }
        if edits.is_empty() {
            return (text.to_string(), Vec::new());
        }
        out.push_str(&text[last..]);
        (out, edits)
    }

    /// Replace all matches of pattern `idx` with `replacement` treated literally,
    /// returning `(new_text, Vec<(new_start, new_end)>)`.
    pub fn replace_index_with_spans(
        &self,
        text: &str,
        idx: usize,
        replacement: &str,
    ) -> (String, Vec<(usize, usize)>) {
        let (out, edits) = self.replace_index_with_edits(text, idx, replacement);
        let spans = edits.into_iter().map(|(_, _, ns, ne)| (ns, ne)).collect();
        (out, spans)
    }

    /// Replace all matches of pattern `idx` with `replacement` treated literally (`NoExpand`).
    pub fn replace_index(&self, text: &str, idx: usize, replacement: &str) -> String {
        self.replace_index_with_spans(text, idx, replacement).0
    }
}

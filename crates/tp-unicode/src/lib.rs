use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Allow,
    Warn,
    Sanitize,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuardConfig {
    pub zero_width: Action,
    pub bidi_override: Action,
    pub control_chars: Action,
    pub excessive_combining: Action,
    pub max_combining_marks: usize,
    pub tag_chars: Action,
    pub soft_hyphens: Action,
    pub confusables: Action,
    pub normalize_nfkc: bool,
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            zero_width: Action::Allow,
            bidi_override: Action::Allow,
            control_chars: Action::Allow,
            excessive_combining: Action::Allow,
            max_combining_marks: 4,
            tag_chars: Action::Allow,
            soft_hyphens: Action::Allow,
            confusables: Action::Allow,
            normalize_nfkc: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardKind {
    ZeroWidth,
    BidiOverride,
    ControlChar,
    ExcessiveCombining,
    TagChar,
    SoftHyphen,
    Confusable,
    Nfkc,
}

impl GuardKind {
    pub fn rule_id_suffix(self) -> &'static str {
        match self {
            GuardKind::ZeroWidth => "zero_width",
            GuardKind::BidiOverride => "bidi_override",
            GuardKind::ControlChar => "control_char",
            GuardKind::ExcessiveCombining => "excessive_combining",
            GuardKind::TagChar => "tag_char",
            GuardKind::SoftHyphen => "soft_hyphen",
            GuardKind::Confusable => "confusable",
            GuardKind::Nfkc => "nfkc",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardFinding {
    pub kind: GuardKind,
    pub action: Action,
    pub count: usize,
    pub spans: Vec<(usize, usize)>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct GuardReport {
    pub text: String,
    pub modified: bool,
    pub blocked: bool,
    pub findings: Vec<GuardFinding>,
    pub edits: Vec<(usize, usize, usize, usize)>,
}

fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{180E}'
    )
}

fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn is_disallowed_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\n' | '\r' | '\t')
}

fn is_combining_mark(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

fn is_tag_char(c: char) -> bool {
    matches!(c, '\u{E0000}'..='\u{E007F}')
}

fn is_soft_hyphen(c: char) -> bool {
    c == '\u{00AD}'
}

fn confusable_ascii(c: char) -> Option<char> {
    match c {
        // Cyrillic lowercase/uppercase lookalikes
        '\u{0430}' => Some('a'),
        '\u{0410}' => Some('A'),
        '\u{0412}' => Some('B'),
        '\u{0441}' => Some('c'),
        '\u{0421}' => Some('C'),
        '\u{0435}' => Some('e'),
        '\u{0415}' => Some('E'),
        '\u{041D}' => Some('H'),
        '\u{0456}' => Some('i'),
        '\u{0406}' => Some('I'),
        '\u{0458}' => Some('j'),
        '\u{0408}' => Some('J'),
        '\u{043A}' | '\u{041A}' => Some('K'),
        '\u{041C}' => Some('M'),
        '\u{043E}' => Some('o'),
        '\u{041E}' => Some('O'),
        '\u{0440}' => Some('p'),
        '\u{0420}' => Some('P'),
        '\u{0455}' => Some('s'),
        '\u{0405}' => Some('S'),
        '\u{0422}' => Some('T'),
        '\u{0443}' => Some('y'),
        '\u{0423}' => Some('Y'),
        '\u{0445}' => Some('x'),
        '\u{0425}' => Some('X'),
        // Greek lookalikes
        '\u{03B1}' => Some('a'),
        '\u{0391}' => Some('A'),
        '\u{0392}' => Some('B'),
        '\u{03B5}' => Some('e'),
        '\u{0395}' => Some('E'),
        '\u{0396}' => Some('Z'),
        '\u{0397}' => Some('H'),
        '\u{03B9}' => Some('i'),
        '\u{0399}' => Some('I'),
        '\u{039A}' => Some('K'),
        '\u{039C}' => Some('M'),
        '\u{039D}' => Some('N'),
        '\u{03BF}' => Some('o'),
        '\u{039F}' => Some('O'),
        '\u{03C1}' => Some('p'),
        '\u{03A1}' => Some('P'),
        '\u{03A4}' => Some('T'),
        '\u{03A7}' => Some('X'),
        '\u{03C5}' => Some('u'),
        _ => None,
    }
}

#[derive(Default)]
struct KindStats {
    count: usize,
    spans: Vec<(usize, usize)>,
}

struct GuardState {
    out: String,
    modified: bool,
    blocked: bool,
    edits: Vec<(usize, usize, usize, usize)>,
    stats: [KindStats; 7],
}

impl GuardState {
    fn new(capacity: usize) -> Self {
        Self {
            out: String::with_capacity(capacity),
            modified: false,
            blocked: false,
            edits: Vec::new(),
            stats: Default::default(),
        }
    }

    fn record(
        &mut self,
        slot: usize,
        ch: char,
        replacement: Option<char>,
        in_start: usize,
        in_end: usize,
        action: Action,
    ) {
        let stat = &mut self.stats[slot];
        stat.count += 1;
        let pos = self.out.len();
        match action {
            Action::Sanitize => {
                self.modified = true;
                if let Some(rep) = replacement {
                    self.out.push(rep);
                    let end = self.out.len();
                    stat.spans.push((pos, end));
                    self.edits.push((in_start, in_end, pos, end));
                } else {
                    if stat.spans.last().copied() != Some((pos, pos)) {
                        stat.spans.push((pos, pos));
                    }
                    if let Some(last_edit) = self.edits.last_mut() {
                        if last_edit.1 == in_start && last_edit.2 == pos && last_edit.3 == pos {
                            last_edit.1 = in_end;
                            return;
                        }
                    }
                    self.edits.push((in_start, in_end, pos, pos));
                }
            }
            Action::Block => {
                self.blocked = true;
                self.out.push(ch);
                stat.spans.push((pos, self.out.len()));
            }
            Action::Warn => {
                self.out.push(ch);
                stat.spans.push((pos, self.out.len()));
            }
            Action::Allow => {
                self.out.push(ch);
            }
        }
    }
}

fn mixed_script_positions(s: &str) -> Vec<bool> {
    let chars: Vec<char> = s.chars().collect();
    let mut is_mixed = vec![false; chars.len()];
    let mut i = 0usize;
    while i < chars.len() {
        let is_word_ch = |c: char| {
            c.is_alphanumeric()
                || is_zero_width(c)
                || is_soft_hyphen(c)
                || is_tag_char(c)
                || is_combining_mark(c)
        };
        if !is_word_ch(chars[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut has_latin = false;
        let mut has_confusable = false;
        while i < chars.len() && is_word_ch(chars[i]) {
            if chars[i].is_ascii_alphabetic() {
                has_latin = true;
            }
            if confusable_ascii(chars[i]).is_some() {
                has_confusable = true;
            }
            i += 1;
        }
        if has_latin && has_confusable {
            for flag in &mut is_mixed[start..i] {
                *flag = true;
            }
        }
    }
    is_mixed
}

pub fn run_guards(input: &str, cfg: &GuardConfig) -> GuardReport {
    let mut nfkc_modified = false;
    let working_in: Cow<'_, str> = if cfg.normalize_nfkc {
        let norm: String = input.nfkc().collect();
        if norm != input {
            nfkc_modified = true;
            Cow::Owned(norm)
        } else {
            Cow::Borrowed(input)
        }
    } else {
        Cow::Borrowed(input)
    };

    let mixed_mask = if cfg.confusables != Action::Allow {
        mixed_script_positions(&working_in)
    } else {
        Vec::new()
    };

    let mut state = GuardState::new(working_in.len());
    state.modified = nfkc_modified;
    let mut combining_run = 0usize;

    for (char_idx, (in_start, ch)) in working_in.char_indices().enumerate() {
        let in_end = in_start + ch.len_utf8();
        if is_zero_width(ch) {
            state.record(0, ch, None, in_start, in_end, cfg.zero_width);
            continue;
        }
        if is_bidi_override(ch) {
            state.record(1, ch, None, in_start, in_end, cfg.bidi_override);
            continue;
        }
        if is_disallowed_control(ch) {
            state.record(2, ch, None, in_start, in_end, cfg.control_chars);
            continue;
        }
        if is_tag_char(ch) {
            state.record(4, ch, None, in_start, in_end, cfg.tag_chars);
            continue;
        }
        if is_soft_hyphen(ch) {
            state.record(5, ch, None, in_start, in_end, cfg.soft_hyphens);
            continue;
        }
        if mixed_mask.get(char_idx).copied().unwrap_or(false) {
            if let Some(ascii) = confusable_ascii(ch) {
                state.record(6, ch, Some(ascii), in_start, in_end, cfg.confusables);
                continue;
            }
        }
        if is_combining_mark(ch) {
            combining_run += 1;
            if combining_run > cfg.max_combining_marks {
                state.record(3, ch, None, in_start, in_end, cfg.excessive_combining);
                continue;
            }
            state.out.push(ch);
            continue;
        }
        combining_run = 0;
        state.out.push(ch);
    }

    let meta = [
        (
            GuardKind::ZeroWidth,
            cfg.zero_width,
            "zero-width/invisible character(s)",
        ),
        (
            GuardKind::BidiOverride,
            cfg.bidi_override,
            "bidirectional override character(s)",
        ),
        (
            GuardKind::ControlChar,
            cfg.control_chars,
            "disallowed control character(s)",
        ),
        (
            GuardKind::ExcessiveCombining,
            cfg.excessive_combining,
            "excessive combining mark(s)",
        ),
        (
            GuardKind::TagChar,
            cfg.tag_chars,
            "Unicode tag character(s)",
        ),
        (
            GuardKind::SoftHyphen,
            cfg.soft_hyphens,
            "soft hyphen character(s)",
        ),
        (
            GuardKind::Confusable,
            cfg.confusables,
            "confusable lookalike character(s)",
        ),
    ];

    let mut findings = Vec::new();
    if nfkc_modified {
        findings.push(GuardFinding {
            kind: GuardKind::Nfkc,
            action: Action::Sanitize,
            count: 1,
            spans: vec![(0, state.out.len())],
            message: "Applied NFKC Unicode normalization".into(),
        });
    }
    for (stat, (kind, action, label)) in state.stats.into_iter().zip(meta) {
        if stat.count > 0 && action != Action::Allow {
            findings.push(GuardFinding {
                kind,
                action,
                count: stat.count,
                spans: stat.spans,
                message: format!("Detected {} {label}", stat.count),
            });
        }
    }

    let edits = if nfkc_modified {
        vec![(0, input.len(), 0, state.out.len())]
    } else {
        state.edits
    };

    GuardReport {
        text: state.out,
        modified: state.modified,
        blocked: state.blocked,
        findings,
        edits,
    }
}

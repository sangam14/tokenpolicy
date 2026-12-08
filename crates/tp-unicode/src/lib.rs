use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardKind {
    ZeroWidth,
    BidiOverride,
    ControlChar,
    ExcessiveCombining,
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
    stats: [KindStats; 4],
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

    fn record(&mut self, slot: usize, ch: char, in_start: usize, in_end: usize, action: Action) {
        let stat = &mut self.stats[slot];
        stat.count += 1;
        let pos = self.out.len();
        match action {
            Action::Sanitize => {
                self.modified = true;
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

pub fn run_guards(input: &str, cfg: &GuardConfig) -> GuardReport {
    let mut state = GuardState::new(input.len());
    let mut combining_run = 0usize;

    for (in_start, ch) in input.char_indices() {
        let in_end = in_start + ch.len_utf8();
        if is_zero_width(ch) {
            state.record(0, ch, in_start, in_end, cfg.zero_width);
            continue;
        }
        if is_bidi_override(ch) {
            state.record(1, ch, in_start, in_end, cfg.bidi_override);
            continue;
        }
        if is_disallowed_control(ch) {
            state.record(2, ch, in_start, in_end, cfg.control_chars);
            continue;
        }
        if is_combining_mark(ch) {
            combining_run += 1;
            if combining_run > cfg.max_combining_marks {
                state.record(3, ch, in_start, in_end, cfg.excessive_combining);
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
    ];

    let mut findings = Vec::new();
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

    GuardReport {
        text: state.out,
        modified: state.modified,
        blocked: state.blocked,
        findings,
        edits: state.edits,
    }
}

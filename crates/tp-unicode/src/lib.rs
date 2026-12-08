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

fn record_char_guard(
    ch: char,
    in_start: usize,
    in_end: usize,
    action: Action,
    out: &mut String,
    modified: &mut bool,
    blocked: &mut bool,
    count: &mut usize,
    spans: &mut Vec<(usize, usize)>,
    edits: &mut Vec<(usize, usize, usize, usize)>,
) {
    *count += 1;
    let pos = out.len();
    match action {
        Action::Sanitize => {
            *modified = true;
            if spans.last().copied() != Some((pos, pos)) {
                spans.push((pos, pos));
            }
            if let Some(last_edit) = edits.last_mut() {
                if last_edit.1 == in_start && last_edit.2 == pos && last_edit.3 == pos {
                    last_edit.1 = in_end;
                    return;
                }
            }
            edits.push((in_start, in_end, pos, pos));
        }
        Action::Block => {
            *blocked = true;
            out.push(ch);
            spans.push((pos, out.len()));
        }
        Action::Warn => {
            out.push(ch);
            spans.push((pos, out.len()));
        }
        Action::Allow => {
            out.push(ch);
        }
    }
}

pub fn run_guards(input: &str, cfg: &GuardConfig) -> GuardReport {
    let mut out = String::with_capacity(input.len());
    let mut modified = false;
    let mut blocked = false;
    let mut edits = Vec::new();

    let mut zw_count = 0usize;
    let mut zw_spans = Vec::new();
    let mut bidi_count = 0usize;
    let mut bidi_spans = Vec::new();
    let mut ctrl_count = 0usize;
    let mut ctrl_spans = Vec::new();
    let mut comb_excess = 0usize;
    let mut comb_spans = Vec::new();
    let mut combining_run = 0usize;

    for (in_start, ch) in input.char_indices() {
        let in_end = in_start + ch.len_utf8();
        if is_zero_width(ch) {
            record_char_guard(
                ch,
                in_start,
                in_end,
                cfg.zero_width,
                &mut out,
                &mut modified,
                &mut blocked,
                &mut zw_count,
                &mut zw_spans,
                &mut edits,
            );
            continue;
        }

        if is_bidi_override(ch) {
            record_char_guard(
                ch,
                in_start,
                in_end,
                cfg.bidi_override,
                &mut out,
                &mut modified,
                &mut blocked,
                &mut bidi_count,
                &mut bidi_spans,
                &mut edits,
            );
            continue;
        }

        if is_disallowed_control(ch) {
            record_char_guard(
                ch,
                in_start,
                in_end,
                cfg.control_chars,
                &mut out,
                &mut modified,
                &mut blocked,
                &mut ctrl_count,
                &mut ctrl_spans,
                &mut edits,
            );
            continue;
        }

        if is_combining_mark(ch) {
            combining_run += 1;
            if combining_run > cfg.max_combining_marks {
                record_char_guard(
                    ch,
                    in_start,
                    in_end,
                    cfg.excessive_combining,
                    &mut out,
                    &mut modified,
                    &mut blocked,
                    &mut comb_excess,
                    &mut comb_spans,
                    &mut edits,
                );
                continue;
            }
            out.push(ch);
            continue;
        }

        combining_run = 0;
        out.push(ch);
    }

    let mut findings = Vec::new();
    let mut push_finding =
        |kind: GuardKind, action: Action, count: usize, spans: Vec<(usize, usize)>, label: &str| {
            if count > 0 && action != Action::Allow {
                findings.push(GuardFinding {
                    kind,
                    action,
                    count,
                    spans,
                    message: format!("Detected {count} {label}"),
                });
            }
        };

    push_finding(
        GuardKind::ZeroWidth,
        cfg.zero_width,
        zw_count,
        zw_spans,
        "zero-width/invisible character(s)",
    );
    push_finding(
        GuardKind::BidiOverride,
        cfg.bidi_override,
        bidi_count,
        bidi_spans,
        "bidirectional override character(s)",
    );
    push_finding(
        GuardKind::ControlChar,
        cfg.control_chars,
        ctrl_count,
        ctrl_spans,
        "disallowed control character(s)",
    );
    push_finding(
        GuardKind::ExcessiveCombining,
        cfg.excessive_combining,
        comb_excess,
        comb_spans,
        "excessive combining mark(s)",
    );

    GuardReport {
        text: out,
        modified,
        blocked,
        findings,
        edits,
    }
}

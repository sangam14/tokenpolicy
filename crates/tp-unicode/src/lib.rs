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
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct GuardReport {
    pub text: String,
    pub modified: bool,
    pub blocked: bool,
    pub findings: Vec<GuardFinding>,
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

pub fn run_guards(input: &str, cfg: &GuardConfig) -> GuardReport {
    let mut out = String::with_capacity(input.len());
    let mut modified = false;
    let mut blocked = false;

    let mut zw_count = 0usize;
    let mut bidi_count = 0usize;
    let mut ctrl_count = 0usize;
    let mut comb_excess = 0usize;
    let mut combining_run = 0usize;

    for ch in input.chars() {
        if is_zero_width(ch) {
            zw_count += 1;
            match cfg.zero_width {
                Action::Sanitize => {
                    modified = true;
                    continue;
                }
                Action::Block => {
                    blocked = true;
                }
                Action::Allow | Action::Warn => {}
            }
            out.push(ch);
            continue;
        }

        if is_bidi_override(ch) {
            bidi_count += 1;
            match cfg.bidi_override {
                Action::Sanitize => {
                    modified = true;
                    continue;
                }
                Action::Block => {
                    blocked = true;
                }
                Action::Allow | Action::Warn => {}
            }
            out.push(ch);
            continue;
        }

        if is_disallowed_control(ch) {
            ctrl_count += 1;
            match cfg.control_chars {
                Action::Sanitize => {
                    modified = true;
                    continue;
                }
                Action::Block => {
                    blocked = true;
                }
                Action::Allow | Action::Warn => {}
            }
            out.push(ch);
            continue;
        }

        if is_combining_mark(ch) {
            combining_run += 1;
            if combining_run > cfg.max_combining_marks {
                comb_excess += 1;
                match cfg.excessive_combining {
                    Action::Sanitize => {
                        modified = true;
                        continue;
                    }
                    Action::Block => {
                        blocked = true;
                    }
                    Action::Allow | Action::Warn => {}
                }
            }
            out.push(ch);
            continue;
        }

        combining_run = 0;
        out.push(ch);
    }

    let mut findings = Vec::new();
    let mut push_finding = |kind: GuardKind, action: Action, count: usize, label: &str| {
        if count > 0 && action != Action::Allow {
            findings.push(GuardFinding {
                kind,
                action,
                count,
                message: format!("Detected {count} {label}"),
            });
        }
    };

    push_finding(
        GuardKind::ZeroWidth,
        cfg.zero_width,
        zw_count,
        "zero-width/invisible character(s)",
    );
    push_finding(
        GuardKind::BidiOverride,
        cfg.bidi_override,
        bidi_count,
        "bidirectional override character(s)",
    );
    push_finding(
        GuardKind::ControlChar,
        cfg.control_chars,
        ctrl_count,
        "disallowed control character(s)",
    );
    push_finding(
        GuardKind::ExcessiveCombining,
        cfg.excessive_combining,
        comb_excess,
        "excessive combining mark(s)",
    );

    GuardReport {
        text: out,
        modified,
        blocked,
        findings,
    }
}

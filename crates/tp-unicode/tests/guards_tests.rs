use tp_unicode::{run_guards, GuardKind};
use tp_unicode::{Action, GuardConfig};

#[test]
fn strips_zero_width_chars_when_sanitize() {
    let cfg = GuardConfig {
        zero_width: Action::Sanitize,
        ..Default::default()
    };
    let report = run_guards("ig\u{200B}no\u{FEFF}re", &cfg);
    assert!(report.modified);
    assert!(!report.blocked);
    assert_eq!(report.text, "ignore");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, GuardKind::ZeroWidth);
    assert_eq!(report.findings[0].count, 2);
    assert_eq!(report.findings[0].spans, vec![(2, 2), (4, 4)]);
}

#[test]
fn block_guard_reports_byte_spans_in_output_text() {
    let cfg = GuardConfig {
        bidi_override: Action::Block,
        ..Default::default()
    };
    let report = run_guards("hi \u{202E}x", &cfg);
    assert!(report.blocked);
    assert_eq!(report.findings[0].spans, vec![(3, 6)]);
}

#[test]
fn strips_unicode_tags_soft_hyphens_and_normalizes_confusables_and_nfkc() {
    let cfg = GuardConfig {
        tag_chars: Action::Sanitize,
        soft_hyphens: Action::Sanitize,
        confusables: Action::Sanitize,
        normalize_nfkc: true,
        ..Default::default()
    };
    // Mathematical bold "𝐢" + Cyrillic "і" (`\u{0456}`) + soft hyphen + tag char
    let input = "𝐢\u{00AD}gn\u{043E}re\u{E0041}";
    let report = run_guards(input, &cfg);
    assert!(report.modified);
    assert!(!report.blocked);
    assert_eq!(report.text, "ignore");
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == GuardKind::SoftHyphen));
    assert!(report.findings.iter().any(|f| f.kind == GuardKind::TagChar));
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == GuardKind::Confusable));
    assert!(report.findings.iter().any(|f| f.kind == GuardKind::Nfkc));
}

#[test]
fn blocks_bidi_override() {
    let cfg = GuardConfig {
        bidi_override: Action::Block,
        ..Default::default()
    };
    let report = run_guards("hello \u{202E}dlrow", &cfg);
    assert!(report.blocked);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, GuardKind::BidiOverride);
}

#[test]
fn catches_control_chars_but_allows_newlines_and_tabs() {
    let cfg = GuardConfig {
        control_chars: Action::Sanitize,
        ..Default::default()
    };
    let report = run_guards("ok\n\t\r\x07bad", &cfg);
    assert!(report.modified);
    assert_eq!(report.text, "ok\n\t\rbad");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, GuardKind::ControlChar);
}

#[test]
fn detects_and_strips_excessive_combining_marks() {
    let cfg = GuardConfig {
        excessive_combining: Action::Sanitize,
        max_combining_marks: 2,
        ..Default::default()
    };
    let zalgo = "a\u{0301}\u{0302}\u{0303}\u{0304}b";
    let report = run_guards(zalgo, &cfg);
    assert!(report.modified);
    assert_eq!(report.text, "a\u{0301}\u{0302}b");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, GuardKind::ExcessiveCombining);
    assert_eq!(report.findings[0].count, 2);
}

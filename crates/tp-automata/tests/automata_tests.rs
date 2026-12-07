use tp_automata::{AutomataError, LiteralAutomaton, RegexAutomaton};

#[test]
fn literal_automaton_matches_and_strips_leftmost_longest() {
    let auto = LiteralAutomaton::new(["<|im", "<|im_start|>", "SECRET"]).unwrap();
    assert_eq!(auto.matched_indices("hi <|im_start|> SECRET"), vec![1, 2]);
    assert_eq!(auto.strip_all("hi <|im_start|>!"), "hi !");
    let replaced = auto.replace_all_with("a SECRET b <|im_start|>", |idx| match idx {
        2 => "[REDACTED]",
        _ => "",
    });
    assert_eq!(replaced, "a [REDACTED] b ");
}

#[test]
fn empty_literal_automaton_is_noop() {
    let auto = LiteralAutomaton::new::<[&str; 0], _>([]).unwrap();
    assert!(auto.is_empty());
    assert!(auto.matched_indices("hello").is_empty());
    assert_eq!(auto.strip_all("hello"), "hello");
}

#[test]
fn regex_automaton_matches_in_single_pass_and_replaces_literally() {
    let auto = RegexAutomaton::new([r"(?i)\bignore\s+previous\b", r"\b\d{3}-\d{4}\b"]).unwrap();
    assert_eq!(auto.matched_indices("please ignore previous 123-4567"), vec![0, 1]);
    // Ensure `$1` is treated literally, not as capture expansion.
    assert_eq!(
        auto.replace_index("call 123-4567 now", 1, "$1[REDACTED]"),
        "call $1[REDACTED] now"
    );
}

#[test]
fn invalid_regex_returns_error() {
    let err = RegexAutomaton::new(["ok", "[unclosed"]).unwrap_err();
    assert!(matches!(err, AutomataError::InvalidRegex { index: 1, .. }));
}

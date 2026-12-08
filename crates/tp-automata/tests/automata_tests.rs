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
    assert_eq!(
        auto.matched_indices("please ignore previous 123-4567"),
        vec![0, 1]
    );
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

#[test]
fn matched_spans_and_replacement_spans_align_with_output_text() {
    let lit = LiteralAutomaton::new(["SECRET", "TOKEN"]).unwrap();
    let spans = lit.matched_spans("a SECRET b TOKEN");
    assert_eq!(spans, vec![(0, 2, 8), (1, 11, 16)]);

    let (replaced, rep_spans) =
        lit.replace_all_with_spans(
            "a SECRET b TOKEN",
            |idx| {
                if idx == 0 {
                    "[REDACTED]"
                } else {
                    ""
                }
            },
        );
    assert_eq!(replaced, "a [REDACTED] b ");
    assert_eq!(rep_spans, vec![(0, 2, 12), (1, 15, 15)]);

    let re = RegexAutomaton::new([r"\b\d{3}-\d{4}\b"]).unwrap();
    assert_eq!(re.matched_spans("call 123-4567!"), vec![(0, 5, 13)]);
    let (re_out, re_spans) = re.replace_index_with_spans("call 123-4567 and 999-0000", 0, "[NUM]");
    assert_eq!(re_out, "call [NUM] and [NUM]");
    assert_eq!(re_spans, vec![(5, 10), (15, 20)]);

    let prefix_re = RegexAutomaton::new([r"^"]).unwrap();
    let (p_out, p_edits) = prefix_re.replace_index_with_edits("hello", 0, "PREFIX:");
    assert_eq!(p_out, "PREFIX:hello");
    assert_eq!(p_edits, vec![(0, 0, 0, 7)]);
}

#[test]
fn policy_reports_all_literal_matches_and_edits_selected_spans() {
    let automaton = LiteralAutomaton::new_with_overlaps(["pear tree", "pear", "tree"]).unwrap();
    let text = "pear tree";
    let hits = automaton.policy_spans(text);
    assert_eq!(hits, [(0, 0, 9), (1, 0, 4), (2, 5, 9)]);

    let selected = hits.into_iter().filter(|&(index, _, _)| index == 1);
    let (updated, edits) = LiteralAutomaton::replace_spans_with_edits(text, selected, |_| "apple");
    assert_eq!(updated, "apple tree");
    assert_eq!(edits, [(1, 0, 4, 0, 5)]);
}

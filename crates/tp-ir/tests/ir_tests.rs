use tp_ir::{
    ByteSpan, Instruction, IrError, PolicyProgram, SecurityTokenInput, SecurityTokenStream,
    SpanAnnotation, TokenFlags, TrustLevel,
};
use tp_unicode::{Action, GuardConfig};

#[test]
fn valid_program_passes_validation() {
    let prog = PolicyProgram {
        name: "test".into(),
        max_steps: 32,
        block_cross_boundary_tokens: false,
        instructions: vec![
            Instruction::RunGuards(GuardConfig::default()),
            Instruction::CheckMaxBytes {
                limit: 1024,
                action: Action::Block,
            },
            Instruction::Halt,
        ],
        literal_rules: vec![],
        regex_rules: vec![],
        restricted_specials: vec![],
        allowed_specials: vec![],
        special_tokens_action: Action::Allow,
    };
    assert!(prog.validate().is_ok());
}

#[test]
fn rejects_zero_max_steps_and_oob_jump() {
    let zero_steps = PolicyProgram {
        name: "zero".into(),
        max_steps: 0,
        block_cross_boundary_tokens: false,
        instructions: vec![Instruction::Halt],
        literal_rules: vec![],
        regex_rules: vec![],
        restricted_specials: vec![],
        allowed_specials: vec![],
        special_tokens_action: Action::Allow,
    };
    assert!(matches!(
        zero_steps.validate(),
        Err(IrError::InvalidStepBudget)
    ));

    let oob_jump = PolicyProgram {
        name: "oob".into(),
        max_steps: 10,
        block_cross_boundary_tokens: false,
        instructions: vec![Instruction::JumpIfBlocked { target: 99 }],
        literal_rules: vec![],
        regex_rules: vec![],
        restricted_specials: vec![],
        allowed_specials: vec![],
        special_tokens_action: Action::Allow,
    };
    assert!(matches!(
        oob_jump.validate(),
        Err(IrError::InvalidJumpTarget { target: 99, .. })
    ));
}

#[test]
fn security_token_stream_annotates_zero_length_edits_and_spans() {
    let tokens = vec![
        SecurityTokenInput {
            id: 1,
            surface: "hello".into(),
            span: ByteSpan::new(0, 5),
            trust: TrustLevel::System,
            is_special: false,
            crosses_boundary: false,
        },
        SecurityTokenInput {
            id: 2,
            surface: "world".into(),
            span: ByteSpan::new(5, 10),
            trust: TrustLevel::User,
            is_special: false,
            crosses_boundary: true,
        },
    ];
    let annotations = vec![
        // Zero-length deletion at EOF (pos 10) -> attaches deterministically to trailing token "world"
        SpanAnnotation {
            span: ByteSpan::new(10, 10),
            flags: TokenFlags::UNICODE_OBFUSCATED | TokenFlags::SANITIZED,
            rule_id: Some("guard.zero_width".into()),
        },
        // Non-empty match overlapping token 0
        SpanAnnotation {
            span: ByteSpan::new(0, 5),
            flags: TokenFlags::PATTERN_MATCHED,
            rule_id: Some("rule.hello".into()),
        },
    ];

    let stream = SecurityTokenStream::build(10, &tokens, &annotations);
    assert_eq!(stream.to_ids(), vec![1, 2]);
    assert_eq!(stream.max_trust_risk, TrustLevel::User);
    assert!(stream.tokens[0].flags.contains(TokenFlags::PATTERN_MATCHED));
    assert_eq!(stream.tokens[0].rule_hits, vec!["rule.hello"]);

    assert!(stream.tokens[1]
        .flags
        .contains(TokenFlags::UNICODE_OBFUSCATED));
    assert!(stream.tokens[1].flags.contains(TokenFlags::SANITIZED));
    assert!(stream.tokens[1]
        .flags
        .contains(TokenFlags::CROSSES_TRUST_BOUNDARY));
    assert_eq!(stream.tokens[1].rule_hits, vec!["guard.zero_width"]);
    assert_eq!(stream.cross_boundary_tokens().len(), 1);
}

#[test]
fn remap_annotations_does_not_expand_span_ending_at_edit_start() {
    use tp_ir::remap_annotations_after_edits;
    let mut anns = vec![
        SpanAnnotation {
            span: ByteSpan::new(0, 3),
            flags: TokenFlags::UNICODE_OBFUSCATED,
            rule_id: Some("guard.bidi_override".into()),
        },
        SpanAnnotation {
            span: ByteSpan::new(9, 12),
            flags: TokenFlags::PATTERN_MATCHED,
            rule_id: Some("after".into()),
        },
    ];
    remap_annotations_after_edits(&mut anns, &[(3, 9, 3, 13)]);
    assert_eq!(anns[0].span, ByteSpan::new(0, 3));
    assert_eq!(anns[1].span, ByteSpan::new(13, 16));
}

#[test]
fn remap_generated_unicode_edits_preserves_utf8_boundaries() {
    use tp_ir::remap_annotations_after_edits;

    for prefix in ["", "a", "界", "é🙂"] {
        for removed in ["é", "🙂", "e\u{301}"] {
            for replacement in ["", "x", "🛡️"] {
                let input = format!("{prefix}{removed}尾");
                let output = format!("{prefix}{replacement}尾");
                let start = prefix.len();
                let end = start + removed.len();
                let edits = [(start, end, start, start + replacement.len())];
                let mut annotations = vec![
                    SpanAnnotation {
                        span: ByteSpan::new(0, start),
                        flags: TokenFlags::PATTERN_MATCHED,
                        rule_id: Some("before".into()),
                    },
                    SpanAnnotation {
                        span: ByteSpan::new(end, input.len()),
                        flags: TokenFlags::SANITIZED,
                        rule_id: Some("after".into()),
                    },
                ];

                remap_annotations_after_edits(&mut annotations, &edits);

                assert_eq!(annotations[0].span, ByteSpan::new(0, start));
                assert_eq!(
                    &output[annotations[1].span.start..annotations[1].span.end],
                    "尾"
                );
                for annotation in &annotations {
                    assert!(annotation.span.end <= output.len());
                    assert!(output.is_char_boundary(annotation.span.start));
                    assert!(output.is_char_boundary(annotation.span.end));
                }
            }
        }
    }
}

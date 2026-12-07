use tp_compiler::{compile_policy, CompileError};
use tp_ir::Instruction;
use tp_policy::policy::{Action, PolicyConfig, Rule, SpecialTokenPolicy};

#[test]
fn compiles_policy_config_into_validated_ir_program() {
    let cfg = PolicyConfig {
        name: "compiled-test".into(),
        max_tokens: Some(128),
        max_bytes: Some(512),
        builtin_rules: true,
        special_tokens: SpecialTokenPolicy {
            action: Action::Block,
            allowed: vec![],
        },
        rules: vec![Rule {
            id: "lit1".into(),
            pattern: "SECRET".into(),
            is_regex: false,
            action: Action::Sanitize,
            replacement: Some("[REDACTED]".into()),
            description: None,
        }],
        ..Default::default()
    };

    let prog = compile_policy(&cfg, &["<|endoftext|>".into()]).unwrap();
    assert!(prog.validate().is_ok());
    assert_eq!(prog.literal_rules.len(), 1);
    assert_eq!(prog.regex_rules.len(), 3); // 3 builtin rules
    assert_eq!(prog.restricted_specials, vec!["<|endoftext|>"]);
    assert!(prog
        .instructions
        .iter()
        .any(|i| matches!(i, Instruction::ReEvaluateIfSanitized)));
}

#[test]
fn compile_rejects_invalid_regex() {
    let cfg = PolicyConfig {
        rules: vec![Rule {
            id: "bad".into(),
            pattern: "[unclosed".into(),
            is_regex: true,
            action: Action::Block,
            replacement: None,
            description: None,
        }],
        ..Default::default()
    };
    let err = compile_policy(&cfg, &[]).unwrap_err();
    assert!(matches!(err, CompileError::Policy(_)));
}

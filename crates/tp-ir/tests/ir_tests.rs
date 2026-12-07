use tp_ir::{Instruction, IrError, PolicyProgram};
use tp_unicode::{Action, GuardConfig};

#[test]
fn valid_program_passes_validation() {
    let prog = PolicyProgram {
        name: "test".into(),
        max_steps: 32,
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
        instructions: vec![Instruction::Halt],
        literal_rules: vec![],
        regex_rules: vec![],
        restricted_specials: vec![],
        allowed_specials: vec![],
        special_tokens_action: Action::Allow,
    };
    assert!(matches!(zero_steps.validate(), Err(IrError::InvalidStepBudget)));

    let oob_jump = PolicyProgram {
        name: "oob".into(),
        max_steps: 10,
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

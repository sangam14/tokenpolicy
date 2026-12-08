use tp_ir::{Instruction, PolicyProgram, RuleMeta};
use tp_tokenizer::{Tokenizer, TokenizerError};
use tp_unicode::{Action, GuardConfig};
use tp_vm::{CompiledProgram, Vm, VmError, VmVerdict};

struct ByteTok;
impl Tokenizer for ByteTok {
    fn name(&self) -> &str {
        "byte"
    }
    fn vocab_size(&self) -> usize {
        256
    }
    fn encode(&self, text: &str, _add: bool) -> Result<Vec<u32>, TokenizerError> {
        Ok(text.bytes().map(|b| b as u32).collect())
    }
    fn decode(&self, ids: &[u32], _skip: bool) -> Result<String, TokenizerError> {
        Ok(String::from_utf8_lossy(&ids.iter().map(|&i| i as u8).collect::<Vec<_>>()).into_owned())
    }
    fn id_to_token(&self, _id: u32) -> Option<&str> {
        None
    }
    fn token_to_id(&self, _tok: &str) -> Option<u32> {
        None
    }
    fn special_tokens(&self) -> &[String] {
        &[]
    }
    fn is_special_token(&self, _id: u32) -> bool {
        false
    }
}

#[test]
fn vm_executes_guards_sanitize_and_stage3_reevaluation() {
    let prog = PolicyProgram {
        name: "vm-test".into(),
        max_steps: 32,
        block_cross_boundary_tokens: false,
        instructions: vec![
            Instruction::RunGuards(GuardConfig {
                zero_width: Action::Sanitize,
                ..Default::default()
            }),
            Instruction::CheckMaxTokens {
                limit: 8,
                action: Action::Block,
            },
            Instruction::MatchLiteralSet,
            Instruction::ReEvaluateIfSanitized,
            Instruction::Halt,
        ],
        literal_rules: vec![RuleMeta {
            id: "r1".into(),
            pattern: "x".into(),
            action: Action::Sanitize,
            replacement: Some("[REDACTED_LONG]".into()),
            description: None,
        }],
        regex_rules: vec![],
        restricted_specials: vec![],
        allowed_specials: vec![],
        special_tokens_action: Action::Allow,
    };

    let compiled = CompiledProgram::from_program(prog).unwrap();
    let res_ok = Vm::execute(&compiled, &ByteTok, "hi\u{200B}").unwrap();
    assert_eq!(res_ok.verdict, VmVerdict::Sanitize);
    assert_eq!(res_ok.sanitized_text.as_deref(), Some("hi"));

    let res_block = Vm::execute(&compiled, &ByteTok, "hi x").unwrap();
    assert_eq!(res_block.verdict, VmVerdict::Block);
}

#[test]
fn vm_enforces_step_budget() {
    let prog = PolicyProgram {
        name: "tight-steps".into(),
        max_steps: 1,
        block_cross_boundary_tokens: false,
        instructions: vec![
            Instruction::RunGuards(GuardConfig::default()),
            Instruction::CheckMaxBytes {
                limit: 100,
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
    let compiled = CompiledProgram::from_program(prog).unwrap();
    let err = Vm::execute(&compiled, &ByteTok, "hello").unwrap_err();
    assert!(matches!(err, VmError::StepBudgetExceeded { .. }));
}

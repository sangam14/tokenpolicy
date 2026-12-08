//! `tp-compiler` — Compiles `PolicyConfig` and policy packs into validated `tp-ir` programs.

use std::path::Path;
use thiserror::Error;
use tp_ir::{Instruction, IrError, PolicyProgram, RuleMeta};
use tp_policy::policy::{Action, PolicyConfig, PolicyError};

#[derive(Debug, Error)]
pub enum CompileError {
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
    #[error("IR validation error: {0}")]
    Ir(#[from] IrError),
}

pub fn compile_policy(
    cfg: &PolicyConfig,
    tokenizer_special_tokens: &[String],
) -> Result<PolicyProgram, CompileError> {
    cfg.validate()?;

    let mut literal_rules = Vec::new();
    let mut regex_rules = Vec::new();

    for rule in cfg.effective_rules() {
        if rule.action == Action::Allow {
            continue;
        }
        let meta = RuleMeta {
            id: rule.id,
            pattern: rule.pattern,
            action: rule.action,
            replacement: rule.replacement,
            description: rule.description,
        };
        if rule.is_regex {
            regex_rules.push(meta);
        } else if !meta.pattern.is_empty() {
            literal_rules.push(meta);
        }
    }

    let restricted_specials: Vec<String> = if cfg.special_tokens.action == Action::Allow {
        Vec::new()
    } else {
        tokenizer_special_tokens
            .iter()
            .filter(|st| !st.is_empty() && !cfg.special_tokens.allowed.iter().any(|a| a == *st))
            .cloned()
            .collect()
    };

    let mut instructions = Vec::new();
    instructions.push(Instruction::RunGuards(cfg.guards.clone()));

    let halt_idx_placeholder = 0usize; // patched below
    instructions.push(Instruction::JumpIfBlocked {
        target: halt_idx_placeholder,
    });

    if let Some(limit) = cfg.max_bytes {
        instructions.push(Instruction::CheckMaxBytes {
            limit,
            action: cfg.max_bytes_action,
        });
    }
    if let Some(limit) = cfg.max_tokens {
        instructions.push(Instruction::CheckMaxTokens {
            limit,
            action: cfg.max_tokens_action,
        });
    }
    if cfg.special_tokens.action != Action::Allow {
        instructions.push(Instruction::CheckSpecialTokens);
    }
    if !literal_rules.is_empty() {
        instructions.push(Instruction::MatchLiteralSet);
    }
    if !regex_rules.is_empty() {
        instructions.push(Instruction::MatchRegexSet);
    }
    instructions.push(Instruction::ReEvaluateIfSanitized);

    let halt_idx = instructions.len();
    instructions.push(Instruction::Halt);

    // Patch JumpIfBlocked target to Halt.
    if let Instruction::JumpIfBlocked { ref mut target } = instructions[1] {
        *target = halt_idx;
    }

    let max_steps = instructions.len().saturating_mul(4).max(16);
    let prog = PolicyProgram {
        name: cfg.name.clone(),
        max_steps,
        block_cross_boundary_tokens: cfg.block_cross_boundary_tokens,
        instructions,
        literal_rules,
        regex_rules,
        restricted_specials,
        allowed_specials: cfg.special_tokens.allowed.clone(),
        special_tokens_action: cfg.special_tokens.action,
    };
    prog.validate()?;
    Ok(prog)
}

pub fn load_and_compile_file(
    path: impl AsRef<Path>,
    tokenizer_special_tokens: &[String],
) -> Result<PolicyProgram, CompileError> {
    let cfg = PolicyConfig::from_file(path)?;
    compile_policy(&cfg, tokenizer_special_tokens)
}

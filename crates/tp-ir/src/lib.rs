//! `tp-ir` — Typed intermediate representation and bytecode program for TokenPolicy.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tp_unicode::{Action, GuardConfig};

#[derive(Debug, Error)]
pub enum IrError {
    #[error("max_steps must be greater than zero")]
    InvalidStepBudget,
    #[error("program must contain at least one instruction")]
    EmptyProgram,
    #[error("jump target {target} out of bounds (program len {len}) at pc {pc}")]
    InvalidJumpTarget {
        pc: usize,
        target: usize,
        len: usize,
    },
    #[error("budget instruction cannot use 'sanitize' action")]
    InvalidBudgetAction,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleMeta {
    pub id: String,
    pub pattern: String,
    pub action: Action,
    pub replacement: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Instruction {
    RunGuards(GuardConfig),
    CheckMaxBytes { limit: usize, action: Action },
    CheckMaxTokens { limit: usize, action: Action },
    CheckSpecialTokens,
    MatchLiteralSet,
    MatchRegexSet,
    ReEvaluateIfSanitized,
    JumpIfBlocked { target: usize },
    Halt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyProgram {
    pub name: String,
    pub max_steps: usize,
    pub instructions: Vec<Instruction>,
    pub literal_rules: Vec<RuleMeta>,
    pub regex_rules: Vec<RuleMeta>,
    pub restricted_specials: Vec<String>,
    pub allowed_specials: Vec<String>,
    pub special_tokens_action: Action,
}

impl PolicyProgram {
    pub fn validate(&self) -> Result<(), IrError> {
        if self.max_steps == 0 {
            return Err(IrError::InvalidStepBudget);
        }
        if self.instructions.is_empty() {
            return Err(IrError::EmptyProgram);
        }
        let len = self.instructions.len();
        for (pc, instr) in self.instructions.iter().enumerate() {
            match instr {
                Instruction::JumpIfBlocked { target } if *target >= len => {
                    return Err(IrError::InvalidJumpTarget {
                        pc,
                        target: *target,
                        len,
                    });
                }
                Instruction::CheckMaxBytes { action, .. }
                | Instruction::CheckMaxTokens { action, .. }
                    if *action == Action::Sanitize =>
                {
                    return Err(IrError::InvalidBudgetAction);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

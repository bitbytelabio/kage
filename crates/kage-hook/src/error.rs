use rhai::{EvalAltResult, ParseError};

use crate::{MAX_SOURCE_BYTES, Phase};

/// Why a hook source was rejected by [`Program::compile`](crate::Program::compile).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CompileError {
    #[error("invalid hook phase {0:?}")]
    InvalidPhase(String),
    #[error("hook source length must be 1..{MAX_SOURCE_BYTES} bytes")]
    SourceLength,
    #[error("hook source is not valid UTF-8")]
    SourceNotUtf8,
    #[error("phase {phase:?} requires function {entry}")]
    MissingEntry {
        phase: &'static str,
        entry: &'static str,
    },
    #[error("{entry} must accept {params} parameter(s)")]
    EntryArity { entry: &'static str, params: usize },
    #[error("compile error: {message} (line {line}, column {column})")]
    Syntax {
        message: String,
        line: usize,
        column: usize,
    },
}

impl From<ParseError> for CompileError {
    fn from(err: ParseError) -> Self {
        let pos = err.position();
        CompileError::Syntax {
            message: err.err_type().to_string(),
            line: pos.line().unwrap_or(0),
            column: pos.position().unwrap_or(0),
        }
    }
}

/// Why a hook run failed. The caller keeps its request and response unchanged on any error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RunError {
    /// The script threw, or failed at runtime (type mismatch, unknown function, ...).
    #[error("{0}")]
    Hook(String),
    #[error("hook timed out")]
    Timeout,
    #[error("hook exceeded step limit")]
    StepLimit,
    #[error("hook exceeded memory limit")]
    MemoryLimit,
    #[error("hook attempted forbidden mutation: {0}")]
    ForbiddenMutation(String),
    #[error("hook exceeded call depth limit")]
    CallDepth,
    #[error("cannot run a {program} hook in the {requested} phase")]
    PhaseMismatch { program: Phase, requested: Phase },
}

impl RunError {
    /// The stable class recorded in trace lines and the per-hook last-error table.
    pub fn class(&self) -> &'static str {
        match self {
            RunError::Hook(_) | RunError::PhaseMismatch { .. } => "hook_error",
            RunError::Timeout => "timeout",
            RunError::StepLimit => "step_limit",
            RunError::MemoryLimit => "memory_limit",
            RunError::ForbiddenMutation(_) => "forbidden_mutation",
            RunError::CallDepth => "call_depth",
        }
    }
}

impl From<Box<EvalAltResult>> for RunError {
    fn from(err: Box<EvalAltResult>) -> Self {
        match err.unwrap_inner() {
            EvalAltResult::ErrorTooManyOperations(_) => RunError::StepLimit,
            EvalAltResult::ErrorStackOverflow(_) => RunError::CallDepth,
            EvalAltResult::ErrorDataTooLarge(..) => RunError::MemoryLimit,
            EvalAltResult::ErrorTerminated(..) => RunError::Timeout,
            _ => RunError::Hook(err.to_string()),
        }
    }
}

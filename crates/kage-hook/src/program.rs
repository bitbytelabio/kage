//! Compiling a hook source and running its entry function.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use rhai::{AST, CallFnOptions, Dynamic, FuncArgs, Scope};

use crate::engine::{BudgetGuard, ENGINE, Tripped};
use crate::handles::{self, ReqHandle, RespHandle, RunState, Shared, WsMsgHandle};
use crate::{CompileError, Request, Response, RunError, WsMessage};

/// Largest hook source, in bytes.
pub const MAX_SOURCE_BYTES: usize = 64 * 1024;

/// When a hook runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Request,
    Response,
    /// Each WebSocket message of a connection; the handshake request is read-only.
    WsMessage,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Request => "request",
            Phase::Response => "response",
            Phase::WsMessage => "ws_message",
        }
    }

    /// The function a hook of this phase must define, and its parameter count.
    fn entry(self) -> (&'static str, usize) {
        match self {
            Phase::Request => ("on_request", 1),
            Phase::Response => ("on_response", 2),
            Phase::WsMessage => ("on_ws_message", 2),
        }
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Phase {
    type Err = CompileError;

    fn from_str(s: &str) -> Result<Phase, CompileError> {
        match s {
            "request" => Ok(Phase::Request),
            "response" => Ok(Phase::Response),
            "ws_message" => Ok(Phase::WsMessage),
            _ => Err(CompileError::InvalidPhase(s.to_owned())),
        }
    }
}

/// A compiled hook. Cheap to clone; runs on any thread.
#[derive(Clone, Debug)]
pub struct Program {
    ast: Arc<AST>,
    phase: Phase,
}

impl Program {
    /// Compiles `source` as a hook for `phase` (`"request"`, `"response"` or `"ws_message"`), checking that it
    /// defines the phase's entry function with the right parameter count.
    pub fn compile(phase: &str, source: &[u8]) -> Result<Program, CompileError> {
        let phase: Phase = phase.parse()?;
        if source.is_empty() || source.len() > MAX_SOURCE_BYTES {
            return Err(CompileError::SourceLength);
        }
        let source = std::str::from_utf8(source).map_err(|_| CompileError::SourceNotUtf8)?;
        let ast = ENGINE.compile(source)?.clone_functions_only();

        let (entry, params) = phase.entry();
        let entry_arities: Vec<usize> = ast
            .iter_functions()
            .filter(|f| f.name == entry)
            .map(|f| f.params.len())
            .collect();
        if entry_arities.contains(&params) {
            return Ok(Program {
                ast: Arc::new(ast),
                phase,
            });
        }
        Err(if entry_arities.is_empty() {
            CompileError::MissingEntry {
                phase: phase.as_str(),
                entry,
            }
        } else {
            CompileError::EntryArity { entry, params }
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Runs `on_request(req)` until it returns or `deadline` passes. On success `req` holds
    /// what the hook left; on error it is unchanged.
    pub fn run_request(
        &self,
        req: &mut Request,
        deadline: Option<Instant>,
    ) -> Result<(), RunError> {
        self.check_phase(Phase::Request)?;
        let state = RunState::shared(Phase::Request, req.clone(), Response::default());
        self.call((ReqHandle(state.clone()),), &state, deadline)?;
        *req = std::mem::take(&mut handles::lock(&state).req);
        Ok(())
    }

    /// Runs `on_response(req, resp)` with `req` read-only. On success `resp` holds what the
    /// hook left; on error it is unchanged.
    pub fn run_response(
        &self,
        req: &Request,
        resp: &mut Response,
        deadline: Option<Instant>,
    ) -> Result<(), RunError> {
        self.check_phase(Phase::Response)?;
        let state = RunState::shared(Phase::Response, req.clone(), resp.clone());
        let args = (ReqHandle(state.clone()), RespHandle(state.clone()));
        self.call(args, &state, deadline)?;
        *resp = std::mem::take(&mut handles::lock(&state).resp);
        Ok(())
    }

    /// Runs `on_ws_message(req, msg)` with `req`, the handshake request, read-only. On success
    /// `msg` holds what the hook left; on error it is unchanged.
    pub fn run_ws_message(
        &self,
        req: &Request,
        msg: &mut WsMessage,
        deadline: Option<Instant>,
    ) -> Result<(), RunError> {
        self.check_phase(Phase::WsMessage)?;
        let state = RunState::shared_ws(req.clone(), msg.clone());
        let args = (ReqHandle(state.clone()), WsMsgHandle(state.clone()));
        self.call(args, &state, deadline)?;
        *msg = std::mem::take(&mut handles::lock(&state).ws);
        Ok(())
    }

    fn check_phase(&self, requested: Phase) -> Result<(), RunError> {
        if self.phase == requested {
            Ok(())
        } else {
            Err(RunError::PhaseMismatch {
                program: self.phase,
                requested,
            })
        }
    }

    fn call(
        &self,
        args: impl FuncArgs,
        state: &Shared,
        deadline: Option<Instant>,
    ) -> Result<(), RunError> {
        let budget = BudgetGuard::enter_hook(deadline);
        let out = ENGINE.call_fn_with_options::<Dynamic>(
            CallFnOptions::new().eval_ast(false).rewind_scope(true),
            &mut Scope::new(),
            &self.ast,
            self.phase.entry().0,
            args,
        );
        if let Some(detail) = handles::lock(state).violation.take() {
            return Err(RunError::ForbiddenMutation(detail));
        }
        match budget.tripped() {
            Some(Tripped::Timeout) => Err(RunError::Timeout),
            Some(Tripped::StepLimit) => Err(RunError::StepLimit),
            None => out.map(drop).map_err(RunError::from),
        }
    }
}

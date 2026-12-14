//! The one sandboxed Rhai engine every hook compiles and runs on.

use std::cell::Cell;
use std::sync::LazyLock;
use std::time::Instant;

use rhai::{Dynamic, Engine};

use crate::{handles, rpc, stdlib};

/// Operations (statements, expressions, calls) one run may evaluate.
const MAX_OPERATIONS: u64 = 100_000;
/// How often, in operations, a run compares the clock with its deadline.
const DEADLINE_CHECK_INTERVAL: u64 = 64;
/// Largest string, and largest array or BLOB, a script may hold. Rhai counts BLOB bytes against
/// the array limit, so both admit a full 1 MiB body.
pub(crate) const MAX_DATA_BYTES: usize = 1 << 20;

pub(crate) static ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let mut engine = Engine::new();
    engine
        .set_max_operations(MAX_OPERATIONS)
        .set_max_call_levels(32)
        .set_max_expr_depths(64, 32)
        .set_max_string_size(MAX_DATA_BYTES)
        .set_max_array_size(MAX_DATA_BYTES)
        .set_max_map_size(1_000)
        .set_max_variables(256)
        .set_max_functions(64)
        .set_strict_variables(true)
        .disable_symbol("eval")
        .on_print(|_| {})
        .on_debug(|_, _, _| {})
        .on_progress(on_progress);
    handles::register(&mut engine);
    stdlib::register(&mut engine);
    // Not part of the stdlib: engines built with `register_stdlib` never get it.
    rpc::register(&mut engine);
    engine
});

/// A limit a run hit. Kept outside Rhai's error so that a script catching the error (it can,
/// inside a nested function call) still fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tripped {
    Timeout,
    StepLimit,
}

#[derive(Clone, Copy)]
struct Budget {
    deadline: Option<Instant>,
    tripped: Option<Tripped>,
    /// The run is a tamper hook, the only kind `local_rpc` serves.
    rpc: bool,
    /// Compression helpers (`*_compress`) are forbidden (the input carries a vault secret).
    no_compress: bool,
}

thread_local! {
    // Rhai runs a script on the calling thread, so the progress callback reads the budget of
    // the run in progress from here.
    static BUDGET: Cell<Budget> = const {
        Cell::new(Budget {
            deadline: None,
            tripped: None,
            rpc: false,
            no_compress: false,
        })
    };
}

/// The tamper hook run in progress on this thread.
#[derive(Clone, Copy)]
pub(crate) struct HookRun {
    pub(crate) deadline: Option<Instant>,
}

/// The tamper hook run in progress on this thread; `None` in filters, recipes and outside runs.
pub(crate) fn hook_run() -> Option<HookRun> {
    let budget = BUDGET.get();
    budget.rpc.then_some(HookRun {
        deadline: budget.deadline,
    })
}

/// Whether compression helpers are forbidden for the run in progress on this thread.
pub(crate) fn no_compress() -> bool {
    BUDGET.get().no_compress
}

/// Fails the run in progress as timed out, even when the script catches the error at hand.
pub(crate) fn trip_timeout() {
    trip(Tripped::Timeout);
}

fn on_progress(ops: u64) -> Option<Dynamic> {
    if ops >= MAX_OPERATIONS {
        // Rhai raises `ErrorTooManyOperations` on the next operation.
        trip(Tripped::StepLimit);
        return None;
    }
    if !ops.is_multiple_of(DEADLINE_CHECK_INTERVAL) {
        return None;
    }
    let deadline = BUDGET.get().deadline?;
    if Instant::now() < deadline {
        return None;
    }
    trip(Tripped::Timeout);
    Some("timeout".into())
}

/// Whether this thread's run is past its deadline; trips [`Tripped::Timeout`] when it is.
/// Native loops (recipe steps) call it, since Rhai counts no operations inside native calls.
pub(crate) fn past_deadline() -> bool {
    let Some(d) = BUDGET.get().deadline else {
        return false;
    };
    if Instant::now() < d {
        return false;
    }
    trip(Tripped::Timeout);
    true
}

fn trip(t: Tripped) {
    let mut budget = BUDGET.get();
    budget.tripped.get_or_insert(t);
    BUDGET.set(budget);
}

/// Installs a run's deadline on this thread for as long as it lives.
pub(crate) struct BudgetGuard {
    outer: Budget,
}

impl BudgetGuard {
    pub(crate) fn enter(deadline: Option<Instant>) -> BudgetGuard {
        BudgetGuard::install(deadline, false, false)
    }

    /// [`enter`](Self::enter) with compression helpers forbidden (`no_compress = true`).
    pub(crate) fn enter_no_compress(deadline: Option<Instant>) -> BudgetGuard {
        BudgetGuard::install(deadline, false, true)
    }

    /// [`enter`](Self::enter) for a tamper hook run, inside which `local_rpc` works.
    pub(crate) fn enter_hook(deadline: Option<Instant>) -> BudgetGuard {
        BudgetGuard::install(deadline, true, false)
    }

    fn install(deadline: Option<Instant>, rpc: bool, no_compress: bool) -> BudgetGuard {
        let outer = BUDGET.replace(Budget {
            deadline,
            tripped: None,
            rpc,
            no_compress,
        });
        BudgetGuard { outer }
    }

    /// The first limit the run hit, if any.
    pub(crate) fn tripped(&self) -> Option<Tripped> {
        BUDGET.get().tripped
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        BUDGET.set(self.outer);
    }
}

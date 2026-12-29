//! Pre-decoded RV64IM(+Zicclsm, optionally +C and/or Zba/Zbb/Zbs/Zbc)
//! interpreter.
//!
//! Executes a verified [`CalcModule`] over a freshly zeroed flat memory.
//! Cycles are charged in full at basic-block entry (plus hash cost at each
//! `ecall` when the image sets the HASH bit); every
//! observable behavior — trap messages excluded — is a pure
//! function of (module, input), so consensus results and gas are bit-exact
//! across runs and builds.

use crate::rt::calc::container::CalcContainer;
use crate::rt::calc::verify::CalcModule;
mod execute;
use execute::run_inner;

mod alu;
pub use alu::reg_alu_test;

/// Debug run outcome: (run-or-abort, registers, memory image, trace).
type RunWithStateOut = (
    Result<CalcRun, (CalcAbort, u64)>,
    [u64; 32],
    Vec<u8>,
    Vec<u64>,
);

/// Why a calc run stopped before returning normally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalcAbort {
    /// Deterministic kernel fault (bad memory access, unknown ecall kind,
    /// write to code, output length overflow, unmapped access, ...).
    Trap(String),
    /// Guest HALT with nonzero a0. Trap-class for the HVM caller; the
    /// receipt carries the exit code. Cycles consumed are still charged.
    GuestExit(u64),
    /// Cycle budget exhausted at the point of the last block/ecall charge.
    OutOfGas,
    /// Host wall-clock deadline elapsed (never set on the consensus path).
    Deadline,
}

impl CalcAbort {
    fn trap(t: &str) -> Self {
        CalcAbort::Trap(t.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcRun {
    pub output: Vec<u8>,
    /// Cycles consumed up to (and including) the charge that completed
    /// before the stop point; for `Ok` runs this is the exact total.
    pub cycles_used: u64,
}

/// Run a verified module. `input.len()` must be within the container's
/// `input_max` (enforced by `Trap` otherwise); `cycle_budget` is the whole
/// allowance; the caller derives it from remaining compute gas. `deadline`
/// is `None` on the consensus path.
#[doc(hidden)]
pub fn run(
    module: &CalcModule,
    container: &CalcContainer,
    input: &[u8],
    cycle_budget: u64,
    deadline: Option<std::time::Instant>,
) -> Result<CalcRun, (CalcAbort, u64)> {
    run_inner(module, container, input, cycle_budget, None, None, deadline)
}

/// Test/debug entry: additionally snapshots registers and memory at the stop
/// point. Not used by consensus paths.
#[allow(dead_code)]
#[doc(hidden)]
pub fn run_with_state(
    module: &CalcModule,
    container: &CalcContainer,
    input: &[u8],
    cycle_budget: u64,
) -> RunWithStateOut {
    let mut regs = [0u64; 32];
    let mut mem: Vec<u8> = Vec::new();
    let mut trace: Vec<u64> = Vec::new();
    let r = run_inner(
        module,
        container,
        input,
        cycle_budget,
        Some((&mut regs, &mut mem)),
        Some(&mut trace),
        None,
    );
    (r, regs, mem, trace)
}

/// Consensus lockstep entry: like [`run_with_state`] minus the
/// per-instruction trace. `CalcFnObj::run` compares this full stop state
/// (registers + memory) against the AOT backend so a backend bug cannot
/// reach a block while both engines happen to agree on the consensus
/// surface only. The host deadline stays host policy: a deadline stop is
/// reported, not compared.
#[allow(clippy::type_complexity)]
pub fn run_lockstep(
    module: &CalcModule,
    container: &CalcContainer,
    input: &[u8],
    cycle_budget: u64,
    deadline: Option<std::time::Instant>,
) -> (Result<CalcRun, (CalcAbort, u64)>, [u64; 32], Vec<u8>) {
    let mut regs = [0u64; 32];
    let mut mem: Vec<u8> = Vec::new();
    let r = run_inner(
        module,
        container,
        input,
        cycle_budget,
        Some((&mut regs, &mut mem)),
        None,
        deadline,
    );
    (r, regs, mem)
}

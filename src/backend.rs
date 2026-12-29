//! Program execution begins after HVM has validated the code and resolved the
//! entry. The chain-selected executor controls the local execution loop.
mod contract_calls;
mod driver;
mod host_actions;
pub(crate) mod services;
use crate::contract::FnObj;
use crate::gas::{settle_step, GasExtra, StepGas};

use crate::machine::VmEntry;
use crate::rt::CallSpec;
use crate::rt::{ExecCtx, FnSign, FrameBindings, Value, VmrtRes};
use hvm_exec::Executor;

/// A decoded user call after frame permission checks and instruction settlement.
pub(crate) struct CheckedCall(CallSpec);

/// A resolved function, with the original bindings, scope and arguments.
pub(crate) struct Program<'a> {
    pub exec: ExecCtx,
    pub bindings: FrameBindings,
    pub function: &'a FnObj,
    pub sign: Option<FnSign>,
    pub param: Option<Value>,
}

pub(crate) type Drive = dyn Fn(&mut VmEntry<'_>, Program<'_>) -> VmrtRes<Value> + Send + Sync;

pub(crate) fn bind_driver(
    executor: impl Executor,
    policy: chain_policy::ChainPolicy,
) -> Box<Drive> {
    Box::new(move |entry, program| driver::drive(&executor, entry, program, &policy))
}

impl VmEntry<'_> {
    pub(crate) fn run_program(
        &mut self,
        exec: ExecCtx,
        bindings: FrameBindings,
        function: &FnObj,
        sign: Option<FnSign>,
        param: Option<Value>,
    ) -> VmrtRes<Value> {
        let program = Program {
            exec,
            bindings,
            function,
            sign,
            param,
        };
        (self.drive)(self, program)
    }
}

/// Settlement faults take precedence over the current local or host fault.
#[inline]
fn settle_instruction(
    host: &mut VmEntry<'_>,
    step: &StepGas,
    gst: &GasExtra,
) -> vmwire::rt::VmrtErr {
    let result = settle_step(host, step, gst);
    if result.is_err() {
        if let Some(diag) = host.diagnostics() {
            diag.discard_cause();
        }
    }
    result
}

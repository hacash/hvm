//! A frame owns the program counter, bindings and working space of one function. See
//! prepare.rs for argument checks and crate::backend for call scheduling.

use crate::intent::IntentScopeState;
use crate::rt::{ExecCtx, FnSign, FrameBindings, FuncArgvTypes, SpaceCap, Value};
use hvm_exec::Work;

/// One active function, including its operand stack, locals and heap.
pub(crate) struct Frame {
    // The executor borrows these bytes from Run and can only change the cursor.
    pub code: std::sync::Arc<Vec<u8>>,
    pub work: Work,
    /// Current entry kind, call depth and effect permissions.
    pub exec: ExecCtx,
    pub bindings: FrameBindings,
    /// Intent bindings active in this frame.
    pub intent_state: IntentScopeState,
    /// Parameter and output types, absent for raw root bodies.
    pub types: Option<FuncArgvTypes>,
    /// Function selector, absent for raw root bodies.
    pub sign: Option<FnSign>,
    /// IR compilation charge due before the first instruction.
    pub(crate) ir_format_fee_pending: i64,
}

impl Frame {
    /// Validate each result against the frame's declared type and boundary limits.
    pub(crate) fn check_output_type(
        &self,
        v: &mut Value,
        cap: &SpaceCap,
        policy: &chain_policy::ChainPolicy,
    ) -> vmwire::rt::VmrtErr {
        boundary::check_func_retv(v)?;
        boundary::check_caps(v, cap)?;
        match &self.types {
            Some(ty) => boundary::check_output(ty, v, policy),
            None => Ok(()),
        }
    }
}

pub(crate) mod boundary;
pub mod exec;
mod prepare;

//! Prepare a new invocation or replace the current code in place with CODE_CALL.

use super::Frame;
use crate::contract::FnObj;
use crate::frame::boundary;
use crate::gas::GasExtra;
use crate::rt::{
    ExecCtx, FnSign, FrameBindings, FuncArgvTypes, ItrErr, ItrErrCode, SpaceCap, Value,
};
use std::sync::Arc;
use vmwire::rt::verify::VerifyEntryStack;

/// The bytecode cache does not affect the per-entry fee on the raw IR.
fn executable(
    fnobj: &FnObj,
    gst: &GasExtra,
    entry: VerifyEntryStack,
) -> vmwire::rt::VmrtRes<(Arc<Vec<u8>>, i64)> {
    let codes = fnobj.exec_bytecodes_with_entry(entry)?;
    let fee = if fnobj.is_irnode() {
        gst.ir_format_bytes(fnobj.codes.len())
    } else {
        0
    };
    Ok((codes, fee))
}

impl Frame {
    /// The caller checks argument shape before target resolution. Parameter
    /// conversion and stack limits must still precede fetching executable code.
    pub(crate) fn prepare(
        parent: Option<&Frame>,
        exec: ExecCtx,
        bindings: FrameBindings,
        fnobj: &FnObj,
        sign: Option<FnSign>,
        param: Option<Value>,
        limits: (&SpaceCap, &GasExtra),
        policy: &chain_policy::ChainPolicy,
    ) -> vmwire::rt::VmrtRes<Self> {
        let (cap, gst) = limits;
        let (ops_cap, loc_cap) = match parent {
            None => (cap.stack_slot, cap.local_slot),
            Some(p) => p.work.available(),
        };
        let mut ops = if parent.is_none() {
            Vec::with_capacity(16)
        } else {
            Vec::new()
        };
        if let Some(mut argv) = param {
            if let Some(types) = &fnobj.agvty {
                boundary::check_params(types, &mut argv, policy)?;
            }
            boundary::check_caps(&argv, cap)?;
            hvm_exec::Work::push_checked(&mut ops, ops_cap, argv)?;
        }
        let mut intent_state = crate::intent::IntentScopeState::default();
        intent_state.reset(bindings.intent_scope);
        let entry = if ops.is_empty() {
            VerifyEntryStack::Empty
        } else {
            VerifyEntryStack::Argv
        };
        let (codes, ir_format_fee_pending) = executable(fnobj, gst, entry)?;
        Ok(Self {
            code: codes,
            work: hvm_exec::Work::new(ops, ops_cap, loc_cap),
            exec,
            bindings,
            intent_state,
            types: fnobj.agvty.clone(),
            sign,
            ir_format_fee_pending,
        })
    }

    /// CODE_CALL preserves the working space, intent stack and caller's return type.
    pub(crate) fn prepare_splice(
        &mut self,
        exec: ExecCtx,
        bindings: FrameBindings,
        fnobj: &FnObj,
        sign: FnSign,
        cap: &SpaceCap,
        gst: &GasExtra,
        policy: &chain_policy::ChainPolicy,
    ) -> vmwire::rt::VmrtErr {
        let mut param = self.work.pop()?;
        if let Some(types) = &fnobj.agvty {
            boundary::check_params(types, &mut param, policy)?;
        }
        self.work.push(param)?;
        self.ir_format_fee_pending = 0;
        self.check_call_argument(cap)?;
        let caller_output = match &self.types {
            Some(types) => types
                .output_type()
                .map_err(|e| ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1))?,
            None => None,
        };
        let callee_params = match &fnobj.agvty {
            Some(types) => types
                .param_types()
                .map_err(|e| ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1))?,
            None => vec![],
        };
        self.types = if caller_output.is_none() && callee_params.is_empty() {
            None
        } else {
            Some(
                FuncArgvTypes::from_types(caller_output, callee_params)
                    .map_err(|e| ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1))?,
            )
        };
        self.bindings = bindings;
        self.work.pc = 0;
        self.exec = exec;
        let entry = VerifyEntryStack::Shared(self.work.operands().len());
        let (code, fee) = executable(fnobj, gst, entry)?;
        self.code = code;
        self.ir_format_fee_pending = fee;
        self.sign = Some(sign);
        Ok(())
    }

    pub(crate) fn check_call_argument(&mut self, cap: &SpaceCap) -> vmwire::rt::VmrtErr {
        let param = self.work.peek()?;
        boundary::check_func_argv(param)?;
        boundary::check_caps(param, cap)
    }
}

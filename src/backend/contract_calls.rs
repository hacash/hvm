//! Decode the call target and check permissions. The call stack resolves and enters
//! the callee.

use super::CheckedCall;
use crate::contract::policy;
use crate::frame::Frame;
use crate::rt::{
    decode_user_call_site, itr_err_code, Bytecode, CallSpec, CallTarget, EntryKind, ExecCtx,
    ItrErrCode,
};
use vmwire::rt::callsite::EffectMode;

pub(super) fn execute(inst: Bytecode, frame: &mut Frame) -> vmwire::rt::VmrtRes<CheckedCall> {
    let r = frame.work.pc + inst.metadata().param as usize;
    if r > frame.code.len() {
        return itr_err_code!(ItrErrCode::CodeOverflow);
    }
    let spec = decode_user_call_site(inst, &frame.code[frame.work.pc..r])?;
    frame.work.pc = r;
    check_call_mode(frame.exec, &spec)?;
    Ok(CheckedCall(spec))
}

/// Reject forbidden calls before resolving the target contract.
fn check_call_mode(exec: ExecCtx, call: &CallSpec) -> vmwire::rt::VmrtErr {
    if let CallSpec::Invoke {
        target,
        effect: call_effect,
        ..
    } = *call
    {
        match (exec.entry, call_effect, exec.is_outer_entry()) {
            (EntryKind::Abst, _, _) if matches!(target, CallTarget::Ext(_)) => {
                return itr_err_code!(ItrErrCode::CallInAbst);
            }
            // P2SH allows Edit-mode calls only for Use(lib) without context
            // switch; extending this rule changes P2SH write capabilities.
            (EntryKind::P2sh, EffectMode::Edit, _) if !matches!(target, CallTarget::Use(_)) => {
                return itr_err_code!(ItrErrCode::CallOtherInP2sh);
            }
            (EntryKind::Main, EffectMode::Edit, true) if !policy::switches_context(call) => {
                return itr_err_code!(ItrErrCode::CallOtherInMain);
            }
            _ => {}
        }
    }
    let next = policy::callee_effect(call, exec.effect);
    match (exec.effect, next) {
        (EffectMode::Pure, EffectMode::Pure) => Ok(()),
        (EffectMode::Pure, _) => itr_err_code!(ItrErrCode::CallInPure),
        (EffectMode::View, EffectMode::Edit) => itr_err_code!(ItrErrCode::CallLocInView),
        (EffectMode::Edit, _) | (EffectMode::View, EffectMode::View | EffectMode::Pure) => Ok(()),
    }
}

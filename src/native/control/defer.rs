//! Register an explicit or current intent scope for a deferred callback.

use super::control_args::{ctl_require_edit, extract_intent_handle_id_with_error};
use crate::intent::{IntentRuntime, IntentScopeState};
use crate::machine::deferred::DeferredRegistry;
use crate::rt::{itr_err_fmt, EffectMode, ExecCtx, FrameBindings, NativeCtl, VmrtRes};
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::Value;

pub fn call_defer(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intents: &mut IntentRuntime,
    deferred_registry: &mut DeferredRegistry,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    if exec.effect != EffectMode::Edit {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "defer not allowed in non-edit mode"
        );
    }
    let Some(caddr) = bindings.this_contract else {
        return itr_err_fmt!(ItrErrCode::DeferredError, "defer requires contract context");
    };
    let intent_scope = if argv.is_nil() {
        Some(None)
    } else {
        let id = extract_intent_handle_id_with_error(
            &argv,
            ItrErrCode::DeferredError,
            "defer requires intent handle",
        )?;
        intents
            .ensure_owner(&caddr, id)
            .map_err(|e| ItrErr::new(ItrErrCode::DeferredError, &e.1))?;
        Some(Some(id))
    };
    deferred_registry.register_current(&caddr, intent_scope)?;
    Ok((Value::Nil, NativeCtl::defer.gas_of()))
}

pub fn call_defer_current(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    deferred_registry: &mut DeferredRegistry,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "defer_current")
        .map_err(|e| ItrErr::new(ItrErrCode::DeferredError, &e.1))?;
    if !argv.is_nil() {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "native ctl 'defer_current' expects no arguments"
        );
    }
    let Some(caddr) = bindings.this_contract else {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "defer_current requires contract context"
        );
    };
    let Some(id) = intent_state.current_bound_intent_id() else {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "defer_current requires bound intent"
        );
    };
    intents
        .ensure_owner(&caddr, id)
        .map_err(|e| ItrErr::new(ItrErrCode::DeferredError, &e.1))?;
    deferred_registry.register_current(&caddr, Some(Some(id)))?;
    Ok((Value::Nil, NativeCtl::defer_current.gas_of()))
}

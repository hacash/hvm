//! Create, bind, inspect and destroy intent handles.

use super::control_args::{
    ctl_contract_owner, ctl_expect_bytes, ctl_expect_kv_list, ctl_expect_no_arg, ctl_expect_tuple,
    ctl_require_edit, ctl_require_non_pure, extract_intent_handle_id, optional_intent_binding,
    owned_bound_intent,
};
use crate::intent::{IntentRuntime, IntentScopeState};
use crate::rt::{itr_err_fmt, ExecCtx, FrameBindings, NativeCtl, SpaceCap, VmrtRes};
use vmwire::rt::error::ItrErrCode;
use vmwire::rt::value::{IntentId, Value};

pub fn call_intent_new(
    exec: ExecCtx,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_new")?;
    let owner = ctl_contract_owner(bindings, "intent_new")?;
    let id = intents.create(owner, ctl_expect_bytes(&argv, "intent_new", "kind")?)?;
    Ok((Value::handle(IntentId(id)), NativeCtl::intent_new.gas_of()))
}

pub fn call_intent_new_flat_kv(
    exec: ExecCtx,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_new_flat_kv")?;
    let mut args = ctl_expect_tuple(argv, "intent_new_flat_kv", 2)?.into_iter();
    let kind = ctl_expect_bytes(&args.next().unwrap(), "intent_new_flat_kv", "kind")?;
    let pairs = ctl_expect_kv_list(args.next().unwrap(), "intent_new_flat_kv")?;
    let owner = ctl_contract_owner(bindings, "intent_new_flat_kv")?;
    let id = intents.create(owner, kind)?;
    intents.put_many(&owner, id, pairs)?;
    Ok((
        Value::handle(IntentId(id)),
        NativeCtl::intent_new_flat_kv.gas_of(),
    ))
}

pub fn call_intent_use(
    exec: ExecCtx,
    cap: &SpaceCap,
    _bindings: &FrameBindings,
    intent_state: &mut IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_use")?;
    if intent_state.len() >= cap.intent_bind_depth {
        return itr_err_fmt!(
            ItrErrCode::IntentBindDepth,
            "intent bind depth exceeded max {}",
            cap.intent_bind_depth
        );
    }
    let binding = optional_intent_binding(&argv, intents, "intent_use")?;
    intent_state.push(binding);
    Ok((Value::Nil, NativeCtl::intent_use.gas_of()))
}

pub fn call_intent_use_kind(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &mut IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_use_kind")?;
    let owner = ctl_contract_owner(bindings, "intent_use_kind")?;
    if intent_state.len() >= cap.intent_bind_depth {
        return itr_err_fmt!(
            ItrErrCode::IntentBindDepth,
            "intent bind depth exceeded max {}",
            cap.intent_bind_depth
        );
    }
    let kind = ctl_expect_bytes(&argv, "intent_use_kind", "kind")?;
    let ids = intents.open_ids_by_kind(&owner, &kind)?;
    let id = match ids.len() {
        0 => {
            return itr_err_fmt!(
                ItrErrCode::IntentNotOpen,
                "intent_use_kind found no open intent of this kind"
            );
        }
        1 => ids[0],
        n => {
            return itr_err_fmt!(
                ItrErrCode::IntentAmbiguousKind,
                "intent_use_kind kind addresses {} open intents, expected exactly 1",
                n
            );
        }
    };
    intent_state.push(Some(id));
    Ok((Value::Nil, NativeCtl::intent_use_kind.gas_of()))
}

pub fn call_intent_bound(
    exec: ExecCtx,
    _bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    _intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_bound")?;
    ctl_expect_no_arg(argv, "intent_bound")?;
    Ok((
        Value::Bool(intent_state.current_bound_intent_id().is_some()),
        NativeCtl::intent_bound.gas_of(),
    ))
}

pub fn call_intent_pop(
    exec: ExecCtx,
    _bindings: &FrameBindings,
    intent_state: &mut IntentScopeState,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_pop")?;
    ctl_expect_no_arg(argv, "intent_pop")?;
    if intent_state.pop().is_none() {
        return itr_err_fmt!(ItrErrCode::IntentEmptyStack, "intent stack is empty");
    }
    Ok((Value::Nil, NativeCtl::intent_pop.gas_of()))
}

pub fn call_intent_kind(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_kind")?;
    ctl_expect_no_arg(argv, "intent_kind")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_kind")?;
    Ok((intents.kind(&owner, id)?, NativeCtl::intent_kind.gas_of()))
}

pub fn call_intent_kind_is(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_kind_is")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_kind_is")?;
    let kind = ctl_expect_bytes(&argv, "intent_kind_is", "kind")?;
    Ok((
        Value::Bool(intents.kind_is(&owner, id, &kind)?),
        NativeCtl::intent_kind_is.gas_of(),
    ))
}

pub fn call_intent_destroy(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_destroy")?;
    ctl_expect_no_arg(argv, "intent_destroy")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_destroy")?;
    intents.destroy(&owner, id)?;
    Ok((Value::Nil, NativeCtl::intent_destroy.gas_of()))
}

pub fn call_intent_is_own_handle(
    exec: ExecCtx,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_is_own_handle")?;
    let owner = ctl_contract_owner(bindings, "intent_is_own_handle")?;
    let id = extract_intent_handle_id(&argv, "intent_is_own_handle")?;
    if !intents.exists(id) {
        return Ok((Value::Bool(false), NativeCtl::intent_is_own_handle.gas_of()));
    }
    Ok((
        Value::Bool(intents.is_owner(&owner, id)?),
        NativeCtl::intent_is_own_handle.gas_of(),
    ))
}

pub fn call_intent_destroy_if_empty(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_destroy_if_empty")?;
    ctl_expect_no_arg(argv, "intent_destroy_if_empty")?;
    let (owner, id) =
        owned_bound_intent(bindings, intent_state, intents, "intent_destroy_if_empty")?;
    Ok((
        Value::Bool(intents.destroy_if_empty(&owner, id)?),
        NativeCtl::intent_destroy_if_empty.gas_of(),
    ))
}

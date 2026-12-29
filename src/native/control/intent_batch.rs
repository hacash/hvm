//! Decode multi-key intent operations and charge for the batch.

use super::control_args::{
    ctl_expect_list, ctl_put_kv_list, ctl_require_edit, ctl_require_non_pure, owned_bound_intent,
};
use crate::intent::{IntentRuntime, IntentScopeState};
use crate::rt::{itr_err_code, ExecCtx, FrameBindings, NativeCtl, SpaceCap, VmrtRes};
use vmwire::rt::error::ItrErrCode;
use vmwire::rt::value::{CompoItem, Value};

pub fn call_intent_require_many(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_require_many")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_require_many")?;
    let vals = intents.require_many(&owner, id, &keys)?;
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(vals, cap.compo_length)?),
        NativeCtl::intent_require_many.gas_of(),
    ))
}

pub fn call_intent_require_map(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_map")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_require_map")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_require_map")?;
    Ok((
        Value::Compo(CompoItem::from_map_with_limit(
            intents.require_map(&owner, id, &keys)?,
            cap.compo_length,
        )?),
        NativeCtl::intent_require_map.gas_of(),
    ))
}

pub fn call_intent_put_flat_kv(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_put_kv_list(
        exec,
        bindings,
        intent_state,
        intents,
        argv,
        "intent_put_flat_kv",
    )?;
    Ok((Value::Nil, NativeCtl::intent_put_flat_kv.gas_of()))
}

pub fn call_intent_take_many(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_take_many")?
        .into_iter()
        .collect();
    if keys.len() > cap.compo_length {
        return itr_err_code!(ItrErrCode::OutOfCompoLen);
    }
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_many")?;
    let vals = intents.take_many(&owner, id, &keys)?;
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(vals, cap.compo_length)?),
        NativeCtl::intent_take_many.gas_of(),
    ))
}

pub fn call_intent_take_map(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_map")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_take_map")?
        .into_iter()
        .collect();
    if keys.len() > cap.compo_length {
        return itr_err_code!(ItrErrCode::OutOfCompoLen);
    }
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_map")?;
    Ok((
        Value::Compo(CompoItem::from_map_with_limit(
            intents.take_map(&owner, id, &keys)?,
            cap.compo_length,
        )?),
        NativeCtl::intent_take_map.gas_of(),
    ))
}

pub fn call_intent_del_many(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_del_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_del_many")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_del_many")?;
    Ok((
        Value::U64(intents.del_many(&owner, id, &keys)? as u64),
        NativeCtl::intent_del_many.gas_of(),
    ))
}

pub fn call_intent_has_all(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_has_all")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_has_all")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_has_all")?;
    Ok((
        Value::Bool(intents.has_all(&owner, id, &keys)?),
        NativeCtl::intent_has_all.gas_of(),
    ))
}

pub fn call_intent_has_any(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_has_any")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_has_any")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_has_any")?;
    Ok((
        Value::Bool(intents.has_any(&owner, id, &keys)?),
        NativeCtl::intent_has_any.gas_of(),
    ))
}

pub fn call_intent_consume(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_consume")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_consume")?;
    Ok((
        intents.consume(&owner, id, &argv)?,
        NativeCtl::intent_consume.gas_of(),
    ))
}

pub fn call_intent_consume_many(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_consume_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_consume_many")?
        .into_iter()
        .collect();
    if keys.len() > cap.compo_length {
        return itr_err_code!(ItrErrCode::OutOfCompoLen);
    }
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_consume_many")?;
    let vals = intents.consume_many(&owner, id, &keys)?;
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(vals, cap.compo_length)?),
        NativeCtl::intent_consume_many.gas_of(),
    ))
}

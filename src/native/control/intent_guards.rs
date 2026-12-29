//! Check intent preconditions and apply conditional writes.

use super::control_args::{
    ctl_expect_pair, ctl_expect_tuple, ctl_require_edit, ctl_require_non_pure, owned_bound_intent,
};
use crate::intent::{IntentRuntime, IntentScopeState};
use crate::rt::{ExecCtx, FrameBindings, NativeCtl, VmrtRes};
use vmwire::rt::value::{TupleItem, Value};

pub fn call_intent_require(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_require")?;
    Ok((
        intents.require(&owner, id, &argv)?,
        NativeCtl::intent_require.gas_of(),
    ))
}

pub fn call_intent_require_eq(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_eq")?;
    let (key, expected) = ctl_expect_pair(argv, "intent_require_eq")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_require_eq")?;
    Ok((
        intents.require_eq(&owner, id, &key, &expected)?,
        NativeCtl::intent_require_eq.gas_of(),
    ))
}

pub fn call_intent_put_if_absent(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_put_if_absent")?;
    let (key, val) = ctl_expect_pair(argv, "intent_put_if_absent")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_put_if_absent")?;
    Ok((
        Value::Bool(intents.put_if_absent(&owner, id, key, val)?),
        NativeCtl::intent_put_if_absent.gas_of(),
    ))
}

pub fn call_intent_replace_if(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_replace_if")?;
    let items = ctl_expect_tuple(argv, "intent_replace_if", 3)?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_replace_if")?;
    Ok((
        Value::Bool(intents.replace_if(
            &owner,
            id,
            items[0].clone(),
            items[1].clone(),
            items[2].clone(),
        )?),
        NativeCtl::intent_replace_if.gas_of(),
    ))
}

pub fn call_intent_del_if(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_del_if")?;
    let (key, expected) = ctl_expect_pair(argv, "intent_del_if")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_del_if")?;
    Ok((
        Value::Bool(intents.del_if(&owner, id, key, expected)?),
        NativeCtl::intent_del_if.gas_of(),
    ))
}

pub fn call_intent_take_if(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_if")?;
    let (key, expected) = ctl_expect_pair(argv, "intent_take_if")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_if")?;
    let (hit, val) = intents.take_if(&owner, id, key, expected)?;
    Ok((
        Value::Tuple(TupleItem::new(vec![Value::Bool(hit), val])?),
        NativeCtl::intent_take_if.gas_of(),
    ))
}

pub fn call_intent_require_absent(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_absent")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_require_absent")?;
    intents.require_absent(&owner, id, &argv)?;
    Ok((Value::Nil, NativeCtl::intent_require_absent.gas_of()))
}

pub fn call_intent_put_if_absent_or_match(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_put_if_absent_or_match")?;
    let (key, val) = ctl_expect_pair(argv, "intent_put_if_absent_or_match")?;
    let (owner, id) = owned_bound_intent(
        bindings,
        intent_state,
        intents,
        "intent_put_if_absent_or_match",
    )?;
    Ok((
        Value::Bool(intents.put_if_absent_or_match(&owner, id, key, val)?),
        NativeCtl::intent_put_if_absent_or_match.gas_of(),
    ))
}

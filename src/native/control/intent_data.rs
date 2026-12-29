//! Decode single-key intent operations and check the active binding.

use super::control_args::{
    ctl_expect_no_arg, ctl_expect_pair, ctl_require_edit, ctl_require_non_pure, owned_bound_intent,
};
use crate::intent::{IntentRuntime, IntentScopeState};
use crate::rt::{ExecCtx, FrameBindings, NativeCtl, VmrtRes};
use vmwire::rt::value::Value;

pub fn call_intent_put(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_put")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_put")?;
    let (key, val) = ctl_expect_pair(argv, "intent_put")?;
    intents.put(&owner, id, key, val)?;
    Ok((Value::Nil, NativeCtl::intent_put.gas_of()))
}

pub fn call_intent_get(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_get")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_get")?;
    Ok((
        intents.get(&owner, id, &argv)?,
        NativeCtl::intent_get.gas_of(),
    ))
}

pub fn call_intent_take(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take")?;
    Ok((
        intents.take(&owner, id, &argv)?,
        NativeCtl::intent_take.gas_of(),
    ))
}

pub fn call_intent_del(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_del")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_del")?;
    intents.del(&owner, id, &argv)?;
    Ok((Value::Nil, NativeCtl::intent_del.gas_of()))
}

pub fn call_intent_has(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_has")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_has")?;
    Ok((
        Value::Bool(intents.has(&owner, id, &argv)?),
        NativeCtl::intent_has.gas_of(),
    ))
}

pub fn call_intent_clear(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_clear")?;
    ctl_expect_no_arg(argv, "intent_clear")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_clear")?;
    intents.clear_data(&owner, id)?;
    Ok((Value::Nil, NativeCtl::intent_clear.gas_of()))
}

pub fn call_intent_len(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_len")?;
    ctl_expect_no_arg(argv, "intent_len")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_len")?;
    Ok((
        Value::U64(intents.len(&owner, id)? as u64),
        NativeCtl::intent_len.gas_of(),
    ))
}

pub fn call_intent_get_or(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_get_or")?;
    let (key, def) = ctl_expect_pair(argv, "intent_get_or")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_get_or")?;
    Ok((
        intents.get_or(&owner, id, &key, def)?,
        NativeCtl::intent_get_or.gas_of(),
    ))
}

pub fn call_intent_take_or(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_or")?;
    let (key, def) = ctl_expect_pair(argv, "intent_take_or")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_or")?;
    let val = if intents.has(&owner, id, &key)? {
        intents.take(&owner, id, &key)?
    } else {
        def
    };
    Ok((val, NativeCtl::intent_take_or.gas_of()))
}

pub fn call_intent_replace(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_replace")?;
    let (key, val) = ctl_expect_pair(argv, "intent_replace")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_replace")?;
    Ok((
        intents.replace(&owner, id, key, val)?,
        NativeCtl::intent_replace.gas_of(),
    ))
}

pub fn call_intent_append(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_append")?;
    let (key, val) = ctl_expect_pair(argv, "intent_append")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_append")?;
    Ok((
        Value::U64(intents.append(&owner, id, key, &val)? as u64),
        NativeCtl::intent_append.gas_of(),
    ))
}

pub fn call_intent_rename(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_rename")?;
    let (from_key, to_key) = ctl_expect_pair(argv, "intent_rename")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_rename")?;
    intents.move_key(&owner, id, from_key, to_key)?;
    Ok((Value::Nil, NativeCtl::intent_rename.gas_of()))
}

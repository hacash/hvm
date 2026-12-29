//! Decode numeric updates to an intent entry.

use super::control_args::{ctl_expect_pair, ctl_require_edit, owned_bound_intent};
use crate::intent::{IntentRuntime, IntentScopeState};
use crate::rt::{ExecCtx, FrameBindings, NativeCtl, VmrtRes};
use vmwire::rt::value::Value;

pub fn call_intent_inc(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_inc")?;
    let (key, delta) = ctl_expect_pair(argv, "intent_inc")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_inc")?;
    Ok((
        intents.inc(&owner, id, key, delta)?,
        NativeCtl::intent_inc.gas_of(),
    ))
}

pub fn call_intent_add(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_add")?;
    let (key, delta) = ctl_expect_pair(argv, "intent_add")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_add")?;
    Ok((
        intents.add(&owner, id, key, delta)?,
        NativeCtl::intent_add.gas_of(),
    ))
}

pub fn call_intent_sub(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_sub")?;
    let (key, delta) = ctl_expect_pair(argv, "intent_sub")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_sub")?;
    Ok((
        intents.sub(&owner, id, key, delta)?,
        NativeCtl::intent_sub.gas_of(),
    ))
}

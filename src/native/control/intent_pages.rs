//! Enumerate intent keys and return bounded pages.

use super::control_args::{
    ctl_contract_owner, ctl_expect_no_arg, ctl_expect_optional_bytes, ctl_expect_pair,
    ctl_expect_u32, ctl_require_non_pure, owned_bound_intent,
};
use crate::frame::boundary;
use crate::intent::{IntentRuntime, IntentScopeState};
use crate::rt::{ExecCtx, FrameBindings, NativeCtl, SpaceCap, VmrtRes};
use vmwire::rt::value::{CompoItem, TupleItem, Value};

pub fn call_intent_keys(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_keys")?;
    ctl_expect_no_arg(argv, "intent_keys")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_keys")?;
    let keys = intents
        .keys_sorted(&owner, id)?
        .into_iter()
        .map(Value::Bytes)
        .collect::<Vec<_>>();
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(keys, cap.compo_length)?),
        NativeCtl::intent_keys.gas_of(),
    ))
}

pub fn call_intent_keys_page(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_keys_page")?;
    let (cursor_arg, limit_arg) = ctl_expect_pair(argv, "intent_keys_page")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_keys_page")?;
    let cursor = ctl_expect_u32(&cursor_arg, "intent_keys_page", "cursor")? as usize;
    let limit = ctl_expect_u32(&limit_arg, "intent_keys_page", "limit")? as usize;
    let (next, keys) = intents.keys_page(&owner, id, cursor, limit)?;
    let list = Value::Compo(CompoItem::from_list_with_limit(
        keys.into_iter().map(Value::Bytes).collect::<Vec<_>>(),
        cap.compo_length,
    )?);
    let next_cursor = next.map(|v| Value::U32(v as u32)).unwrap_or(Value::Nil);
    Ok((
        Value::Tuple(TupleItem::new(vec![next_cursor, list])?),
        NativeCtl::intent_keys_page.gas_of(),
    ))
}

pub fn call_intent_keys_after(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_keys_after")?;
    let (after_key, limit_arg) = ctl_expect_pair(argv, "intent_keys_after")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_keys_after")?;
    let limit = ctl_expect_u32(&limit_arg, "intent_keys_after", "limit")? as usize;
    let start = ctl_expect_optional_bytes(&after_key, "intent_keys_after", "after_key")?;
    let (next, keys) = intents.keys_after(&owner, id, start, limit)?;
    let list = Value::Compo(CompoItem::from_list_with_limit(
        keys.into_iter().map(Value::Bytes).collect::<Vec<_>>(),
        cap.compo_length,
    )?);
    let next_key = next.map(Value::Bytes).unwrap_or(Value::Nil);
    Ok((
        Value::Tuple(TupleItem::new(vec![next_key, list])?),
        NativeCtl::intent_keys_after.gas_of(),
    ))
}

pub fn call_intent_open_page(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_open_page")?;
    let owner = ctl_contract_owner(bindings, "intent_open_page")?;
    let (cursor_arg, limit_arg) = ctl_expect_pair(argv, "intent_open_page")?;
    let limit =
        (ctl_expect_u32(&limit_arg, "intent_open_page", "limit")? as usize).min(cap.compo_length);
    let after = if cursor_arg.is_nil() {
        None
    } else {
        Some(ctl_expect_u32(&cursor_arg, "intent_open_page", "cursor")? as usize)
    };
    let (next, kinds) = intents.open_kind_page(&owner, after, limit)?;
    let list = Value::Compo(CompoItem::from_list_with_limit(
        kinds.into_iter().map(Value::Bytes).collect::<Vec<_>>(),
        cap.compo_length,
    )?);
    let next_cursor = next.map(|v| Value::U32(v as u32)).unwrap_or(Value::Nil);
    let out = Value::Tuple(TupleItem::new(vec![next_cursor, list])?);
    boundary::check_container_cap(&out, cap)?;
    Ok((out, NativeCtl::intent_open_page.gas_of()))
}

//! Check control permissions and extract typed NTCTL arguments.

use crate::intent::{IntentRuntime, IntentScopeState};
use crate::rt::{itr_err_fmt, BoundIntentId, EffectMode, ExecCtx, FrameBindings, VmrtErr, VmrtRes};
use std::collections::VecDeque;
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::{IntentId, Value};

pub(super) fn ctl_expect_no_arg(argv: Value, name: &str) -> VmrtErr {
    if argv.is_nil() {
        return Ok(());
    }
    itr_err_fmt!(
        ItrErrCode::IntentInvalidArity,
        "native ctl '{}' expects no arguments",
        name
    )
}

pub(super) fn ctl_require_edit(exec: ExecCtx, name: &str) -> VmrtErr {
    if exec.effect != EffectMode::Edit {
        return itr_err_fmt!(
            ItrErrCode::IntentNotEditable,
            "native ctl '{}' not allowed in non-edit mode",
            name
        );
    }
    Ok(())
}

pub(super) fn ctl_require_non_pure(exec: ExecCtx, name: &str) -> VmrtErr {
    if exec.effect == EffectMode::Pure {
        return itr_err_fmt!(
            ItrErrCode::IntentPureDenied,
            "native ctl '{}' not allowed in pure mode",
            name
        );
    }
    Ok(())
}

pub(super) fn ctl_contract_owner(bindings: &FrameBindings, name: &str) -> VmrtRes<ContractAddr> {
    bindings.this_contract.ok_or_else(|| {
        ItrErr::new(
            ItrErrCode::IntentContractRequired,
            &format!("intent '{}' only allowed in contract context", name),
        )
    })
}

pub(super) type ContractAddr = vmwire::rt::ContractAddress;

fn bound_intent_id(intent_state: &IntentScopeState, name: &str) -> VmrtRes<usize> {
    intent_state.current_bound_intent_id().ok_or_else(|| {
        ItrErr::new(
            ItrErrCode::IntentUnbound,
            &format!("intent '{}' requires bound intent", name),
        )
    })
}

pub(super) fn extract_intent_handle_id(argv: &Value, name: &str) -> VmrtRes<usize> {
    let err_msg = format!("native ctl '{}' requires intent handle", name);
    extract_intent_handle_id_with_error(argv, ItrErrCode::IntentInvalidHandle, &err_msg)
}

pub(super) fn extract_intent_handle_id_with_error(
    argv: &Value,
    err_code: ItrErrCode,
    err_msg: &str,
) -> VmrtRes<usize> {
    let Some(handle) = argv.match_handle() else {
        return itr_err_fmt!(err_code, "{}", err_msg);
    };
    let Some(intent_id) = handle.downcast_ref::<IntentId>() else {
        return itr_err_fmt!(err_code, "{}", err_msg);
    };
    Ok(intent_id.0)
}

pub(super) fn optional_intent_binding(
    argv: &Value,
    intents: &IntentRuntime,
    name: &str,
) -> VmrtRes<BoundIntentId> {
    if argv.is_nil() {
        return Ok(None);
    }
    let id = extract_intent_handle_id(argv, name)?;
    if !intents.exists(id) {
        return itr_err_fmt!(ItrErrCode::IntentNotFound, "intent {} not found", id);
    }
    Ok(Some(id))
}

pub(super) fn owned_bound_intent(
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &IntentRuntime,
    name: &str,
) -> VmrtRes<(ContractAddr, usize)> {
    let owner = ctl_contract_owner(bindings, name)?;
    let id = bound_intent_id(intent_state, name)?;
    intents.ensure_owner(&owner, id)?;
    Ok((owner, id))
}

fn tuple_argv_error(name: &str, expect: usize) -> ItrErr {
    ItrErr::new(
        ItrErrCode::IntentInvalidArity,
        &format!("native ctl '{}' requires {} arguments", name, expect),
    )
}

pub(super) fn ctl_expect_tuple(argv: Value, name: &str, expect: usize) -> VmrtRes<Vec<Value>> {
    let Value::Tuple(args) = argv else {
        return Err(tuple_argv_error(name, expect));
    };
    if args.len() != expect {
        return Err(tuple_argv_error(name, expect));
    }
    Ok(args.to_vec())
}

fn list_argv_error(name: &str) -> ItrErr {
    ItrErr::new(
        ItrErrCode::IntentExpectedList,
        &format!("native ctl '{}' requires list argument", name),
    )
}

pub(super) fn ctl_expect_list(argv: Value, name: &str) -> VmrtRes<VecDeque<Value>> {
    let Value::Compo(compo) = argv else {
        return Err(list_argv_error(name));
    };
    if !compo.is_list() {
        return Err(list_argv_error(name));
    }
    compo
        .with_list(|list| Ok(list.clone()))
        .map_err(|_| list_argv_error(name))
}

pub(super) fn ctl_expect_pair(argv: Value, name: &str) -> VmrtRes<(Value, Value)> {
    let mut items = ctl_expect_tuple(argv, name, 2)?.into_iter();
    Ok((items.next().unwrap(), items.next().unwrap()))
}

pub(super) fn ctl_expect_kv_list(argv: Value, name: &str) -> VmrtRes<Vec<(Value, Value)>> {
    let items = ctl_expect_list(argv, name)?;
    if items.len() % 2 != 0 {
        return itr_err_fmt!(
            ItrErrCode::IntentBadPairs,
            "native ctl '{}' requires list(key,value,...)",
            name
        );
    }
    let mut pairs = Vec::with_capacity(items.len() / 2);
    let mut iter = items.into_iter();
    while let Some(key) = iter.next() {
        let val = iter.next().unwrap();
        pairs.push((key, val));
    }
    Ok(pairs)
}

pub(super) fn ctl_expect_bytes(value: &Value, name: &str, label: &str) -> VmrtRes<Vec<u8>> {
    value.extract_bytes().map_err(|_| {
        ItrErr::new(
            ItrErrCode::IntentExpectedBytes,
            &format!("native ctl '{}' requires {} bytes argument", name, label),
        )
    })
}

pub(super) fn ctl_expect_u32(value: &Value, name: &str, label: &str) -> VmrtRes<u32> {
    value.extract_u32().map_err(|_| {
        ItrErr::new(
            ItrErrCode::IntentExpectedUint,
            &format!(
                "native ctl '{}' requires {} uint-family argument convertible to u32",
                name, label
            ),
        )
    })
}

pub(super) fn ctl_expect_optional_bytes<'a>(
    value: &'a Value,
    name: &str,
    label: &str,
) -> VmrtRes<Option<&'a Value>> {
    if value.is_nil() {
        return Ok(None);
    }
    if matches!(value, Value::Bytes(_)) {
        return Ok(Some(value));
    }
    itr_err_fmt!(
        ItrErrCode::IntentExpectedBytes,
        "native ctl '{}' requires {} bytes argument",
        name,
        label
    )
}

pub(super) fn ctl_put_kv_list(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
    name: &str,
) -> VmrtErr {
    ctl_require_edit(exec, name)?;
    let pairs = ctl_expect_kv_list(argv, name)?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, name)?;
    intents.put_many(&owner, id, pairs)
}

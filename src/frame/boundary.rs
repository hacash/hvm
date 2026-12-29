//! Runtime checks across function and VM calls. Preserve shape, size and
//! type-conversion order at each call site.
use crate::rt::value::classify_call_args_len;
use crate::rt::{
    itr_err_code, itr_err_fmt, CompoItem, FuncArgvTypes, ItrErr, ItrErrCode, SpaceCap, TupleItem,
    Value, VmrtErr,
};
use Value::*;

/// Coerce the return value only after the caller has checked its shape and caps.
pub(crate) fn check_output(
    types: &FuncArgvTypes,
    v: &mut Value,
    policy: &chain_policy::ChainPolicy,
) -> VmrtErr {
    let Some(oty) = types
        .output_type()
        .map_err(|e| ItrErr::new(ItrErrCode::CallArgvTypeFail, &e.1))?
    else {
        return Ok(());
    };
    if let Err(e) = v.cast_param(oty, policy) {
        return itr_err_fmt!(ItrErrCode::CallArgvTypeFail, "check output failed: {}", e);
    }
    Ok(())
}

/// Coerce one packed argument slot against the function signature.
pub(crate) fn check_params(
    signature: &FuncArgvTypes,
    v: &mut Value,
    policy: &chain_policy::ChainPolicy,
) -> VmrtErr {
    let ec = ItrErrCode::CallArgvTypeFail;
    let types = signature.param_types().map_err(|e| ItrErr::new(ec, &e.1))?;
    match types.as_slice() {
        [] => Ok(()),
        [ty] => v.cast_param(*ty, policy),
        tys => {
            let Value::Tuple(tuple) = v else {
                return itr_err_code!(ec);
            };
            let mut items = tuple.to_vec();
            if items.len() != tys.len() {
                return itr_err_fmt!(
                    ec,
                    "param length invalid: expected {} but got {}",
                    tys.len(),
                    items.len()
                );
            }
            for (item, ty) in items.iter_mut().zip(tys.iter().copied()) {
                item.cast_param(ty, policy)?;
            }
            *v = Value::Tuple(TupleItem::new(items).map_err(|e| ItrErr::new(ec, &e.1))?);
            Ok(())
        }
    }
}

fn check_scalar_as(value: &Value, ec: ItrErrCode) -> VmrtErr {
    value.check_scalar().map_err(|_| ItrErr::code(ec))
}

fn check_func_boundary(value: &Value, ec: ItrErrCode) -> VmrtErr {
    match value {
        Tuple(tuple) => {
            for item in tuple.as_slice() {
                item.check_tuple_item().map_err(|_| ItrErr::code(ec))?;
            }
            Ok(())
        }
        Compo(..) | Handle(..) => Ok(()),
        _ => check_scalar_as(value, ec),
    }
}

fn check_vm_boundary_compo(compo: &CompoItem, ec: ItrErrCode) -> VmrtErr {
    let list = compo.with_list(|l| {
        for item in l.iter() {
            check_scalar_as(item, ec)?;
        }
        Ok(())
    });
    if list.is_ok() {
        return Ok(());
    }
    compo.with_map(|m| {
        for value in m.values() {
            check_scalar_as(value, ec)?;
        }
        Ok(())
    })
}

fn check_vm_tuple_item(value: &Value, ec: ItrErrCode) -> VmrtErr {
    match value {
        Tuple(..) => itr_err_code!(ec),
        Compo(compo) => check_vm_boundary_compo(compo, ec),
        _ => check_scalar_as(value, ec),
    }
}

fn check_vm_boundary(value: &Value, ec: ItrErrCode) -> VmrtErr {
    match value {
        Tuple(tuple) => {
            for item in tuple.as_slice() {
                check_vm_tuple_item(item, ec)?;
            }
            Ok(())
        }
        Compo(compo) => check_vm_boundary_compo(compo, ec),
        _ => check_scalar_as(value, ec),
    }
}

fn check_boundary_value_cap(value: &Value, cap: &SpaceCap) -> VmrtErr {
    match value {
        Tuple(tuple) => {
            for item in tuple.as_slice() {
                check_boundary_value_cap(item, cap)?;
            }
            Ok(())
        }
        Compo(compo) => {
            let list = compo.with_list(|l| {
                for item in l.iter() {
                    check_boundary_value_cap(item, cap)?;
                }
                Ok(())
            });
            if list.is_ok() {
                return Ok(());
            }
            compo.with_map(|m| {
                for (key, value) in m.iter() {
                    if key.len() > cap.value_size {
                        return itr_err_code!(ItrErrCode::OutOfValueSize);
                    }
                    check_boundary_value_cap(value, cap)?;
                }
                Ok(())
            })
        }
        _ => {
            value.check_value_cap(cap)?;
            Ok(())
        }
    }
}

pub(crate) fn check_func_argv(value: &Value) -> VmrtErr {
    check_func_boundary(value, ItrErrCode::CastBeFnArgvFail)?;
    if let Tuple(tuple) = value {
        classify_call_args_len(tuple.len())?;
    }
    Ok(())
}

pub(crate) fn check_func_retv(value: &Value) -> VmrtErr {
    check_func_boundary(value, ItrErrCode::CastBeFnRetvFail)
}

pub(crate) fn check_vm_boundary_argv(value: &Value) -> VmrtErr {
    check_vm_boundary(value, ItrErrCode::CastBeFnArgvFail)?;
    if let Tuple(tuple) = value {
        classify_call_args_len(tuple.len())?;
    }
    Ok(())
}

pub(crate) fn check_vm_boundary_retv(value: &Value) -> VmrtErr {
    match value {
        Value::Handle(..) => itr_err_fmt!(
            ItrErrCode::CastBeFnRetvFail,
            "return type Handle is not supported"
        ),
        _ => check_vm_boundary(value, ItrErrCode::CastBeFnRetvFail),
    }
}

pub(crate) use hvm_exec::check_container_cap;

/// Preserve the full size walk before the first container-length check.
pub(crate) fn check_caps(value: &Value, cap: &SpaceCap) -> VmrtErr {
    check_boundary_value_cap(value, cap)?;
    check_container_cap(value, cap)
}

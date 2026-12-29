//! Decode native function arguments and enforce value types.

use field::{Address, Decode};
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::Value;
use vmwire::rt::{itr_err_fmt, NativeFunc, VmrtRes};

const FUNC: &str = "func";

fn expect_argv(argv: Value, name: &str, expect: usize, ec: ItrErrCode) -> VmrtRes<Vec<Value>> {
    // classify_call_args_len: 0 = Nil slot, 1 = Raw passthrough, n>=2 = Tuple.
    enum Pack {
        Nil,
        Raw,
        Tuple,
    }
    let pack = match expect {
        0 => Pack::Nil,
        1 => Pack::Raw,
        _ => Pack::Tuple,
    };
    match pack {
        Pack::Nil => {
            if argv.is_nil() {
                Ok(vec![])
            } else {
                Err(argv_arity_error(name, expect, ec))
            }
        }
        Pack::Raw => Ok(vec![argv]),
        Pack::Tuple => {
            let Value::Tuple(args) = argv else {
                return Err(argv_arity_error(name, expect, ec));
            };
            if args.len() != expect {
                return Err(argv_arity_error(name, expect, ec));
            }
            Ok(args.as_slice().to_vec())
        }
    }
}

fn argv_arity_error(name: &str, expect: usize, ec: ItrErrCode) -> ItrErr {
    ItrErr::new(
        ec,
        &format!("native {} '{}' requires {} argument(s)", FUNC, name, expect),
    )
}

fn expect_u8(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u8> {
    value.extract_u8().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u8",
                FUNC, name, label
            ),
        )
    })
}

fn expect_u16(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u16> {
    value.extract_u16().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u16",
                FUNC, name, label
            ),
        )
    })
}

fn expect_u64(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u64> {
    value.extract_u64().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u64",
                FUNC, name, label
            ),
        )
    })
}

fn expect_u128(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u128> {
    value.extract_u128().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u128",
                FUNC, name, label
            ),
        )
    })
}

fn expect_bytes(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<Vec<u8>> {
    match value {
        Value::Bytes(b) => Ok(b.clone()),
        _ => itr_err_fmt!(
            ec,
            "native {} '{}' requires {} bytes argument",
            FUNC,
            name,
            label
        ),
    }
}

pub(super) fn expect_address(
    value: &Value,
    name: &str,
    label: &str,
    ec: ItrErrCode,
    policy: &chain_policy::ChainPolicy,
) -> VmrtRes<Address> {
    let addr = match value {
        Value::Address(a) => *a,
        // Accept the implicit 21-byte address encoding.
        Value::Bytes(b) if b.len() == Address::SIZE => {
            Address::from(<[u8; Address::SIZE]>::try_from(b.as_slice()).expect("length checked"))
        }
        _ => {
            return Err(ItrErr::new(
                ec,
                &format!(
                    "native {} '{}' requires {} address argument",
                    FUNC, name, label
                ),
            ));
        }
    };
    if !addr.is_supported_by(policy.admission()) {
        return Err(ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} address argument",
                FUNC, name, label
            ),
        ));
    }
    Ok(addr)
}

pub(super) fn func_argv(argv: Value, cty: NativeFunc) -> VmrtRes<Vec<Value>> {
    expect_argv(
        argv,
        cty.name(),
        cty.argv_len_of(),
        ItrErrCode::NativeFuncError,
    )
}

pub(super) fn func_u8(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u8> {
    expect_u8(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

pub(super) fn func_u16(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u16> {
    expect_u16(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

pub(super) fn func_u64(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u64> {
    expect_u64(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

pub(super) fn func_u128(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u128> {
    expect_u128(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

pub(super) fn func_bytes(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<Vec<u8>> {
    expect_bytes(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

pub(super) fn func_address(
    value: &Value,
    cty: NativeFunc,
    label: &str,
    policy: &chain_policy::ChainPolicy,
) -> VmrtRes<Address> {
    expect_address(
        value,
        cty.name(),
        label,
        ItrErrCode::NativeFuncError,
        policy,
    )
}

fn expect_list(argv: Value, name: &str, ec: ItrErrCode) -> VmrtRes<Vec<Value>> {
    let Value::Compo(compo) = argv else {
        return itr_err_fmt!(ec, "native {} '{}' requires list argument", FUNC, name);
    };
    match compo.with_list(|list| Ok(list.iter().cloned().collect())) {
        Ok(list) => Ok(list),
        Err(_) => itr_err_fmt!(ec, "native {} '{}' requires list argument", FUNC, name),
    }
}

/// Packed arity-1 whose single Raw argument is a list (`patches`).
pub(super) fn func_list(argv: Value, cty: NativeFunc) -> VmrtRes<Vec<Value>> {
    if cty.argv_len_of() != 1 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "native func '{}' list argv requires catalog arity 1",
            cty.name()
        );
    }
    expect_list(argv, cty.name(), ItrErrCode::NativeFuncError)
}

pub(super) fn packed_single(argv: Value, cty: NativeFunc) -> VmrtRes<Value> {
    let mut args = func_argv(argv, cty)?;
    Ok(args.pop().expect("catalog arity 1 is Raw"))
}

pub(super) fn decode_exact<T: Decode<()>>(buf: &[u8], label: &str) -> VmrtRes<T> {
    field::decode_exact(buf, (), |used, total| {
        sys::err(format!(
            "call {label} parse length mismatch: used {used}, total {total}"
        ))
    })
    .map_err(|e| ItrErr(ItrErrCode::NativeFuncError, e.msg))
}

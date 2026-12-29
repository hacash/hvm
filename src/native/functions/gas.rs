//! Compute input and output charges for native functions.

use super::merkle::hash_kind_gas;
use vmwire::rt::error::ItrErrCode;
use vmwire::rt::value::Value;
use vmwire::rt::{itr_err_fmt, NativeFunc, VmrtRes};

pub(super) fn finish_ntfunc(cty: NativeFunc, r: Value) -> VmrtRes<(Value, i64)> {
    if cty.rty_of() != r.ty() {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "native func {} return type mismatch: catalog {:?}, got {:?}",
            cty.name(),
            cty.rty_of(),
            r.ty()
        );
    }
    Ok((r, cty.gas_of()))
}

pub(super) fn finish_ntfunc_with_extra(
    cty: NativeFunc,
    r: Value,
    extra_gas: i64,
) -> VmrtRes<(Value, i64)> {
    let (r, gas) = finish_ntfunc(cty, r)?;
    Ok((r, gas.saturating_add(extra_gas)))
}

pub(super) fn ntfunc_dynamic_gas(cty: NativeFunc, argv: &Value) -> i64 {
    fn merkle_root_gas(argv: &Value) -> Option<i64> {
        let args = argv_tuple(argv, 5)?;
        let hash_kind = args.first()?.extract_u8().ok()?;
        let Value::Bytes(siblings) = args.get(3)? else {
            return None;
        };
        if siblings.len() > 32 * 32 || siblings.len() % 32 != 0 {
            return None;
        }
        let hash_gas = hash_kind_gas(hash_kind)?;
        Some((siblings.len() as i64 / 32).saturating_mul(hash_gas))
    }

    fn merkle_multi_root_gas(argv: &Value) -> Option<i64> {
        let args = argv_tuple(argv, 4)?;
        let hash_kind = args.first()?.extract_u8().ok()?;
        let Value::Bytes(leaves) = args.get(1)? else {
            return None;
        };
        let Value::Bytes(proof) = args.get(2)? else {
            return None;
        };
        if leaves.is_empty()
            || leaves.len() % 32 != 0
            || proof.len() % 32 != 0
            || leaves.len() / 32 + proof.len() / 32 > 32
        {
            return None;
        }
        let hash_gas = hash_kind_gas(hash_kind)?;
        Some(((leaves.len() + proof.len()) as i64 / 32 - 1).saturating_mul(hash_gas))
    }

    fn bitmap_find_gas(argv: &Value) -> Option<i64> {
        let args = argv_tuple(argv, 5)?;
        let Value::Bytes(bitmap) = args.first()? else {
            return None;
        };
        let start = args.get(1)?.extract_u64().ok()?;
        let end = args.get(2)?.extract_u64().ok()?;
        let bit_len = u64::try_from(bitmap.len()).ok()?.checked_mul(8)?;
        if start >= end || end > bit_len {
            return None;
        }
        let bytes = ((end - 1) / 8 - start / 8 + 1) as i64;
        Some(bytes.saturating_mul(2))
    }

    match cty {
        NativeFunc::merkle_root => merkle_root_gas(argv).unwrap_or(0),
        NativeFunc::merkle_multi_root => merkle_multi_root_gas(argv).unwrap_or(0),
        NativeFunc::bitmap_find => bitmap_find_gas(argv).unwrap_or(0),
        _ => 0,
    }
}

/// The packed argv as a positional slice for the dynamic-gas readers: a
/// Tuple of the declared arity, or the single raw value at arity 1.
fn argv_tuple(argv: &Value, arity: usize) -> Option<Vec<Value>> {
    match argv {
        Value::Tuple(t) if t.len() == arity => Some(t.as_slice().to_vec()),
        _ if arity == 1 => Some(vec![argv.clone()]),
        _ => None,
    }
}

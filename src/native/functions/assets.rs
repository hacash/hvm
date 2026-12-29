//! Interpret asset metadata, units and amount encodings.

use super::arguments::{decode_exact, expect_address, func_argv, func_bytes, func_u64, func_u8};
use field::Decode;
use field::Encode as _;
use field::{Address, AssetAmt, DiamondName, Fold64, UNIT_ZHU};
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::{TupleItem, Value};
use vmwire::rt::{itr_err_fmt, NativeFnEnv, NativeFunc, VmrtRes};

pub(super) fn unit_and_amount(argv: Value, cty: NativeFunc) -> VmrtRes<(u8, field::Amount)> {
    let args = func_argv(argv, cty)?;
    let unit = func_u8(&args[0], cty, "unit")?;
    let buf = func_bytes(&args[1], cty, "hacash")?;
    Ok((unit, decode_exact(&buf, cty.name())?))
}

pub(super) fn exact_unit(hacash: &field::Amount, unit: u8) -> VmrtRes<bool> {
    hacash
        .is_exact_unit(unit)
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))
}

pub(super) fn hac_zhu_tail(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    let amount: field::Amount = decode_exact(buf, "hac_zhu_tail")?;
    if amount.is_negative() {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "hac_zhu_tail amount cannot be negative"
        );
    }
    let exact = exact_unit(&amount, UNIT_ZHU)?;
    if amount.is_zero() || exact || amount.unit() >= UNIT_ZHU {
        return Ok(Value::Bytes(field::Amount::zero().encode()));
    }
    let bytes = amount.byte();
    if bytes.len() > 16 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "hac_zhu_tail magnitude exceeds u128"
        );
    }
    let mut padded = [0u8; 16];
    padded[16 - bytes.len()..].copy_from_slice(bytes);
    let mag = u128::from_be_bytes(padded);
    let k = (UNIT_ZHU - amount.unit()) as u32;
    let rem = if k >= 39 { mag } else { mag % 10u128.pow(k) };
    Ok(Value::Bytes(
        field::Amount::coin_u128(rem, amount.unit()).encode(),
    ))
}

pub(super) fn hac_from_parts(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::hac_from_parts;
    let args = func_argv(argv, cty)?;
    let mei = func_u64(&args[0], cty, "mei")?;
    let zhu = func_u64(&args[1], cty, "zhu")?;
    if zhu >= 100_000_000 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "hac_from_parts zhu part must be below 10^8 (one HAC) but got {}",
            zhu
        );
    }
    let total_zhu = mei as u128 * 100_000_000 + zhu as u128;
    Ok(Value::Bytes(
        field::Amount::coin_u128(total_zhu, UNIT_ZHU).encode(),
    ))
}

pub(super) fn pack_asset(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::pack_asset;
    let args = func_argv(argv, cty)?;
    let serial = func_u64(&args[0], cty, "serial")?;
    let amount = func_u64(&args[1], cty, "amount")?;
    let asset = AssetAmt {
        serial: Fold64::from(serial)
            .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
        amount: Fold64::from(amount)
            .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
    }
    .checked()
    .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Bytes(asset.encode()))
}

pub(super) fn fee_add_bps_ceil(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::fee_add_bps_ceil;
    let a = func_argv(argv, cty)?;
    let amount = func_u64(&a[0], cty, "amount")?;
    let bps = func_u64(&a[1], cty, "bps")?;
    let product = amount as u128 * bps as u128;
    let fee = (product / 10_000) + u128::from(product % 10_000 != 0);
    let Some(repay) = (amount as u128)
        .checked_add(fee)
        .and_then(|n| u64::try_from(n).ok())
    else {
        return Err(ItrErr::new(
            ItrErrCode::NativeFuncError,
            "repayment exceeds u64",
        ));
    };
    Ok(Value::U64(repay))
}

pub(super) fn pack_fungible_amount(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::pack_fungible_amount;
    let a = func_argv(argv, cty)?;
    let serial = func_u64(&a[0], cty, "serial")?;
    let amount = func_u64(&a[1], cty, "amount")?;
    if serial == 0 || (4..=10).contains(&serial) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "fungible serial {} is not hac, sat, hacd, or an asset above 10",
            serial
        );
    }
    let packed = match serial {
        1 => field::Amount::coin_u128(amount as u128, UNIT_ZHU).encode(),
        2 | 3 => amount.to_be_bytes().to_vec(),
        _ => AssetAmt {
            serial: Fold64::from(serial)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
            amount: Fold64::from(amount)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
        }
        .checked()
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?
        .encode(),
    };
    Ok(Value::Bytes(packed))
}

pub(super) fn asset_meta_fields(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::asset_meta_fields;
    let a = func_argv(argv, cty)?;
    let raw = func_bytes(&a[0], cty, "metadata")?;
    if raw.len() != 30 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "asset metadata length {} is not 30",
            raw.len()
        );
    }
    let (issuer, _) = Address::decode(&raw[9..30], env.policy.context())
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Tuple(TupleItem::new(vec![
        Value::U8(raw[0]),
        Value::U64(u64::from_be_bytes(raw[1..9].try_into().unwrap())),
        Value::Address(issuer),
    ])?))
}

pub(super) fn asset_meta_require(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::asset_meta_require;
    let a = func_argv(argv, cty)?;
    let raw = func_bytes(&a[0], cty, "metadata")?;
    let Ok(decimal) = a[1].extract_u8() else {
        return Err(ItrErr::new(
            ItrErrCode::NativeFuncError,
            "decimal must fit u8",
        ));
    };
    let supply = func_u64(&a[2], cty, "supply")?;
    let Ok(issuer) = expect_address(
        &a[3],
        cty.name(),
        "issuer",
        ItrErrCode::NativeFuncError,
        env.policy,
    ) else {
        return Err(ItrErr::new(
            ItrErrCode::NativeFuncError,
            "issuer must be address",
        ));
    };
    if raw.len() != 30 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "asset metadata length {} is not 30",
            raw.len()
        );
    }
    let (actual_issuer, _) = Address::decode(&raw[9..30], env.policy.context())
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Bool(
        raw[0] == decimal
            && u64::from_be_bytes(raw[1..9].try_into().unwrap()) == supply
            && actual_issuer == issuer,
    ))
}

pub(super) fn check_hacd_wire(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::check_hacd_wire;
    let a = func_argv(argv, cty)?;
    let count = func_u64(&a[0], cty, "count")?;
    let names = func_bytes(&a[1], cty, "names")?;
    Ok(Value::Bool(hacd_wire_ok(count, &names)))
}

fn hacd_wire_ok(count: u64, names: &[u8]) -> bool {
    const NAME_LEN: usize = 6;
    const MAX_NAMES: u64 = 200;
    if count > MAX_NAMES {
        return false;
    }
    let need = (count as usize).saturating_mul(NAME_LEN);
    if names.len() != need {
        return false;
    }
    let mut seen: Vec<&[u8]> = Vec::with_capacity(count as usize);
    for name in names.chunks(NAME_LEN) {
        if !DiamondName::is_valid(name) || seen.contains(&name) {
            return false;
        }
        seen.push(name);
    }
    true
}

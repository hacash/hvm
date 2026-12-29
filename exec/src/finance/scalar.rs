//! Checked scaling, division, quantization and exponentiation.

use super::cast_uint_result3;
use super::rounding::{
    cast_uint_result2, div_u256_by_u128_with_round, div_u256_by_u129_with_round, isqrt_u256_floor,
    mul_div_half_up, round_quot_u128_with_policy,
};
use crate::math::{
    add_u256_u128, check_tip, check_tip3, cmp_u256, mul_wide_u128, require_nonzero_u128,
    shr_u256_to_u128,
};
use vmwire::rt::value::Value;
use vmwire::rt::{itr_err_fmt, FinRoundPolicy, ItrErr, ItrErrCode, VmrtRes};

pub(crate) fn div_with_round_checked(
    x: &Value,
    y: &Value,
    round: FinRoundPolicy,
    op: &str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip(op, x, y));
    let div = require_nonzero_u128(y.extract_u128()?, err)?;
    let num = x.extract_u128()?;
    let quo = round_quot_u128_with_policy(num / div, num % div, div, round, err)?;
    cast_uint_result2(x, quo, op, x, y)
}

pub(crate) fn muldiv_with_round_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    let div = require_nonzero_u128(z.extract_u128()?, err)?;
    let (hi, lo) = mul_wide_u128(x.extract_u128()?, y.extract_u128()?);
    let quo = div_u256_by_u128_with_round(hi, lo, div, round, err)?;
    cast_uint_result3(x, quo, op, x, y, z)
}

pub(super) fn saturating_uint_add(x: &Value, y: &Value) -> VmrtRes<Value> {
    Ok(match (x, y) {
        (Value::U8(l), Value::U8(r)) => Value::U8(l.saturating_add(*r)),
        (Value::U16(l), Value::U16(r)) => Value::U16(l.saturating_add(*r)),
        (Value::U32(l), Value::U32(r)) => Value::U32(l.saturating_add(*r)),
        (Value::U64(l), Value::U64(r)) => Value::U64(l.saturating_add(*r)),
        (Value::U128(l), Value::U128(r)) => Value::U128(l.saturating_add(*r)),
        (_, _) => {
            return itr_err_fmt!(
                ItrErrCode::Arithmetic,
                "cannot do arithmetic between {:?} and {:?}",
                x,
                y
            )
        }
    })
}

pub(super) fn saturating_uint_sub(x: &Value, y: &Value) -> VmrtRes<Value> {
    Ok(match (x, y) {
        (Value::U8(l), Value::U8(r)) => Value::U8(l.saturating_sub(*r)),
        (Value::U16(l), Value::U16(r)) => Value::U16(l.saturating_sub(*r)),
        (Value::U32(l), Value::U32(r)) => Value::U32(l.saturating_sub(*r)),
        (Value::U64(l), Value::U64(r)) => Value::U64(l.saturating_sub(*r)),
        (Value::U128(l), Value::U128(r)) => Value::U128(l.saturating_sub(*r)),
        (_, _) => {
            return itr_err_fmt!(
                ItrErrCode::Arithmetic,
                "cannot do arithmetic between {:?} and {:?}",
                x,
                y
            )
        }
    })
}

pub(super) fn sqrtmul_with_round_checked(
    x: &Value,
    y: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip(op, x, y));
    let (hi, lo) = mul_wide_u128(x.extract_u128()?, y.extract_u128()?);
    let floor = isqrt_u256_floor(hi, lo);
    let out = match round {
        FinRoundPolicy::Floor => floor,
        FinRoundPolicy::Ceil => {
            let (sq_hi, sq_lo) = mul_wide_u128(floor, floor);
            if cmp_u256(sq_hi, sq_lo, hi, lo).is_eq() {
                floor
            } else {
                floor.checked_add(1).ok_or_else(err)?
            }
        }
        _ => return Err(err()),
    };
    cast_uint_result2(x, out, op, x, y)
}

pub(super) fn quantize_with_round_checked(
    x: &Value,
    y: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip(op, x, y));
    let value = x.extract_u128()?;
    let step = require_nonzero_u128(y.extract_u128()?, err)?;
    let quo = value / step;
    let rem = value % step;
    let out = match round {
        FinRoundPolicy::Floor => quo.checked_mul(step).ok_or_else(err)?,
        FinRoundPolicy::Ceil if rem == 0 => value,
        FinRoundPolicy::Ceil => quo
            .checked_add(1)
            .and_then(|q| q.checked_mul(step))
            .ok_or_else(err)?,
        _ => return Err(err()),
    };
    cast_uint_result2(x, out, op, x, y)
}

pub(super) fn scaled_addsub_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    add_delta: bool,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    if !matches!(round, FinRoundPolicy::Floor | FinRoundPolicy::Ceil) {
        return Err(err());
    }
    let value = x.extract_u128()?;
    let rate = y.extract_u128()?;
    let scale = require_nonzero_u128(z.extract_u128()?, err)?;
    let (hi, lo) = mul_wide_u128(value, rate);
    let delta = div_u256_by_u128_with_round(hi, lo, scale, round, err)?;
    let out = if add_delta {
        value.checked_add(delta)
    } else {
        value.checked_sub(delta)
    }
    .ok_or_else(err)?;
    cast_uint_result3(x, out, op, x, y, z)
}

/// `base + index * stride` in 256-bit arithmetic. The product must fit
/// `u128` and the sum must fit the width of `base`.
pub(super) fn u64_mad_checked(x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("u64_mad", x, y, z));
    let base = x.extract_u128()?;
    let index = y.extract_u128()?;
    let stride = z.extract_u128()?;
    let (hi, lo) = mul_wide_u128(index, stride);
    if hi != 0 {
        return Err(err());
    }
    let sum = lo.checked_add(base).ok_or_else(err)?;
    cast_uint_result3(x, sum, "u64_mad", x, y, z)
}

pub(super) fn muldiv_den_addsub_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    add_to_den: bool,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    if !matches!(round, FinRoundPolicy::Floor | FinRoundPolicy::Ceil) {
        return Err(err());
    }
    let lhs = x.extract_u128()?;
    let rhs = y.extract_u128()?;
    let den_base = z.extract_u128()?;
    let (hi, lo) = mul_wide_u128(lhs, rhs);
    let quo = if add_to_den {
        let (den_hi, den_lo) = add_u256_u128(0, den_base, rhs).ok_or_else(err)?;
        div_u256_by_u129_with_round(hi, lo, den_hi, den_lo, round, 0, err)?
    } else {
        let den = den_base.checked_sub(rhs).ok_or_else(err)?;
        let den = require_nonzero_u128(den, err)?;
        div_u256_by_u128_with_round(hi, lo, den, round, err)?
    };
    cast_uint_result3(x, quo, op, x, y, z)
}

pub(super) fn mul_shr_impl(
    x: &Value,
    y: &Value,
    z: &Value,
    op: &'static str,
    ceil_dropped: bool,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    let shift = z.extract_u128()?;
    let (hi, lo) = mul_wide_u128(x.extract_u128()?, y.extract_u128()?);
    let out = if shift >= 256 {
        if ceil_dropped && (hi != 0 || lo != 0) {
            1
        } else {
            0
        }
    } else {
        let (mut out, dropped) = shr_u256_to_u128(hi, lo, shift as u32).ok_or_else(err)?;
        if ceil_dropped && dropped {
            out = out.checked_add(1).ok_or_else(err)?;
        }
        out
    };
    cast_uint_result3(x, out, op, x, y, z)
}

pub(super) fn rpow_checked(x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    let op = "rpow_half_up";
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    let mut n = y.extract_u128()?;
    let base = z.extract_u128()?;
    if base == 0 {
        return Err(err());
    }
    if n == 0 {
        return cast_uint_result3(x, base, op, x, y, z);
    }
    let mut bas = x.extract_u128()?;
    let mut out = if n & 1 == 1 { bas } else { base };
    while n > 1 {
        n >>= 1;
        bas = mul_div_half_up(bas, bas, base, op, x, y, z)?;
        if n & 1 == 1 {
            out = mul_div_half_up(out, bas, base, op, x, y, z)?;
        }
    }
    cast_uint_result3(x, out, op, x, y, z)
}

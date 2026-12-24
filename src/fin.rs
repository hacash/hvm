//! FIN fixed-point kernels (E-T5b stage 4), ported from
//! `old/vm/src/interpreter/instruction.rs` (the `fin*_checked` family) over
//! the shared u256 arithmetic in [`crate::exec`]. The catalog rows live in
//! `vmwire::rt::fin` (CONSENSUS WIRE); this module is the execution face
//! the interpreter's FIN2/FIN3/FIN4/FINP3/FINP4/FINPOW3 arms call.
//!
//! Kernels operate on width-normalized uints (old `arithmetic_args*`: every
//! operand widens to the widest width in the group, result casts back to
//! the FIRST operand's width) and raise `Arithmetic` faults with the old
//! tip texts.

use vmwire::rt::value::{TupleItem, Value};
use vmwire::rt::{FinKernel, FinRoundPolicy, FinSpec, ItrErr, ItrErrCode, VmrtRes};

use crate::exec::{
    add_u256, add_u256_u128, cast_uint_like_sample, check_tip, check_tip3, check_tip4,
    cmp_u256, div_u256_by_u128_to_u128, div_u256_by_u129_to_u128, mul_u256_u128_to_u256_checked,
    mul_wide_u128, require_nonzero_u128, shr_u256_to_u128, sub_u256_u128,
};

// ---------------------------------------------------------------------------
// rounding helpers (old instruction.rs 182-676)
// ---------------------------------------------------------------------------

#[inline]
pub(crate) fn half_up_round_u128_threshold(div: u128) -> u128 {
    div - div / 2
}

#[inline]
fn ceil_quot_if_rem_u128(quo: u128, rem: u128, err: impl Fn() -> ItrErr) -> VmrtRes<u128> {
    if rem == 0 {
        Ok(quo)
    } else {
        quo.checked_add(1).ok_or_else(err)
    }
}

fn round_half_even_quot_u128(
    mut quo: u128,
    rem: u128,
    d: u128,
    err: impl Fn() -> ItrErr,
) -> VmrtRes<u128> {
    if rem == 0 {
        return Ok(quo);
    }
    let cmp_half = if rem > u128::MAX / 2 {
        std::cmp::Ordering::Greater
    } else {
        rem.checked_mul(2).ok_or_else(&err)?.cmp(&d)
    };
    if cmp_half.is_gt() || (cmp_half.is_eq() && quo & 1 == 1) {
        quo = quo.checked_add(1u128).ok_or_else(err)?;
    }
    Ok(quo)
}

pub(crate) fn round_quot_u128_with_policy(
    mut quo: u128,
    rem: u128,
    d: u128,
    round: FinRoundPolicy,
    err: impl Fn() -> ItrErr,
) -> VmrtRes<u128> {
    match round {
        FinRoundPolicy::Exact => {
            if rem != 0 {
                return Err(err());
            }
        }
        FinRoundPolicy::Floor => {}
        FinRoundPolicy::Ceil => {
            quo = ceil_quot_if_rem_u128(quo, rem, &err)?;
        }
        FinRoundPolicy::HalfUp => {
            if rem >= half_up_round_u128_threshold(d) {
                quo = quo.checked_add(1u128).ok_or_else(&err)?;
            }
        }
        FinRoundPolicy::HalfEven => {
            quo = round_half_even_quot_u128(quo, rem, d, &err)?;
        }
    }
    Ok(quo)
}

pub(crate) fn div_u256_by_u128_with_round(
    hi: u128,
    lo: u128,
    d: u128,
    round: FinRoundPolicy,
    err: impl Fn() -> ItrErr,
) -> VmrtRes<u128> {
    let (quo, rem) = div_u256_by_u128_to_u128(hi, lo, d).ok_or_else(&err)?;
    round_quot_u128_with_policy(quo, rem, d, round, err)
}

pub(crate) fn div_u256_by_u129_with_round(
    hi: u128,
    lo: u128,
    d_hi: u128,
    d_lo: u128,
    round: FinRoundPolicy,
    half_even_parity_offset: u128,
    err: impl Fn() -> ItrErr,
) -> VmrtRes<u128> {
    let (mut quo, rem_hi, rem_lo) =
        div_u256_by_u129_to_u128(hi, lo, d_hi, d_lo).ok_or_else(&err)?;
    let has_rem = rem_hi != 0 || rem_lo != 0;
    match round {
        FinRoundPolicy::Exact => {
            if has_rem {
                return Err(err());
            }
        }
        FinRoundPolicy::Floor => {}
        FinRoundPolicy::Ceil => {
            if has_rem {
                quo = quo.checked_add(1u128).ok_or_else(&err)?;
            }
        }
        FinRoundPolicy::HalfUp => {
            let (dbl_hi, dbl_lo) = add_u256(rem_hi, rem_lo, rem_hi, rem_lo).ok_or_else(&err)?;
            if cmp_u256(dbl_hi, dbl_lo, d_hi, d_lo).is_ge() {
                quo = quo.checked_add(1u128).ok_or_else(&err)?;
            }
        }
        FinRoundPolicy::HalfEven => {
            let (dbl_hi, dbl_lo) = add_u256(rem_hi, rem_lo, rem_hi, rem_lo).ok_or_else(&err)?;
            let cmp_half = cmp_u256(dbl_hi, dbl_lo, d_hi, d_lo);
            let final_quo_is_odd = (quo & 1) != (half_even_parity_offset & 1);
            if cmp_half.is_gt() || (cmp_half.is_eq() && final_quo_is_odd) {
                quo = quo.checked_add(1u128).ok_or_else(&err)?;
            }
        }
    }
    Ok(quo)
}

fn round_half_up_div_u256_by_u128(
    hi: u128,
    lo: u128,
    d: u128,
    op: &str,
    x: &Value,
    y: &Value,
    z: &Value,
) -> VmrtRes<u128> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    let (mut quo, rem) = div_u256_by_u128_to_u128(hi, lo, d).ok_or_else(err)?;
    let threshold = half_up_round_u128_threshold(d);
    if rem >= threshold {
        quo = quo.checked_add(1u128).ok_or_else(err)?;
    }
    Ok(quo)
}

fn mul_div_half_up(lhs: u128, rhs: u128, d: u128, op: &str, x: &Value, y: &Value, z: &Value) -> VmrtRes<u128> {
    let (hi, lo) = mul_wide_u128(lhs, rhs);
    round_half_up_div_u256_by_u128(hi, lo, d, op, x, y, z)
}

fn mul_xy_addsub_z_div_u128(
    x: u128,
    y: u128,
    z: u128,
    div: u128,
    add_z: bool,
    round: FinRoundPolicy,
    err: impl Fn() -> ItrErr,
) -> VmrtRes<u128> {
    let (hi, lo) = mul_wide_u128(x, y);
    let (hi, lo) = if add_z {
        add_u256_u128(hi, lo, z).ok_or_else(&err)?
    } else {
        sub_u256_u128(hi, lo, z).ok_or_else(&err)?
    };
    div_u256_by_u128_with_round(hi, lo, div, round, err)
}

fn isqrt_u256_floor(hi: u128, lo: u128) -> u128 {
    if hi == 0 {
        return lo.isqrt();
    }
    let mut out = 0u128;
    let mut bit = 1u128 << 127;
    while bit != 0 {
        let candidate = out | bit;
        let (sq_hi, sq_lo) = mul_wide_u128(candidate, candidate);
        if cmp_u256(sq_hi, sq_lo, hi, lo).is_le() {
            out = candidate;
        }
        bit >>= 1;
    }
    out
}

fn scaled_abs_diff_div_u128(x: u128, reference: u128, scale: u128) -> Option<(u128, u128)> {
    if reference == 0 || scale == 0 {
        return None;
    }
    let diff = x.abs_diff(reference);
    let (hi, lo) = mul_wide_u128(diff, scale);
    div_u256_by_u128_to_u128(hi, lo, reference)
}

// ---------------------------------------------------------------------------
// result casting + tips
// ---------------------------------------------------------------------------

fn cast_uint_result2(sample: &Value, out: u128, op: &str, x: &Value, y: &Value) -> VmrtRes<Value> {
    cast_uint_like_sample(sample, out, || {
        ItrErr::new(ItrErrCode::Arithmetic, &check_tip(op, x, y))
    })
}

pub(crate) fn cast_uint_result3(sample: &Value, out: u128, op: &str, x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    cast_uint_like_sample(sample, out, || {
        ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z))
    })
}

fn cast_uint_result4(
    sample: &Value,
    out: u128,
    op: &str,
    x: &Value,
    y: &Value,
    z: &Value,
    w: &Value,
) -> VmrtRes<Value> {
    cast_uint_like_sample(sample, out, || {
        ItrErr::new(ItrErrCode::Arithmetic, &check_tip4(op, x, y, z, w))
    })
}

fn invalid_fin_spec(spec: FinSpec) -> VmrtRes<Value> {
    itr_err_fmt!(
        ItrErrCode::InstParamsErr,
        "invalid fin spec {} ({:?}, round {:?})",
        spec.name,
        spec.kernel,
        spec.round
    )
}

use vmwire::rt::itr_err_fmt;

// ---------------------------------------------------------------------------
// scalar + shared kernels
// ---------------------------------------------------------------------------

pub(crate) fn div_with_round_checked(x: &Value, y: &Value, round: FinRoundPolicy, op: &str) -> VmrtRes<Value> {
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

fn saturating_uint_add(x: &Value, y: &Value) -> VmrtRes<Value> {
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

fn saturating_uint_sub(x: &Value, y: &Value) -> VmrtRes<Value> {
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

fn sqrtmul_with_round_checked(x: &Value, y: &Value, round: FinRoundPolicy, op: &'static str) -> VmrtRes<Value> {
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

fn quantize_with_round_checked(x: &Value, y: &Value, round: FinRoundPolicy, op: &'static str) -> VmrtRes<Value> {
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

fn scaled_addsub_checked(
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
fn u64_mad_checked(x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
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

fn muldiv_den_addsub_checked(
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

fn mul_shr_impl(x: &Value, y: &Value, z: &Value, op: &'static str, ceil_dropped: bool) -> VmrtRes<Value> {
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

fn rpow_checked(x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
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

// ---------------------------------------------------------------------------
// the family dispatchers (old fin2/3/4/p3/p4/pow3_checked)
// ---------------------------------------------------------------------------

pub(crate) fn fin2_checked(spec: FinSpec, x: &Value, y: &Value) -> VmrtRes<Value> {
    let round = spec.round_or_exact();
    match spec.kernel {
        FinKernel::Div => div_with_round_checked(x, y, round, spec.name),
        FinKernel::SqrtMul => sqrtmul_with_round_checked(x, y, round, spec.name),
        FinKernel::Quantize => quantize_with_round_checked(x, y, round, spec.name),
        FinKernel::SatAdd => saturating_uint_add(x, y),
        FinKernel::SatSub => saturating_uint_sub(x, y),
        _ => invalid_fin_spec(spec),
    }
}

pub(crate) fn fin3_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    let round = spec.round_or_exact();
    match spec.kernel {
        FinKernel::MulDiv | FinKernel::ScaledDiv => {
            muldiv_with_round_checked(x, y, z, round, spec.name)
        }
        FinKernel::DevScaled => devscaled_with_round_checked(x, y, z, round, spec.name),
        FinKernel::ScaledAdd => scaled_addsub_checked(x, y, z, true, round, spec.name),
        FinKernel::ScaledSub => scaled_addsub_checked(x, y, z, false, round, spec.name),
        FinKernel::MulShr if round == FinRoundPolicy::Floor => mul_shr_impl(x, y, z, spec.name, false),
        FinKernel::MulShr if round == FinRoundPolicy::Ceil => mul_shr_impl(x, y, z, spec.name, true),
        FinKernel::MulDivDenAdd => muldiv_den_addsub_checked(x, y, z, true, round, spec.name),
        FinKernel::MulDivDenSub => muldiv_den_addsub_checked(x, y, z, false, round, spec.name),
        FinKernel::U64Mad => u64_mad_checked(x, y, z),
        _ => invalid_fin_spec(spec),
    }
}

pub(crate) fn fin4_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value, w: &Value) -> VmrtRes<Value> {
    let round = spec.round_or_exact();
    match spec.kernel {
        FinKernel::MulAddDiv => muladddiv_checked(x, y, z, w, round, spec.name),
        FinKernel::MulSubDiv => mulsubdiv_checked(x, y, z, w, round, spec.name),
        FinKernel::Mul3Div => mul3div_checked(x, y, z, w, round, spec.name),
        FinKernel::Wavg2 => wavg2_checked(x, y, z, w, round, spec.name),
        FinKernel::Lerp => lerp_checked(x, y, z, w, round, spec.name),
        _ => invalid_fin_spec(spec),
    }
}

pub(crate) fn finp3_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    match spec.kernel {
        FinKernel::AbsDiffLte => {
            let xv = x.extract_u128()?;
            let yv = y.extract_u128()?;
            let tol = z.extract_u128()?;
            Ok(Value::Bool(xv.abs_diff(yv) <= tol))
        }
        _ => invalid_fin_spec(spec),
    }
}

pub(crate) fn finp4_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value, w: &Value) -> VmrtRes<Value> {
    match spec.kernel {
        FinKernel::WithinBps => withinbps_checked(x, y, z, w),
        FinKernel::CrossLte | FinKernel::CrossGte | FinKernel::CrossEq => {
            crossmul_pred_checked(x, y, z, w, spec.kernel, spec.name)
        }
        _ => invalid_fin_spec(spec),
    }
}

pub(crate) fn finpow3_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    match spec.kernel {
        FinKernel::RPow => rpow_checked(x, y, z),
        _ => invalid_fin_spec(spec),
    }
}

fn muladddiv_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    w: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip4(op, x, y, z, w));
    let div = require_nonzero_u128(w.extract_u128()?, err)?;
    let quo = mul_xy_addsub_z_div_u128(
        x.extract_u128()?,
        y.extract_u128()?,
        z.extract_u128()?,
        div,
        true,
        round,
        err,
    )?;
    cast_uint_result4(x, quo, op, x, y, z, w)
}

fn mulsubdiv_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    w: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip4(op, x, y, z, w));
    let div = require_nonzero_u128(w.extract_u128()?, err)?;
    let quo = mul_xy_addsub_z_div_u128(
        x.extract_u128()?,
        y.extract_u128()?,
        z.extract_u128()?,
        div,
        false,
        round,
        err,
    )?;
    cast_uint_result4(x, quo, op, x, y, z, w)
}

fn mul3div_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    w: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip4(op, x, y, z, w));
    let div = require_nonzero_u128(w.extract_u128()?, err)?;
    let (hi, lo) = mul_wide_u128(x.extract_u128()?, y.extract_u128()?);
    let (hi, lo) = mul_u256_u128_to_u256_checked(hi, lo, z.extract_u128()?).ok_or_else(err)?;
    let quo = div_u256_by_u128_with_round(hi, lo, div, round, err)?;
    cast_uint_result4(x, quo, op, x, y, z, w)
}

fn devscaled_with_round_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    let reference = y.extract_u128()?;
    let scale = z.extract_u128()?;
    let (quo, rem) = scaled_abs_diff_div_u128(x.extract_u128()?, reference, scale).ok_or_else(err)?;
    let out = round_quot_u128_with_policy(quo, rem, reference, round, err)?;
    cast_uint_result3(x, out, op, x, y, z)
}

fn withinbps_checked(x: &Value, y: &Value, z: &Value, w: &Value) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip4("within_bps", x, y, z, w));
    let value = x.extract_u128()?;
    let reference = y.extract_u128()?;
    let tolerance = z.extract_u128()?;
    let scale = w.extract_u128()?;
    if reference == 0 || scale == 0 {
        return Err(err());
    }
    if tolerance > scale {
        return Err(err());
    }
    let diff = value.abs_diff(reference);
    let (lhs_hi, lhs_lo) = mul_wide_u128(diff, scale);
    let (rhs_hi, rhs_lo) = mul_wide_u128(reference, tolerance);
    Ok(Value::Bool(cmp_u256(lhs_hi, lhs_lo, rhs_hi, rhs_lo).is_le()))
}

fn crossmul_pred_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    w: &Value,
    kernel: FinKernel,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip4(op, x, y, z, w));
    let (lhs_hi, lhs_lo) = mul_wide_u128(x.extract_u128()?, y.extract_u128()?);
    let (rhs_hi, rhs_lo) = mul_wide_u128(z.extract_u128()?, w.extract_u128()?);
    let ord = cmp_u256(lhs_hi, lhs_lo, rhs_hi, rhs_lo);
    let out = match kernel {
        FinKernel::CrossLte => ord.is_le(),
        FinKernel::CrossGte => ord.is_ge(),
        FinKernel::CrossEq => ord.is_eq(),
        _ => return Err(err()),
    };
    Ok(Value::Bool(out))
}

fn wavg2_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    w: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip4(op, x, y, z, w));
    let lhs = x.extract_u128()?;
    let rhs = z.extract_u128()?;
    let wx = y.extract_u128()?;
    let wy = w.extract_u128()?;
    let (den_hi, den_lo) = add_u256_u128(0, wx, wy).ok_or_else(err)?;
    if den_hi == 0 && den_lo == 0 {
        return Err(err());
    }
    if lhs == rhs {
        return cast_uint_result4(x, lhs, op, x, y, z, w);
    }
    let (base, diff, diff_weight) = if lhs < rhs {
        (lhs, rhs - lhs, wy)
    } else {
        (rhs, lhs - rhs, wx)
    };
    let (part_hi, part_lo) = mul_wide_u128(diff, diff_weight);
    let part = div_u256_by_u129_with_round(part_hi, part_lo, den_hi, den_lo, round, base, err)?;
    let out = base.checked_add(part).ok_or_else(err)?;
    cast_uint_result4(x, out, op, x, y, z, w)
}

fn lerp_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    w: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip4(op, x, y, z, w));
    let start = x.extract_u128()?;
    let end = y.extract_u128()?;
    let weight = z.extract_u128()?;
    let base = w.extract_u128()?;
    if base == 0 || weight > base {
        return Err(err());
    }
    let left_weight = base - weight;
    let (lhs_hi, lhs_lo) = mul_wide_u128(start, left_weight);
    let (rhs_hi, rhs_lo) = mul_wide_u128(end, weight);
    let (num_hi, num_lo) = add_u256(lhs_hi, lhs_lo, rhs_hi, rhs_lo).ok_or_else(err)?;
    let quo = div_u256_by_u128_with_round(num_hi, num_lo, base, round, err)?;
    cast_uint_result4(x, quo, op, x, y, z, w)
}

// ---------------------------------------------------------------------------
// XLG / XOP local in-place faces (old operand.rs + lgc fns)
// ---------------------------------------------------------------------------

pub(crate) fn lgc_equal_bool(x: &Value, y: &Value) -> VmrtRes<bool> {
    vmwire::rt::value::value_content_eq(x, y)
}

fn lgc_ord_cmp<F: FnOnce(u128, u128) -> bool>(x: &Value, y: &Value, f: F) -> VmrtRes<Value> {
    if !x.is_uint() || !y.is_uint() {
        return itr_err_fmt!(
            ItrErrCode::Arithmetic,
            "ordered compare only supports uint operands, got {:?} and {:?}",
            x,
            y
        );
    }
    let lx = x.extract_u128()?;
    let ry = y.extract_u128()?;
    Ok(Value::Bool(f(lx, ry)))
}

/// Old `value_compare_fee` (the XLG Eq/Ne and EQ/NE `stack_cmp` face):
/// containers pay the header per compared level, scalars pay their dup
/// sizes. Map levels additionally pay each compared key's raw byte length.
pub(crate) fn value_compare_fee(lhs: &Value, rhs: &Value, container_header_fee: usize) -> usize {
    match (lhs, rhs) {
        (Value::Tuple(l), Value::Tuple(r)) => tuple_compare_fee(l, r, container_header_fee),
        (Value::Compo(l), Value::Compo(r)) => compo_compare_fee(l, r, container_header_fee),
        _ => lhs.dup_size().saturating_add(rhs.dup_size()),
    }
}

fn compo_compare_fee(
    l: &vmwire::rt::CompoItem,
    r: &vmwire::rt::CompoItem,
    container_header_fee: usize,
) -> usize {
    if l == r {
        return container_header_fee;
    }
    let l_list = l.with_list(|lv| Ok(lv.clone()));
    let r_list = r.with_list(|rv| Ok(rv.clone()));
    match (l_list, r_list) {
        (Ok(lv), Ok(rv)) => {
            if lv.len() != rv.len() {
                return container_header_fee;
            }
            let mut fee = container_header_fee;
            for (a, b) in lv.iter().zip(rv.iter()) {
                fee = fee.saturating_add(value_compare_fee(a, b, container_header_fee));
                if fee == usize::MAX {
                    break;
                }
            }
            return fee;
        }
        (Err(_), Err(_)) => {}
        _ => return container_header_fee,
    }
    let Ok(lm) = l.with_map(|m| Ok(m.clone())) else {
        return container_header_fee;
    };
    let Ok(rm) = r.with_map(|m| Ok(m.clone())) else {
        return container_header_fee;
    };
    if lm.len() != rm.len() {
        return container_header_fee;
    }
    let mut fee = container_header_fee;
    for (key, lval) in lm.iter() {
        fee = fee.saturating_add(key.len());
        if fee == usize::MAX {
            break;
        }
        let Some(rval) = rm.get(key) else {
            break;
        };
        fee = fee.saturating_add(value_compare_fee(lval, rval, container_header_fee));
        if fee == usize::MAX {
            break;
        }
    }
    fee
}
fn tuple_compare_fee(l: &TupleItem, r: &TupleItem, container_header_fee: usize) -> usize {
    if l.ptr_eq(r) {
        return container_header_fee;
    }
    if l.len() != r.len() {
        return container_header_fee;
    }
    let mut fee = container_header_fee;
    for (a, b) in l.as_slice().iter().zip(r.as_slice().iter()) {
        fee = fee.saturating_add(value_compare_fee(a, b, container_header_fee));
        if fee == usize::MAX {
            break;
        }
    }
    fee
}

/// Old `local_logic` (XLG): stack top is rhs, `local[idx]` is lhs; the
/// result overwrites the stack top.
pub(crate) fn local_logic(mark: u8, slot: &mut Value, value: &mut Value) -> VmrtRes<()> {
    let (opt, _idx) = vmwire::rt::decode_local_logic_mark(mark);
    let out = match opt {
        vmwire::rt::LxLg::And => {
            let lx = slot.extract_bool()?;
            let ry = value.extract_bool()?;
            Value::Bool(lx && ry)
        }
        vmwire::rt::LxLg::Or => {
            let lx = slot.extract_bool()?;
            let ry = value.extract_bool()?;
            Value::Bool(lx || ry)
        }
        vmwire::rt::LxLg::Eq => Value::Bool(lgc_equal_bool(slot, value)?),
        vmwire::rt::LxLg::Ne => Value::Bool(!lgc_equal_bool(slot, value)?),
        vmwire::rt::LxLg::Gt => lgc_ord_cmp(slot, value, |l, r| l > r)?,
        vmwire::rt::LxLg::Ge => lgc_ord_cmp(slot, value, |l, r| l >= r)?,
        vmwire::rt::LxLg::Lt => lgc_ord_cmp(slot, value, |l, r| l < r)?,
        vmwire::rt::LxLg::Le => lgc_ord_cmp(slot, value, |l, r| l <= r)?,
    };
    *value = out;
    Ok(())
}

/// Old `local_operand` (XOP): stack top is rhs, `local[idx]` is lhs; the
/// result stays in `local[idx]`. Arithmetic semantics are the plain
/// checked binops (no width normalization beyond `arithmetic_args2`).
pub(crate) fn local_operand(mark: u8, slot: &mut Value, value: &mut Value) -> VmrtRes<()> {
    let (opt, _idx) = vmwire::rt::decode_local_operand_mark(mark);
    let (lx, ry) = Value::arithmetic_args2(slot, value)?;
    let v = match opt {
        vmwire::rt::LxOp::Add => ahmtdo(lx, ry, |a, b| a.checked_add(b), "add")?,
        vmwire::rt::LxOp::Sub => ahmtdo(lx, ry, |a, b| a.checked_sub(b), "sub")?,
        vmwire::rt::LxOp::Mul => ahmtdo(lx, ry, |a, b| a.checked_mul(b), "mul")?,
        vmwire::rt::LxOp::Div => ahmtdo(lx, ry, |a, b| a.checked_div(b), "div")?,
    };
    *slot = v;
    Ok(())
}

fn ahmtdo(x: Value, y: Value, op: impl FnOnce(u128, u128) -> Option<u128>, tip: &str) -> VmrtRes<Value> {
    let out = op(x.extract_u128()?, y.extract_u128()?)
        .ok_or_else(|| ItrErr::new(ItrErrCode::Arithmetic, &check_tip(tip, &x, &y)))?;
    cast_uint_like_sample(&x, out, || {
        ItrErr::new(ItrErrCode::Arithmetic, &check_tip(tip, &x, &y))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One rounding vector per FinRoundPolicy through the DIV kernel faces
    /// (7 / 2 = 3.5):
    /// Exact faults, Floor 3, Ceil 4, HalfUp 4 (rem 1 >= threshold 1),
    /// HalfEven 4 (rem == d/2 and quo 3 is odd -> 4).
    #[test]
    fn div_rounding_vectors_per_policy() {
        let x = Value::U64(7);
        let y = Value::U64(2);
        let cases = [
            (FinRoundPolicy::Exact, None),
            (FinRoundPolicy::Floor, Some(3u64)),
            (FinRoundPolicy::Ceil, Some(4u64)),
            (FinRoundPolicy::HalfUp, Some(4u64)),
            (FinRoundPolicy::HalfEven, Some(4u64)),
        ];
        for (round, want) in cases {
            let got = div_with_round_checked(&x, &y, round, "div");
            match want {
                Some(v) => assert_eq!(got.unwrap(), Value::U64(v), "{round:?}"),
                None => assert_eq!(got.unwrap_err().0, ItrErrCode::Arithmetic, "{round:?}"),
            }
        }
        // HalfEven ties-to-even: 5 / 2 = 2.5 -> quo 2 is even -> stays 2.
        let got = div_with_round_checked(&Value::U64(5), &Value::U64(2), FinRoundPolicy::HalfEven, "div");
        assert_eq!(got.unwrap(), Value::U64(2));
        // HalfUp rounds 2.5 up to 3 (rem 1 >= threshold 1).
        let got = div_with_round_checked(&Value::U64(5), &Value::U64(2), FinRoundPolicy::HalfUp, "div");
        assert_eq!(got.unwrap(), Value::U64(3));
    }

    /// The family dispatchers through real catalog rows.
    #[test]
    fn family_dispatch_rows() {
        use vmwire::rt::fin_spec_lookup;
        let spec = |f, id| fin_spec_lookup(f, id).unwrap();
        // FIN2/9 sat_add saturates at the width.
        assert_eq!(
            fin2_checked(
                spec(vmwire::rt::Bytecode::FIN2, 9),
                &Value::U8(250),
                &Value::U8(10)
            )
            .unwrap(),
            Value::U8(255)
        );
        // FIN3/22 u64_mad: base width face.
        assert_eq!(
            fin3_checked(
                spec(vmwire::rt::Bytecode::FIN3, 22),
                &Value::U64(10),
                &Value::U64(3),
                &Value::U64(4)
            )
            .unwrap(),
            Value::U64(22)
        );
        // FIN4/0 mul_add_div_exact with remainder faults: (6*7+2)/4 = 11.
        assert_eq!(
            fin4_checked(
                spec(vmwire::rt::Bytecode::FIN4, 0),
                &Value::U64(6),
                &Value::U64(7),
                &Value::U64(2),
                &Value::U64(4)
            )
            .unwrap(),
            Value::U64(11)
        );
        assert_eq!(
            fin4_checked(
                spec(vmwire::rt::Bytecode::FIN4, 0),
                &Value::U64(1),
                &Value::U64(1),
                &Value::U64(1),
                &Value::U64(4)
            )
            .unwrap_err()
            .0,
            ItrErrCode::Arithmetic
        );
        // FINP4/1 cross_lte on wide products: x*y <= z*w.
        // 3*5=15 vs 2*7=14 -> false; 3*5=15 vs 3*5=15 -> true.
        assert_eq!(
            finp4_checked(
                spec(vmwire::rt::Bytecode::FINP4, 1),
                &Value::U128(3),
                &Value::U128(5),
                &Value::U128(2),
                &Value::U128(7)
            )
            .unwrap(),
            Value::Bool(false)
        );
        assert_eq!(
            finp4_checked(
                spec(vmwire::rt::Bytecode::FINP4, 1),
                &Value::U128(3),
                &Value::U128(5),
                &Value::U128(5),
                &Value::U128(3)
            )
            .unwrap(),
            Value::Bool(true)
        );
        // FINPOW3/0 rpow_half_up: 1.02^N shape (basis 102, base 100).
        assert_eq!(
            finpow3_checked(
                spec(vmwire::rt::Bytecode::FINPOW3, 0),
                &Value::U64(102),
                &Value::U64(2),
                &Value::U64(100)
            )
            .unwrap(),
            Value::U64(104)
        );
    }
}

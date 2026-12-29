//! Apply the requested rounding rule to checked arithmetic results.

use crate::math::{
    add_u256, add_u256_u128, cast_uint_like_sample, check_tip, check_tip3, check_tip4, cmp_u256,
    div_u256_by_u128_to_u128, div_u256_by_u129_to_u128, mul_wide_u128, sub_u256_u128,
};
use vmwire::rt::value::Value;
use vmwire::rt::{FinRoundPolicy, ItrErr, ItrErrCode, VmrtRes};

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

pub fn round_quot_u128_with_policy(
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

pub fn div_u256_by_u129_with_round(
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

pub(super) fn mul_div_half_up(
    lhs: u128,
    rhs: u128,
    d: u128,
    op: &str,
    x: &Value,
    y: &Value,
    z: &Value,
) -> VmrtRes<u128> {
    let (hi, lo) = mul_wide_u128(lhs, rhs);
    round_half_up_div_u256_by_u128(hi, lo, d, op, x, y, z)
}

pub(super) fn mul_xy_addsub_z_div_u128(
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

pub(super) fn isqrt_u256_floor(hi: u128, lo: u128) -> u128 {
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

pub(super) fn scaled_abs_diff_div_u128(
    x: u128,
    reference: u128,
    scale: u128,
) -> Option<(u128, u128)> {
    if reference == 0 || scale == 0 {
        return None;
    }
    let diff = x.abs_diff(reference);
    let (hi, lo) = mul_wide_u128(diff, scale);
    div_u256_by_u128_to_u128(hi, lo, reference)
}

pub(super) fn cast_uint_result2(
    sample: &Value,
    out: u128,
    op: &str,
    x: &Value,
    y: &Value,
) -> VmrtRes<Value> {
    cast_uint_like_sample(sample, out, || {
        ItrErr::new(ItrErrCode::Arithmetic, &check_tip(op, x, y))
    })
}

pub(crate) fn cast_uint_result3(
    sample: &Value,
    out: u128,
    op: &str,
    x: &Value,
    y: &Value,
    z: &Value,
) -> VmrtRes<Value> {
    cast_uint_like_sample(sample, out, || {
        ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z))
    })
}

pub(super) fn cast_uint_result4(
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

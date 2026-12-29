//! Multi-operand financial formulas and ratio comparisons.

use super::cast_uint_result3;
use super::rounding::{
    cast_uint_result4, div_u256_by_u128_with_round, div_u256_by_u129_with_round,
    mul_xy_addsub_z_div_u128, round_quot_u128_with_policy, scaled_abs_diff_div_u128,
};
use crate::math::{
    add_u256, add_u256_u128, check_tip3, check_tip4, cmp_u256, mul_u256_u128_to_u256_checked,
    mul_wide_u128, require_nonzero_u128,
};
use vmwire::rt::value::Value;
use vmwire::rt::{FinKernel, FinRoundPolicy, ItrErr, ItrErrCode, VmrtRes};

pub(super) fn muladddiv_checked(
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

pub(super) fn mulsubdiv_checked(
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

pub(super) fn mul3div_checked(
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

pub(super) fn devscaled_with_round_checked(
    x: &Value,
    y: &Value,
    z: &Value,
    round: FinRoundPolicy,
    op: &'static str,
) -> VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3(op, x, y, z));
    let reference = y.extract_u128()?;
    let scale = z.extract_u128()?;
    let (quo, rem) =
        scaled_abs_diff_div_u128(x.extract_u128()?, reference, scale).ok_or_else(err)?;
    let out = round_quot_u128_with_policy(quo, rem, reference, round, err)?;
    cast_uint_result3(x, out, op, x, y, z)
}

pub(super) fn withinbps_checked(x: &Value, y: &Value, z: &Value, w: &Value) -> VmrtRes<Value> {
    let err = || {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &check_tip4("within_bps", x, y, z, w),
        )
    };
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
    Ok(Value::Bool(
        cmp_u256(lhs_hi, lhs_lo, rhs_hi, rhs_lo).is_le(),
    ))
}

pub(super) fn crossmul_pred_checked(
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

pub(super) fn wavg2_checked(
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

pub(super) fn lerp_checked(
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

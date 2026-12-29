//! Dispatch FIN operations by kernel and operand count. The instruction selects the
//! rounding policy.

use compound::{
    crossmul_pred_checked, devscaled_with_round_checked, lerp_checked, mul3div_checked,
    muladddiv_checked, mulsubdiv_checked, wavg2_checked, withinbps_checked,
};
use scalar::{
    mul_shr_impl, muldiv_den_addsub_checked, quantize_with_round_checked, rpow_checked,
    saturating_uint_add, saturating_uint_sub, scaled_addsub_checked, sqrtmul_with_round_checked,
    u64_mad_checked,
};
use vmwire::rt::value::Value;
use vmwire::rt::{itr_err_fmt, FinKernel, FinRoundPolicy, FinSpec, ItrErrCode, VmrtRes};

mod compound;

mod rounding;
pub use rounding::{div_u256_by_u129_with_round, round_quot_u128_with_policy};
mod scalar;

pub(crate) use rounding::cast_uint_result3;
pub(crate) use scalar::{div_with_round_checked, muldiv_with_round_checked};

fn invalid_fin_spec(spec: FinSpec) -> VmrtRes<Value> {
    itr_err_fmt!(
        ItrErrCode::InstParamsErr,
        "invalid fin spec {} ({:?}, round {:?})",
        spec.name,
        spec.kernel,
        spec.round
    )
}

pub fn fin2_checked(spec: FinSpec, x: &Value, y: &Value) -> VmrtRes<Value> {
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

pub fn fin3_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    let round = spec.round_or_exact();
    match spec.kernel {
        FinKernel::MulDiv | FinKernel::ScaledDiv => {
            muldiv_with_round_checked(x, y, z, round, spec.name)
        }
        FinKernel::DevScaled => devscaled_with_round_checked(x, y, z, round, spec.name),
        FinKernel::ScaledAdd => scaled_addsub_checked(x, y, z, true, round, spec.name),
        FinKernel::ScaledSub => scaled_addsub_checked(x, y, z, false, round, spec.name),
        FinKernel::MulShr if round == FinRoundPolicy::Floor => {
            mul_shr_impl(x, y, z, spec.name, false)
        }
        FinKernel::MulShr if round == FinRoundPolicy::Ceil => {
            mul_shr_impl(x, y, z, spec.name, true)
        }
        FinKernel::MulDivDenAdd => muldiv_den_addsub_checked(x, y, z, true, round, spec.name),
        FinKernel::MulDivDenSub => muldiv_den_addsub_checked(x, y, z, false, round, spec.name),
        FinKernel::U64Mad => u64_mad_checked(x, y, z),
        _ => invalid_fin_spec(spec),
    }
}

pub fn fin4_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value, w: &Value) -> VmrtRes<Value> {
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

pub fn finp3_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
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

pub fn finp4_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value, w: &Value) -> VmrtRes<Value> {
    match spec.kernel {
        FinKernel::WithinBps => withinbps_checked(x, y, z, w),
        FinKernel::CrossLte | FinKernel::CrossGte | FinKernel::CrossEq => {
            crossmul_pred_checked(x, y, z, w, spec.kernel, spec.name)
        }
        _ => invalid_fin_spec(spec),
    }
}

pub fn finpow3_checked(spec: FinSpec, x: &Value, y: &Value, z: &Value) -> VmrtRes<Value> {
    match spec.kernel {
        FinKernel::RPow => rpow_checked(x, y, z),
        _ => invalid_fin_spec(spec),
    }
}

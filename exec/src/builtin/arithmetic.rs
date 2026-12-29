//! Dispatch checked arithmetic and FIN instructions on stack operands.

use crate::Work;
use crate::{LocalCost, Prices};

use crate::math::scalar::{
    check_tip3, checked_binary, clamp_checked, dec_checked, inc_checked, require_nonzero_u128,
    sqrt_floor_checked, sqrt_up_checked,
};
use crate::math::wide::{add_mod_u128, mul_mod_u128, mul_xy_addsub_z_fit_u128};
use vmwire::rt::{itr_err_code, Bytecode, FinRoundPolicy, ItrErr, ItrErrCode, Value};

fn binop_arithmetic<F>(frame: &mut Work, f: F) -> vmwire::rt::VmrtRes<()>
where
    F: FnOnce(&Value, &Value) -> vmwire::rt::VmrtRes<Value>,
{
    let y = frame.pop()?;
    let x = frame.peek()?;
    let (lx, ry) = Value::arithmetic_args2(x, &y)?;
    let v = f(&lx, &ry)?;
    *x = v;
    Ok(())
}

fn triop_arithmetic<F>(frame: &mut Work, f: F) -> vmwire::rt::VmrtRes<()>
where
    F: FnOnce(&Value, &Value, &Value) -> vmwire::rt::VmrtRes<Value>,
{
    let z = frame.pop()?;
    let y = frame.pop()?;
    let x = frame.peek()?;
    let (lx, my, rz) = Value::arithmetic_args3(x, &y, &z)?;
    let v = f(&lx, &my, &rz)?;
    *x = v;
    Ok(())
}

/// The U64Mad kernel checks against the ORIGINAL base
/// width, not the common width (its result width IS the base operand).
fn triop_fin(frame: &mut Work, spec: vmwire::rt::FinSpec) -> vmwire::rt::VmrtRes<()> {
    if spec.kernel != vmwire::rt::FinKernel::U64Mad {
        return triop_arithmetic(frame, |x, y, z| crate::finance::fin3_checked(spec, x, y, z));
    }
    let z = frame.pop()?;
    let y = frame.pop()?;
    let x = frame.peek()?;
    let result = crate::finance::fin3_checked(
        spec,
        &x.to_uint_value()?,
        &y.to_uint_value()?,
        &z.to_uint_value()?,
    )?;
    *x = result;
    Ok(())
}

fn quadop_arithmetic<F>(frame: &mut Work, f: F) -> vmwire::rt::VmrtRes<()>
where
    F: FnOnce(&Value, &Value, &Value, &Value) -> vmwire::rt::VmrtRes<Value>,
{
    let w = frame.pop()?;
    let z = frame.pop()?;
    let y = frame.pop()?;
    let x = frame.peek()?;
    // The stack is laid out in call order: x is the first argument and w
    // is the fourth. Pop order is reversed, but the FIN helpers all use
    // source order for both their arithmetic and diagnostics.
    let (lx, my, rz, qw) = Value::arithmetic_args4(x, &y, &z, &w)?;
    let v = f(&lx, &my, &rz, &qw)?;
    *x = v;
    Ok(())
}

pub(super) fn execute(
    inst: Bytecode,
    code: &[u8],
    frame: &mut Work,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        ADD | SUB | MUL | DIV | MOD | POW | MAX | MIN | ABSDIFF => {
            binop_arithmetic(frame, |x, y| checked_binary(inst, x, y))?;
        }
        SQRT => {
            let x = frame.peek()?;
            let xc = x.clone();
            let v = sqrt_floor_checked(&xc)?;
            *x = v;
        }
        SQRTUP => {
            let x = frame.peek()?;
            let xc = x.clone();
            let v = sqrt_up_checked(&xc)?;
            *x = v;
        }
        CLAMP => {
            triop_arithmetic(frame, clamp_checked)?;
        }
        INC => {
            let n = frame.read_u8(code)?;
            let x = frame.peek()?;
            inc_checked(x, n)?;
        }
        DEC => {
            let n = frame.read_u8(code)?;
            let x = frame.peek()?;
            dec_checked(x, n)?;
        }

        ADDMOD => {
            triop_arithmetic(frame, |x, y, z| {
                let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("add_mod", x, y, z));
                let a = x.extract_u128()?;
                let b = y.extract_u128()?;
                let m = require_nonzero_u128(z.extract_u128()?, err)?;
                let out = add_mod_u128(a, b, m);
                crate::finance::cast_uint_result3(x, out, "add_mod", x, y, z)
            })?;
        }
        MULMOD => {
            triop_arithmetic(frame, |x, y, z| {
                let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("mul_mod", x, y, z));
                let m = require_nonzero_u128(z.extract_u128()?, err)?;
                let out = mul_mod_u128(x.extract_u128()?, y.extract_u128()?, m);
                crate::finance::cast_uint_result3(x, out, "mul_mod", x, y, z)
            })?;
        }
        MULADD => {
            triop_arithmetic(frame, |x, y, z| {
                let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("mul_add", x, y, z));
                let lo = mul_xy_addsub_z_fit_u128(
                    x.extract_u128()?,
                    y.extract_u128()?,
                    z.extract_u128()?,
                    true,
                    err,
                )?;
                crate::finance::cast_uint_result3(x, lo, "mul_add", x, y, z)
            })?;
        }
        MULSUB => {
            triop_arithmetic(frame, |x, y, z| {
                let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("mul_sub", x, y, z));
                let lo = mul_xy_addsub_z_fit_u128(
                    x.extract_u128()?,
                    y.extract_u128()?,
                    z.extract_u128()?,
                    false,
                    err,
                )?;
                crate::finance::cast_uint_result3(x, lo, "mul_sub", x, y, z)
            })?;
        }
        DIVUP => {
            binop_arithmetic(frame, |x, y| {
                crate::finance::div_with_round_checked(x, y, FinRoundPolicy::Ceil, "div_up")
            })?;
        }
        // An exact division faults if there is a remainder.
        DIVEXACT => {
            binop_arithmetic(frame, |x, y| {
                crate::finance::div_with_round_checked(x, y, FinRoundPolicy::Exact, "div_exact_op")
            })?;
        }
        MULDIV => {
            triop_arithmetic(frame, |x, y, z| {
                crate::finance::muldiv_with_round_checked(x, y, z, FinRoundPolicy::Floor, "mul_div")
            })?;
        }
        MULDIVUP => {
            triop_arithmetic(frame, |x, y, z| {
                crate::finance::muldiv_with_round_checked(
                    x,
                    y,
                    z,
                    FinRoundPolicy::Ceil,
                    "mul_div_up",
                )
            })?;
        }
        FIN2 => {
            let spec = vmwire::rt::fin_spec_lookup(Bytecode::FIN2, frame.read_u8(code)?)?;
            binop_arithmetic(frame, |x, y| crate::finance::fin2_checked(spec, x, y))?;
        }
        FIN3 => {
            let spec = vmwire::rt::fin_spec_lookup(Bytecode::FIN3, frame.read_u8(code)?)?;
            triop_fin(frame, spec)?;
        }
        FINPOW3 => {
            let spec = vmwire::rt::fin_spec_lookup(Bytecode::FINPOW3, frame.read_u8(code)?)?;
            // Price exponentiation by the bit width of the exponent just below the
            // top operand.
            let exp_bits = if frame.ops.len() >= 3 {
                let idx = frame.ops.len() - 2;
                match frame
                    .ops
                    .get(idx)
                    .filter(|v| v.is_uint())
                    .and_then(|v| v.extract_u128().ok())
                {
                    Some(exp) if exp > 0 => (u128::BITS - exp.leading_zeros()) as i64,
                    _ => 0,
                }
            } else {
                0
            };
            step_gas.compute(gst.rpow_extra(exp_bits));
            triop_arithmetic(frame, |x, y, z| {
                crate::finance::finpow3_checked(spec, x, y, z)
            })?;
        }
        FIN4 => {
            let spec = vmwire::rt::fin_spec_lookup(Bytecode::FIN4, frame.read_u8(code)?)?;
            quadop_arithmetic(frame, |x, y, z, w| {
                crate::finance::fin4_checked(spec, x, y, z, w)
            })?;
        }
        FINP3 => {
            let spec = vmwire::rt::fin_spec_lookup(Bytecode::FINP3, frame.read_u8(code)?)?;
            triop_arithmetic(frame, |x, y, z| {
                crate::finance::finp3_checked(spec, x, y, z)
            })?;
        }
        FINP4 => {
            let spec = vmwire::rt::fin_spec_lookup(Bytecode::FINP4, frame.read_u8(code)?)?;
            quadop_arithmetic(frame, |x, y, z, w| {
                crate::finance::finp4_checked(spec, x, y, z, w)
            })?;
        }

        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

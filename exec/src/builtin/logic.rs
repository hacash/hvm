//! Compare stack values and apply boolean and bitwise operations.

use crate::Work;
use crate::{LocalCost, Prices};

use crate::math::scalar::cast_uint_like_sample;
use vmwire::rt::uint;
use vmwire::rt::{itr_err_code, itr_err_fmt, Bytecode, ItrErr, ItrErrCode, Value};

pub(super) fn ordered_error(x: impl std::fmt::Debug, y: impl std::fmt::Debug) -> ItrErr {
    ItrErr::new(
        ItrErrCode::Arithmetic,
        &format!("ordered compare only supports uint operands, got {x:?} and {y:?}"),
    )
}

/// XLG and the stack instructions share truthiness, equality and ordering.
/// Keep the two caller-specific error renderings and gas charges at dispatch.
pub(super) fn logical_pair(
    op: Bytecode,
    x: &Value,
    y: &Value,
    bad_order: impl FnOnce() -> ItrErr,
) -> vmwire::rt::VmrtRes<Value> {
    use Bytecode::*;
    let out = match op {
        AND | OR => {
            // Both operands must be checked, even if the first determines the result.
            let lhs = x.extract_bool()?;
            let rhs = y.extract_bool()?;
            if op == AND {
                lhs && rhs
            } else {
                lhs || rhs
            }
        }
        EQ | NEQ => x.content_eq(y)? == (op == EQ),
        LT | GT | LE | GE => {
            if !x.is_uint() || !y.is_uint() {
                return Err(bad_order());
            }
            uint::evaluate(op, 128, x.extract_u128()?, y.extract_u128()?).ok_or_else(bad_order)?
                != 0
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    };
    Ok(Value::Bool(out))
}

fn bit_operation(op: Bytecode, x: &Value, y: &Value) -> vmwire::rt::VmrtRes<Value> {
    let bad_operands = || {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &format!(
                "cannot do bit ops between {:?} and {:?}",
                x.render(),
                y.render()
            ),
        )
    };
    let mut sample = x.clone();
    let (bits, rhs) = if uint::width_rule(op) == Some(uint::WidthRule::Left) {
        // Read the count first, before validating the left tag, as the
        // failure order and codes are observable by callers.
        let count = y.extract_u128()?;
        let bits = x.ty().uint_bits().ok_or_else(bad_operands)?;
        if !uint::valid_shift_count(bits.into(), count) {
            return itr_err_fmt!(
                ItrErrCode::Arithmetic,
                "shift amount {} overflows width {}",
                count,
                bits
            );
        }
        (bits, count)
    } else {
        let bits = uint::common_type(x.ty(), y.ty())
            .and_then(|ty| ty.uint_bits())
            .ok_or_else(bad_operands)?;
        if x.ty().uint_bits() != Some(bits) {
            sample.cast_width(bits)?;
        }
        (bits, y.extract_u128()?)
    };
    let out = uint::evaluate(op, bits.into(), x.extract_u128()?, rhs).ok_or_else(bad_operands)?;
    cast_uint_like_sample(&sample, out, bad_operands)
}

pub(super) fn execute(
    inst: Bytecode,
    frame: &mut Work,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        AND | OR | EQ | NEQ | LT | GT | LE | GE => {
            if matches!(inst, EQ | NEQ) && frame.ops.len() >= 2 {
                let n = frame.ops.len();
                let bsz = crate::value_compare_fee(
                    &frame.ops[n - 2],
                    &frame.ops[n - 1],
                    gst.container_cmp_header,
                );
                step_gas.resource(gst.stack_cmp(bsz));
            }
            let y = frame.pop()?;
            let x = frame.peek()?;
            *x = logical_pair(inst, x, &y, || ordered_error(x.render(), y.render()))?;
        }
        NOT => {
            let x = frame.peek()?;
            let v = x.extract_bool()?;
            *x = Value::Bool(!v);
        }
        BSHR | BSHL | BXOR | BOR | BAND => {
            let y = frame.pop()?;
            let x = frame.peek()?;
            *x = bit_operation(inst, x, &y)?;
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

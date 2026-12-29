//! Integer validation, width conversion and arithmetic diagnostics.

use vmwire::rt::{itr_err_fmt, uint, Bytecode, ItrErr, ItrErrCode, Value};

pub(crate) fn check_tip(op: &str, x: &Value, y: &Value) -> String {
    format!("arithmetic {} check failed with {:?} and {:?}", op, x, y)
}

pub(crate) fn check_tip3(op: &str, x: &Value, y: &Value, z: &Value) -> String {
    format!(
        "arithmetic {} check failed with {:?}, {:?} and {:?}",
        op, x, y, z
    )
}

pub(crate) fn check_tip4(op: &str, x: &Value, y: &Value, z: &Value, w: &Value) -> String {
    format!(
        "arithmetic {} check failed with {:?}, {:?}, {:?} and {:?}",
        op, x, y, z, w
    )
}

pub(crate) fn cast_uint_like_sample(
    sample: &Value,
    out: u128,
    err: impl Fn() -> ItrErr,
) -> vmwire::rt::VmrtRes<Value> {
    Ok(match sample {
        Value::U8(..) => Value::U8(u8::try_from(out).map_err(|_| err())?),
        Value::U16(..) => Value::U16(u16::try_from(out).map_err(|_| err())?),
        Value::U32(..) => Value::U32(u32::try_from(out).map_err(|_| err())?),
        Value::U64(..) => Value::U64(u64::try_from(out).map_err(|_| err())?),
        Value::U128(..) => Value::U128(out),
        _ => return Err(err()),
    })
}

pub(crate) fn require_nonzero_u128(d: u128, err: impl Fn() -> ItrErr) -> vmwire::rt::VmrtRes<u128> {
    if d == 0 {
        Err(err())
    } else {
        Ok(d)
    }
}

/// Both stack arithmetic and XOP call this after arithmetic_args2.
/// Preserve the promoted operands for diagnostics and the result tag.
pub fn checked_binary(op: Bytecode, x: &Value, y: &Value) -> vmwire::rt::VmrtRes<Value> {
    use Bytecode::*;
    let err = || {
        let name = match op {
            ADD => "add",
            SUB => "sub",
            MUL => "mul",
            DIV => "div",
            MOD => "mod",
            POW => "pow",
            MAX => "max",
            MIN => "min",
            ABSDIFF => "absdiff",
            _ => return ItrErr::new(ItrErrCode::InstInvalid, "invalid binary operation"),
        };
        ItrErr::new(ItrErrCode::Arithmetic, &check_tip(name, x, y))
    };
    let bits = x.ty().uint_bits().ok_or_else(err)?;
    let out =
        uint::evaluate(op, bits.into(), x.extract_u128()?, y.extract_u128()?).ok_or_else(err)?;
    cast_uint_like_sample(x, out, err)
}

pub fn clamp_checked(x: &Value, y: &Value, z: &Value) -> vmwire::rt::VmrtRes<Value> {
    let err = || ItrErr::new(ItrErrCode::Arithmetic, &check_tip3("clamp", x, y, z));
    let xv = x.extract_u128()?;
    let lo = y.extract_u128()?;
    let hi = z.extract_u128()?;
    if lo > hi {
        return Err(err());
    }
    let out = xv.clamp(lo, hi);
    crate::finance::cast_uint_result3(x, out, "clamp", x, y, z)
}

pub fn sqrt_floor_checked(x: &Value) -> vmwire::rt::VmrtRes<Value> {
    let n = x.extract_u128()?;
    let out = n.isqrt();
    cast_uint_like_sample(x, out, || {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &format!("arithmetic sqrt check failed with {:?}", x),
        )
    })
}

pub fn sqrt_up_checked(x: &Value) -> vmwire::rt::VmrtRes<Value> {
    let n = x.extract_u128()?;
    let err = || {
        ItrErr::new(
            ItrErrCode::Arithmetic,
            &format!("arithmetic sqrt_up check failed with {:?}", x),
        )
    };
    let f = n.isqrt();
    let out = if n <= 1 {
        n
    } else if f.checked_mul(f) == Some(n) {
        f
    } else {
        f.checked_add(1).ok_or_else(err)?
    };
    cast_uint_like_sample(x, out, err)
}

pub fn inc_checked(x: &mut Value, n: u8) -> vmwire::rt::VmrtRes<()> {
    macro_rules! checked_inc {
        ($v:expr, $amount:expr) => {
            $v.checked_add($amount).ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::Arithmetic,
                    &format!("checked_add failed for {} and {}", *$v, n),
                )
            })?
        };
    }
    match x {
        Value::U8(v) => *v = checked_inc!(v, n),
        Value::U16(v) => *v = checked_inc!(v, n as u16),
        Value::U32(v) => *v = checked_inc!(v, n as u32),
        Value::U64(v) => *v = checked_inc!(v, n as u64),
        Value::U128(v) => *v = checked_inc!(v, n as u128),
        _ => return itr_err_fmt!(ItrErrCode::CastFail, "inst inc cannot cast {:?} to uint", x),
    }
    Ok(())
}

pub fn dec_checked(x: &mut Value, n: u8) -> vmwire::rt::VmrtRes<()> {
    macro_rules! checked_dec {
        ($v:expr, $amount:expr) => {
            $v.checked_sub($amount).ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::Arithmetic,
                    &format!("checked_sub failed for {} and {}", *$v, n),
                )
            })?
        };
    }
    match x {
        Value::U8(v) => *v = checked_dec!(v, n),
        Value::U16(v) => *v = checked_dec!(v, n as u16),
        Value::U32(v) => *v = checked_dec!(v, n as u32),
        Value::U64(v) => *v = checked_dec!(v, n as u64),
        Value::U128(v) => *v = checked_dec!(v, n as u128),
        _ => return itr_err_fmt!(ItrErrCode::CastFail, "inst dec cannot cast {:?} to uint", x),
    }
    Ok(())
}

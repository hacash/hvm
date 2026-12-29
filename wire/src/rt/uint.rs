//! Pure rules for binary unsigned operations. Callers decide how to
//! normalize values, account for gas and describe a failed check.
#[cfg(feature = "program")]
use super::Bytecode;
use super::ValueTy;

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum WidthRule {
    Common,
    Left,
    Boolean,
}

#[cfg(feature = "program")]
pub fn width_rule(op: Bytecode) -> Option<WidthRule> {
    use Bytecode::*;
    match op {
        ADD | SUB | MUL | DIV | MOD | POW | DIVUP | DIVEXACT | MAX | MIN | ABSDIFF | BAND | BOR
        | BXOR => Some(WidthRule::Common),
        BSHL | BSHR => Some(WidthRule::Left),
        EQ | NEQ | LT | GT | LE | GE => Some(WidthRule::Boolean),
        _ => None,
    }
}

pub fn common_type(left: ValueTy, right: ValueTy) -> Option<ValueTy> {
    Some(if left.uint_bits()? >= right.uint_bits()? {
        left
    } else {
        right
    })
}

pub fn natural_type(value: u128) -> ValueTy {
    match value.leading_zeros() {
        120.. => ValueTy::U8,
        112.. => ValueTy::U16,
        96.. => ValueTy::U32,
        64.. => ValueTy::U64,
        _ => ValueTy::U128,
    }
}

pub fn max_value(bits: u32) -> Option<u128> {
    match bits {
        8 | 16 | 32 | 64 | 128 => Some(u128::MAX >> (128 - bits)),
        _ => None,
    }
}

/// Check the full count before narrowing it, even on a 64-bit target.
pub fn valid_shift_count(bits: u32, count: u128) -> bool {
    count < u128::from(bits)
}

/// Evaluate operands at a resolved width. Comparisons return canonical
/// zero or one. A bad width, operand, opcode or arithmetic fault gives
/// None. In particular, only left shifts discard high bits.
#[inline]
#[cfg(feature = "program")]
pub fn evaluate(op: Bytecode, bits: u32, a: u128, b: u128) -> Option<u128> {
    use Bytecode::*;
    let max = max_value(bits)?;
    if a > max || b > max {
        return None;
    }
    let out = match op {
        ADD => a.checked_add(b)?,
        SUB => a.checked_sub(b)?,
        MUL => a.checked_mul(b)?,
        DIV => a.checked_div(b)?,
        MOD => a.checked_rem(b)?,
        DIVUP if b != 0 => a.div_ceil(b),
        DIVEXACT if b != 0 && a.is_multiple_of(b) => a / b,
        POW => a.checked_pow(u32::try_from(b).ok()?)?,
        MAX => a.max(b),
        MIN => a.min(b),
        ABSDIFF => a.abs_diff(b),
        BXOR => a ^ b,
        BOR => a | b,
        BAND => a & b,
        BSHL if valid_shift_count(bits, b) => (a << b) & max,
        BSHR if valid_shift_count(bits, b) => a >> b,
        EQ => u128::from(a == b),
        NEQ => u128::from(a != b),
        LT => u128::from(a < b),
        GT => u128::from(a > b),
        LE => u128::from(a <= b),
        GE => u128::from(a >= b),
        _ => return None,
    };
    (out <= max).then_some(out)
}

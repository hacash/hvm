//! Parse a decimal amount with optional unit suffix and checked scaling.

use super::arguments::{func_argv, func_bytes, func_u8};
use super::ascii::{
    ascii_to_lower, ascii_trim_range, make_tuple, reject_unknown_bits, ASCII_ERR_EMPTY,
    ASCII_ERR_FORMAT, ASCII_ERR_INVALID_CHAR, ASCII_ERR_OK,
};
use vmwire::rt::value::Value;
use vmwire::rt::{NativeFnEnv, NativeFunc, VmrtRes};

const ASCII_ERR_OVERFLOW: u16 = 5;
const DEC_FLAG_TRIM_ASCII_WS: u8 = 1 << 0;
const DEC_FLAG_ALLOW_EMPTY_AS_ZERO: u8 = 1 << 1;
const DEC_FLAG_ALLOW_DASH_AS_ZERO: u8 = 1 << 2;
pub(super) const DEC_FLAG_SUFFIX_CASE_INSENSITIVE: u8 = 1 << 3;
const DEC_FLAG_ALL: u8 = DEC_FLAG_TRIM_ASCII_WS
    | DEC_FLAG_ALLOW_EMPTY_AS_ZERO
    | DEC_FLAG_ALLOW_DASH_AS_ZERO
    | DEC_FLAG_SUFFIX_CASE_INSENSITIVE;

const DEC_UNIT_H100: u8 = 1 << 0;
pub(super) const DEC_UNIT_K1E3: u8 = 1 << 1;
pub(super) const DEC_UNIT_M1E6: u8 = 1 << 2;
const DEC_UNIT_B1E9: u8 = 1 << 3;
const DEC_UNIT_T1E12: u8 = 1 << 4;
const DEC_UNIT_ALL: u8 =
    DEC_UNIT_H100 | DEC_UNIT_K1E3 | DEC_UNIT_M1E6 | DEC_UNIT_B1E9 | DEC_UNIT_T1E12;

fn tuple_errno_u128(errno: u16, out: u128) -> VmrtRes<Value> {
    make_tuple(vec![Value::U16(errno), Value::U128(out)])
}

pub(super) fn ascii_u128_dec_unit(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::ascii_u128_dec_unit;
    let args = func_argv(argv, cty)?;
    let unit_mask = func_u8(&args[0], cty, "unit_mask")?;
    let flags = func_u8(&args[1], cty, "flags")?;
    let raw = func_bytes(&args[2], cty, "data")?;
    reject_unknown_bits(unit_mask, DEC_UNIT_ALL, "dec unit mask")?;
    reject_unknown_bits(flags, DEC_FLAG_ALL, "dec flags")?;

    let trim = flags & DEC_FLAG_TRIM_ASCII_WS != 0;
    let allow_empty = flags & DEC_FLAG_ALLOW_EMPTY_AS_ZERO != 0;
    let allow_dash = flags & DEC_FLAG_ALLOW_DASH_AS_ZERO != 0;
    let case_fold = flags & DEC_FLAG_SUFFIX_CASE_INSENSITIVE != 0;
    let data = if trim {
        ascii_trim_range(&raw)
    } else {
        raw.as_slice()
    };

    if data.is_empty() {
        return tuple_errno_u128(
            if allow_empty {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_EMPTY
            },
            0,
        );
    }
    if data == b"-" {
        return tuple_errno_u128(
            if allow_dash {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_INVALID_CHAR
            },
            0,
        );
    }

    let mut num = 0u128;
    let mut mul = 1u128;
    let mut seen_digit = false;
    let mut in_suffix = false;
    for &raw_ch in data {
        let ch = if case_fold {
            ascii_to_lower(raw_ch)
        } else {
            raw_ch
        };
        if ch.is_ascii_digit() {
            if in_suffix {
                return tuple_errno_u128(ASCII_ERR_FORMAT, 0);
            }
            seen_digit = true;
            let digit = (ch - b'0') as u128;
            num = match num.checked_mul(10).and_then(|v| v.checked_add(digit)) {
                Some(v) => v,
                None => return tuple_errno_u128(ASCII_ERR_OVERFLOW, 0),
            };
            continue;
        }
        in_suffix = true;
        let factor = match ch {
            b'h' if unit_mask & DEC_UNIT_H100 != 0 => 100u128,
            b'k' if unit_mask & DEC_UNIT_K1E3 != 0 => 1_000u128,
            b'm' if unit_mask & DEC_UNIT_M1E6 != 0 => 1_000_000u128,
            b'b' if unit_mask & DEC_UNIT_B1E9 != 0 => 1_000_000_000u128,
            b't' if unit_mask & DEC_UNIT_T1E12 != 0 => 1_000_000_000_000u128,
            _ => return tuple_errno_u128(ASCII_ERR_FORMAT, 0),
        };
        mul = match mul.checked_mul(factor) {
            Some(v) => v,
            None => return tuple_errno_u128(ASCII_ERR_OVERFLOW, 0),
        };
    }
    if !seen_digit {
        return tuple_errno_u128(ASCII_ERR_FORMAT, 0);
    }
    let out = match num.checked_mul(mul) {
        Some(v) => v,
        None => return tuple_errno_u128(ASCII_ERR_OVERFLOW, 0),
    };
    tuple_errno_u128(ASCII_ERR_OK, out)
}

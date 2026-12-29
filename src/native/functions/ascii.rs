//! Classify, validate and transform ASCII byte strings.

use super::arguments::{func_argv, func_bytes, func_u8};
use vmwire::rt::error::ItrErrCode;
use vmwire::rt::value::{TupleItem, Value};
use vmwire::rt::{itr_err_code, itr_err_fmt, NativeFnEnv, NativeFunc, SpaceCap, VmrtErr, VmrtRes};

pub(super) const ASCII_ERR_OK: u16 = 0;
pub(super) const ASCII_ERR_FORMAT: u16 = 1;
pub(super) const ASCII_ERR_INVALID_CHAR: u16 = 2;
pub(super) const ASCII_ERR_EMPTY: u16 = 3;
pub(super) const ASCII_ERR_DUP_KEY: u16 = 4;
pub(super) const ASCII_ERR_HEX_ODD: u16 = 6;
pub(super) const ASCII_ERR_SPACE_CAP: u16 = 7;

pub(super) const ASCII_CLASS_ALNUM: u8 = 1;
pub(super) const ASCII_CLASS_IDENT: u8 = 2;
const ASCII_CLASS_DEC: u8 = 3;
const ASCII_CLASS_HEX: u8 = 4;
const ASCII_CLASS_BASE58: u8 = 5;
const ASCII_CLASS_LOWER: u8 = 6;
const ASCII_CLASS_UPPER: u8 = 7;

pub(super) const TXT_FLAG_TRIM_ASCII_WS: u8 = 1 << 0;
const TXT_FLAG_ALLOW_EMPTY: u8 = 1 << 1;
const TXT_FLAG_ALLOW_DASH_AS_EMPTY: u8 = 1 << 2;
pub(super) const TXT_FLAG_TO_LOWER: u8 = 1 << 3;
const TXT_FLAG_TO_UPPER: u8 = 1 << 4;
const TXT_FLAG_ALL: u8 = TXT_FLAG_TRIM_ASCII_WS
    | TXT_FLAG_ALLOW_EMPTY
    | TXT_FLAG_ALLOW_DASH_AS_EMPTY
    | TXT_FLAG_TO_LOWER
    | TXT_FLAG_TO_UPPER;

pub(super) fn ascii_ws(ch: u8) -> bool {
    matches!(ch, b' ' | b'\t' | b'\n' | b'\r')
}

pub(super) fn ascii_to_lower(ch: u8) -> u8 {
    if ch.is_ascii_uppercase() {
        ch + 32
    } else {
        ch
    }
}

fn ascii_to_upper(ch: u8) -> u8 {
    if ch.is_ascii_lowercase() {
        ch - 32
    } else {
        ch
    }
}

fn ascii_is_base58(ch: u8) -> bool {
    matches!(ch, b'1'..=b'9')
        || matches!(ch, b'A'..=b'H')
        || matches!(ch, b'J'..=b'N')
        || matches!(ch, b'P'..=b'Z')
        || matches!(ch, b'a'..=b'k')
        || matches!(ch, b'm'..=b'z')
}

pub(super) fn class_byte_predicate(class_id: u8) -> VmrtRes<fn(u8) -> bool> {
    Ok(match class_id {
        ASCII_CLASS_ALNUM => |ch| ch.is_ascii_alphanumeric(),
        ASCII_CLASS_IDENT => |ch| ch.is_ascii_alphanumeric() || ch == b'_',
        ASCII_CLASS_DEC => |ch| ch.is_ascii_digit(),
        ASCII_CLASS_HEX => |ch| ch.is_ascii_hexdigit(),
        ASCII_CLASS_BASE58 => ascii_is_base58,
        ASCII_CLASS_LOWER => |ch| ch.is_ascii_lowercase(),
        ASCII_CLASS_UPPER => |ch| ch.is_ascii_uppercase(),
        _ => {
            return itr_err_fmt!(
                ItrErrCode::NativeFuncError,
                "unsupported ascii class {}",
                class_id
            )
        }
    })
}

pub(super) fn reject_unknown_bits(bits: u8, allowed: u8, what: &str) -> VmrtErr {
    // Policy errors (unknown flag/class/delimiter) are NativeFuncError.
    // Content errors return (U16 errno, payload).
    if bits & !allowed != 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii {} has unknown bits 0x{:02x}",
            what,
            bits
        );
    }
    Ok(())
}

pub(super) fn ascii_trim_range(buf: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = buf.len();
    while start < end && ascii_ws(buf[start]) {
        start += 1;
    }
    while end > start && ascii_ws(buf[end - 1]) {
        end -= 1;
    }
    &buf[start..end]
}

pub(super) fn make_tuple(items: Vec<Value>) -> VmrtRes<Value> {
    Ok(Value::Tuple(TupleItem::new(items)?))
}

fn tuple_errno_bytes(errno: u16, out: Vec<u8>) -> VmrtRes<Value> {
    make_tuple(vec![Value::U16(errno), Value::Bytes(out)])
}

pub(super) fn checked_value_output_len(cap: &SpaceCap, len: usize) -> VmrtRes<usize> {
    if !cap.field_scalar_len_ok(len) {
        return itr_err_code!(ItrErrCode::OutOfValueSize);
    }
    Ok(len)
}

pub(super) fn ascii_validate_transform(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::ascii_validate_transform;
    let args = func_argv(argv, cty)?;
    let class_id = func_u8(&args[0], cty, "class")?;
    let flags = func_u8(&args[1], cty, "flags")?;
    let raw = func_bytes(&args[2], cty, "data")?;
    reject_unknown_bits(flags, TXT_FLAG_ALL, "validate flags")?;
    let class_ok = class_byte_predicate(class_id)?;

    let trim = flags & TXT_FLAG_TRIM_ASCII_WS != 0;
    let allow_empty = flags & TXT_FLAG_ALLOW_EMPTY != 0;
    let allow_dash = flags & TXT_FLAG_ALLOW_DASH_AS_EMPTY != 0;
    let to_lower = flags & TXT_FLAG_TO_LOWER != 0;
    let to_upper = flags & TXT_FLAG_TO_UPPER != 0;
    if to_lower && to_upper {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_validate_transform lower and upper cannot both be enabled"
        );
    }

    let data = if trim {
        ascii_trim_range(&raw)
    } else {
        raw.as_slice()
    };
    if data.is_empty() {
        return tuple_errno_bytes(
            if allow_empty {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_EMPTY
            },
            vec![],
        );
    }
    if data == b"-" {
        return tuple_errno_bytes(
            if allow_dash {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_INVALID_CHAR
            },
            vec![],
        );
    }

    let mut out = Vec::with_capacity(data.len());
    for &ch in data {
        if !class_ok(ch) {
            return tuple_errno_bytes(ASCII_ERR_INVALID_CHAR, vec![]);
        }
        out.push(match (to_lower, to_upper) {
            (true, false) => ascii_to_lower(ch),
            (false, true) => ascii_to_upper(ch),
            _ => ch,
        });
    }
    tuple_errno_bytes(ASCII_ERR_OK, out)
}

pub(super) fn ascii_hex_lower(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    if buf.len() % 2 != 0 {
        return tuple_errno_bytes(ASCII_ERR_HEX_ODD, vec![]);
    }
    let mut out = Vec::with_capacity(buf.len());
    for &ch in buf {
        let lowered = ascii_to_lower(ch);
        if !lowered.is_ascii_hexdigit() {
            return tuple_errno_bytes(ASCII_ERR_INVALID_CHAR, vec![]);
        }
        out.push(lowered);
    }
    tuple_errno_bytes(ASCII_ERR_OK, out)
}

pub(super) fn ascii_base58_validate_or_echo(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    for &ch in buf {
        if !ascii_is_base58(ch) {
            return tuple_errno_bytes(ASCII_ERR_INVALID_CHAR, vec![]);
        }
    }
    tuple_errno_bytes(ASCII_ERR_OK, buf.to_vec())
}

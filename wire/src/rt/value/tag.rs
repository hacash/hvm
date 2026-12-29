//! Value type tags, immediate operands and canonical byte representations.

use crate::rt::{ItrErr, ItrErrCode, VmrtErr, VmrtRes};
use crate::{itr_err_code, itr_err_fmt};
use sys::{codes, errc, Ret};

/// Old-VM value type discriminants (`old/vm/src/value/type.rs`).
#[repr(u8)]
#[derive(Default, Debug, Copy, Clone, PartialEq, Eq)]
pub enum ValueTy {
    #[default]
    Nil = 0,
    Bool = 1,
    U8 = 2,
    U16 = 3,
    U32 = 4,
    U64 = 5,
    U128 = 6,
    Bytes = 8,
    Address = 9,
    Tuple = 13,
    Compo = 14,
    Handle = 15,
}

impl ValueTy {
    /// Parse a FitSH type name.
    pub fn from_name(s: &str) -> Ret<Self> {
        use ValueTy::*;
        Ok(match s {
            "nil" => Nil,
            "bool" => Bool,
            "u8" => U8,
            "u16" => U16,
            "u32" => U32,
            "u64" => U64,
            "u128" => U128,
            "bytes" => Bytes,
            "address" => Address,
            "tuple" => Tuple,
            "compo" => Compo,
            "handle" => Handle,
            _ => return Err(sys::errf!("unknown type '{}'", s)),
        })
    }

    /// Decode a type from its wire discriminant.
    pub fn build(t: u8) -> Ret<Self> {
        Ok(match t {
            0 => ValueTy::Nil,
            1 => ValueTy::Bool,
            2 => ValueTy::U8,
            3 => ValueTy::U16,
            4 => ValueTy::U32,
            5 => ValueTy::U64,
            6 => ValueTy::U128,
            8 => ValueTy::Bytes,
            9 => ValueTy::Address,
            13 => ValueTy::Tuple,
            14 => ValueTy::Compo,
            15 => ValueTy::Handle,
            _ => return Err(errc(codes::INVALID_FORMAT, "unknown type")),
        })
    }

    /// Old `ValueTy::name`: canonical lowercase type spelling used by
    /// diagnostics and struct-schema errors.
    pub fn name(self) -> &'static str {
        match self {
            ValueTy::Nil => "nil",
            ValueTy::Bool => "bool",
            ValueTy::U8 => "u8",
            ValueTy::U16 => "u16",
            ValueTy::U32 => "u32",
            ValueTy::U64 => "u64",
            ValueTy::U128 => "u128",
            ValueTy::Bytes => "bytes",
            ValueTy::Address => "address",
            ValueTy::Tuple => "tuple",
            ValueTy::Compo => "compo",
            ValueTy::Handle => "handle",
        }
    }

    /// Type-level permission for an implicit call-boundary conversion.
    /// The actual value may still fail a range or address validity check.
    pub fn can_cast_param_to(self, target: Self) -> bool {
        self == target
            || (self.is_uint() && target.is_uint())
            || matches!(
                (self, target),
                (Self::Address, Self::Bytes) | (Self::Bytes, Self::Address)
            )
    }

    pub fn is_uint(self) -> bool {
        matches!(
            self,
            ValueTy::U8 | ValueTy::U16 | ValueTy::U32 | ValueTy::U64 | ValueTy::U128
        )
    }

    pub fn uint_bits(self) -> Option<u16> {
        match self {
            ValueTy::U8 => Some(8),
            ValueTy::U16 => Some(16),
            ValueTy::U32 => Some(32),
            ValueTy::U64 => Some(64),
            ValueTy::U128 => Some(128),
            _ => None,
        }
    }
}

/// `TIS` immediate parse (old `parse_value_ty_param`).
pub fn parse_value_ty_param(raw: u8) -> VmrtRes<ValueTy> {
    ValueTy::build(raw).map_err(|e| ItrErr::new(ItrErrCode::InstParamsErr, &e.msg))
}

/// `CTO` immediate parse (old `parse_cto_target_ty_param`).
pub fn parse_cto_target_ty_param(raw: u8) -> VmrtRes<ValueTy> {
    let ty = parse_value_ty_param(raw)?;
    match ty {
        ValueTy::Bool
        | ValueTy::U8
        | ValueTy::U16
        | ValueTy::U32
        | ValueTy::U64
        | ValueTy::U128
        | ValueTy::Bytes
        | ValueTy::Address => Ok(ty),
        _ => itr_err_code!(ItrErrCode::InstParamsErr),
    }
}

/// Canonical bool byte: `0` -> false, `1` -> true, anything else invalid
/// (old `decode_canonical_bool_byte`).
pub fn decode_canonical_bool_byte(byte: u8) -> Option<bool> {
    match byte {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Canonical bool byte encoding (old `encode_canonical_bool_byte`).
pub fn encode_canonical_bool_byte(value: bool) -> u8 {
    if value {
        1
    } else {
        0
    }
}

/// Old `trim_leading_zero_bytes`.
pub fn trim_leading_zero_bytes(buf: &[u8]) -> &[u8] {
    let first_nz = buf.iter().position(|b| *b != 0).unwrap_or(buf.len());
    &buf[first_nz..]
}

/// Canonical map-key bytes for a uint scalar: leading zero bytes trimmed,
/// zero maps to `[0x00]` (old `uint_key_bytes`).
pub fn uint_key_bytes(n: u128) -> Vec<u8> {
    let be = n.to_be_bytes();
    let trimmed = trim_leading_zero_bytes(&be);
    if trimmed.is_empty() {
        vec![0u8]
    } else {
        trimmed.to_vec()
    }
}

/// Old `bytes_try_to_readable_string`: printable ASCII (no quote/backslash)
/// renders as text; otherwise `None`.
pub fn bytes_try_to_readable_string(b: &[u8]) -> Option<String> {
    if b.is_empty() {
        return Some(String::new());
    }
    let mut out = String::with_capacity(b.len());
    for &c in b {
        if (0x20..0x7f).contains(&c) && c != b'"' && c != b'\\' {
            out.push(c as char);
        } else {
            return None;
        }
    }
    Some(out)
}

/// Old `fit_be_bytes`: right-align `buf` into an N-byte big-endian word,
/// rejecting non-zero overflow bytes.
pub fn fit_be_bytes<const N: usize>(buf: &[u8]) -> Option<[u8; N]> {
    if buf.len() <= N {
        let mut out = [0u8; N];
        out[N - buf.len()..].copy_from_slice(buf);
        return Some(out);
    }
    let cut = buf.len() - N;
    if buf[..cut].iter().any(|b| *b != 0) {
        return None;
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&buf[cut..]);
    Some(out)
}

impl ValueTy {
    /// Allowed as a function parameter (old `check_func_argv_type`).
    pub fn check_func_argv_type(self) -> VmrtErr {
        match self {
            ValueTy::Nil | ValueTy::Tuple => itr_err_fmt!(
                ItrErrCode::CastBeFnArgvFail,
                "Value Type {:?} cannot be func argv",
                self
            ),
            _ => Ok(()),
        }
    }

    /// Allowed as a function return value (old `check_func_retv_type`).
    pub fn check_func_retv_type(self) -> VmrtErr {
        match self {
            ValueTy::Nil => itr_err_fmt!(
                ItrErrCode::CastBeFnRetvFail,
                "Value Type {:?} cannot be func retval",
                self
            ),
            _ => Ok(()),
        }
    }
}

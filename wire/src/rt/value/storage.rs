//! Encode persistent values and opaque keys. Runtime-only values cannot be stored.

use super::Value::*;
use super::{decode_canonical_bool_byte, Value, ValueTy};
use crate::itr_err_code;
use crate::rt::{ItrErrCode, VmrtRes};
use field::{Address, Decode, Encode};
use sys::{codes, errc, Ret};

/// Raw-key storage key container (old `ValueKey`): opaque bytes, decode
/// consumes the whole buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueKey {
    bytes: Vec<u8>,
}

impl ValueKey {
    pub fn from(bytes: Vec<u8>) -> Self {
        ValueKey { bytes }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl<C: Copy> Decode<C> for ValueKey {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let used = buf.len();
        Ok((
            ValueKey {
                bytes: buf.to_vec(),
            },
            used,
        ))
    }
}

impl Encode for ValueKey {
    fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.bytes);
    }

    fn size(&self) -> usize {
        self.bytes.len()
    }
}

impl Encode for Value {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_to(&mut out);
        out
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        // Validate before appending, even when the caller already wrote a prefix.
        self.with_scalar_bytes(|payload| {
            let bytes = self.is_bytes();
            if bytes {
                assert!(
                    payload.len() < u16::MAX as usize,
                    "Value::serialize bytes length {} exceeds u16 field limit",
                    payload.len()
                );
            }
            let needed = payload.len() + if bytes { 3 } else { 1 };
            if out.capacity() == 0 {
                out.reserve_exact(needed);
            } else {
                out.reserve(needed);
            }
            out.push(self.ty_num());
            if bytes {
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(payload);
        })
        .unwrap_or_else(|| panic!("Value::serialize does not support Tuple/Handle/Compo"));
    }

    fn size(&self) -> usize {
        match self {
            Tuple(..) | Handle(..) | Compo(..) => {
                panic!("Value::size does not support Tuple/Handle/Compo")
            }
            Bytes(buf) => 3 + buf.len(),
            _ => 1 + self.val_size(),
        }
    }
}

impl Value {
    /// Fallible storage encode: same bytes as `Encode::encode`, but
    /// containers return `CompoToSerialize` instead of panicking (the
    /// consensus write paths check scalar-ness first, so this never fires
    /// where old code did not panic).
    pub fn encode_storage(&self) -> VmrtRes<Vec<u8>> {
        if let Tuple(..) | Handle(..) | Compo(..) = self {
            return itr_err_code!(ItrErrCode::CompoToSerialize);
        }
        Ok(Encode::encode(self))
    }
}

impl Decode<chain_policy::DecodeContext<'_>> for Value {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> Ret<()> {
        if let Self::Address(a) = self {
            a.validate(ctx)?;
        }
        Ok(())
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        if buf.is_empty() {
            return Err(errc(codes::INVALID_FORMAT, "value buf too short"));
        }
        let ty = ValueTy::build(buf[0]).map_err(|e| {
            errc(
                codes::INVALID_FORMAT,
                format!("value type invalid: {}", e.msg),
            )
        })?;
        let rest = &buf[1..];
        macro_rules! buf_to_uint {
            ($ty:ty, $buf:expr, $l:expr) => {{
                if $buf.len() < $l {
                    return Err(errc(codes::INVALID_FORMAT, "value buf too short"));
                }
                <$ty>::from_be_bytes($buf[0..$l].try_into().expect("len checked above"))
            }};
        }
        let (out, sz) = match ty {
            ValueTy::Nil => (Nil, 0usize),
            ValueTy::Bool => {
                let b = buf_to_uint!(u8, rest, 1);
                match decode_canonical_bool_byte(b) {
                    Some(b) => (Bool(b), 1usize),
                    None => {
                        return Err(errc(codes::INVALID_FORMAT, "value bool invalid"));
                    }
                }
            }
            ValueTy::U8 => (U8(buf_to_uint!(u8, rest, 1)), 1usize),
            ValueTy::U16 => (U16(buf_to_uint!(u16, rest, 2)), 2usize),
            ValueTy::U32 => (U32(buf_to_uint!(u32, rest, 4)), 4usize),
            ValueTy::U64 => (U64(buf_to_uint!(u64, rest, 8)), 8usize),
            ValueTy::U128 => (U128(buf_to_uint!(u128, rest, 16)), 16usize),
            ValueTy::Bytes => {
                let l = buf_to_uint!(u16, rest, 2) as usize;
                let body = &rest[2..];
                if body.len() < l {
                    return Err(errc(codes::INVALID_FORMAT, "value buf too short"));
                }
                (Bytes(body[0..l].to_vec()), 2 + l)
            }
            ValueTy::Address => {
                let (adr, sz) = Address::decode(rest, ctx)?;
                (Address(adr), sz)
            }
            _ => {
                return Err(errc(
                    codes::INVALID_FORMAT,
                    "Tuple, handle, compo or slice value item cannot be parsed",
                ));
            }
        };
        Ok((out, sz + 1))
    }
}

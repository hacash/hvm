//! Extract scalar values, keys and call payloads with VM error codes.
use field::Decode;

use super::Value::*;
use super::{
    decode_canonical_bool_byte, uint_key_bytes, value_content_eq, TupleItem, Value, ValueTy,
};
use crate::rt::{ItrErr, ItrErrCode, VmrtRes};
use crate::{itr_err_code, itr_err_fmt};
use field::Address;
use std::borrow::Cow;

impl Value {
    pub(super) fn uint_u128_opt(&self) -> Option<u128> {
        match self {
            U8(n) => Some(*n as u128),
            U16(n) => Some(*n as u128),
            U32(n) => Some(*n as u128),
            U64(n) => Some(*n as u128),
            U128(n) => Some(*n),
            _ => None,
        }
    }

    fn extract_uint_cast<T: TryFrom<u128>>(&self, ty: &str) -> VmrtRes<T> {
        let Some(un) = self.uint_u128_opt() else {
            return itr_err_fmt!(
                ItrErrCode::CastParamFail,
                "cannot cast type {:?} to {}",
                self.render(),
                ty
            );
        };
        T::try_from(un).map_err(|_| {
            ItrErr::new(
                ItrErrCode::CastParamFail,
                &format!("cannot cast param {} to {}", un, ty),
            )
        })
    }

    pub fn extract_u8(&self) -> VmrtRes<u8> {
        self.extract_uint_cast("u8")
    }

    pub fn extract_u16(&self) -> VmrtRes<u16> {
        self.extract_uint_cast("u16")
    }

    pub fn extract_u32(&self) -> VmrtRes<u32> {
        self.extract_uint_cast("u32")
    }

    pub fn extract_u64(&self) -> VmrtRes<u64> {
        self.extract_uint_cast("u64")
    }

    /// Strict u128 extractor: only uint variants (old `extract_u128`).
    pub fn extract_u128(&self) -> VmrtRes<u128> {
        self.extract_uint_cast("u128")
    }

    /// Runtime truthiness (old `extract_bool`): uints by value, bool by
    /// itself, nil false, bytes/address any non-zero byte.
    pub fn extract_bool(&self) -> VmrtRes<bool> {
        if let Some(n) = self.uint_u128_opt() {
            return Ok(n != 0);
        }
        match self {
            Bool(b) => Ok(*b),
            Nil => Ok(false),
            Bytes(b) => Ok(b.iter().any(|x| *x != 0)),
            Address(a) => Ok(a.as_bytes().iter().any(|x| *x != 0)),
            _ => itr_err_fmt!(ItrErrCode::CastFail, "cannot cast {:?} to bool", self.ty()),
        }
    }

    /// Build a typed value from raw payload bytes (old `type_from`), used by
    /// `CTO` and the bool storage decode path.
    pub fn type_from(
        ty: ValueTy,
        stuff: Vec<u8>,
        policy: &chain_policy::ChainPolicy,
    ) -> VmrtRes<Self> {
        macro_rules! cast_err {
            () => {
                itr_err_fmt!(
                    ItrErrCode::CastParamFail,
                    "cannot cast 0x{} to type id {:?}",
                    sys::ToHex::to_hex(stuff.as_slice()),
                    ty
                )
            };
        }
        macro_rules! uint {
            ($ty:ty, $n:expr) => {{
                let mut out = [0u8; $n];
                out.copy_from_slice(&stuff[..$n]);
                <$ty>::from_be_bytes(out)
            }};
        }
        let vlen = stuff.len();
        macro_rules! ensure_len {
            ($l:expr) => {
                if vlen != $l {
                    return cast_err!();
                }
            };
        }
        match ty {
            ValueTy::Nil => {
                ensure_len!(0);
                Ok(Nil)
            }
            ValueTy::Bool => {
                ensure_len!(1);
                match decode_canonical_bool_byte(stuff[0]) {
                    Some(b) => Ok(Bool(b)),
                    None => cast_err!(),
                }
            }
            ValueTy::U8 => {
                ensure_len!(1);
                Ok(U8(stuff[0]))
            }
            ValueTy::U16 => {
                ensure_len!(2);
                Ok(U16(uint!(u16, 2)))
            }
            ValueTy::U32 => {
                ensure_len!(4);
                Ok(U32(uint!(u32, 4)))
            }
            ValueTy::U64 => {
                ensure_len!(8);
                Ok(U64(uint!(u64, 8)))
            }
            ValueTy::U128 => {
                ensure_len!(16);
                Ok(U128(uint!(u128, 16)))
            }
            ValueTy::Bytes => Ok(Bytes(stuff)),
            ValueTy::Address => {
                ensure_len!(Address::SIZE);
                let (a, _used) = Address::decode(&stuff, policy.context())
                    .map_err(|_| ItrErr::code(ItrErrCode::CastParamFail))?;
                Ok(Address(a))
            }
            _ => itr_err_fmt!(
                ItrErrCode::CastParamFail,
                "cannot cast to container type {:?}",
                ty
            ),
        }
    }

    /// Derive map key bytes from a value (old `extract_key_bytes`): uint
    /// keys use the minimal big-endian trimmed bytes (equal uints share one
    /// slot); `Bytes`/`Address` use raw bytes. Bool, Nil, empty bytes and
    /// containers are rejected.
    pub fn extract_key_bytes(&self) -> VmrtRes<Vec<u8>> {
        self.extract_key_bytes_with_error_code(ItrErrCode::CastBeKeyFail)
    }

    /// Key bytes with the caller-directed error code (old
    /// `extract_key_bytes_with_error_code`).
    pub fn extract_key_bytes_with_error_code(&self, ec: ItrErrCode) -> VmrtRes<Vec<u8>> {
        self.key_view(ec).map(Cow::into_owned)
    }

    /// Compare or look up canonical keys without copying a Bytes payload.
    pub fn key_view(&self, ec: ItrErrCode) -> VmrtRes<Cow<'_, [u8]>> {
        match self {
            Bool(..) => itr_err_code!(ec),
            Nil => itr_err_code!(ec),
            U8(..) | U16(..) | U32(..) | U64(..) | U128(..) => {
                Ok(Cow::Owned(uint_key_bytes(self.extract_u128()?)))
            }
            _ => {
                let key = self.bytes_view(ec)?;
                if key.is_empty() {
                    return itr_err_code!(ec);
                }
                Ok(key)
            }
        }
    }

    /// VM semantic equality (old `value_content_eq`).
    pub fn content_eq(&self, other: &Value) -> VmrtRes<bool> {
        value_content_eq(self, other)
    }

    /// Pack call arguments the old way: 0 items -> Nil, 1 item -> the item
    /// itself, n items -> a tuple (old `pack_call_args` / `pack_tuple`).
    pub fn pack_call_args(items: Vec<Value>) -> VmrtRes<Self> {
        match items.len() {
            0 => Ok(Nil),
            1 => Ok(items.into_iter().next().unwrap()),
            _ => Ok(Tuple(TupleItem::new(items)?)),
        }
    }

    /***************** value/canbe.rs port *****************/

    /// Storage-admissible size check (old `valid`).
    pub fn valid_with_cap(&self, cap: &crate::rt::cap::SpaceCap) -> VmrtRes<Self> {
        self.check_value_cap(cap)?;
        Ok(self.clone())
    }

    /// Validate an owned operand without duplicating its payload.
    pub fn into_valid_with_cap(self, cap: &crate::rt::cap::SpaceCap) -> VmrtRes<Self> {
        self.check_value_cap(cap)?;
        Ok(self)
    }

    /// Check only scalar size. Container contents have separate boundary checks.
    pub fn check_value_cap(&self, cap: &crate::rt::cap::SpaceCap) -> VmrtRes<()> {
        match self.can_get_size() {
            Ok(n) if n as usize > cap.value_size => itr_err_code!(ItrErrCode::OutOfValueSize),
            Ok(_) | Err(ItrErr(ItrErrCode::ItemNoSize, _)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Byte-length face of the value (old `extract_bytes_len_with_error_code`).
    pub fn extract_bytes_len_with_error_code(&self, ec: ItrErrCode) -> VmrtRes<usize> {
        match self {
            Bool(..) | U8(..) => Ok(1),
            U16(..) => Ok(2),
            U32(..) => Ok(4),
            U64(..) => Ok(8),
            U128(..) => Ok(16),
            Bytes(b) => Ok(b.len()),
            Address(..) => Ok(Address::SIZE),
            _ => itr_err_code!(ec),
        }
    }

    /// Runtime byte normalization; `Nil` rejected (old
    /// `extract_bytes_with_error_code`).
    pub fn extract_bytes_with_error_code(&self, ec: ItrErrCode) -> VmrtRes<Vec<u8>> {
        Ok(self.bytes_view(ec)?.into_owned())
    }

    /// Borrow an existing buffer or normalize a non-nil scalar using its wire encoding.
    pub fn bytes_view(&self, ec: ItrErrCode) -> VmrtRes<Cow<'_, [u8]>> {
        match self {
            Bytes(b) => Ok(Cow::Borrowed(b)),
            Nil => itr_err_code!(ec),
            _ => self
                .scalar_bytes()
                .map(Cow::Owned)
                .ok_or_else(|| ItrErr::code(ec)),
        }
    }

    /// Byte view of the value (old `extract_bytes`).
    pub fn extract_bytes(&self) -> VmrtRes<Vec<u8>> {
        self.extract_bytes_with_error_code(ItrErrCode::CastBeBytesFail)
    }

    /// Materialize call-data bytes (old `extract_call_data`): Nil -> empty,
    /// one-layer Compo list is deferred CAT, Tuple/Handle/Map/nested is a
    /// directed reject.
    pub fn extract_call_data(&self, cap: &crate::rt::cap::SpaceCap) -> VmrtRes<Vec<u8>> {
        let ec = ItrErrCode::CastBeCallDataFail;
        match self {
            Nil => Ok(vec![]),
            Compo(c) => {
                // Validate every item before reporting a size error. An invalid
                // later item has priority over an oversized prefix.
                c.with_list(|items| {
                    let mut total = 0usize;
                    for item in items {
                        total = total.saturating_add(item.extract_bytes_len_with_error_code(ec)?);
                    }
                    if total > cap.call_data_size {
                        return itr_err_code!(ItrErrCode::OutOfValueSize);
                    }
                    let mut out = Vec::with_capacity(total);
                    for item in items {
                        out.extend_from_slice(&item.bytes_view(ec)?);
                    }
                    Ok(out)
                })
                .map_err(|err| match err.0 {
                    ItrErrCode::OutOfValueSize => err,
                    _ => ItrErr::code(ec),
                })
            }
            _ => {
                let bytes = self.extract_bytes_with_error_code(ec)?;
                if bytes.len() > cap.call_data_size {
                    return itr_err_code!(ItrErrCode::OutOfValueSize);
                }
                Ok(bytes)
            }
        }
    }
}

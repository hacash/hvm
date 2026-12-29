//! Convert scalar values to a requested type and validate function parameters.
use field::Decode;

use super::Value::*;
use super::{fit_be_bytes, trim_leading_zero_bytes, Value, ValueTy};
use crate::rt::{ItrErr, ItrErrCode, VmrtErr, VmrtRes};
use crate::{itr_err_code, itr_err_fmt};
use field::Address;

impl Value {
    fn cast_uint_name(bits: u16) -> &'static str {
        match bits {
            8 => "U8",
            16 => "U16",
            32 => "U32",
            64 => "U64",
            128 => "U128",
            _ => "UINT",
        }
    }

    fn bytes_to_uint_width(buf: &[u8], bits: u16) -> VmrtRes<Value> {
        match bits {
            8 => Ok(U8(u8::from_be_bytes(fit_be_bytes::<1>(buf).ok_or_else(
                || {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()),
                            Self::cast_uint_name(bits)
                        ),
                    )
                },
            )?))),
            16 => Ok(U16(u16::from_be_bytes(fit_be_bytes::<2>(buf).ok_or_else(
                || {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()),
                            Self::cast_uint_name(bits)
                        ),
                    )
                },
            )?))),
            32 => Ok(U32(u32::from_be_bytes(fit_be_bytes::<4>(buf).ok_or_else(
                || {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()),
                            Self::cast_uint_name(bits)
                        ),
                    )
                },
            )?))),
            64 => Ok(U64(u64::from_be_bytes(fit_be_bytes::<8>(buf).ok_or_else(
                || {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()),
                            Self::cast_uint_name(bits)
                        ),
                    )
                },
            )?))),
            128 => Ok(U128(u128::from_be_bytes(
                fit_be_bytes::<16>(buf).ok_or_else(|| {
                    ItrErr::new(
                        ItrErrCode::CastFail,
                        &format!(
                            "cannot cast {:?} to {}",
                            Bytes(buf.to_vec()),
                            Self::cast_uint_name(bits)
                        ),
                    )
                })?,
            ))),
            _ => itr_err_code!(ItrErrCode::CastFail),
        }
    }

    fn to_u128_relaxed(&self) -> VmrtRes<u128> {
        if let Some(n) = self.uint_u128_opt() {
            return Ok(n);
        }
        match self {
            Nil => Ok(0),
            Bool(b) => Ok(if *b { 1 } else { 0 }),
            Bytes(buf) => {
                let raw = trim_leading_zero_bytes(buf);
                match fit_be_bytes::<16>(raw) {
                    Some(out) => Ok(u128::from_be_bytes(out)),
                    None => itr_err_fmt!(
                        ItrErrCode::CastFail,
                        "cannot cast 0x{} to u128",
                        sys::ToHex::to_hex(buf.as_slice())
                    ),
                }
            }
            Address(a) => {
                let raw = trim_leading_zero_bytes(a.as_bytes());
                match fit_be_bytes::<16>(raw) {
                    Some(out) => Ok(u128::from_be_bytes(out)),
                    None => itr_err_code!(ItrErrCode::CastFail),
                }
            }
            _ => itr_err_fmt!(ItrErrCode::CastFail, "cannot cast {:?} to u128", self),
        }
    }

    pub fn to_uint_value(&self) -> VmrtRes<Value> {
        if self.ty().is_uint() {
            return Ok(self.clone());
        }
        itr_err_fmt!(ItrErrCode::CastFail, "cannot cast {:?} to uint", self)
    }

    fn cast_to_uint_width(&mut self, bits: u16) -> VmrtErr {
        if !matches!(bits, 8 | 16 | 32 | 64 | 128) {
            return itr_err_code!(ItrErrCode::CastFail);
        }
        let name = Self::cast_uint_name(bits);
        if let Bytes(buf) = self {
            *self = Self::bytes_to_uint_width(buf, bits)?;
            return Ok(());
        }
        let v = self.to_u128_relaxed().map_err(|_| {
            ItrErr::new(
                ItrErrCode::CastFail,
                &format!("cannot cast {:?} to {}", self, name),
            )
        })?;
        let width_err = || {
            ItrErr::new(
                ItrErrCode::CastFail,
                &format!("cannot cast {:?} to {}", self, name),
            )
        };
        *self = match bits {
            8 => U8(u8::try_from(v).map_err(|_| width_err())?),
            16 => U16(u16::try_from(v).map_err(|_| width_err())?),
            32 => U32(u32::try_from(v).map_err(|_| width_err())?),
            64 => U64(u64::try_from(v).map_err(|_| width_err())?),
            128 => U128(v),
            _ => return itr_err_code!(ItrErrCode::CastFail),
        };
        Ok(())
    }

    /// Bool coercion (old `cast_bool`).
    pub fn cast_bool(&mut self) -> VmrtErr {
        *self = Bool(self.extract_bool()?);
        Ok(())
    }

    /// Bool negation (old `cast_bool_not`).
    pub fn cast_bool_not(&mut self) -> VmrtErr {
        self.cast_bool()?;
        if let Bool(b) = self {
            *b = !*b;
        }
        Ok(())
    }

    /// Widening/narrowing uint cast (old `cast_to_uint_width` public face).
    pub fn cast_width(&mut self, bits: u16) -> VmrtErr {
        self.cast_to_uint_width(bits)
    }

    /// Bytes normalization (old `cast_bytes`).
    pub fn cast_bytes(&mut self) -> VmrtErr {
        if matches!(self, Bytes(..)) {
            return Ok(());
        }
        *self = Bytes(self.extract_bytes_with_error_code(ItrErrCode::CastFail)?);
        Ok(())
    }

    /// Address normalization (old `cast_addr`).
    pub fn cast_addr(&mut self, policy: &chain_policy::ChainPolicy) -> VmrtErr {
        if let Address(addr) = self {
            if !addr.is_supported_by(policy.admission()) {
                return itr_err_code!(ItrErrCode::CastFail);
            }
            return Ok(());
        }
        self.cast_bytes()?;
        let Bytes(buf) = self else {
            return itr_err_code!(ItrErrCode::CastFail);
        };
        if buf.len() != Address::SIZE {
            return itr_err_fmt!(
                ItrErrCode::CastFail,
                "address bytes length {} invalid, expected {}",
                buf.len(),
                Address::SIZE
            );
        }
        let adr = Address::decode(buf, policy.context())
            .map_err(|e| ItrErr::new(ItrErrCode::CastFail, &format!("[normal] {}", e.msg)))?
            .0;
        *self = Address(adr);
        Ok(())
    }

    fn cast_to_ty(&mut self, ty: ValueTy, policy: &chain_policy::ChainPolicy) -> VmrtErr {
        match ty {
            ValueTy::Bool => self.cast_bool(),
            ValueTy::U8 => self.cast_to_uint_width(8),
            ValueTy::U16 => self.cast_to_uint_width(16),
            ValueTy::U32 => self.cast_to_uint_width(32),
            ValueTy::U64 => self.cast_to_uint_width(64),
            ValueTy::U128 => self.cast_to_uint_width(128),
            ValueTy::Bytes => self.cast_bytes(),
            ValueTy::Address => self.cast_addr(policy),
            _ => itr_err_code!(ItrErrCode::CastFail),
        }
    }

    /// `CTO` cast by raw type id (old `cast_to`).
    pub fn cast_to(&mut self, ty: u8, policy: &chain_policy::ChainPolicy) -> VmrtErr {
        let ty = ValueTy::build(ty).map_err(|_| ItrErr::code(ItrErrCode::CastFail))?;
        self.cast_to_ty(ty, policy)
    }

    fn fn_boundary_type_fail(expect: ValueTy, actual: ValueTy) -> ItrErr {
        ItrErr::new(
            ItrErrCode::CallArgvTypeFail,
            &format!("expected {:?} but got {:?}", expect, actual),
        )
    }

    fn map_boundary_cast_error(expect: ValueTy, actual: ValueTy, err: ItrErr) -> ItrErr {
        let ItrErr(_, msg) = err;
        if msg.is_empty() {
            Self::fn_boundary_type_fail(expect, actual)
        } else {
            ItrErr::new(ItrErrCode::CallArgvTypeFail, &msg)
        }
    }

    /// Apply the conversion permitted by [`ValueTy::can_cast_param_to`].
    pub fn cast_param(&mut self, ty: ValueTy, policy: &chain_policy::ChainPolicy) -> VmrtErr {
        let actual = self.ty();
        if ty == actual {
            if ty == ValueTy::Address {
                return self.cast_addr(policy);
            }
            return Ok(());
        }
        if actual.can_cast_param_to(ty) {
            return self
                .cast_to_ty(ty, policy)
                .map_err(|err| Self::map_boundary_cast_error(ty, actual, err));
        }
        Err(Self::fn_boundary_type_fail(ty, actual))
    }

    /// Non-mutating param check (old `check_param_type`).
    pub fn check_param_type(&self, ty: ValueTy, policy: &chain_policy::ChainPolicy) -> VmrtErr {
        let mut tmp = self.clone();
        tmp.cast_param(ty, policy)
    }
}

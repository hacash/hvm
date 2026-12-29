//! Argument packing and intrinsic scalar and tuple shapes.

use super::Value;
use super::Value::*;
use crate::rt::{ItrErrCode, VmrtErr, VmrtRes, MAX_FUNC_PARAM_LEN};
use crate::{itr_err_code, itr_err_fmt};

/// Representation of an argument list on the VM operand stack.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CallArgsPack {
    Nil,
    Raw,
    Tuple,
}

/// Check the argument limit and choose the representation used by the caller.
pub fn classify_call_args_len(len: usize) -> VmrtRes<CallArgsPack> {
    if len > MAX_FUNC_PARAM_LEN {
        return itr_err_fmt!(
            ItrErrCode::CastBeFnArgvFail,
            "func argv length cannot more than {}",
            MAX_FUNC_PARAM_LEN
        );
    }
    Ok(match len {
        0 => CallArgsPack::Nil,
        1 => CallArgsPack::Raw,
        _ => CallArgsPack::Tuple,
    })
}

impl Value {
    fn is_scalar_value(&self) -> bool {
        matches!(
            self,
            Nil | Bool(..)
                | U8(..)
                | U16(..)
                | U32(..)
                | U64(..)
                | U128(..)
                | Bytes(..)
                | Address(..)
        )
    }

    /// Non-nil scalar admission (old `check_non_nil_scalar`).
    pub fn check_non_nil_scalar(&self, nil_ec: ItrErrCode) -> VmrtErr {
        if matches!(self, Nil) {
            return itr_err_code!(nil_ec);
        }
        self.check_scalar()
    }

    /// Scalar admission (old `check_scalar`).
    pub fn check_scalar(&self) -> VmrtErr {
        if self.is_scalar_value() {
            Ok(())
        } else {
            itr_err_code!(ItrErrCode::CastBeValueFail)
        }
    }

    /// Tuple-item admission (old `check_tuple_item`).
    pub fn check_tuple_item(&self) -> VmrtErr {
        match self {
            Tuple(..) => itr_err_code!(ItrErrCode::CastBeValueFail),
            Compo(..) | Handle(..) => Ok(()),
            _ => self.check_scalar(),
        }
    }
}

//! Classify return values and reconcile execution failures with settlement failures.

use super::{AbstCall, VmEntry};

use sys::Error;
use vmwire::rt::{itr_err_fmt, ItrErr, ItrErrCode, Value, VmrtRes};

pub(crate) fn entry_error(err: ItrErr) -> Error {
    let prefix = format!("{:?}({}): ", err.0, err.0.sys_code());
    let message = if err.1.starts_with(&prefix) {
        err.1.clone()
    } else {
        err.to_string()
    };
    let mut error = Error::from(err);
    error.msg = message;
    error
}

/// Convert the shared merge result back to the original interpreter code.
pub(crate) fn merge_entry_errors(body: ItrErr, settle: ItrErr) -> ItrErr {
    let body_code = body.0;
    let settle_code = settle.0;
    let error = entry_error(body).merge_upgrade(entry_error(settle));
    let code = if error.code == body_code.sys_code() {
        body_code
    } else {
        debug_assert_eq!(error.code, settle_code.sys_code());
        settle_code
    };
    ItrErr(code, error.msg)
}

/// Only synchronous asset hooks may reject an individual transfer.
pub(super) fn can_revert(selector: AbstCall) -> bool {
    use AbstCall::*;
    matches!(
        selector,
        PermitHAC
            | PermitSAT
            | PermitHACD
            | PermitAsset
            | PayableHAC
            | PayableSAT
            | PayableHACD
            | PayableAsset
    )
}

pub(super) fn status_reverts(rv: &Value, allow_revert: bool) -> bool {
    allow_revert && matches!(rv, Value::Bool(true))
}

impl VmEntry<'_> {
    /// Only a scalar may serve as a chain entry status. Ordinary function
    /// and sandbox results are data and do not pass through this check.
    pub fn zero_return_reject_detail(rv: &Value) -> VmrtRes<Option<String>> {
        let buf_zero = |buf: &[u8]| buf.iter().all(|&b| b == 0);
        let detail = match rv {
            Value::Nil => None,
            Value::Bool(false) => None,
            Value::Bool(true) => Some("code 1".to_owned()),
            Value::U8(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U16(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U32(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U64(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::U128(n) => (*n != 0).then(|| format!("code {}", n)),
            Value::Bytes(buf) => {
                (!buf_zero(buf)).then(|| format!("bytes 0x{}", sys::ToHex::to_hex(buf.as_slice())))
            }
            Value::Address(addr) => {
                (!buf_zero(addr.as_bytes())).then(|| format!("address {}", addr.to_readable()))
            }
            Value::Tuple(_) | Value::Compo(_) | Value::Handle(_) => {
                let ty = match rv {
                    Value::Compo(c) if c.is_list() => "list",
                    Value::Compo(_) => "map",
                    _ => rv.ty().name(),
                };
                return itr_err_fmt!(
                    ItrErrCode::CastBeFnRetvFail,
                    "entry status requires a scalar, got {}",
                    ty
                );
            }
        };
        Ok(detail)
    }

    /// Check a main entry result for callers working in interpreter error codes.
    pub fn check_vm_return_value(rv: &Value, err_msg: &str) -> VmrtRes<()> {
        Self::check_entry_status(rv, err_msg, true)
    }

    pub(super) fn check_entry_status(rv: &Value, err_msg: &str, allow_revert: bool) -> VmrtRes<()> {
        match Self::zero_return_reject_detail(rv)? {
            None => Ok(()),
            Some(detail) => itr_err_fmt!(
                if status_reverts(rv, allow_revert) {
                    ItrErrCode::ActCallRevert
                } else {
                    ItrErrCode::CallExitInvalid
                },
                "{} return error {}",
                err_msg,
                detail
            ),
        }
    }
}

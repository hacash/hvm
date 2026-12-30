//! Classify return values and reconcile execution failures with settlement failures.

use super::VmEntry;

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

pub(crate) fn merge_entry_errors(body: Error, settle: Error) -> Error {
    // A fatal error takes precedence over a revert.
    let (mut primary, secondary) =
        if (!body.is_fatal() && settle.is_fatal()) || (body.is_revert() && !settle.is_revert()) {
            (settle, body)
        } else {
            (body, settle)
        };
    let secondary = if secondary.is_revert() {
        format!("[revert] {}", secondary.msg)
    } else if secondary.is_fatal() {
        format!("[abort] {}", secondary.msg)
    } else {
        secondary.msg
    };
    if !secondary.is_empty() && !primary.msg.contains(&secondary) {
        primary.msg.push_str(" | secondary: ");
        primary.msg.push_str(&secondary);
    }
    primary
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

    /// A reserved call made inside the interpreter carries a rejection as 605.
    pub fn check_vm_return_value(rv: &Value, err_msg: &str) -> VmrtRes<()> {
        match Self::zero_return_reject_detail(rv)? {
            None => Ok(()),
            Some(detail) => itr_err_fmt!(
                ItrErrCode::ActCallRevert,
                "{} return error {}",
                err_msg,
                detail
            ),
        }
    }
}

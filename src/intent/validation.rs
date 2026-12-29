//! Validate intent keys, values and sizes before editing a bucket.

use super::IntentRuntime;
use crate::rt::{itr_err_fmt, value_content_eq, ItrErr, ItrErrCode, Value, VmrtErr, VmrtRes};
use crate::value_validation::validate_scalar_payload_len;
use std::borrow::Cow;

impl IntentRuntime {
    pub(super) fn validate_non_nil_scalar(val: &Value) -> VmrtErr {
        val.check_non_nil_scalar(ItrErrCode::IntentBadValue)
            .map_err(|ItrErr(_, msg)| {
                if val.is_nil() {
                    ItrErr::new(ItrErrCode::IntentBadValue, "intent value cannot be nil")
                } else {
                    ItrErr::new(ItrErrCode::IntentBadValue, &msg)
                }
            })
    }

    pub(super) fn intent_key<'a>(&self, key: &'a Value) -> VmrtRes<Cow<'a, [u8]>> {
        let key_bytes = key.key_view(ItrErrCode::IntentBadKey)?;
        if key_bytes.len() > self.key_max_bytes {
            return itr_err_fmt!(
                ItrErrCode::IntentSizeLimit,
                "intent key too long, max {} bytes but got {}",
                self.key_max_bytes,
                key_bytes.len()
            );
        }
        Ok(key_bytes)
    }

    pub(super) fn validate_put_value(val: &Value, limit: usize) -> VmrtErr {
        Self::validate_non_nil_scalar(val)?;
        validate_scalar_payload_len(val, limit, ItrErrCode::IntentSizeLimit)
    }

    pub(super) fn intent_value_eq(lhs: &Value, rhs: &Value) -> VmrtRes<bool> {
        value_content_eq(lhs, rhs).map_err(|ItrErr(_, msg)| {
            let tip = if msg.is_empty() {
                "intent value comparison invalid".to_string()
            } else {
                msg
            };
            ItrErr::new(ItrErrCode::IntentBadValue, &tip)
        })
    }
}

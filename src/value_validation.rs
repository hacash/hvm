//! Scalar limits shared by contract status, temporary memory and intents.

use crate::rt::{itr_err_fmt, ItrErr, ItrErrCode, SpaceCap, Value, VmrtErr};

/// Enforce both the chain payload limit and the field serialization limit.
pub fn validate_scalar_payload_len(val: &Value, value_max_bytes: usize, ec: ItrErrCode) -> VmrtErr {
    checked_scalar_payload_len(val, value_max_bytes, ec).map(drop)
}

pub(crate) fn checked_scalar_payload_len(
    val: &Value,
    value_max_bytes: usize,
    ec: ItrErrCode,
) -> crate::rt::VmrtRes<usize> {
    let val_len = val.extract_bytes_len_with_error_code(ec)?;
    check_payload_size(val_len, value_max_bytes, ec)?;
    Ok(val_len)
}

pub(crate) fn check_payload_size(
    val_len: usize,
    value_max_bytes: usize,
    ec: ItrErrCode,
) -> VmrtErr {
    if !SpaceCap::scalar_field_len_fits(val_len, value_max_bytes) {
        let eff_max = value_max_bytes.min(SpaceCap::FIELD_BYTES_SERIALIZE_MAX);
        return itr_err_fmt!(
            ec,
            "value too long, max {} bytes but got {}",
            eff_max,
            val_len
        );
    }
    Ok(())
}

/// Non-nil scalar within the value cap.
pub fn validate_volatile_scalar_put(
    val: &Value,
    value_max_bytes: usize,
    ec: ItrErrCode,
) -> VmrtErr {
    val.check_non_nil_scalar(ec)
        .map_err(|e| ItrErr::new(ec, &e.1))?;
    validate_scalar_payload_len(val, value_max_bytes, ec)
}

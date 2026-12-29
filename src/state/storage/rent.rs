//! Convert storage periods to live or recovery credit and bound refunds.

use crate::rt::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, Value, VmrtRes};

/// Storage rent period parse.
pub fn parse_period(v: Value, max_period: u64) -> VmrtRes<u64> {
    let period = v.extract_u128().map_err(|_| {
        ItrErr::new(
            ItrErrCode::StorageError,
            &format!("period value {} is not uint type", v.render()),
        )
    })?;
    if period < 1 {
        return itr_err_fmt!(ItrErrCode::StoragePeriodErr, "period min is 1");
    }
    if period > max_period as u128 {
        return itr_err_fmt!(
            ItrErrCode::StoragePeriodErr,
            "period value max is {} but got {}",
            max_period,
            period
        );
    }
    Ok(period as u64)
}

/// Credit for `period` blocks at `unit` bytes-per-block.
pub fn period_credit(unit: u64, period: u64, storage_period: u64) -> VmrtRes<u64> {
    if storage_period == 0 {
        return itr_err_code!(ItrErrCode::StoragePeriodErr);
    }
    let blocks = period
        .checked_mul(storage_period)
        .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "period blocks overflow"))?;
    let credit = (unit as u128)
        .checked_mul(blocks as u128)
        .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "credit overflow"))?;
    if credit > u64::MAX as u128 {
        return itr_err_fmt!(ItrErrCode::StorageError, "credit overflow");
    }
    Ok(credit as u64)
}

pub fn u64_to_i64_sat(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

/// Remaining blocks of one credit at `unit`.
pub fn rest_blocks(credit: u64, unit: u64) -> VmrtRes<u64> {
    if unit == 0 {
        return itr_err_fmt!(ItrErrCode::StorageError, "storage unit cannot be zero");
    }
    if credit == 0 {
        Ok(0)
    } else {
        Ok(credit.saturating_sub(1) / unit + 1)
    }
}

/// Live-credit refund in gas units.
pub fn refund_for_live_credit(credit: u64, storage_period: u64) -> i64 {
    u64_to_i64_sat(credit.checked_div(storage_period).unwrap_or(0))
}

/// Maximum credit the configured block budget can hold.
pub fn credit_cap_for_blocks(unit: u64, blocks: u64, tip: &str) -> VmrtRes<u64> {
    let credit = (unit as u128)
        .checked_mul(blocks as u128)
        .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, tip))?;
    if credit > u64::MAX as u128 {
        return itr_err_fmt!(ItrErrCode::StorageError, "{}", tip);
    }
    Ok(credit as u64)
}

/// Return the credit retained under the cap and the excess removed.
pub fn clamp_credit_to_cap(credit: u64, cap: u64) -> (u64, u64) {
    let next = credit.min(cap);
    let trimmed = credit.saturating_sub(next);
    (next, trimmed)
}

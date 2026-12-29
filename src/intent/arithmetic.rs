//! Checked numeric updates to an intent value.

use super::IntentRuntime;
use crate::rt::{itr_err_fmt, ContractAddress, ItrErr, ItrErrCode, Value, VmrtRes};

/// How the shared `inc` / `add` arithmetic core treats a key that is not present yet.
#[derive(Clone, Copy)]
enum MissingBase {
    /// The key must already exist; otherwise the call fails with key-not-found.
    Required,
    /// Treat the absent key as the additive identity expressed at the **delta's own
    /// uint width**, so `inc(key, d)` on a missing key is exactly `put(key, d)`.
    ZeroAtDeltaWidth,
}

impl IntentRuntime {
    fn uint_add_checked_with_msg(left: &Value, right: &Value, msg: &str) -> VmrtRes<Value> {
        if !left.is_uint() {
            return itr_err_fmt!(ItrErrCode::IntentExpectedUint, "intent value must be uint");
        }
        if !right.is_uint() {
            return itr_err_fmt!(ItrErrCode::IntentExpectedUint, "intent delta must be uint");
        }
        let mut lx = left.clone();
        let mut ry = right.clone();
        Value::cast_same_uint_width2(&mut lx, &mut ry)
            .map_err(|ItrErr(_, msg)| ItrErr::new(ItrErrCode::IntentExpectedUint, &msg))?;
        match (lx, ry) {
            (Value::U8(a), Value::U8(b)) => a.checked_add(b).map(Value::U8),
            (Value::U16(a), Value::U16(b)) => a.checked_add(b).map(Value::U16),
            (Value::U32(a), Value::U32(b)) => a.checked_add(b).map(Value::U32),
            (Value::U64(a), Value::U64(b)) => a.checked_add(b).map(Value::U64),
            (Value::U128(a), Value::U128(b)) => a.checked_add(b).map(Value::U128),
            _ => None,
        }
        .ok_or_else(|| ItrErr::new(ItrErrCode::IntentOverflow, msg))
    }

    fn uint_sub_checked(left: &Value, right: &Value) -> VmrtRes<Value> {
        if !left.is_uint() {
            return itr_err_fmt!(ItrErrCode::IntentExpectedUint, "intent value must be uint");
        }
        if !right.is_uint() {
            return itr_err_fmt!(ItrErrCode::IntentExpectedUint, "intent delta must be uint");
        }
        let mut lx = left.clone();
        let mut ry = right.clone();
        Value::cast_same_uint_width2(&mut lx, &mut ry)
            .map_err(|ItrErr(_, msg)| ItrErr::new(ItrErrCode::IntentExpectedUint, &msg))?;
        match (lx, ry) {
            (Value::U8(a), Value::U8(b)) => a.checked_sub(b).map(Value::U8),
            (Value::U16(a), Value::U16(b)) => a.checked_sub(b).map(Value::U16),
            (Value::U32(a), Value::U32(b)) => a.checked_sub(b).map(Value::U32),
            (Value::U64(a), Value::U64(b)) => a.checked_sub(b).map(Value::U64),
            (Value::U128(a), Value::U128(b)) => a.checked_sub(b).map(Value::U128),
            _ => None,
        }
        .ok_or_else(|| ItrErr::new(ItrErrCode::IntentUnderflow, "intent sub underflow"))
    }

    /// Zero of the same uint width as `delta`, for [`MissingBase::ZeroAtDeltaWidth`].
    fn zero_uint_at_delta_width(delta: &Value, delta_err: &str) -> VmrtRes<Value> {
        let bits = delta
            .ty()
            .uint_bits()
            .ok_or_else(|| ItrErr::new(ItrErrCode::IntentExpectedUint, delta_err))?;
        let mut zero = Value::U64(0);
        zero.cast_width(bits)
            .map_err(|ItrErr(_, msg)| ItrErr::new(ItrErrCode::IntentExpectedUint, &msg))?;
        Ok(zero)
    }

    /// Shared `inc` / `add` core: promote the stored value and `delta` to their
    /// common uint width, add with overflow checking, then store the result.
    #[allow(clippy::too_many_arguments)]
    fn add_core(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        delta: Value,
        missing_base: MissingBase,
        delta_err: &str,
        target_err: &str,
        overflow_err: &str,
    ) -> VmrtRes<Value> {
        if !delta.is_uint() {
            return itr_err_fmt!(ItrErrCode::IntentExpectedUint, "{}", delta_err);
        }
        let base = {
            if let Some(existing) = self.lookup(owner, id, &key)? {
                if !existing.is_uint() {
                    return itr_err_fmt!(ItrErrCode::IntentExpectedUint, "{}", target_err);
                }
                existing.clone()
            } else {
                match missing_base {
                    MissingBase::Required => return Err(Self::key_not_found()),
                    MissingBase::ZeroAtDeltaWidth => {
                        Self::zero_uint_at_delta_width(&delta, delta_err)?
                    }
                }
            }
        };
        let val = Self::uint_add_checked_with_msg(&base, &delta, overflow_err)?;
        self.put(owner, id, key, val.clone())?;
        Ok(val)
    }

    pub fn add(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        delta: Value,
    ) -> VmrtRes<Value> {
        self.add_core(
            owner,
            id,
            key,
            delta,
            MissingBase::Required,
            "intent add delta must be uint",
            "intent add target must be uint",
            "intent add overflow",
        )
    }

    pub fn sub(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        delta: Value,
    ) -> VmrtRes<Value> {
        if !delta.is_uint() {
            return itr_err_fmt!(
                ItrErrCode::IntentExpectedUint,
                "intent sub delta must be uint"
            );
        }
        let key = self.intent_key(&key)?;
        let entry = self.require_mut(owner, id)?;
        let existing = entry.data.get_bytes(&key).ok_or_else(Self::key_not_found)?;
        if !existing.is_uint() {
            return itr_err_fmt!(
                ItrErrCode::IntentExpectedUint,
                "intent sub target must be uint"
            );
        }
        let val = Self::uint_sub_checked(existing, &delta)?;
        entry.data.put_bytes(key.into_owned(), val.clone())?;
        Ok(val)
    }

    /// Increment `key` by `delta` using checked arithmetic.
    pub fn inc(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        delta: Value,
    ) -> VmrtRes<Value> {
        self.add_core(
            owner,
            id,
            key,
            delta,
            MissingBase::ZeroAtDeltaWidth,
            "intent inc delta must be uint",
            "intent inc target must be uint",
            "intent inc overflow",
        )
    }
}

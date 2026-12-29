//! Derive the slot key, settle elapsed rent on fetch, then answer SSTAT or SLOAD.

use super::ValueSto;
use crate::gas::GasExtra;
use crate::rt::{itr_err_code, itr_err_fmt, ItrErrCode, SpaceCap, Value, ValueKey, VmrtRes};
use crate::state::{encode_ctrt_kv_slot, VMState};
use field::Address;

impl<'a> VMState<'a> {
    /// Persistent KV slot key derivation.
    pub fn skey(
        cadr: &Address,
        key: &Value,
        key_max: usize,
        policy: &chain_policy::ChainPolicy,
    ) -> VmrtRes<ValueKey> {
        if !cadr.is_supported_by(policy.admission()) {
            return itr_err_fmt!(
                ItrErrCode::StorageError,
                "storage must be in effective address but got {}",
                cadr.to_readable()
            );
        }
        let k = key.extract_key_bytes_with_error_code(ItrErrCode::StorageKeyInvalid)?;
        if k.len() > key_max {
            return itr_err_fmt!(
                ItrErrCode::StorageKeyInvalid,
                "storage key too long, max {} bytes but got {}",
                key_max,
                k.len()
            );
        }
        Ok(ValueKey::from(encode_ctrt_kv_slot(cadr.as_bytes(), &k)))
    }

    /// Fetch + settle + write-back: a fully burnt
    /// slot is deleted (its tombstone is part of consensus state).
    pub(super) fn sfetch(
        &mut self,
        curhei: u64,
        gst: &GasExtra,
        sk: &ValueKey,
    ) -> VmrtRes<Option<ValueSto>> {
        let Some(mut v) = self.ctrtkvdb(sk)? else {
            return Ok(None);
        };
        v.settle(curhei, gst)?;
        if v.is_absent() {
            self.ctrtkvdb_del(sk);
            return Ok(None);
        }
        self.ctrtkvdb_set(sk, &v);
        Ok(Some(v))
    }

    /// `SSTAT`: `(live_rest_blocks, recover_rest_blocks)`.
    pub fn sstat(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<Value> {
        let sk = Self::skey(
            cadr,
            k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(v) = self.sfetch(curhei, gst, &sk)? else {
            return Ok(Value::Nil);
        };
        let live = v.live_rest_blocks(gst)?;
        let recover = v.recover_rest_blocks(gst)?;
        Value::pack_call_args(vec![Value::U64(live), Value::U64(recover)])
    }

    /// `SLOAD`.
    pub fn sload(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<Value> {
        let sk = Self::skey(
            cadr,
            k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(v) = self.sfetch(curhei, gst, &sk)? else {
            return Ok(Value::Nil);
        };
        if v.is_recoverable() {
            return itr_err_code!(ItrErrCode::StorageNotActive);
        }
        Ok(v.data)
    }
}

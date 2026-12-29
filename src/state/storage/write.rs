//! Create, replace, patch or delete a slot and account for unused credit.

use super::{
    clamp_credit_to_cap, credit_cap_for_blocks, parse_period, period_credit,
    refund_for_live_credit, u64_to_i64_sat, ValueSto,
};
use crate::gas::GasExtra;
use crate::rt::{itr_err_code, ItrErr, ItrErrCode, SpaceCap, Value, ValueKey, VmrtRes};
use crate::state::patch::apply_patch_checked;
use crate::state::status;
use crate::state::VMState;
use field::Address;

impl<'a> VMState<'a> {
    /// `SNEW`: create a live slot; returns the gas.
    pub fn snew(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        v: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        v.check_non_nil_scalar(ItrErrCode::StorageNilNotAllowed)?;
        status::validate_scalar_payload_len(&v, cap.value_size, ItrErrCode::StorageValSizeErr)?;
        let period = parse_period(p, cap.storage_live_max_periods)?;
        let sk = Self::skey(
            cadr,
            &k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        if self.sfetch(curhei, gst, &sk)?.is_some() {
            return itr_err_code!(ItrErrCode::StorageKeyExists);
        }
        let unit = ValueSto::unit_for(gst, &v)?;
        let live_credit = period_credit(unit, period, cap.storage_period)?;
        let vobj = ValueSto::new(curhei, v, live_credit, 0)?;
        self.ctrtkvdb_set(&sk, &vobj);
        let gas = gst
            .storage_key_cost
            .saturating_add(u64_to_i64_sat(unit).saturating_mul(period as i64));
        Ok(gas)
    }

    /// Commit an edited slot: reset charge, clamp the
    /// credits to the configured block budgets, return `(fee, rebate)`.
    fn commit_edit(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        sk: &ValueKey,
        mut old: ValueSto,
    ) -> VmrtRes<(i64, i64)> {
        old.charge = field::BlockHeight::from(curhei);
        let unit = ValueSto::unit_for(gst, &old.data)?;
        let live_cap = credit_cap_for_blocks(
            unit,
            cap.storage_live_max_blocks(),
            "live credit cap overflow",
        )?;
        let recover_cap = credit_cap_for_blocks(
            unit,
            cap.storage_recv_max_blocks(),
            "recover credit cap overflow",
        )?;
        let (live_credit, trimmed_live) =
            clamp_credit_to_cap(old.live_credit.uint() as u64, live_cap);
        let (recover_credit, _) =
            clamp_credit_to_cap(old.recover_credit.uint() as u64, recover_cap);
        old.live_credit = field::Uint4::from(ValueSto::credit_u32(
            live_credit,
            "edit live credit overflow",
        )?);
        old.recover_credit = field::Uint4::from(ValueSto::credit_u32(
            recover_credit,
            "edit recover credit overflow",
        )?);
        self.ctrtkvdb_set(sk, &old);
        let fee = u64_to_i64_sat(unit).saturating_mul(gst.storage_edit_mul);
        let rebate = refund_for_live_credit(trimmed_live, cap.storage_period);
        Ok((fee, rebate))
    }

    /// `SEDIT`: replace an active slot's value.
    pub fn sedit(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        v: Value,
    ) -> VmrtRes<(i64, i64)> {
        v.check_non_nil_scalar(ItrErrCode::StorageNilNotAllowed)?;
        status::validate_scalar_payload_len(&v, cap.value_size, ItrErrCode::StorageValSizeErr)?;
        let sk = Self::skey(
            cadr,
            &k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(mut old) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        if !old.is_active() {
            return itr_err_code!(ItrErrCode::StorageNotActive);
        }
        old.data = v;
        self.commit_edit(gst, cap, curhei, &sk, old)
    }

    /// `SPATCH`: compare-current patch of an active
    /// bytes slot; returns `(digest, fee, rebate, final_len)`.
    pub fn spatch(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        expected: Value,
        patch_set: Value,
    ) -> VmrtRes<(Value, i64, i64, usize)> {
        let sk = Self::skey(
            cadr,
            &k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(mut old) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        if !old.is_active() {
            return itr_err_code!(ItrErrCode::StorageNotActive);
        }
        let Value::Bytes(old_b) = &old.data else {
            return itr_err_code!(ItrErrCode::StoragePatchInvalid);
        };
        let (final_bytes, digest) =
            apply_patch_checked(old_b.as_slice(), &expected, &patch_set, cap, gst)?;
        let digest = Value::Bytes(digest);
        let final_len = final_bytes.len();
        old.data = Value::Bytes(final_bytes);
        let (fee, rebate) = self.commit_edit(gst, cap, curhei, &sk, old)?;
        Ok((digest, fee, rebate, final_len))
    }

    /// `SDEL`: delete a slot, refunding its live
    /// credit plus the key cost.
    pub fn sdel(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
    ) -> VmrtRes<i64> {
        let sk = Self::skey(
            cadr,
            &k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(mut v) = self.ctrtkvdb(&sk)? else {
            return Ok(0);
        };
        v.settle(curhei, gst)?;
        if v.is_absent() {
            self.ctrtkvdb_del(&sk);
            return Ok(0);
        }
        let refund = refund_for_live_credit(v.live_credit.uint() as u64, cap.storage_period);
        self.ctrtkvdb_del(&sk);
        let refund = refund
            .checked_add(gst.storage_key_cost)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "delete refund overflow"))?;
        Ok(refund)
    }
}

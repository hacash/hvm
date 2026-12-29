//! Extend live and recovery periods with SRENT and SRECV.

use super::{parse_period, period_credit, rest_blocks, u64_to_i64_sat, ValueSto};
use crate::gas::GasExtra;
use crate::rt::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, SpaceCap, Value, VmrtRes};
use crate::state::VMState;
use field::Address;

impl<'a> VMState<'a> {
    /// `SRENT`: extend live credit; returns the gas.
    pub fn srent(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        let period = parse_period(p, cap.storage_live_max_periods)?;
        let sk = Self::skey(
            cadr,
            &k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(mut v) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        let unit = v.unit(gst)?;
        let add_credit = period_credit(unit, period, cap.storage_period)?;
        let add_blocks = period
            .checked_mul(cap.storage_period)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "rent blocks overflow"))?;
        let cur_blocks = rest_blocks(v.live_credit.uint() as u64, unit)?;
        let next_blocks = cur_blocks
            .checked_add(add_blocks)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "rent overflow"))?;
        if next_blocks > cap.storage_live_max_blocks() {
            return itr_err_fmt!(
                ItrErrCode::StoragePeriodErr,
                "live block budget exceeded, max {} blocks",
                cap.storage_live_max_blocks()
            );
        }
        let next_credit = (v.live_credit.uint() as u64)
            .checked_add(add_credit)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "rent credit overflow"))?;
        v.live_credit =
            field::Uint4::from(ValueSto::credit_u32(next_credit, "rent credit overflow")?);
        v.charge = field::BlockHeight::from(curhei);
        self.ctrtkvdb_set(&sk, &v);
        Ok(u64_to_i64_sat(unit).saturating_mul(period as i64))
    }

    /// `SRECV`: extend recover credit; the gas is a
    /// third of the equivalent rent price.
    pub fn srecv(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        let period = parse_period(p, cap.storage_recv_max_periods)?;
        let sk = Self::skey(
            cadr,
            &k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(mut v) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        let unit = v.unit(gst)?;
        let add_credit = period_credit(unit, period, cap.storage_period)?;
        let add_blocks = period
            .checked_mul(cap.storage_period)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "recover blocks overflow"))?;
        let cur_blocks = rest_blocks(v.recover_credit.uint() as u64, unit)?;
        let next_blocks = cur_blocks
            .checked_add(add_blocks)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "recover overflow"))?;
        if next_blocks > cap.storage_recv_max_blocks() {
            return itr_err_fmt!(
                ItrErrCode::StoragePeriodErr,
                "recover block budget exceeded, max {} blocks",
                cap.storage_recv_max_blocks()
            );
        }
        let next_credit = (v.recover_credit.uint() as u64)
            .checked_add(add_credit)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "recover credit overflow"))?;
        v.recover_credit = field::Uint4::from(ValueSto::credit_u32(
            next_credit,
            "recover credit overflow",
        )?);
        v.charge = field::BlockHeight::from(curhei);
        self.ctrtkvdb_set(&sk, &v);
        Ok(u64_to_i64_sat(unit)
            .saturating_mul(period as i64)
            .saturating_div(3))
    }
}

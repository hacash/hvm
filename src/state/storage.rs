//! Persistent contract KV slot record and rent arithmetic, ported verbatim
//! from `old/vm/src/state/storage.rs`. The byte layout of `ValueSto`
//! (`charge height ‖ live credit ‖ recover credit ‖ value`) and the settle
//! law (elapsed blocks x unit, live first then recover) are consensus
//! storage format.

use field::{BlockHeight, Decode, Encode, Reader, Uint4};
use sys::Ret;

use crate::gasextra::GasExtra;
use crate::rt::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, VmrtErr, VmrtRes};
use crate::rt::Value;

/// The stored slot of one contract KV key (old `ValueSto`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValueSto {
    pub charge: BlockHeight,
    pub live_credit: Uint4,
    pub recover_credit: Uint4,
    pub data: Value,
}

impl ValueSto {
    pub fn credit_u32(v: u64, tip: &str) -> VmrtRes<u32> {
        u32::try_from(v).map_err(|_| ItrErr::new(ItrErrCode::StorageError, tip))
    }

    pub fn new(chei: u64, data: Value, live_credit: u64, recover_credit: u64) -> VmrtRes<Self> {
        Ok(Self {
            charge: BlockHeight::from(chei),
            live_credit: Uint4::from(Self::credit_u32(live_credit, "live credit overflow")?),
            recover_credit: Uint4::from(Self::credit_u32(
                recover_credit,
                "recover credit overflow",
            )?),
            data,
        })
    }

    /// Rent unit for one value (its byte size plus the host's configured
    /// base size; old `unit_for`).
    pub fn unit_for(gst: &GasExtra, v: &Value) -> VmrtRes<u64> {
        Ok((v.can_get_size()? as u64).saturating_add(gst.storege_value_base_size.max(0) as u64))
    }

    pub fn unit(&self, gst: &GasExtra) -> VmrtRes<u64> {
        Self::unit_for(gst, &self.data)
    }

    pub fn is_active(&self) -> bool {
        self.live_credit.uint() > 0
    }

    pub fn is_recoverable(&self) -> bool {
        self.live_credit.uint() == 0 && self.recover_credit.uint() > 0
    }

    pub fn is_absent(&self) -> bool {
        self.live_credit.uint() == 0 && self.recover_credit.uint() == 0
    }

    pub fn settle(&mut self, curhei: u64, gst: &GasExtra) -> VmrtErr {
        self.settle_with_unit(curhei, self.unit(gst)?)
    }

    /// Rent decay: elapsed blocks x unit come off live credit first, the
    /// remainder off recover credit, then the charge height resets (old
    /// `settle_with_unit`).
    pub fn settle_with_unit(&mut self, curhei: u64, unit: u64) -> VmrtErr {
        if unit == 0 {
            self.charge = BlockHeight::from(curhei);
            return Ok(());
        }
        let old = self.charge.uint();
        if curhei <= old {
            return Ok(());
        }
        let elapsed = (curhei - old) as u128;
        let unit = unit as u128;
        let mut burn = elapsed.saturating_mul(unit);

        let mut live = self.live_credit.uint() as u128;
        if burn >= live {
            burn -= live;
            live = 0;
        } else {
            live -= burn;
            burn = 0;
        }

        let mut recover = self.recover_credit.uint() as u128;
        if burn >= recover {
            recover = 0;
        } else {
            recover -= burn;
        }

        self.live_credit = Uint4::from(Self::credit_u32(
            live.min(u64::MAX as u128) as u64,
            "live credit overflow",
        )?);
        self.recover_credit = Uint4::from(Self::credit_u32(
            recover.min(u64::MAX as u128) as u64,
            "recover credit overflow",
        )?);
        self.charge = BlockHeight::from(curhei);
        Ok(())
    }

    pub fn live_rest_blocks(&self, gst: &GasExtra) -> VmrtRes<u64> {
        let unit = self.unit(gst)?;
        rest_blocks(self.live_credit.uint() as u64, unit)
    }

    pub fn recover_rest_blocks(&self, gst: &GasExtra) -> VmrtRes<u64> {
        let unit = self.unit(gst)?;
        rest_blocks(self.recover_credit.uint() as u64, unit)
    }
}

impl Encode for ValueSto {
    fn size(&self) -> usize {
        Encode::size(&self.charge) + Encode::size(&self.live_credit) + Encode::size(&self.recover_credit)
            + self.data.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.charge.encode_to(out);
        self.live_credit.encode_to(out);
        self.recover_credit.encode_to(out);
        self.data.encode_to(out);
    }
}

impl Decode for ValueSto {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf);
        let charge = r.read()?;
        let live_credit = r.read()?;
        let recover_credit = r.read()?;
        let tail = r.remaining();
        let whole = buf;
        let head = whole.len() - tail;
        let (data, n) = Value::decode(&whole[head..]).map_err(sys::Error::from)?;
        r.read_bytes(n)?;
        Ok((
            Self {
                charge,
                live_credit,
                recover_credit,
                data,
            },
            r.used(),
        ))
    }
}

/// Storage rent period parse (old `parse_period`).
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

/// Credit for `period` blocks at `unit` bytes-per-block (old `period_credit`).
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

/// Remaining blocks of one credit at `unit` (old `rest_blocks`).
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

/// Live-credit refund in gas units (old `refund_for_live_credit`).
pub fn refund_for_live_credit(credit: u64, storage_period: u64) -> i64 {
    u64_to_i64_sat(credit.checked_div(storage_period).unwrap_or(0))
}

/// Maximum credit the configured block budget may hold (old
/// `credit_cap_for_blocks`).
pub fn credit_cap_for_blocks(unit: u64, blocks: u64, tip: &str) -> VmrtRes<u64> {
    let credit = (unit as u128)
        .checked_mul(blocks as u128)
        .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, tip))?;
    if credit > u64::MAX as u128 {
        return itr_err_fmt!(ItrErrCode::StorageError, "{}", tip);
    }
    Ok(credit as u64)
}

/// Clamp a credit to its cap, returning `(kept, trimmed)` (old
/// `clamp_credit_to_cap`).
pub fn clamp_credit_to_cap(credit: u64, cap: u64) -> (u64, u64) {
    let next = credit.min(cap);
    let trimmed = credit.saturating_sub(next);
    (next, trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Storage byte layout: `charge(5) + live(4) + recover(4) + value`.
    #[test]
    fn value_sto_byte_layout() {
        let sto = ValueSto::new(1000, Value::U64(7), 50, 60).unwrap();
        let wire = sto.encode();
        // charge 5 bytes (u40) + 4 + 4 + value(1+8)
        assert_eq!(wire.len(), 5 + 4 + 4 + 9);
        let (back, used) = ValueSto::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back, sto);
    }

    /// Settle law: live first, then recover; charge resets to current height.
    #[test]
    fn settle_burns_live_then_recover() {
        let mut sto = ValueSto::new(1000, Value::U64(7), 100, 100).unwrap();
        sto.settle_with_unit(1010, 8).unwrap(); // 80 burned off live
        assert_eq!(sto.live_credit.uint(), 20);
        assert_eq!(sto.recover_credit.uint(), 100);
        assert!(sto.is_active());

        sto.settle_with_unit(1012, 8).unwrap(); // 16 more: all off live
        assert_eq!(sto.live_credit.uint(), 4);
        assert_eq!(sto.recover_credit.uint(), 100);

        // Exhaust live: recoverable face.
        sto.settle_with_unit(1013, 8).unwrap(); // 8 burnt, only 4 live left
        assert_eq!(sto.live_credit.uint(), 0);
        assert_eq!(sto.recover_credit.uint(), 96);
        assert!(sto.is_recoverable());

        // Burn all recover: absent face.
        sto.settle_with_unit(1030, 8).unwrap(); // 136 >= 96
        assert!(sto.is_absent());
    }

    /// Period arithmetic boundaries.
    #[test]
    fn period_math() {
        assert_eq!(rest_blocks(0, 8).unwrap(), 0);
        assert_eq!(rest_blocks(1, 8).unwrap(), 1);
        assert_eq!(rest_blocks(9, 8).unwrap(), 2);
        assert!(rest_blocks(1, 0).is_err());
        assert_eq!(period_credit(8, 3, 100).unwrap(), 2400);
        assert!(period_credit(8, 3, 0).is_err());
        assert_eq!(parse_period(Value::U64(5), 10).unwrap(), 5);
        assert!(parse_period(Value::U64(0), 10).is_err());
        assert!(parse_period(Value::U64(11), 10).is_err());
        assert!(parse_period(Value::Nil, 10).is_err());
        assert_eq!(refund_for_live_credit(450, 100), 4);
        assert_eq!(clamp_credit_to_cap(90, 100), (90, 0));
        assert_eq!(clamp_credit_to_cap(150, 100), (100, 50));
    }
}

//! Persistent slot layout is charge height, live credit, recovery credit, then value.
//! Settlement consumes live credit first and recovery credit second.

mod read;
mod renew;
mod rent;
mod write;

use crate::gas::GasExtra;
use crate::rt::{ItrErr, ItrErrCode, Value, VmrtErr, VmrtRes};
use field::{BlockHeight, Decode, Encode, Reader, Uint4};
use sys::Ret;

/// The stored slot of one contract KV key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValueSto {
    pub charge: BlockHeight,
    pub live_credit: Uint4,
    pub recover_credit: Uint4,
    pub data: Value,
}

impl ValueSto {
    /// Borrow the encoded value without the charge height and rental credits.
    pub fn encoded_payload(record: &[u8]) -> Option<&[u8]> {
        record.get(BlockHeight::SIZE + 2 * Uint4::SIZE..)
    }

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

    /// The rent unit is the serialized value size plus the configured base size.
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

    /// Charge elapsed blocks against live credit first and recovery credit second,
    /// then reset the charge height.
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
        Encode::size(&self.charge)
            + Encode::size(&self.live_credit)
            + Encode::size(&self.recover_credit)
            + self.data.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.charge.encode_to(out);
        self.live_credit.encode_to(out);
        self.recover_credit.encode_to(out);
        self.data.encode_to(out);
    }
}

impl Decode<chain_policy::DecodeContext<'_>> for ValueSto {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.data.validate(ctx)
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ctx);
        let charge = r.read()?;
        let live_credit = r.read()?;
        let recover_credit = r.read()?;
        let tail = r.remaining();
        let whole = buf;
        let head = whole.len() - tail;
        let (data, n) = Value::decode(&whole[head..], ctx).map_err(sys::Error::from)?;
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

pub use rent::{
    clamp_credit_to_cap, credit_cap_for_blocks, parse_period, period_credit,
    refund_for_live_credit, rest_blocks, u64_to_i64_sat,
};

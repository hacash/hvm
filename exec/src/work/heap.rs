//! Checked heap ranges, integer reads and priced heap growth.

use super::Work;
use crate::Prices;
use vmwire::rt::{itr_err_fmt, ItrErr, ItrErrCode, Value};

impl Work {
    pub fn heap_checked_right(
        &self,
        start: usize,
        len: usize,
        tip: &'static str,
    ) -> vmwire::rt::VmrtRes<usize> {
        let right = start
            .checked_add(len)
            .ok_or_else(|| ItrErr::new(ItrErrCode::HeapError, tip))?;
        if right > self.heap.len() {
            return Err(ItrErr::new(ItrErrCode::HeapError, tip));
        }
        Ok(right)
    }

    pub fn heap_read_uint(&self, uty: u16, seg: u16) -> vmwire::rt::VmrtRes<Value> {
        let len = match uty {
            0 => 1usize,
            1 => 2,
            2 => 4,
            3 => 8,
            4 => 16,
            _ => return itr_err_fmt!(ItrErrCode::HeapError, "uint type {} not supported", uty),
        };
        let idx = len
            .checked_mul(seg as usize)
            .ok_or_else(|| ItrErr::new(ItrErrCode::HeapError, "read overflow"))?;
        let right = self.heap_checked_right(idx, len, "read overflow")?;
        let bytes = &self.heap[idx..right];
        Ok(match uty {
            0 => Value::U8(bytes[0]),
            1 => Value::U16(u16::from_be_bytes([bytes[0], bytes[1]])),
            2 => Value::U32(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
            3 => Value::U64(u64::from_be_bytes(bytes.try_into().unwrap())),
            _ => Value::U128(u128::from_be_bytes(bytes.try_into().unwrap())),
        })
    }

    pub fn heap_grow(
        &mut self,
        seg: u8,
        seg_max: usize,
        limit: usize,
        gst: &Prices,
    ) -> vmwire::rt::VmrtRes<i64> {
        use vmwire::rt::cap::HEAP_SEGMENT_BYTES as SEGLEN;
        let seg = seg as usize;
        if seg < 1 {
            return itr_err_fmt!(ItrErrCode::HeapError, "heap grow cannot be empty");
        }
        if seg > seg_max {
            return itr_err_fmt!(ItrErrCode::HeapError, "heap grow cannot exceed {}", seg_max);
        }
        let oldseg = self.heap.len() / SEGLEN;
        let gas = gst.heap_grow_gas(oldseg, seg, limit)?;
        let newsz = self
            .heap
            .len()
            .checked_add(seg * SEGLEN)
            .ok_or_else(|| ItrErr::new(ItrErrCode::HeapError, "heap size overflow"))?;
        self.heap.resize(newsz, 0u8);
        Ok(gas)
    }
}

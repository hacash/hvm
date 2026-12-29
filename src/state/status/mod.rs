//! SGET and SPUT share one record per contract. The count is followed by key-value
//! pairs in sorted key order.

mod operations;
pub(crate) use operations::StatusWrite;

use crate::gas::GasExtra;
use crate::rt::{itr_err_fmt, ItrErrCode, SpaceCap, Value, VmrtErr, VmrtRes};
use field::{BytesW1, Decode, Encode, Reader, Uint2};
use std::collections::BTreeMap;
use sys::Ret;

pub use crate::value_validation::{validate_scalar_payload_len, validate_volatile_scalar_put};

/// The in-memory status map (sorted keys, unique).
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct StatusMap {
    items: BTreeMap<Vec<u8>, Value>,
}

/// The stored status record.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct StatusSto {
    pub(crate) items: Vec<(BytesW1, Value)>,
}

impl StatusMap {
    pub fn from_storage(sto: &StatusSto) -> VmrtRes<Self> {
        Self::from_items(sto.items.iter().cloned())
    }

    fn from_items(items: impl IntoIterator<Item = (BytesW1, Value)>) -> VmrtRes<Self> {
        let mut map = BTreeMap::new();
        for (key, value) in items {
            if matches!(value, Value::Nil) {
                return itr_err_fmt!(
                    ItrErrCode::StorageError,
                    "status value cannot be nil in storage"
                );
            }
            value.check_scalar()?;
            let key = key.into_vec();
            if key.is_empty() {
                return itr_err_fmt!(
                    ItrErrCode::StorageError,
                    "status key cannot be empty in storage"
                );
            }
            if map.insert(key, value).is_some() {
                return itr_err_fmt!(ItrErrCode::StorageError, "duplicate status key in storage");
            }
        }
        Ok(Self { items: map })
    }

    fn into_storage(self) -> Ret<StatusSto> {
        StatusSto::from_items(self.items.into_iter())
    }

    fn payload_size(&self) -> usize {
        let mut total = 0usize;
        for (k, v) in &self.items {
            total = total.saturating_add(k.len());
            total = total.saturating_add(v.val_size());
        }
        total
    }

    pub fn validate_key_lengths(&self, key_max: usize, ec: ItrErrCode) -> VmrtErr {
        for key in self.items.keys() {
            if key.len() > key_max {
                return itr_err_fmt!(
                    ec,
                    "status key too long, max {} bytes but got {}",
                    key_max,
                    key.len()
                );
            }
        }
        Ok(())
    }

    /// Save bounds: key lengths, non-nil scalar values within `value_size`,
    /// and the total payload within status_pure_size.
    pub fn ensure_save_bounds(&self, cap: &SpaceCap) -> VmrtErr {
        self.validate_key_lengths(cap.kv_key_size, ItrErrCode::StorageKeyInvalid)?;
        for v in self.items.values() {
            validate_volatile_scalar_put(v, cap.value_size, ItrErrCode::StorageValSizeErr)?;
        }
        let payload = self.payload_size();
        if payload > cap.status_pure_size {
            return itr_err_fmt!(
                ItrErrCode::StorageValSizeErr,
                "status payload too large, max {} bytes but got {}",
                cap.status_pure_size,
                payload
            );
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn get(&self, key: &[u8]) -> Value {
        self.items.get(key).cloned().unwrap_or(Value::Nil)
    }

    /// Nil removes, non-nil scalar sets.
    pub fn set_or_remove(&mut self, key: Vec<u8>, value: Value) -> VmrtErr {
        if matches!(value, Value::Nil) {
            self.items.remove(&key);
        } else {
            value.check_scalar()?;
            self.items.insert(key, value);
        }
        Ok(())
    }
}

impl StatusSto {
    fn from_items(entries: impl ExactSizeIterator<Item = (Vec<u8>, Value)>) -> Ret<Self> {
        if entries.len() > u16::MAX as usize {
            return Err(sys::errc(
                sys::codes::INVALID_FORMAT,
                "status count over u16",
            ));
        }
        let mut items = Vec::with_capacity(entries.len());
        for (key, value) in entries {
            items.push((BytesW1::from(key)?, value));
        }
        Ok(StatusSto { items })
    }

    pub fn from_status_map(map: &StatusMap) -> Ret<Self> {
        Self::from_items(map.items.iter().map(|(k, v)| (k.clone(), v.clone())))
    }

    pub(super) fn into_status_map(self) -> VmrtRes<StatusMap> {
        StatusMap::from_items(self.items)
    }

    pub fn to_status_map(&self) -> VmrtRes<StatusMap> {
        StatusMap::from_storage(self)
    }
}

impl Encode for StatusSto {
    fn size(&self) -> usize {
        Uint2::SIZE
            + self
                .items
                .iter()
                .map(|(k, v)| Encode::size(k) + v.size())
                .sum::<usize>()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        Uint2::from(self.items.len() as u16).encode_to(out);
        for (key, value) in &self.items {
            key.encode_to(out);
            value.encode_to(out);
        }
    }
}

impl Decode<chain_policy::DecodeContext<'_>> for StatusSto {
    fn validate(&self, ctx: chain_policy::DecodeContext) -> sys::Ret<()> {
        self.items.iter().try_for_each(|(_, v)| v.validate(ctx))
    }
    fn decode(buf: &[u8], ctx: chain_policy::DecodeContext) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ctx);
        let count: Uint2 = r.read()?;
        let mut items = Vec::with_capacity(count.uint() as usize);
        for _ in 0..count.uint() {
            let key = r.read()?;
            let tail = buf.len() - r.remaining();
            let (value, n) = Value::decode(&buf[tail..], ctx)?;
            r.read_bytes(n)?;
            items.push((key, value));
        }
        Ok((Self { items }, r.used()))
    }
}

/// Price the bytes returned by SGET.
pub fn status_get_gas(gst: &GasExtra, value: &Value) -> i64 {
    if matches!(value, Value::Nil) {
        0
    } else {
        gst.status_read(value.val_size())
    }
}

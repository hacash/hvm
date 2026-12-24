//! Contract status storage (`SGET`/`SPUT` face), ported from
//! `old/vm/src/state/status.rs`. One status record per contract address
//! (state namespace 0xce); the wire is a `Uint2` count followed by
//! `(BytesW1 key, Value)` pairs in map (sorted key) order.

use std::collections::BTreeMap;

use field::{BytesW1, Decode, Encode, Reader, Uint2};
use sys::Ret;

use crate::gasextra::GasExtra;
use crate::rt::{itr_err_fmt, ItrErr, ItrErrCode, VmrtErr, VmrtRes};
use crate::rt::{SpaceCap, Value};

/// Scalar payload length vs `value_max_bytes` and field serialization
/// (old `space/kv_policy.rs` `validate_scalar_payload_against_max`).
pub fn validate_scalar_payload_len(val: &Value, value_max_bytes: usize, ec: ItrErrCode) -> VmrtErr {
    let val_len = val.extract_bytes_len_with_error_code(ec)?;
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

/// Non-nil scalar within the value cap (old `validate_volatile_scalar_put`).
pub fn validate_volatile_scalar_put(val: &Value, value_max_bytes: usize, ec: ItrErrCode) -> VmrtErr {
    val.check_non_nil_scalar(ec)
        .map_err(|e| ItrErr::new(ec, &e.1))?;
    validate_scalar_payload_len(val, value_max_bytes, ec)
}

/// The in-memory status map (sorted keys, unique).
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct StatusMap {
    items: BTreeMap<Vec<u8>, Value>,
}

/// The stored status record (old `StatusSto`).
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct StatusSto {
    pub(crate) items: Vec<(BytesW1, Value)>,
}

impl StatusMap {
    pub fn from_storage(sto: &StatusSto) -> VmrtRes<Self> {
        let mut map = BTreeMap::new();
        for (key, value) in &sto.items {
            let value = value;
            if matches!(value, Value::Nil) {
                return itr_err_fmt!(ItrErrCode::StorageError, "status value cannot be nil in storage");
            }
            value.check_scalar()?;
            let key = key.to_vec();
            if key.is_empty() {
                return itr_err_fmt!(ItrErrCode::StorageError, "status key cannot be empty in storage");
            }
            if map.insert(key, value.clone()).is_some() {
                return itr_err_fmt!(ItrErrCode::StorageError, "duplicate status key in storage");
            }
        }
        Ok(Self { items: map })
    }

    fn to_storage(&self) -> Ret<StatusSto> {
        let mut items = Vec::with_capacity(self.items.len());
        if self.items.len() > u16::MAX as usize {
            return Err(sys::errc(
                sys::codes::INVALID_FORMAT,
                "status count over u16",
            ));
        }
        for (key, value) in &self.items {
            items.push((BytesW1::from(key.clone())?, value.clone()));
        }
        Ok(StatusSto { items })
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
    /// and the total payload within `status_pure_size` (old
    /// `ensure_save_bounds`).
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

    /// Nil removes, non-nil scalar sets (old `set_or_remove`).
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
    pub fn from_status_map(map: &StatusMap) -> Ret<Self> {
        map.to_storage()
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

impl Decode for StatusSto {
    fn decode(buf: &[u8]) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf);
        let count: Uint2 = r.read()?;
        let mut items = Vec::with_capacity(count.uint() as usize);
        for _ in 0..count.uint() {
            let key = r.read()?;
            let tail = buf.len() - r.remaining();
            let (value, n) = Value::decode(&buf[tail..]).map_err(sys::Error::from)?;
            r.read_bytes(n)?;
            items.push((key, value));
        }
        Ok((Self { items }, r.used()))
    }
}

/// Status gas prices (old `VMState::status_get_gas` / `status_put_gas`).
pub fn status_get_gas(gst: &GasExtra, value: &Value) -> i64 {
    if matches!(value, Value::Nil) {
        0
    } else {
        gst.status_read(value.val_size())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wire layout: count(2) + per item `(W1 key, value)`; decode rebuilds
    /// the sorted map.
    #[test]
    fn status_wire_layout() {
        let mut map = StatusMap::default();
        map.set_or_remove(b"beta".to_vec(), Value::U64(7)).unwrap();
        map.set_or_remove(b"alpha".to_vec(), Value::Bytes(vec![9])).unwrap();
        let sto = StatusSto::from_status_map(&map).unwrap();
        let wire = sto.encode();
        // count 2 + ("beta": W1(1+4) + U64(9)) + ("alpha": W1(1+5) + Bytes(1+2+1))
        assert_eq!(wire.len(), 2 + (5 + 9) + (6 + 4));
        let (back, used) = StatusSto::decode(&wire).unwrap();
        assert_eq!(used, wire.len());
        let back_map = back.to_status_map().unwrap();
        assert_eq!(back_map, map);
        assert_eq!(back_map.get(b"beta"), Value::U64(7));
        assert_eq!(back_map.get(b"missing"), Value::Nil);
    }

    /// Nil removes; nil values rejected from storage maps.
    #[test]
    fn nil_semantics() {
        let mut map = StatusMap::default();
        map.set_or_remove(b"k".to_vec(), Value::U8(1)).unwrap();
        assert!(!map.is_empty());
        map.set_or_remove(b"k".to_vec(), Value::Nil).unwrap();
        assert!(map.is_empty());
        // `set_or_remove` accepts any scalar (size caps apply at save time).
        assert!(map.set_or_remove(b"x".to_vec(), Value::U128(u128::MAX)).is_ok());
    }

    /// Save bounds: payload over `status_pure_size` rejects.
    #[test]
    fn save_bounds() {
        let cap = SpaceCap::new(0);
        let mut map = StatusMap::default();
        map.set_or_remove(b"k".to_vec(), Value::Bytes(vec![7u8; 120])).unwrap();
        assert!(map.ensure_save_bounds(&cap).is_ok(), "payload 1 + 120 fits the 128 budget");
        map.set_or_remove(b"k".to_vec(), Value::Bytes(vec![7u8; 200])).unwrap();
        assert!(map.ensure_save_bounds(&cap).is_err(), "payload over the 128 budget");
    }
}

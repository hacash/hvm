//! Data layout and size limits for an intent's key-value map.

use crate::rt::{itr_err_fmt, ItrErrCode, SpaceCap, Value, VmrtErr, VmrtRes};
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug)]
pub struct IntentRuntimeLimits {
    pub create_limit: usize,
    pub keys_per_intent: usize,
    pub val_size_limit: usize,
    pub key_max_bytes: usize,
}

impl IntentRuntimeLimits {
    pub fn from_space_cap(cap: &SpaceCap) -> Self {
        Self {
            create_limit: cap.intent_new,
            keys_per_intent: cap.intent_key,
            val_size_limit: cap.value_size,
            key_max_bytes: cap.kv_key_size,
        }
    }
}

#[derive(Clone, Debug)]
pub struct IntentEntry {
    pub kind: Vec<u8>,
    pub data: MKVMap,
}

/// Index canonical key bytes under both a key count limit and a key length limit.
#[derive(Clone, Debug)]
pub struct MKVMap {
    limit: usize,
    key_max: usize,
    datas: HashMap<Vec<u8>, Value>,
}

impl MKVMap {
    pub fn with_key_max(limit: usize, key_max: usize) -> Self {
        Self {
            limit,
            key_max,
            datas: HashMap::new(),
        }
    }

    pub fn clear(&mut self) {
        self.datas.clear();
    }

    fn key<'a>(&self, k: &'a Value) -> VmrtRes<Cow<'a, [u8]>> {
        let key = k.key_view(ItrErrCode::MemoryError)?;
        if key.len() > self.key_max {
            return itr_err_fmt!(
                ItrErrCode::MemoryError,
                "key too long, max {} bytes but got {}",
                self.key_max,
                key.len()
            );
        }
        Ok(key)
    }

    pub fn put(&mut self, k: Value, v: Value) -> VmrtErr {
        v.check_scalar()?;
        self.put_bytes(self.key(&k)?.into_owned(), v)
    }

    // IntentRuntime validates keys and scalar payloads before using these methods.
    pub(super) fn put_bytes(&mut self, key: Vec<u8>, v: Value) -> VmrtErr {
        let full = self.datas.len() >= self.limit;
        match self.datas.entry(key) {
            Entry::Occupied(mut hit) => {
                hit.insert(v);
                Ok(())
            }
            Entry::Vacant(slot) => {
                if full {
                    return crate::rt::itr_err_code!(ItrErrCode::OutOfMemory);
                }
                slot.insert(v);
                Ok(())
            }
        }
    }

    pub fn get(&self, k: &Value) -> VmrtRes<Value> {
        Ok(self.get_bytes(&self.key(k)?).cloned().unwrap_or(Value::Nil))
    }

    pub(super) fn entry(&mut self, key: Vec<u8>) -> Entry<'_, Vec<u8>, Value> {
        self.datas.entry(key)
    }

    pub(super) fn get_bytes(&self, key: &[u8]) -> Option<&Value> {
        self.datas.get(key)
    }

    pub fn remove(&mut self, k: &Value) -> VmrtErr {
        self.remove_bytes(&self.key(k)?);
        Ok(())
    }

    pub(super) fn remove_bytes(&mut self, key: &[u8]) -> Option<Value> {
        self.datas.remove(key)
    }

    pub fn contains_key(&self, k: &Value) -> VmrtRes<bool> {
        Ok(self.get_bytes(&self.key(k)?).is_some())
    }

    pub fn len(&self) -> usize {
        self.datas.len()
    }

    pub fn keys_sorted(&self) -> Vec<Vec<u8>> {
        self.sorted_keys().into_iter().cloned().collect()
    }

    pub(super) fn sorted_keys(&self) -> Vec<&Vec<u8>> {
        let mut keys = self.datas.keys().collect::<Vec<_>>();
        keys.sort_unstable();
        keys
    }
}

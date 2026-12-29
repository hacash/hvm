//! Validate and apply multi-key operations on one intent.

use super::IntentRuntime;
use crate::rt::{itr_err_fmt, ContractAddress, ItrErr, ItrErrCode, Value, VmrtErr, VmrtRes};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

/// Canonical keys in input order. Validate each item before checking it
/// for duplicates so a later invalid key cannot mask an earlier duplicate.
struct BatchKeys<'a> {
    ordered: Vec<Cow<'a, [u8]>>,
}

impl<'a> BatchKeys<'a> {
    fn collect(
        keys: impl ExactSizeIterator<Item = VmrtRes<Cow<'a, [u8]>>>,
        limit: usize,
        op: &str,
    ) -> VmrtRes<Self> {
        let capacity = keys.len().min(limit);
        let mut seen = HashSet::with_capacity(capacity);
        let mut ordered = Vec::with_capacity(capacity);
        for key in keys {
            let key = key?;
            if !seen.insert(key.clone()) {
                return itr_err_fmt!(
                    ItrErrCode::IntentDuplicateKey,
                    "intent {} duplicate key in batch",
                    op
                );
            }
            ordered.push(key);
        }
        Ok(Self { ordered })
    }
}

impl IntentRuntime {
    fn batch_keys<'a>(&self, keys: &'a [Value], op: &str) -> VmrtRes<BatchKeys<'a>> {
        BatchKeys::collect(keys.iter().map(|k| self.intent_key(k)), self.key_limit, op)
    }

    pub fn put_many(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        pairs: Vec<(Value, Value)>,
    ) -> VmrtErr {
        let limit = self.key_limit;
        let keys = BatchKeys::collect(
            pairs.iter().map(|(key, val)| {
                let key = self.intent_key(key)?;
                Self::validate_put_value(val, self.val_size_limit)?;
                Ok(Cow::Owned(key.into_owned()))
            }),
            limit,
            "put_pairs",
        )?;
        let data = &mut self.require_mut(owner, id)?.data;
        let add = keys
            .ordered
            .iter()
            .filter(|key| data.get_bytes(key).is_none())
            .count();
        let total = data
            .len()
            .checked_add(add)
            .ok_or_else(|| ItrErr::new(ItrErrCode::IntentKeyLimit, "intent key count overflow"))?;
        if total > limit {
            return itr_err_fmt!(
                ItrErrCode::IntentKeyLimit,
                "intent key count {} exceeds limit {}",
                total,
                limit
            );
        }
        for (key, (_, val)) in keys.ordered.into_iter().zip(pairs) {
            data.put_bytes(key.into_owned(), val)?;
        }
        Ok(())
    }

    pub fn has_all(&self, owner: &ContractAddress, id: usize, keys: &[Value]) -> VmrtRes<bool> {
        let keys = self.batch_keys(keys, "has_all")?;
        let data = &self.require_ref(owner, id)?.data;
        Ok(keys.ordered.iter().all(|key| data.get_bytes(key).is_some()))
    }

    pub fn has_any(&self, owner: &ContractAddress, id: usize, keys: &[Value]) -> VmrtRes<bool> {
        let keys = self.batch_keys(keys, "has_any")?;
        let data = &self.require_ref(owner, id)?.data;
        Ok(keys.ordered.iter().any(|key| data.get_bytes(key).is_some()))
    }

    fn read_batch(
        &self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
        op: &str,
        mut emit: impl FnMut(Cow<'_, [u8]>, Value),
    ) -> VmrtErr {
        let keys = self.batch_keys(keys, op)?;
        let data = &self.require_ref(owner, id)?.data;
        for key in keys.ordered {
            let value = data.get_bytes(&key).ok_or_else(Self::key_not_found)?;
            emit(key, value.clone());
        }
        Ok(())
    }

    fn remove_batch(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
        op: &str,
        mut emit: impl FnMut(Cow<'_, [u8]>, Value),
    ) -> VmrtErr {
        let keys = self.batch_keys(keys, op)?;
        let data = &mut self.require_mut(owner, id)?.data;
        // No mutation until all distinct keys have been found in this bucket.
        if keys.ordered.iter().any(|key| data.get_bytes(key).is_none()) {
            return Err(Self::key_not_found());
        }
        for key in keys.ordered {
            let value = data.remove_bytes(&key).ok_or_else(Self::key_not_found)?;
            emit(key, value);
        }
        Ok(())
    }

    pub fn require_many(
        &self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
    ) -> VmrtRes<Vec<Value>> {
        let mut values = Vec::with_capacity(keys.len().min(self.key_limit));
        self.read_batch(owner, id, keys, "require_many", |_, v| values.push(v))?;
        Ok(values)
    }

    pub fn require_map(
        &self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
    ) -> VmrtRes<BTreeMap<Vec<u8>, Value>> {
        let mut values = BTreeMap::new();
        self.read_batch(owner, id, keys, "require_map", |k, v| {
            values.insert(k.into_owned(), v);
        })?;
        Ok(values)
    }

    pub fn del_many(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
    ) -> VmrtRes<usize> {
        self.remove_batch(owner, id, keys, "del_many", |_, _| {})?;
        Ok(keys.len())
    }

    pub fn take_many(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
    ) -> VmrtRes<Vec<Value>> {
        let mut values = Vec::with_capacity(keys.len().min(self.key_limit));
        self.remove_batch(owner, id, keys, "take_many", |_, v| values.push(v))?;
        Ok(values)
    }

    pub fn take_map(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
    ) -> VmrtRes<BTreeMap<Vec<u8>, Value>> {
        let mut values = BTreeMap::new();
        self.remove_batch(owner, id, keys, "take_map", |k, v| {
            values.insert(k.into_owned(), v);
        })?;
        Ok(values)
    }

    pub fn consume(&mut self, owner: &ContractAddress, id: usize, key: &Value) -> VmrtRes<Value> {
        let val = self.take(owner, id, key)?;
        self.destroy_if_empty(owner, id)?;
        Ok(val)
    }

    pub fn consume_many(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        keys: &[Value],
    ) -> VmrtRes<Vec<Value>> {
        let vals = self.take_many(owner, id, keys)?;
        self.destroy_if_empty(owner, id)?;
        Ok(vals)
    }
}

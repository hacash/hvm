//! Read and update individual keys inside an owned intent.

use super::IntentRuntime;
use crate::rt::{itr_err_fmt, ContractAddress, ItrErrCode, Value, VmrtErr, VmrtRes};
use std::collections::hash_map::{Entry, OccupiedEntry};

impl IntentRuntime {
    pub fn append(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        val: &Value,
    ) -> VmrtRes<usize> {
        let new_bytes = match val {
            Value::Bytes(buf) => buf,
            _ => {
                return itr_err_fmt!(
                    ItrErrCode::IntentExpectedBytes,
                    "intent append value must be Bytes"
                )
            }
        };
        let limit = self.val_size_limit;
        let key = self.intent_key(&key)?;
        let mut slot = self.occupied(owner, id, key.into_owned())?;
        let buf = match slot.get_mut() {
            Value::Bytes(buf) => buf,
            _ => {
                return itr_err_fmt!(
                    ItrErrCode::IntentExpectedBytes,
                    "intent append target must be Bytes"
                );
            }
        };
        let len = buf.len().saturating_add(new_bytes.len());
        Self::check_size_limit(len, limit, "appended value")?;
        crate::value_validation::check_payload_size(len, limit, ItrErrCode::IntentSizeLimit)?;
        buf.extend_from_slice(new_bytes);
        Ok(len)
    }

    fn prepare_put(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: &Value,
        val: &Value,
    ) -> VmrtRes<Entry<'_, Vec<u8>, Value>> {
        let key = self.intent_key(key)?;
        Self::validate_put_value(val, self.val_size_limit)?;
        let limit = self.key_limit;
        let data = &mut self.require_mut(owner, id)?.data;
        let len = data.len();
        let slot = data.entry(key.into_owned());
        if len >= limit && matches!(slot, Entry::Vacant(_)) {
            return itr_err_fmt!(
                ItrErrCode::IntentKeyLimit,
                "intent key count {} exceeds limit {}",
                len,
                limit
            );
        }
        Ok(slot)
    }

    pub fn put(&mut self, owner: &ContractAddress, id: usize, key: Value, val: Value) -> VmrtErr {
        self.prepare_put(owner, id, &key, &val)?.insert_entry(val);
        Ok(())
    }

    pub(super) fn lookup(
        &self,
        owner: &ContractAddress,
        id: usize,
        key: &Value,
    ) -> VmrtRes<Option<&Value>> {
        let key = self.intent_key(key)?;
        Ok(self.require_ref(owner, id)?.data.get_bytes(&key))
    }

    pub fn get(&self, owner: &ContractAddress, id: usize, key: &Value) -> VmrtRes<Value> {
        self.get_or(owner, id, key, Value::Nil)
    }

    pub fn take(&mut self, owner: &ContractAddress, id: usize, key: &Value) -> VmrtRes<Value> {
        let key = self.intent_key(key)?;
        self.require_mut(owner, id)?
            .data
            .remove_bytes(&key)
            .ok_or_else(Self::key_not_found)
    }

    pub fn del(&mut self, owner: &ContractAddress, id: usize, key: &Value) -> VmrtErr {
        self.take(owner, id, key).map(drop)
    }

    pub fn has(&self, owner: &ContractAddress, id: usize, key: &Value) -> VmrtRes<bool> {
        Ok(self.lookup(owner, id, key)?.is_some())
    }

    pub fn clear_data(&mut self, owner: &ContractAddress, id: usize) -> VmrtErr {
        self.require_mut(owner, id)?.data.clear();
        Ok(())
    }

    pub fn len(&self, owner: &ContractAddress, id: usize) -> VmrtRes<usize> {
        Ok(self.require_ref(owner, id)?.data.len())
    }

    pub fn keys_sorted(&self, owner: &ContractAddress, id: usize) -> VmrtRes<Vec<Vec<u8>>> {
        Ok(self.require_ref(owner, id)?.data.keys_sorted())
    }

    pub fn get_or(
        &self,
        owner: &ContractAddress,
        id: usize,
        key: &Value,
        def: Value,
    ) -> VmrtRes<Value> {
        Ok(self.lookup(owner, id, key)?.cloned().unwrap_or(def))
    }

    pub fn require(&self, owner: &ContractAddress, id: usize, key: &Value) -> VmrtRes<Value> {
        self.lookup(owner, id, key)?
            .cloned()
            .ok_or_else(Self::key_not_found)
    }

    pub fn require_eq(
        &self,
        owner: &ContractAddress,
        id: usize,
        key: &Value,
        expected: &Value,
    ) -> VmrtRes<Value> {
        Self::validate_non_nil_scalar(expected)?;
        let val = self
            .lookup(owner, id, key)?
            .ok_or_else(Self::key_not_found)?;
        if !Self::intent_value_eq(val, expected)? {
            return itr_err_fmt!(ItrErrCode::IntentValueMismatch, "intent value mismatch");
        }
        Ok(val.clone())
    }

    pub fn require_absent(&self, owner: &ContractAddress, id: usize, key: &Value) -> VmrtErr {
        if self.has(owner, id, key)? {
            return itr_err_fmt!(ItrErrCode::IntentKeyExists, "intent key already exists");
        }
        Ok(())
    }

    pub fn replace(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        val: Value,
    ) -> VmrtRes<Value> {
        let key = self.intent_key(&key)?;
        // Unlike put, replace checks for an existing value before validating val.
        let limit = self.val_size_limit;
        let mut slot = self.occupied(owner, id, key.into_owned())?;
        Self::validate_put_value(&val, limit)?;
        Ok(slot.insert(val))
    }

    pub fn put_if_absent(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        val: Value,
    ) -> VmrtRes<bool> {
        match self.prepare_put(owner, id, &key, &val)? {
            Entry::Occupied(_) => Ok(false),
            Entry::Vacant(slot) => {
                slot.insert(val);
                Ok(true)
            }
        }
    }

    fn occupied(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Vec<u8>,
    ) -> VmrtRes<OccupiedEntry<'_, Vec<u8>, Value>> {
        match self.require_mut(owner, id)?.data.entry(key) {
            Entry::Occupied(slot) => Ok(slot),
            Entry::Vacant(_) => Err(Self::key_not_found()),
        }
    }

    fn conditional_slot(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: &Value,
        expected: &Value,
    ) -> VmrtRes<(OccupiedEntry<'_, Vec<u8>, Value>, bool)> {
        Self::validate_non_nil_scalar(expected)?;
        let key = self.intent_key(key)?;
        let slot = self.occupied(owner, id, key.into_owned())?;
        let matched = Self::intent_value_eq(slot.get(), expected)?;
        Ok((slot, matched))
    }

    pub fn replace_if(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        old_val: Value,
        new_val: Value,
    ) -> VmrtRes<bool> {
        Self::validate_non_nil_scalar(&new_val)?;
        let new_val_len = new_val.extract_bytes_len_with_error_code(ItrErrCode::IntentBadValue)?;
        Self::check_size_limit(new_val_len, self.val_size_limit, "value")?;

        let (mut slot, matched) = self.conditional_slot(owner, id, &key, &old_val)?;
        if matched {
            slot.insert(new_val);
        }
        Ok(matched)
    }

    pub fn del_if(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        old_val: Value,
    ) -> VmrtRes<bool> {
        let (slot, matched) = self.conditional_slot(owner, id, &key, &old_val)?;
        if matched {
            slot.remove();
        }
        Ok(matched)
    }

    pub fn take_if(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        old_val: Value,
    ) -> VmrtRes<(bool, Value)> {
        let (slot, matched) = self.conditional_slot(owner, id, &key, &old_val)?;
        Ok((
            matched,
            if matched {
                slot.remove()
            } else {
                slot.get().clone()
            },
        ))
    }

    pub fn move_key(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        src_key: Value,
        dst_key: Value,
    ) -> VmrtErr {
        let src = self.intent_key(&src_key)?;
        let dst = self.intent_key(&dst_key)?;
        let data = &self.require_ref(owner, id)?.data;
        let Some(val) = data.get_bytes(&src) else {
            return itr_err_fmt!(ItrErrCode::IntentMissingKey, "intent source key not found");
        };
        if data.get_bytes(&dst).is_some() {
            return itr_err_fmt!(
                ItrErrCode::IntentKeyExists,
                "intent destination key already exists"
            );
        }
        Self::validate_put_value(val, self.val_size_limit)?;
        let data = &mut self.require_mut(owner, id)?.data;
        let val = data.remove_bytes(&src).ok_or_else(Self::key_not_found)?;
        data.put_bytes(dst.into_owned(), val)
    }

    pub fn put_if_absent_or_match(
        &mut self,
        owner: &ContractAddress,
        id: usize,
        key: Value,
        val: Value,
    ) -> VmrtRes<bool> {
        match self.prepare_put(owner, id, &key, &val)? {
            Entry::Occupied(slot) if Self::intent_value_eq(slot.get(), &val)? => Ok(false),
            Entry::Occupied(_) => itr_err_fmt!(
                ItrErrCode::IntentValueMismatch,
                "intent existing value mismatch"
            ),
            Entry::Vacant(slot) => {
                slot.insert(val);
                Ok(true)
            }
        }
    }
}

//! Transaction-local handles. Each intent belongs to one contract and owns a bounded key-value map.

use crate::rt::{itr_err_fmt, ContractAddress, ItrErr, ItrErrCode, Value, VmrtErr, VmrtRes};
use field::Address;
use std::collections::HashMap;

mod arithmetic;
mod batch;
mod data;
mod map;
mod pages;
mod scope;
mod validation;

pub use map::{IntentEntry, IntentRuntimeLimits, MKVMap};
pub use scope::IntentScopeState;

#[derive(Clone, Debug, Default)]
struct IntentBucketMap {
    datas: HashMap<Address, HashMap<usize, IntentEntry>>,
}

impl IntentBucketMap {
    fn clear(&mut self) {
        self.datas.clear();
    }

    fn entry_mut(&mut self, owner: &ContractAddress) -> &mut HashMap<usize, IntentEntry> {
        self.datas.entry(owner.to_addr()).or_default()
    }

    fn get(&self, owner: &ContractAddress) -> Option<&HashMap<usize, IntentEntry>> {
        self.datas.get(&owner.to_addr())
    }

    fn get_mut(&mut self, owner: &ContractAddress) -> Option<&mut HashMap<usize, IntentEntry>> {
        self.datas.get_mut(&owner.to_addr())
    }

    fn remove(&mut self, owner: &ContractAddress, id: usize) -> Option<IntentEntry> {
        self.datas
            .get_mut(&owner.to_addr())
            .and_then(|m| m.remove(&id))
    }
}

#[derive(Clone, Debug)]
pub struct IntentRuntime {
    id_generation: usize,
    total_created: usize,
    create_limit: usize,
    key_limit: usize,
    key_max_bytes: usize,
    val_size_limit: usize,
    owners: HashMap<usize, ContractAddress>,
    buckets: IntentBucketMap,
}

impl Default for IntentRuntime {
    fn default() -> Self {
        Self::new(IntentRuntimeLimits {
            create_limit: 0,
            keys_per_intent: 0,
            val_size_limit: 0,
            key_max_bytes: 128,
        })
    }
}

impl IntentRuntime {
    pub fn new(limits: IntentRuntimeLimits) -> Self {
        Self {
            id_generation: 0,
            total_created: 0,
            create_limit: limits.create_limit,
            key_limit: limits.keys_per_intent,
            key_max_bytes: limits.key_max_bytes,
            val_size_limit: limits.val_size_limit,
            owners: HashMap::new(),
            buckets: IntentBucketMap::default(),
        }
    }

    pub fn clear(&mut self) {
        self.total_created = 0;
        self.owners.clear();
        self.buckets.clear();
    }

    pub fn reset(&mut self, limits: IntentRuntimeLimits) {
        self.create_limit = limits.create_limit;
        self.key_limit = limits.keys_per_intent;
        self.key_max_bytes = limits.key_max_bytes;
        self.val_size_limit = limits.val_size_limit;
        self.clear();
    }

    fn next_intent_id(&self) -> VmrtRes<usize> {
        let mut id = self.id_generation.checked_add(1).unwrap_or(1);
        let mut steps = 0usize;
        while self.owners.contains_key(&id) {
            steps += 1;
            if steps > self.create_limit {
                return itr_err_fmt!(
                    ItrErrCode::IntentAllocationFailed,
                    "intent id allocation failed (invariant broken)"
                );
            }
            id = id.checked_add(1).unwrap_or(1);
        }
        Ok(id)
    }

    pub fn create(&mut self, owner: ContractAddress, kind: Vec<u8>) -> VmrtRes<usize> {
        if kind.is_empty() {
            return itr_err_fmt!(ItrErrCode::IntentEmptyKind, "intent kind cannot be empty");
        }
        Self::check_size_limit(kind.len(), self.val_size_limit, "kind")?;
        if self
            .buckets
            .get(&owner)
            .is_some_and(|bucket| bucket.values().any(|entry| entry.kind == kind))
        {
            return itr_err_fmt!(
                ItrErrCode::IntentAlreadyOpen,
                "intent kind already open for this contract"
            );
        }
        if self.total_created >= self.create_limit {
            return itr_err_fmt!(
                ItrErrCode::IntentCreationLimit,
                "intent creation limit {} exceeded",
                self.create_limit
            );
        }
        self.insert_entry(owner, kind)
    }

    fn insert_entry(&mut self, owner: ContractAddress, kind: Vec<u8>) -> VmrtRes<usize> {
        let next_gen = self.next_intent_id()?;
        self.id_generation = next_gen;
        self.total_created += 1;
        self.owners.insert(next_gen, owner);
        self.buckets.entry_mut(&owner).insert(
            next_gen,
            IntentEntry {
                kind,
                data: MKVMap::with_key_max(self.key_limit, self.key_max_bytes),
            },
        );
        Ok(next_gen)
    }


    fn intent_not_found(id: usize) -> ItrErr {
        ItrErr::new(
            ItrErrCode::IntentNotFound,
            &format!("intent {} not found", id),
        )
    }

    fn key_not_found() -> ItrErr {
        ItrErr::new(ItrErrCode::IntentMissingKey, "intent key not found")
    }

    fn check_size_limit(size: usize, limit: usize, label: &str) -> VmrtErr {
        if size > limit {
            return itr_err_fmt!(
                ItrErrCode::IntentSizeLimit,
                "intent {} size {} exceeds limit {}",
                label,
                size,
                limit
            );
        }
        Ok(())
    }

    pub fn ensure_owner(&self, owner: &ContractAddress, id: usize) -> VmrtErr {
        let real = self.owner_of(id)?;
        if real != *owner {
            return itr_err_fmt!(
                ItrErrCode::IntentNotOwner,
                "intent {} is not owned by contract {}",
                id,
                owner.to_readable()
            );
        }
        Ok(())
    }

    fn require_ref(&self, owner: &ContractAddress, id: usize) -> VmrtRes<&IntentEntry> {
        self.ensure_owner(owner, id)?;
        self.buckets
            .get(owner)
            .and_then(|bucket| bucket.get(&id))
            .ok_or_else(|| Self::intent_not_found(id))
    }

    fn require_mut(&mut self, owner: &ContractAddress, id: usize) -> VmrtRes<&mut IntentEntry> {
        self.ensure_owner(owner, id)?;
        self.buckets
            .get_mut(owner)
            .and_then(|bucket| bucket.get_mut(&id))
            .ok_or_else(|| Self::intent_not_found(id))
    }

    pub fn exists(&self, id: usize) -> bool {
        self.owners.contains_key(&id)
    }

    pub fn owner_of(&self, id: usize) -> VmrtRes<ContractAddress> {
        self.owners
            .get(&id)
            .copied()
            .ok_or_else(|| Self::intent_not_found(id))
    }

    pub fn is_owner(&self, owner: &ContractAddress, id: usize) -> VmrtRes<bool> {
        Ok(self.owner_of(id)? == *owner)
    }

    pub fn kind(&self, owner: &ContractAddress, id: usize) -> VmrtRes<Value> {
        Ok(Value::Bytes(self.require_ref(owner, id)?.kind.clone()))
    }

    pub fn kind_is(&self, owner: &ContractAddress, id: usize, kind: &[u8]) -> VmrtRes<bool> {
        Ok(self.require_ref(owner, id)?.kind == kind)
    }

    pub fn destroy(&mut self, owner: &ContractAddress, id: usize) -> VmrtErr {
        self.ensure_owner(owner, id)?;
        self.owners.remove(&id);
        self.buckets.remove(owner, id);
        Ok(())
    }

    pub fn destroy_if_empty(&mut self, owner: &ContractAddress, id: usize) -> VmrtRes<bool> {
        if self.len(owner, id)? > 0 {
            return Ok(false);
        }
        self.destroy(owner, id)?;
        Ok(true)
    }
}

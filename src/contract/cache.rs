//! Transaction-local contracts. A snapshot restores the ledger independently
//! of this cache, so callers must present the ledger edition on every lookup.

use super::{library_table, ContractObj};
use field::Address;
use std::collections::HashMap;
use std::sync::Arc;
use vmwire::rt::{itr_err_code, ContractAddress, ContractEdition, ItrErrCode, VmrtRes};

pub(super) struct CachedContract {
    edition: ContractEdition,
    pub(super) obj: ContractObj,
    pub(super) libraries: Arc<[Address]>,
}

#[derive(Default)]
pub(crate) struct ContractCache {
    entries: HashMap<ContractAddress, Arc<CachedContract>>,
}

impl ContractCache {
    /// A stale entry frees its slot before the capacity check. A valid hit
    /// remains usable even when all slots are occupied.
    pub(super) fn lookup(
        &mut self,
        addr: &ContractAddress,
        edition: &ContractEdition,
        limit: usize,
    ) -> VmrtRes<Option<Arc<CachedContract>>> {
        if let Some(cached) = self.entries.get(addr) {
            if &cached.edition == edition {
                return Ok(Some(Arc::clone(cached)));
            }
            self.invalidate(addr);
        }
        if self.entries.len() >= limit {
            return itr_err_code!(ItrErrCode::OutOfLoadContract);
        }
        Ok(None)
    }

    /// The loader has verified the record and settled the entire load fee.
    pub(super) fn insert_charged(
        &mut self,
        addr: ContractAddress,
        edition: ContractEdition,
        obj: ContractObj,
    ) -> Arc<CachedContract> {
        let cached = Arc::new(CachedContract {
            edition,
            libraries: library_table(&obj.sto),
            obj,
        });
        self.entries.insert(addr, Arc::clone(&cached));
        cached
    }

    pub(crate) fn invalidate(&mut self, addr: &ContractAddress) {
        self.entries.remove(addr);
    }
}

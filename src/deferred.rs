//! Deferred cleanup-hook registry, ported from
//! `old/vm/src/machine/deferred.rs`.
//!
//! Permit*/Payable* abst entries authorize registration of their contract's
//! `AbstCall::Deferred` hook; entries deduplicate by `(address, scope)` and
//! drain LIFO once at the transaction deferred phase.

use std::collections::HashSet;

use crate::rt::{itr_err_fmt, ContractAddress, IntentScope, ItrErrCode, VmrtErr};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeferredEntry {
    pub addr: ContractAddress,
    pub intent_scope: IntentScope,
}

#[derive(Clone, Debug, Default)]
pub struct DeferredRegistry {
    defer_auth: Option<ContractAddress>,
    entries: Vec<DeferredEntry>,
    seen: HashSet<DeferredEntry>,
}

impl DeferredRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.defer_auth = None;
        self.entries.clear();
        self.seen.clear();
    }

    pub fn replace_defer_auth(&mut self, auth: Option<ContractAddress>) -> Option<ContractAddress> {
        std::mem::replace(&mut self.defer_auth, auth)
    }

    pub fn register_current(
        &mut self,
        caller: &ContractAddress,
        intent_scope: IntentScope,
    ) -> VmrtErr {
        if self.defer_auth.as_ref() != Some(caller) {
            return itr_err_fmt!(
                ItrErrCode::DeferredError,
                "defer can only be registered from Permit*/Payable* abst entries (defer_auth mismatch)"
            );
        }
        let entry = DeferredEntry {
            addr: *caller,
            intent_scope,
        };
        if !self.seen.insert(entry.clone()) {
            return itr_err_fmt!(
                ItrErrCode::DeferredError,
                "duplicate deferred cleanup hook registration"
            );
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn drain_lifo(&mut self) -> Vec<DeferredEntry> {
        self.entries.drain(..).rev().collect()
    }
}

pub type DeferCallbacks = DeferredRegistry;

#[cfg(test)]
mod tests {
    use super::*;
    use field::Address;

    fn addr(seed: u8) -> ContractAddress {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1] = seed;
        ContractAddress::from_addr(Address::from(raw)).unwrap()
    }

    #[test]
    fn defer_auth_dedup_and_lifo_drain() {
        let a = addr(1);
        let b = addr(2);
        let mut reg = DeferredRegistry::new();
        let err = reg.register_current(&a, Some(Some(1))).unwrap_err();
        assert_eq!(err.0, ItrErrCode::DeferredError);
        assert!(err.1.contains("defer_auth mismatch"), "{}", err.1);

        let old = reg.replace_defer_auth(Some(a));
        assert_eq!(old, None);
        reg.register_current(&a, Some(Some(1))).unwrap();
        let dup = reg.register_current(&a, Some(Some(1))).unwrap_err();
        assert_eq!(dup.0, ItrErrCode::DeferredError);
        assert!(dup.1.contains("duplicate"), "{}", dup.1);
        // Same contract, distinct scope: distinct entry.
        reg.register_current(&a, Some(None)).unwrap();
        // Nested auth swap restores the outer authorization.
        assert_eq!(reg.replace_defer_auth(Some(b)), Some(a));
        reg.register_current(&b, None).unwrap();
        assert_eq!(reg.replace_defer_auth(Some(a)), Some(b));
        // Entry for b happened while auth was b; auth is now a again.
        reg.register_current(&a, Some(Some(2))).unwrap();

        let drained = reg.drain_lifo();
        assert_eq!(
            drained,
            vec![
                DeferredEntry { addr: a, intent_scope: Some(Some(2)) },
                DeferredEntry { addr: b, intent_scope: None },
                DeferredEntry { addr: a, intent_scope: Some(None) },
                DeferredEntry { addr: a, intent_scope: Some(Some(1)) },
            ]
        );
        assert!(reg.drain_lifo().is_empty(), "single drain");
    }
}

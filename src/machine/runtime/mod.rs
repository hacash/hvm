//! Transaction state. Snapshots restore volatile data but retain gas charges, log usage and loaded contracts.

pub mod deferred;
mod memory;
mod volatile;
mod warm;

pub use memory::ContractMemory;
pub(crate) use memory::{volatile_check_put, volatile_key};
pub use volatile::VolatileState;
pub use warm::WarmState;

use super::P2shUnlock;
use crate::state::VMState;
use field::Address;
use std::collections::BTreeMap;

use vmwire::rt::{ContractAddress, ContractSto, SpaceCap};

/// The transaction VM owns this state. Entries reborrow it along with the
/// ledger for the duration of a call, including any synchronous hooks.
pub struct Runtime {
    pub(crate) volatile: VolatileState,
    pub(crate) witnesses: BTreeMap<Address, P2shUnlock>,
    pub(crate) warm: WarmState,
    pub(crate) depth: usize,
    pub(crate) diag: Option<Box<crate::diag::DiagState>>,
    pub(crate) debug_logs: bool,
}

impl Runtime {
    pub(crate) fn new(cap: &SpaceCap, policy: chain_policy::ChainPolicy) -> Self {
        Self {
            volatile: VolatileState::with_cap(cap, &policy),
            witnesses: BTreeMap::new(),
            warm: WarmState::default(),
            depth: 0,
            diag: None,
            debug_logs: false,
        }
    }

    /// Only the volatile namespaces participate in VM snapshots.
    pub(super) fn snapshot(&self) -> VolatileState {
        self.volatile.clone()
    }

    pub(super) fn restore(&mut self, state: VolatileState) {
        self.volatile = state;
        self.clear_diagnostics();
    }

    pub(super) fn clear_diagnostics(&mut self) {
        if let Some(diag) = self.diag.as_deref_mut() {
            *diag = Default::default();
        }
    }

    /// Publish an authorized edit. Other warm contracts and the gas meter
    /// survive. A subsequent ledger rollback is detected on the next load.
    pub(crate) fn commit_contract_update(
        &mut self,
        state: &mut VMState,
        address: &ContractAddress,
        contract: &ContractSto,
    ) {
        state.contract_set_sync_edition(address, contract);
        self.warm.contracts.invalidate(address);
    }
}

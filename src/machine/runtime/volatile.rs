//! Snapshot contents shared by the transaction, including intents and pending callbacks.

use super::deferred::DeferredRegistry;
use super::ContractMemory;
use crate::intent::{IntentRuntime, IntentRuntimeLimits};
use std::collections::HashMap;
use vmwire::rt::{SpaceCap, Value};

/// All transaction data restored by a VM snapshot.
#[derive(Clone)]
pub struct VolatileState {
    pub globals: HashMap<Vec<u8>, Value>,
    pub memory: ContractMemory,
    pub intents: IntentRuntime,
    pub deferred_registry: DeferredRegistry,
}

impl VolatileState {
    /// Initialize the intent limits from the active chain settings.
    pub fn with_cap(cap: &SpaceCap, policy: &chain_policy::ChainPolicy) -> Self {
        Self {
            globals: HashMap::new(),
            memory: ContractMemory::new(policy.clone()),
            intents: IntentRuntime::new(IntentRuntimeLimits::from_space_cap(cap)),
            deferred_registry: DeferredRegistry::new(),
        }
    }

    /// Clear every volatile namespace together.
    pub fn clear(&mut self) {
        self.globals.clear();
        self.memory.clear();
        self.intents.clear();
        self.deferred_registry.clear();
    }

    /// Refresh limits and clear volatile state.
    pub fn reset(&mut self, cap: &SpaceCap) {
        self.intents.reset(IntentRuntimeLimits::from_space_cap(cap));
        self.clear();
    }
}

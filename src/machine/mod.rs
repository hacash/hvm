//! The node stores shared HVM configuration. Each transaction owns one
//! extension, while each call only borrows the machine for one entry.

// One machine per transaction.
mod config;
mod instance;
pub(crate) mod runtime;
mod sandbox;
mod transaction;

// A transaction can enter the VM repeatedly.
mod entry;
mod host;

// Code entry points and transfer callbacks.
pub use runtime::deferred;
mod hooks;

pub use config::{
    query, simulate_main, validate_params, ContractStateKind, ContractStateQuery,
    ContractStateValue, HvmConfig, VmSimulation,
};
pub(crate) use entry::entry_error;

pub(crate) use entry::EntryRequest;
pub use entry::VmEntry;
pub use instance::Machine;
pub(crate) use runtime::{Runtime, WarmState};
pub use sandbox::with_sandbox_deadline;
pub(crate) use sandbox::SANDBOX_DEADLINE;
pub(crate) use transaction::{hook_plan, HookSide, P2shUnlock};
pub use transaction::{HvmTx, Observation, ObservationHandle};

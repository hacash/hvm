//! HVM chain extension. Static action handlers and account callbacks enter
//! one lazy machine per transaction. Only volatile state is snapshotted.
pub use hvm_address::{VmAddressPolicy, VmPolicy, VmPolicyExt};

pub mod budget;
pub mod contract_vm;
/// The HVM runtime adds live frame state to the shared program formats.
#[cfg(feature = "execute")]
pub mod rt {
    pub use crate::frame::exec::{
        self, BoundIntentId, EntryKind, ExecCtx, FrameBindings, IntentScope,
    };
    pub use vmwire::rt::*;
}

/// Activation bit used by the current execution rules.
pub const UPGRADE_FITSH_OPCODES: u8 = 2;

// Transaction requests and contract resolution.
#[cfg(feature = "execute")]
pub mod action;
#[cfg(feature = "execute")]
pub mod contract;
#[cfg(feature = "execute")]
pub mod diag;
#[cfg(feature = "execute")]
pub mod machine;
#[cfg(feature = "execute")]
pub mod tools;

// Function execution.
#[cfg(feature = "execute")]
mod backend;
#[cfg(feature = "execute")]
pub use hvm_exec as exec;
#[cfg(feature = "builtin")]
pub use hvm_exec::Builtin;
#[cfg(feature = "execute")]
mod calc;
#[cfg(feature = "execute")]
pub use hvm_exec::finance;
#[cfg(feature = "execute")]
mod frame;

#[cfg(feature = "execute")]
pub use hvm_exec::math;
#[cfg(feature = "execute")]
pub mod native;

// Working space, ledger and accounting.
#[cfg(feature = "execute")]
pub mod gas;
#[cfg(feature = "execute")]
pub mod intent;
/// Original paths for the transaction memory and snapshot types.
#[cfg(feature = "execute")]
pub mod space {
    pub use crate::machine::runtime::{ContractMemory, VolatileState};
}
#[cfg(feature = "execute")]
pub mod state;
#[cfg(feature = "execute")]
mod value_validation;

#[cfg(feature = "execute")]
pub mod envfunc;
#[cfg(feature = "execute")]
pub mod hosts;
#[cfg(feature = "execute")]
pub use action::{deploy, main_call, prove, update};
#[cfg(feature = "execute")]
pub use hosts::{ActionCall, HostTable};
#[cfg(feature = "execute")]
pub use intent::{IntentRuntime, IntentRuntimeLimits, IntentScopeState};
#[cfg(feature = "execute")]
pub use machine::deferred::{DeferredEntry, DeferredRegistry};
#[cfg(feature = "execute")]
pub use machine::{
    query, simulate_main, validate_params, ContractStateKind, ContractStateQuery,
    ContractStateValue, HvmConfig, HvmTx, Observation, ObservationHandle, VmSimulation,
};

/// Construct an interpreter error with an optional formatted diagnostic.
#[cfg(feature = "execute")]
#[macro_export]
macro_rules! vmerror {
    ($code: expr) => {
        $crate::rt::ItrErr($code, String::new())
    };
    ($code: expr, $($v: expr),+) => {
        $crate::rt::ItrErr::new($code, &format!($($v),+))
    };
}

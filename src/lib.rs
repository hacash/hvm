//! Contract execution, interpreter and host integration.

pub mod call;
pub mod contract;
pub mod deferred;
pub mod exec;
pub mod fin;
pub mod intent;
#[cfg(test)]
mod externals;
/// The mainnet contract action legs (E-T5b stage 2): the tx-level execute
/// bodies of ContractDeploy / ContractUpdate / ContractMainCall /
/// P2SHScriptProve over the mainnet transaction VM.
pub mod legs;
pub mod gasextra;
/// The old-VM consensus wire layer (re-export of `vmwire::rt`).
pub use vmwire::rt;
pub mod state;
pub mod hostbridge;
pub mod natives;


#[cfg(test)]
pub(crate) mod testutil;

pub use deferred::{DeferredEntry, DeferredRegistry};
#[cfg(test)]
use externals::TestExternals;
pub use intent::{IntentRuntime, IntentRuntimeLimits, IntentScopeState};
pub use hostbridge::HostBridge;

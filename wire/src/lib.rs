//! HVM consensus formats, verification and host catalog.
//!
//! See [`rt`] for contract records, IR, bytecode, VM values and RV64IM
//! program formats. See [`catalog`] for definitions of host actions supplied
//! during verification. Neither module depends on a chain database.

/// A contract deployment bills the encoded contract plus this overhead.
pub const CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES: usize = 64;

pub use chain_policy::{AddressPolicy, ChainPolicy, Cursor, DecodeContext, Signer, SignerPolicy};
pub use hvm_address::{VmAddressPolicy, VmPolicy, VmPolicyExt};
#[cfg(feature = "program")]
pub mod catalog;
pub mod receipt;
pub mod rt;

#[cfg(feature = "program")]
pub use catalog::{HostCatalog, HostCatalogBuilder, HostRowDesc};

#[cfg(feature = "actions")]
pub mod action_sets;
#[cfg(feature = "actions")]
pub mod contract;
#[cfg(feature = "actions")]
pub mod envfunc;

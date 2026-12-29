//! Mainnet contract VM request payloads and storage-fee accounting.
//! The transient state keys match the original block discount accounting.

mod discount;
mod fee_floor;
mod fees;
pub use fee_floor::VmFeePurityParams;

pub use crate::budget::{
    ContractStorageBlockSnapshot, BLOCK_BUDGET_START_KEY, BLOCK_BUDGET_USED_KEY,
};
pub use discount::{
    consume_block_contract_storage_discount, contract_protocol_cost_min, discount_capacity,
    discount_periods, read_block_contract_storage_snapshot, ContractDiscountEnv,
    ContractStorageFeeEnv,
};
pub use fees::{
    ContractStorageFeeParams, ContractStorageFreeBytes, ContractStorageOperation,
    CONTRACT_STORAGE_RULE_V1,
};

#[cfg(feature = "execute")]
pub use vmwire::CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES;

/// Main-call leg payload (old `ContractMainCall` execute inputs).
#[derive(Clone, Debug)]
pub struct ContractMainCallLeg {
    /// The raw `codeconf` byte (validated by the leg).
    pub codeconf: u8,
    pub codes: Vec<u8>,
}

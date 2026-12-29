//! Per-block discount schedule, quota reservations and final settlement.
mod lifecycle;
mod record;
pub(crate) mod transient;
pub const BUDGET_INVARIANT: &str = "engine_budget_invariant";
pub use crate::contract_vm::{
    ContractStorageFeeParams as ContractStorageFeeConfig, CONTRACT_STORAGE_RULE_V1,
};
pub use lifecycle::{
    consume_block_contract_storage_discount, init_block_contract_storage_budget,
    preview_contract_storage_budget, read_block_contract_storage_snapshot,
    settle_block_contract_storage_budget, verify_block_contract_storage_state,
    ContractStorageSettlement,
};
pub use record::{
    read_contract_storage_budget, set_contract_storage_budget, storage_fee_config,
    ContractStorageBudget, CONTRACT_STORAGE_BUDGET_VERSION_V1, KEY_CONTRACT_STORAGE_BUDGET,
};
pub use transient::{ContractStorageBlockSnapshot, BLOCK_BUDGET_START_KEY, BLOCK_BUDGET_USED_KEY};

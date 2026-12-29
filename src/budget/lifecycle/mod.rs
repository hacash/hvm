//! Block-local discount quota, consumption, settlement and final consistency checks.

mod settlement;
pub use settlement::{
    settle_block_contract_storage_budget, verify_block_contract_storage_state,
    ContractStorageSettlement,
};

use super::transient::{Boundary::Block, ContractStorageBlockSnapshot};
use base::state::{StateLayer, StateRead};
use sys::Ret;

use super::record::budget_fatal;
use super::{
    read_contract_storage_budget, set_contract_storage_budget, ContractStorageBudget,
    ContractStorageFeeConfig, BLOCK_BUDGET_START_KEY, BLOCK_BUDGET_USED_KEY,
    CONTRACT_STORAGE_BUDGET_VERSION_V1,
};

/// Block-start initialization (old section 4.2): read the parent budget,
/// apply the capacity-expansion migration if the active capacity grew,
/// install the transient `B_start`/`D=0` snapshot on the block layer.
/// Idempotent errors (a missing/extra record, shrink, or stale version) are
/// fatal lifecycle facts, not user errors. `Ok(None)` = mechanism inactive.
pub fn init_block_contract_storage_budget(
    layer: &mut dyn StateLayer,
    cfg: &ContractStorageFeeConfig,
    height: u64,
) -> Ret<Option<ContractStorageBlockSnapshot>> {
    let snapshot = preview_contract_storage_budget(layer, cfg, height)?;
    if let Some(start) = snapshot {
        Block.write(layer, BLOCK_BUDGET_START_KEY, start.remaining_start)?;
        Block.write(layer, BLOCK_BUDGET_USED_KEY, 0)?;
    }
    Ok(snapshot)
}

/// Compute the same opening balance for block execution and wallet quotes.
pub fn preview_contract_storage_budget(
    state: &dyn StateRead,
    cfg: &ContractStorageFeeConfig,
    height: u64,
) -> Ret<Option<ContractStorageBlockSnapshot>> {
    if !cfg.is_active_at(height) {
        return Ok(None);
    }
    let Some((_, rate)) = cfg.active_entry(height) else {
        return Err(budget_fatal(format!(
            "no active schedule entry at {height}"
        )));
    };
    let capacity = cfg.capacity_at(height)?;
    let rate = u128::from(rate);
    let record = read_contract_storage_budget(state)?;
    let start = match record {
        None => {
            // Missing record: the bucket never spent anything (`B0 = C`).
            capacity
        }
        Some(record) => {
            if record.state_version.uint() != CONTRACT_STORAGE_BUDGET_VERSION_V1 {
                return Err(budget_fatal(format!(
                    "unsupported budget state version {}",
                    record.state_version.uint()
                )));
            }
            let applied = record.applied_capacity_bytes.uint();
            let remaining = record.remaining_bytes.uint();
            if capacity < applied {
                return Err(budget_fatal(format!(
                    "active capacity {capacity} shrank below applied capacity {applied}; \
                     capacity reduction requires a new rule version"
                )));
            }
            if remaining > applied {
                return Err(budget_fatal(format!(
                    "remaining budget {remaining} exceeds recorded capacity {applied}"
                )));
            }
            // Expansion migration: keep the absolutely used amount, credit
            // the whole capacity delta to remaining budget.
            remaining.checked_add(capacity - applied).ok_or_else(|| {
                budget_fatal(format!(
                    "capacity migration overflow: {remaining} + {}",
                    capacity - applied
                ))
            })?
        }
    };
    Ok(Some(ContractStorageBlockSnapshot {
        remaining_start: start,
        used_discount: 0,
        capacity,
        rate,
        quota: cfg.block_quota(start),
    }))
}

/// Read the live block snapshot from the current execution layer (used by
/// contract fee enforcement). A missing snapshot after activation is a
/// lifecycle bug on whichever execution path created this layer — fatal by
/// design.
pub fn read_block_contract_storage_snapshot(
    read: &dyn StateRead,
    cfg: &ContractStorageFeeConfig,
    height: u64,
) -> Ret<Option<ContractStorageBlockSnapshot>> {
    if !cfg.is_active_at(height) {
        return Ok(None);
    }
    let Some((_, rate)) = cfg.active_entry(height) else {
        return Err(budget_fatal(format!(
            "no active schedule entry at {height}"
        )));
    };
    let capacity = cfg.capacity_at(height)?;
    Block
        .snapshot(read, capacity, rate, cfg.max_block_discount_bytes)
        .map(Some)
}

/// Consume `charge_bytes` of block discount quota for one whole transaction
/// (old section 4.3 step 4: all-or-nothing). The write lands on the calling
/// tx layer, so a tx-level rollback removes it together with the rest of
/// the transaction effects.
pub fn consume_block_contract_storage_discount(
    layer: &mut dyn StateLayer,
    snapshot: &ContractStorageBlockSnapshot,
    charge_bytes: usize,
) -> Ret<ContractStorageBlockSnapshot> {
    Block.consume(layer, snapshot, charge_bytes)
}

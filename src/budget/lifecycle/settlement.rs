//! Settle the final discount usage and verify the persisted record after execution.

use super::{
    budget_fatal, read_block_contract_storage_snapshot, read_contract_storage_budget,
    set_contract_storage_budget, Block, ContractStorageBudget, ContractStorageFeeConfig,
    BLOCK_BUDGET_START_KEY, BLOCK_BUDGET_USED_KEY, CONTRACT_STORAGE_BUDGET_VERSION_V1,
};
use base::state::{StateLayer, StateRead};
use field::{Uint1, Uint12};
use sys::{Rerr, Ret};

/// Facts returned by settlement for node observability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractStorageSettlement {
    pub b_start: u128,
    pub discount_used: u128,
    pub b_next: u128,
    pub capacity: u128,
    pub rate: u128,
}

/// Block settlement (old section 4.4): `B_next = min(C, B_start - D + R)`;
/// write the persisted record and delete the transient snapshot. Called
/// exactly once per block execution on every path (strict, fast-sync,
/// replay). `Ok(None)` = mechanism inactive.
pub fn settle_block_contract_storage_budget(
    layer: &mut dyn StateLayer,
    cfg: &ContractStorageFeeConfig,
    height: u64,
) -> Ret<Option<ContractStorageSettlement>> {
    let Some(snapshot) = read_block_contract_storage_snapshot(layer, cfg, height)? else {
        return Ok(None);
    };
    // Transaction admission guarantees D <= K <= B_start; anything else is a
    // double-settlement or aggregation leak and must never reach persisted
    // state.
    let remaining = snapshot
        .remaining_start
        .checked_sub(snapshot.used_discount)
        .ok_or_else(|| {
            budget_fatal(format!(
                "budget underflow: B_start {} < D {}",
                snapshot.remaining_start, snapshot.used_discount
            ))
        })?;
    let b_next = remaining
        .checked_add(snapshot.rate)
        .ok_or_else(|| {
            budget_fatal(format!(
                "budget refill overflow: {remaining} + {}",
                snapshot.rate
            ))
        })?
        .min(snapshot.capacity);
    let settlement = ContractStorageSettlement {
        b_start: snapshot.remaining_start,
        discount_used: snapshot.used_discount,
        b_next,
        capacity: snapshot.capacity,
        rate: snapshot.rate,
    };
    let record = ContractStorageBudget {
        state_version: Uint1::from(CONTRACT_STORAGE_BUDGET_VERSION_V1),
        remaining_bytes: Uint12::from_checked(b_next)
            .ok_or_else(|| budget_fatal(format!("B_next {b_next} overflows Uint12")))?,
        applied_capacity_bytes: Uint12::from_checked(snapshot.capacity)
            .ok_or_else(|| budget_fatal("capacity overflows Uint12"))?,
    };
    set_contract_storage_budget(layer, &record);
    layer.del(BLOCK_BUDGET_START_KEY);
    layer.del(BLOCK_BUDGET_USED_KEY);
    Ok(Some(settlement))
}

/// Post-block state verification (old section C6): the transient keys must
/// be gone. Disabled profiles must not persist a budget record; enabled
/// profiles must have a record that decodes and satisfies `B <= C` with
/// capacity matching the active schedule.
pub fn verify_block_contract_storage_state(
    read: &dyn StateRead,
    cfg: &ContractStorageFeeConfig,
    height: u64,
) -> Rerr {
    if Block.read(read, BLOCK_BUDGET_START_KEY)?.is_some() {
        return Err(budget_fatal(
            "transient budget start key leaked into settled state",
        ));
    }
    if Block.read(read, BLOCK_BUDGET_USED_KEY)?.is_some() {
        return Err(budget_fatal(
            "transient budget used key leaked into settled state",
        ));
    }
    if cfg.is_disabled() {
        if read_contract_storage_budget(read)?.is_some() {
            return Err(budget_fatal(
                "budget record exists while discount is disabled",
            ));
        }
        return Ok(());
    }
    let capacity = cfg.capacity_at(height)?;
    let record = read_contract_storage_budget(read)?
        .ok_or_else(|| budget_fatal("budget record missing after settlement"))?;
    if record.state_version.uint() != CONTRACT_STORAGE_BUDGET_VERSION_V1 {
        return Err(budget_fatal(format!(
            "unsupported budget state version {}",
            record.state_version.uint()
        )));
    }
    if record.applied_capacity_bytes.uint() != capacity {
        return Err(budget_fatal(format!(
            "settled record capacity {} does not match active capacity {capacity}",
            record.applied_capacity_bytes.uint()
        )));
    }
    if record.remaining_bytes.uint() > capacity {
        return Err(budget_fatal(format!(
            "remaining budget {} exceeds capacity {capacity}",
            record.remaining_bytes.uint()
        )));
    }
    Ok(())
}

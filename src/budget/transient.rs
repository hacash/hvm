//! The same transient quota is read by the block lifecycle and by contract actions.
//! They preserve distinct historical error classes for invalid state and quota errors.
use super::record::budget_fatal;
use base::state::{StateLayer, StateRead};
use field::{Decode, Encode, Uint12};
use sys::{codes, errc, Error, Rerr, Ret};

/// Transient block-overlay key holding `B_start` (old
/// `BLOCK_BUDGET_START_KEY`; never persisted, deleted at settlement).
pub const BLOCK_BUDGET_START_KEY: &[u8] = b"_contract_storage_budget_start";
/// Transient block-overlay key holding `D` (old `BLOCK_BUDGET_USED_KEY`).
pub const BLOCK_BUDGET_USED_KEY: &[u8] = b"_contract_storage_budget_used";

/// The block-level budget snapshot every contract storage fee in the block
/// reads (old section 4.2): `B_start` never moves within the block; `D`
/// aggregates through tx-layer commits; the block quota `K` is fixed at
/// `min(B_start, K_max)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractStorageBlockSnapshot {
    /// `B_start`: remaining discount capacity at block start (parent state).
    pub remaining_start: u128,
    /// `D`: discount-consumed billed bytes so far in this block layer.
    pub used_discount: u128,
    /// `C = T × R` at the current height (after any expansion migration).
    pub capacity: u128,
    /// `R`: active per-block supplement rate.
    pub rate: u128,
    /// `K = min(B_start, K_max)`: total discount quota for the block.
    pub quota: u128,
}

impl ContractStorageBlockSnapshot {
    /// Quota still grantable in this block: `K - D`.
    pub fn remaining_quota(&self) -> u128 {
        self.quota.saturating_sub(self.used_discount)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Boundary {
    Action,
    Block,
}

impl Boundary {
    fn invalid(self, msg: impl Into<String>) -> Error {
        match self {
            Self::Action => errc(codes::STATE_DECODE_FAILED, msg.into()),
            Self::Block => budget_fatal(msg.into()),
        }
    }

    pub(crate) fn read(self, read: &dyn StateRead, key: &[u8]) -> Ret<Option<u128>> {
        let Some(raw) = read.get(key)? else {
            return Ok(None);
        };
        let (v, used) = Uint12::decode(&raw, ()).map_err(|e| {
            self.invalid(format!(
                "transient budget key {} failed decode: {}",
                String::from_utf8_lossy(key),
                e.msg
            ))
        })?;
        if used != raw.len() {
            return Err(self.invalid("transient budget value has trailing bytes"));
        }
        Ok(Some(v.uint()))
    }

    pub(crate) fn write(self, layer: &mut dyn StateLayer, key: &[u8], value: u128) -> Rerr {
        let encoded = Uint12::from_checked(value)
            .ok_or_else(|| self.invalid(format!("transient value {value} overflows Uint12")))?;
        layer.set(key, encoded.encode());
        Ok(())
    }

    pub(crate) fn snapshot(
        self,
        read: &dyn StateRead,
        capacity: u128,
        rate: u64,
        max_block_discount_bytes: u64,
    ) -> Ret<ContractStorageBlockSnapshot> {
        let start = self
            .read(read, BLOCK_BUDGET_START_KEY)?
            .ok_or_else(|| self.invalid("block budget snapshot missing while active"))?;
        if start > capacity {
            return Err(self.invalid(format!(
                "block budget start {start} exceeds capacity {capacity}"
            )));
        }
        let used = self
            .read(read, BLOCK_BUDGET_USED_KEY)?
            .ok_or_else(|| self.invalid("block budget used key missing while active"))?;
        let quota = discount_quota(start, max_block_discount_bytes);
        if used > quota {
            return Err(self.invalid(format!("block discount usage {used} exceeds quota {quota}")));
        }
        Ok(ContractStorageBlockSnapshot {
            remaining_start: start,
            used_discount: used,
            capacity,
            rate: u128::from(rate),
            quota,
        })
    }

    pub(crate) fn consume(
        self,
        layer: &mut dyn StateLayer,
        snapshot: &ContractStorageBlockSnapshot,
        charge_bytes: usize,
    ) -> Ret<ContractStorageBlockSnapshot> {
        let charge = charge_bytes as u128;
        let remaining_quota = snapshot.remaining_quota();
        if charge > remaining_quota {
            let msg=format!("contract storage discount quota exhausted: tx needs {charge} bytes, block has {remaining_quota} left (quota {}, used {})",snapshot.quota,snapshot.used_discount);
            return Err(match self {
                Self::Action => errc(codes::LEDGER_RULE, msg),
                Self::Block => sys::errf!("{msg}"),
            });
        }
        let used = snapshot
            .used_discount
            .checked_add(charge)
            .ok_or_else(|| self.invalid("block discount usage overflow"))?;
        self.write(layer, BLOCK_BUDGET_USED_KEY, used)?;
        Ok(ContractStorageBlockSnapshot {
            used_discount: used,
            ..*snapshot
        })
    }
}

pub(crate) fn discount_quota(remaining_bytes: u128, max_block_discount_bytes: u64) -> u128 {
    remaining_bytes.min(u128::from(max_block_discount_bytes))
}

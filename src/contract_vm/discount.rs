//! Price storage and account for the block-wide transient discount budget.

use super::{ContractStorageFeeParams, VmFeePurityParams};

use crate::budget::transient::{Boundary::Action, ContractStorageBlockSnapshot};
use base::state::{StateLayer, StateRead};
use base::tx_view::TxView;
use field::{Amount, UNIT_238};
use sys::{codes, errc, Ret};

/// Caller-passed discount parameters (the decoded `contract_storage_fee`
/// param section: the values mainnet registers from the old
/// hacash-params profile). An empty schedule disables the mechanism.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractDiscountEnv {
    /// `T`: target fill period in blocks (mainnet v1: 1000).
    pub target_capacity_blocks: u64,
    /// `N`: linear curve steps (mainnet v1: 1000).
    pub curve_steps: u64,
    /// `P_min`: discount floor in periods (mainnet v1: 10).
    pub period_floor: u64,
    /// `K_max`: per-block cap on discount-consumed billed bytes (mainnet
    /// v1: 16384).
    pub max_block_discount_bytes: u64,
}

/// Caller-passed contract storage fee environment for one deploy/update
/// (old `services.vm_params()` slice the exec path actually reads).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractStorageFeeEnv {
    /// `P_max` — the full price in periods (old
    /// `contract_store_perm_periods`, mainnet 10_000).
    pub perm_periods_max: u64,
    /// Fee purity floor at the executing height (u232 per billing byte;
    /// mainnet 5×10¹⁰).
    pub fee_purity_floor: u64,
    /// `Some` = the discount mechanism is ACTIVE (non-empty schedule);
    /// `None` = the legacy fixed-price rule.
    pub discount: Option<ContractDiscountEnv>,
}

impl ContractStorageFeeEnv {
    /// Read the fee purity and storage discount profiles for this entry.
    pub fn from_view(view: &dyn TxView) -> Ret<(Self, u64)> {
        let height = view.env().height;
        let purity = view
            .params()
            .get_shared::<VmFeePurityParams>()?
            .floor_at(height);
        let storage = view.params().get_shared::<ContractStorageFeeParams>()?;
        let mut env = storage.to_env(height);
        env.fee_purity_floor = purity;
        Ok((env, storage.active_rate(height).unwrap_or(0)))
    }

    /// The mechanism is active iff the discount parameters are present.
    pub fn is_active(&self) -> bool {
        self.discount.is_some()
    }
}

pub(super) fn capacity_for_rate(target_capacity_blocks: u64, rate: u64) -> u128 {
    u128::from(rate) * u128::from(target_capacity_blocks)
}

/// Derived capacity ceiling `C = T × R` (old `capacity_at`; `R` is the
/// active schedule rate the caller resolved).
pub fn discount_capacity(env: &ContractDiscountEnv, rate: u64) -> Ret<u128> {
    Ok(capacity_for_rate(env.target_capacity_blocks, rate))
}

pub(super) fn calculate_discount_periods(
    curve_steps: u64,
    period_floor: u64,
    remaining_bytes: u128,
    capacity_bytes: u128,
    max_periods: u64,
) -> Ret<u64> {
    if capacity_bytes == 0 {
        return Err(errc(
            codes::INVALID_FORMAT,
            "contract storage capacity is zero",
        ));
    }
    let used = capacity_bytes.saturating_sub(remaining_bytes);
    let steps = u128::from(curve_steps);
    let step = if used == 0 {
        1
    } else {
        let numer = used.checked_mul(steps).ok_or_else(|| {
            errc(
                codes::INVALID_FORMAT,
                "contract storage price curve overflow",
            )
        })?;
        numer.div_ceil(capacity_bytes).min(steps)
    };
    let periods = u128::from(period_floor) * step;
    if periods > u128::from(max_periods) {
        return Err(errc(
            codes::INVALID_FORMAT,
            format!(
                "contract storage curve exceeds full price: periods {periods} > P_max {max_periods}"
            ),
        ));
    }
    Ok(periods as u64)
}

/// Linear integer price curve (old section 3.3).
/// `used = C - B; step = clamp(ceil(N × used / C), 1, N); periods = P_min × step`.
pub fn discount_periods(
    env: &ContractDiscountEnv,
    remaining_bytes: u128,
    capacity_bytes: u128,
    max_periods: u64,
) -> Ret<u64> {
    calculate_discount_periods(
        env.curve_steps,
        env.period_floor,
        remaining_bytes,
        capacity_bytes,
        max_periods,
    )
}

/// Minimum on-chain `protocol_cost` for `charge_bytes` stored `periods`
/// times (old `calc_contract_protocol_cost_min_with_periods`): pricing in
/// u232 then ceiled to the u238 settlement unit.
pub fn contract_protocol_cost_min(
    fee_purity: u64,
    charge_bytes: usize,
    periods: u64,
) -> Ret<Amount> {
    if charge_bytes == 0 {
        return Ok(Amount::zero());
    }
    let periods = periods as u128;
    let purity = fee_purity as u128;
    if periods == 0 || purity == 0 {
        return Err(errc(
            codes::INVALID_FORMAT,
            format!(
                "contract protocol fee calculate failed: periods={} fee_purity={}",
                periods, purity
            ),
        ));
    }
    let bytes = charge_bytes as u128;
    let need = purity
        .checked_mul(bytes)
        .ok_or_else(|| {
            errc(
                codes::INVALID_FORMAT,
                "contract protocol fee overflow (purity*bytes)",
            )
        })?
        .checked_mul(periods)
        .ok_or_else(|| {
            errc(
                codes::INVALID_FORMAT,
                "contract protocol fee overflow (*periods)",
            )
        })?;
    // Ceil to the gas settlement unit (u238): one u238 = 10^6 u232.
    const SCALE: u128 = 1_000_000;
    let units = need.div_ceil(SCALE);
    Ok(Amount::coin_u128(units, UNIT_238))
}

/// Read the live block snapshot from the current execution layer (old
/// `read_block_contract_storage_snapshot`). `rate` is the active schedule
/// rate at the executing height. A missing transient snapshot while active
/// is a fatal lifecycle error (the engine installs the keys at block start).
pub fn read_block_contract_storage_snapshot(
    read: &dyn StateRead,
    env: &ContractStorageFeeEnv,
    discount: &ContractDiscountEnv,
    rate: u64,
) -> Ret<Option<ContractStorageBlockSnapshot>> {
    if !env.is_active() {
        return Ok(None);
    }
    let capacity = discount_capacity(discount, rate)?;
    Action
        .snapshot(read, capacity, rate, discount.max_block_discount_bytes)
        .map(Some)
}

/// Consume `charge_bytes` of block discount quota for one whole
/// transaction (old section 4.3 step 4, all-or-nothing; the write lands on
/// the calling tx layer so a tx rollback removes it).
pub fn consume_block_contract_storage_discount(
    layer: &mut dyn StateLayer,
    snapshot: &ContractStorageBlockSnapshot,
    charge_bytes: usize,
) -> Ret<()> {
    Action.consume(layer, snapshot, charge_bytes).map(|_| ())
}

//! Price contract bytes and apply the block storage discount on deployment or update.

use crate::contract_vm::{
    consume_block_contract_storage_discount, contract_protocol_cost_min, discount_periods,
    read_block_contract_storage_snapshot, ContractStorageFeeEnv, ContractStorageFreeBytes,
    ContractStorageOperation,
};
use crate::machine::Machine;
use base::corestate::{total_add_amount_238, total_add_u12, total_add_u8, CoreState};
use base::ledger::Ledger;
use base::tx_view::ExecMode;
use field::Amount;
use sys::{codes, errc, errf, Ret};

impl Machine {
    /// Use the checked transaction purity and scheduled floor. Fast sync still
    /// needs the full price for quota accounting.
    pub(super) fn enforce_fee(
        &self,
        ctx: &mut dyn Ledger,
        operation: ContractStorageOperation,
        raw_bytes: usize,
        protocol_cost: &Amount,
    ) -> Ret<usize> {
        let fast_sync = ctx.env().mode == ExecMode::Sync;
        if !fast_sync && protocol_cost.is_negative() {
            return Err(errf!("protocol fee cannot be negative"));
        }
        let (fee, rate) = ContractStorageFeeEnv::from_view(ctx)?;
        let charge_bytes =
            ContractStorageFreeBytes::read(ctx.params())?.billed_bytes(operation, raw_bytes);
        let purity = if charge_bytes == 0 {
            0
        } else {
            ctx.fee_purity_checked()?.max(fee.fee_purity_floor)
        };
        let min_full = contract_protocol_cost_min(purity, charge_bytes, fee.perm_periods_max)?;
        let Some(discount) = &fee.discount else {
            // Legacy fixed-period full-price check (`>=` semantics, A07).
            if !fast_sync && protocol_cost < &min_full {
                return Err(errf!(
                    "protocol fee must be at least {} (bytes={}, periods={}) but got {}",
                    min_full,
                    charge_bytes,
                    fee.perm_periods_max,
                    protocol_cost
                ));
            }
            return Ok(charge_bytes);
        };
        let Some(snapshot) =
            read_block_contract_storage_snapshot(ctx.layer(), &fee, discount, rate)?
        else {
            return Err(errc(
                codes::STATE_DECODE_FAILED,
                "contract storage budget snapshot missing at active height",
            ));
        };
        if protocol_cost >= &min_full {
            // Full price: burns normally and never touches the quota (§4.4).
            return Ok(charge_bytes);
        }
        if !fast_sync {
            // Strict-only floor: below the discount price the tx is invalid.
            let periods = discount_periods(
                discount,
                snapshot.remaining_start,
                snapshot.capacity,
                fee.perm_periods_max,
            )?;
            let min_discount = contract_protocol_cost_min(purity, charge_bytes, periods)?;
            if protocol_cost < &min_discount {
                return Err(errf!(
                    "protocol fee {} is below the storage fee minimum: at least {} at the current {}-period discount, or {} at full price (bytes={})",
                    protocol_cost,
                    min_discount,
                    periods,
                    min_full,
                    charge_bytes
                ));
            }
        }
        // Discount classification: all-or-nothing quota consumption (§4.3);
        // the write lands on the tx layer, so a failed tx rolls it back.
        consume_block_contract_storage_discount(ctx.layer(), &snapshot, charge_bytes)?;
        Ok(charge_bytes)
    }

    /// A zero-cost deployment increments the count only. A positive cost also
    /// records the burn and charged bytes.
    pub(super) fn book_deploy_totals(
        &self,
        ctx: &mut dyn Ledger,
        protocol_cost: &Amount,
        charge_bytes: usize,
    ) -> Ret<()> {
        let mut state = CoreState::wrap(ctx.layer());
        base::with_base_total(&mut state, |total| {
            if protocol_cost.is_positive() {
                total_add_amount_238(
                    &mut total.contracts.protocol_cost_burn_238,
                    protocol_cost,
                    "contract_protocol_cost_burn_238",
                )?;
            }
            total_add_u8(
                &mut total.contracts.deploy_count,
                1,
                "contract_deploy_count",
            )?;
            if protocol_cost.is_positive() {
                total_add_u12(
                    &mut total.contracts.charge_bytes_total,
                    charge_bytes as u128,
                    "contract_charge_bytes_total",
                )?;
            }
            Ok(())
        })
    }

    /// Count updates and edited bytes on every update. Record a burn for positive
    /// costs.
    pub(super) fn book_update_totals(
        &self,
        ctx: &mut dyn Ledger,
        protocol_cost: &Amount,
        edit_bytes: usize,
    ) -> Ret<()> {
        let mut state = CoreState::wrap(ctx.layer());
        base::with_base_total(&mut state, |total| {
            total_add_u8(
                &mut total.contracts.update_count,
                1,
                "contract_update_count",
            )?;
            total_add_u12(
                &mut total.contracts.charge_bytes_total,
                edit_bytes as u128,
                "contract_charge_bytes_total",
            )?;
            if protocol_cost.is_positive() {
                total_add_amount_238(
                    &mut total.contracts.protocol_cost_burn_238,
                    protocol_cost,
                    "contract_protocol_cost_burn_238",
                )?;
            }
            Ok(())
        })
    }
}

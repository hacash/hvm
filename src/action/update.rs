//! Authorize an edit against the prior contract and publish the new edition.

use crate::contract::{analyze_contract_store, effective_userfn_lookup_changed};
use crate::contract_vm::ContractStorageOperation;
use crate::hosts::verify_action;
use crate::machine::{EntryRequest, Machine};
use crate::state::{VMState, VMStateRead};
use base::corestate::hac_protocol_burn;
use base::ledger::Ledger;
use sys::{errf, Error, Ret};
use vmwire::contract::ContractUpdate;
use vmwire::rt::contract::AbstCall;
use vmwire::rt::{ContractAddress, Value};

impl Machine {
    pub(crate) fn contract_update(
        &mut self,
        ctx: &mut dyn Ledger,
        gas: base::Gas<'_>,
        req: &ContractUpdate,
    ) -> Ret<()> {
        let hei = ctx.env().height;
        let caddr = ContractAddress::from_addr(req.address, &ctx.env().address_policy)?;
        let contract = {
            let vs = VMStateRead::wrap(ctx.layer());
            vs.contract(&caddr)?
        };
        let Some(contract) = contract else {
            return Err(errf!("contract {} does not exist", caddr.to_readable()));
        };
        // Apply the edit in memory (revision / structural rules live there).
        let mut new_contract = contract.clone();
        let did_structural_change = hvm_codegen::contract::apply_edit_with_actions(
            &mut new_contract,
            &req.edit,
            hei,
            &self.config.cap,
            &mut |op, id| verify_action(&self.config.bridge, op, id),
            &ctx.env().address_policy,
        )
        .map_err(Error::from)?;
        let _ = analyze_contract_store(ctx, &caddr, &new_contract, self.config.cap.library)?;
        if new_contract.size() == 0 {
            return Err(errf!("contract content cannot be empty"));
        }
        let did_effective_lookup_change = effective_userfn_lookup_changed(
            &VMStateRead::wrap(ctx.layer()),
            &caddr,
            &contract,
            &new_contract,
        )?;
        // Structural replacements or selector-owner changes are Change;
        // purely additive edits stay Append.
        let is_change = did_structural_change || did_effective_lookup_change;
        // Modification tax: charge the edit payload through the same unified
        // storage fee boundary as deploy, at edit size (A05/A06). Discount
        // consumption is never refunded for shrink/repair edits (§4.3).
        let edit_bytes = field::Encode::size(&req.edit);
        self.enforce_fee(
            ctx,
            ContractStorageOperation::Update,
            edit_bytes,
            &req.protocol_cost,
        )?;
        if !req.protocol_cost.is_zero() {
            let maddr = ctx.env().tx.main;
            hac_protocol_burn(ctx.layer(), &maddr, &req.protocol_cost)?;
        }
        self.book_update_totals(ctx, &req.protocol_cost, edit_bytes)?;
        if req.protocol_cost.is_positive() && ctx.receipt_features().any(base::receipt::BURN) {
            let owner = ctx.env().tx.main;
            ctx.record_event(
                base::receipt::CoreEvent::Burn {
                    owner,
                    asset: base::TransferAsset::Hac(req.protocol_cost.clone()),
                    kind: 41,
                }
                .into(),
            );
        }
        // Authorization rides the CURRENT contract's Change/Append hook; the
        // new object saves only after the hook passed.
        let sys_hook = if is_change {
            AbstCall::Change
        } else {
            AbstCall::Append
        };
        // Change and Append authorize a top-level update. Rejection aborts the transaction.
        self.entry(ctx, gas)
            .enter(EntryRequest::Abst {
                contract: caddr,
                selector: sys_hook,
                scope: None,
                param: Value::Nil,
            })
            .map_err(sys::Error::into_fault)?;
        self.runtime
            .commit_contract_update(&mut VMState::wrap(ctx.layer()), &caddr, &new_contract);
        Ok(())
    }
}

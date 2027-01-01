//! Install a new contract before invoking its constructor.

use crate::contract_vm::ContractStorageOperation;
use crate::hosts::verify_action;
use crate::machine::{EntryRequest, Machine};
use crate::state::VMState;
use base::corestate::hac_protocol_burn;
use base::ledger::Ledger;
use base::tx_view::ExecMode;
use sys::{errf, Error, Ret};
use vmwire::contract::ContractDeploy;
use vmwire::rt::contract::AbstCall;
use vmwire::rt::{ContractAddress, Value};

impl Machine {
    pub(crate) fn contract_deploy(
        &mut self,
        ctx: &mut dyn Ledger,
        gas: base::Gas<'_>,
        req: &ContractDeploy,
        caddr: ContractAddress,
    ) -> Ret<()> {
        let fast_sync = ctx.env().mode == ExecMode::Sync;
        let hei = ctx.env().height;
        let maddr = ctx.env().tx.main;
        if !fast_sync && VMState::wrap(ctx.layer()).contract(&caddr)?.is_some() {
            return Err(errf!("contract {} already exists", caddr.to_readable()));
        }
        if !fast_sync {
            hvm_codegen::contract::check_content_with_actions(
                &req.contract,
                hei,
                &self.config.cap,
                &mut |op, id| verify_action(&self.config.bridge, op, id),
                &ctx.env().address_policy,
            )
            .map_err(Error::from)?;
            if req.contract.metas.revision.uint() != 0 {
                return Err(errf!("contract revision must be 0 on deploy"));
            }
        }
        let has_construct = crate::contract::analyze_contract_store(
            ctx,
            &caddr,
            &req.contract,
            self.config.cap.library,
        )?;
        let cargv = &req.construct_argv;
        if !fast_sync && cargv.len() > self.config.cap.value_size {
            return Err(errf!("construct argv size overflow"));
        }
        if !fast_sync && !has_construct && !cargv.is_empty() {
            return Err(errf!(
                "construct argv provided but Construct hook not found"
            ));
        }
        if !fast_sync && req.contract.size() == 0 {
            return Err(errf!("contract content cannot be empty"));
        }
        let charge_bytes = crate::contract::contract_deploy_charge_bytes(&req.contract);
        // Fast sync skips fee validation but must consume the same quota.
        let billed_bytes = self.enforce_fee(
            ctx,
            ContractStorageOperation::Deploy,
            charge_bytes,
            &req.protocol_cost,
        )?;
        if (!fast_sync && billed_bytes > 0) || req.protocol_cost.is_positive() {
            // strict deducts after the fee check; fast-sync replay still
            // deducts the paid protocol cost so the burn total below
            // balances with the on-chain deduction (dev parity).
            hac_protocol_burn(ctx.layer(), &maddr, &req.protocol_cost)?;
        }
        self.book_deploy_totals(ctx, &req.protocol_cost, charge_bytes)?;
        if req.protocol_cost.is_positive() && ctx.receipt_features().any(base::receipt::BURN) {
            ctx.record_event(
                base::receipt::CoreEvent::Burn {
                    owner: maddr,
                    asset: base::TransferAsset::Hac(req.protocol_cost.clone()),
                    kind: 40,
                }
                .into(),
            );
        }
        // Save the contract first; tx-level rollback owns final unwind if
        // Construct fails.
        VMState::wrap(ctx.layer()).contract_set_sync_edition(&caddr, &req.contract);
        if has_construct {
            // Construct runs only at the top level. Rejection aborts the transaction.
            self.entry(ctx, gas)
                .enter(EntryRequest::Abst {
                    contract: caddr,
                    selector: AbstCall::Construct,
                    scope: None,
                    param: Value::Bytes(cargv.to_vec()),
                })
                .map_err(sys::Error::into_fault)?;
        }
        Ok(())
    }
}

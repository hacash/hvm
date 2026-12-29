//! Services used only by the HVM driver and host instruction handlers.

use super::hook_plan;
use super::{VmEntry, WarmState};
use crate::gas::GasExtra;
use crate::hosts::map_bridge_itr_err;
use crate::hosts::HostTable;

use crate::rt::{GasTable, IntentScope, SpaceCap};
use base::ledger::Ledger;
use base::AccountOperation;
use field::Address;

impl<'a> VmEntry<'a> {
    pub(crate) fn ledger(&mut self) -> &mut dyn Ledger {
        self.ledger
    }
    pub(crate) fn gas(&mut self) -> base::Gas<'_> {
        self.gas.reborrow()
    }
    pub(crate) fn warm(&mut self) -> &mut WarmState {
        &mut self.runtime.warm
    }
    pub(crate) fn bridge(&self) -> &HostTable {
        self.bridge
    }
    pub(crate) fn cap(&self) -> &'a SpaceCap {
        self.cap
    }
    pub(crate) fn gst(&self) -> &'a GasExtra {
        self.gst
    }
    pub(crate) fn gas_table(&self) -> &'a GasTable {
        self.table
    }
    pub(crate) fn height(&self) -> u64 {
        self.sandbox
            .as_deref()
            .map_or(self.height, |host| host.height())
    }
    pub(crate) fn sandbox_host(&mut self) -> Option<&mut (dyn crate::tools::ExternalLib + '_)> {
        match &mut self.sandbox {
            Some(host) => Some(&mut **host),
            None => None,
        }
    }
    pub(crate) fn diagnostics(&mut self) -> Option<&mut crate::diag::DiagState> {
        self.runtime.diag.as_deref_mut()
    }
    pub(crate) fn debug_logs(&self) -> bool {
        self.runtime.debug_logs
    }
    pub(crate) fn flags(&self) -> base::upgrade::UpgradeFlags {
        self.ledger.env().flags
    }
    pub(crate) fn action_parts(&mut self) -> (&HostTable, &mut dyn Ledger) {
        (self.bridge, self.ledger)
    }
    pub(crate) fn context_addr(&self) -> &Address {
        &self.context
    }
    pub(crate) fn run_account_op(
        &mut self,
        kind: u16,
        op: &AccountOperation,
        scope: IntentScope,
    ) -> vmwire::rt::VmrtRes<()> {
        let AccountOperation::Transfer(t) = op;
        hook_plan(t, &self.ledger.env().address_policy)
            .and_then(|plan| {
                for side in plan {
                    self.run_transfer_hook(t, side, scope)?;
                }
                Ok(())
            })
            .map_err(|error| {
                if let Some(diag) = self.diagnostics() {
                    diag.stage_host(kind, &error);
                }
                map_bridge_itr_err(&error)
            })
    }
}

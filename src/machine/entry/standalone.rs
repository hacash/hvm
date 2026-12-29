//! Standalone probes use the configuration and runtime of their machine.
use super::VmEntry;
use crate::rt::EntryKind;
use base::ledger::Ledger;
use field::Address;
use std::sync::Arc;

impl crate::machine::Machine {
    /// Open a direct signature probe with the same driver as a transaction.
    pub fn abst_entry<'a>(
        &'a mut self,
        ledger: &'a mut dyn Ledger,
        gas: base::Gas<'a>,
        height: u64,
    ) -> sys::Ret<VmEntry<'a>> {
        self.config.check_policy(&ledger.env().address_policy)?;
        let mut entry = self.entry(ledger, gas);
        entry.kind = EntryKind::Abst;
        entry.context = entry
            .ledger()
            .env()
            .address_policy
            .account_address([0; Address::SIZE]);
        entry.lib_table = Arc::from([]);
        entry.height = height;
        Ok(entry)
    }
}

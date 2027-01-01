//! Route protocol requests, report gas deltas and snapshot only rollback-sensitive state.

use super::HvmConfig;
use crate::contract::FnObj;
use crate::machine::{EntryRequest, Runtime, VmEntry};
use base::ledger::Ledger;
use base::Gas;
use std::sync::Arc;
use sys::{Rerr, Ret};
use vmwire::rt::contract::AbstCall;
use vmwire::rt::Value;

/// Owns the runtime shared by all VM requests in a transaction.
pub struct Machine {
    pub(crate) config: Arc<HvmConfig>,
    pub(crate) runtime: Runtime,
}

impl Machine {
    /// Run the main body with an optional host borrowed only for this call.
    /// The caller supplies a sandbox ledger. No transaction return policy is applied.
    pub fn run_sandbox<'a>(
        &'a mut self,
        ledger: &'a mut dyn Ledger,
        gas: Gas<'a>,
        codes: Arc<[u8]>,
        host: Option<&'a mut dyn crate::tools::ExternalLib>,
    ) -> Ret<Value> {
        self.config.check_policy(&ledger.env().address_policy)?;
        let mut entry = self.entry(ledger, gas);
        entry.sandbox = host;
        entry
            .run_main_body(FnObj::plain(
                vmwire::rt::CodeType::Bytecode,
                codes.to_vec(),
                0,
                None,
            ))
            .map(|(_, value)| value)
    }

    pub fn set_diag_level(&mut self, level: crate::diag::VmDiagLevel) {
        self.runtime.diag = (level == crate::diag::VmDiagLevel::Full).then(Box::default);
    }

    pub fn set_debug_logs(&mut self, enabled: bool) {
        self.runtime.debug_logs = enabled;
    }

    pub fn take_exit_observation(&mut self) -> Option<crate::diag::ExitObservation> {
        self.runtime.diag.as_deref_mut()?.exit.take()
    }

    pub fn gas_buckets(&self) -> crate::gas::GasBuckets {
        self.runtime.warm.gas
    }

    pub(crate) fn entry<'a>(&'a mut self, ctx: &'a mut dyn Ledger, gas: Gas<'a>) -> VmEntry<'a> {
        VmEntry::transaction(
            ctx,
            gas,
            &self.config.bridge,
            &self.config.cap,
            &self.config.gst,
            &self.config.table,
            &mut self.runtime,
            &*self.config.drive,
        )
    }

    pub(super) fn drain_callbacks(&mut self, ctx: &mut dyn Ledger, mut gas: Gas<'_>) -> Rerr {
        let callbacks = self.runtime.volatile.deferred_registry.drain_lifo();
        for item in callbacks {
            // Deferred callbacks run after all AST scopes have closed. Rejection aborts the transaction.
            self.entry(ctx, gas.reborrow())
                .enter(EntryRequest::Abst {
                    contract: item.addr,
                    selector: AbstCall::Deferred,
                    scope: item.intent_scope,
                    param: Value::Nil,
                })
                .map_err(sys::Error::into_fault)?;
        }
        Ok(())
    }
}

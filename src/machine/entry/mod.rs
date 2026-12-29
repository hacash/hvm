//! Construct the root context and bindings for one VM entry. Transaction entries borrow the runtime.

// Enter and settle one invocation.
mod invoke;
mod returns;
mod scope;
mod standalone;

// Resolve the three supported forms of entry code.
mod call_by_signature;
mod raw_code;
mod reserved_call;

use super::Runtime;
use crate::contract::FnObj;
use crate::gas::GasExtra;
use crate::hosts::HostTable;
use crate::machine::runtime::VolatileState;
use crate::rt::{
    AbstCall, ContractAddress, EntryKind, ExecCtx, FrameBindings, GasTable, IntentScope, SpaceCap,
    Value,
};
use base::ledger::Ledger;
use field::Address;
pub(crate) use returns::{entry_error, merge_entry_errors};

use std::sync::Arc;
use vmwire::rt::callsite::EffectMode;

/// Borrow the runtime and the immutable fields of the machine's HvmConfig.
pub struct VmEntry<'a> {
    pub(crate) drive: &'a crate::backend::Drive,
    pub(super) sandbox: Option<&'a mut dyn crate::tools::ExternalLib>,
    pub(super) ledger: &'a mut dyn Ledger,
    pub(super) gas: base::Gas<'a>,
    pub(super) bridge: &'a HostTable,
    pub(super) cap: &'a SpaceCap,
    pub(super) gst: &'a GasExtra,
    pub(super) table: &'a GasTable,
    pub(super) height: u64,
    /// Controls the base charge and which calls the root may issue.
    pub(super) kind: EntryKind,
    /// Address used for the initial frame.
    pub(super) context: Address,
    /// The transaction address list, or the stored library list for a P2SH script.
    pub(super) lib_table: Arc<[Address]>,
    pub(super) runtime: &'a mut Runtime,
}

/// Validated entry arguments. A transaction request can trigger several entries.
pub(crate) enum EntryRequest {
    Main(FnObj),
    Abst {
        contract: ContractAddress,
        selector: AbstCall,
        scope: IntentScope,
        param: Value,
    },
    P2sh {
        owner: Address,
        context: Address,
        libraries: Arc<[Address]>,
        code: FnObj,
        scope: IntentScope,
        param: Value,
    },
}

impl<'a> VmEntry<'a> {
    pub(crate) fn transaction(
        ledger: &'a mut dyn Ledger,
        gas: base::Gas<'a>,
        bridge: &'a HostTable,
        cap: &'a SpaceCap,
        gst: &'a GasExtra,
        table: &'a GasTable,
        runtime: &'a mut Runtime,
        drive: &'a crate::backend::Drive,
    ) -> Self {
        Self {
            drive,
            height: ledger.env().height,
            context: ledger.env().tx.main,
            lib_table: ledger.env().tx.addrs.clone().into(),
            kind: EntryKind::Main,
            sandbox: None,
            ledger,
            gas,
            bridge,
            cap,
            gst,
            table,
            runtime,
        }
    }
}

impl VmEntry<'_> {
    /// The root bindings + exec of this entry.
    pub(super) fn root_shapes(&self, effect: EffectMode) -> (ExecCtx, FrameBindings) {
        (
            ExecCtx::new(self.kind, effect, self.kind.root_exec().call_depth),
            FrameBindings::root(self.context, self.lib_table.clone()),
        )
    }

    /// Access transaction data that participates in snapshots.
    pub(crate) fn volatile(&mut self) -> &mut VolatileState {
        &mut self.runtime.volatile
    }
}

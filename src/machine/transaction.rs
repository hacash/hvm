//! The HVM transaction extension owns the lazy machine, rollback snapshots and
//! optional tool diagnostics. Nothing here is needed by a chain without HVM.
use super::{runtime::VolatileState, HvmConfig, Machine};
use crate::diag::{ExitObservation, VmDiagLevel};
use crate::gas::GasBuckets;
use base::{AccountOperation, Gas, Ledger, ResolvedTransfer, TxExtension};
use hvm_address::VmPolicyExt as _;
use std::sync::{Arc, Mutex};
use sys::{Error, ErrorKind, Rerr, Ret};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HookSide {
    Authorize,
    Receive,
}

// Only private keys have already been authorized by protocol admission.
/// Check the sender before scheduling any receiver, including for operations
/// constructed directly by a host without going through address decoding.
pub(crate) fn hook_plan(
    t: &ResolvedTransfer,
    policy: &chain_policy::ChainPolicy,
) -> Ret<impl Iterator<Item = HookSide>> {
    let authorize = policy.is_contract(&t.from) || policy.is_scriptmh(&t.from);
    if !authorize && !policy.is_signer(&t.from) {
        return Err(sys::errf!(
            "no payment authorizer for address version {}",
            t.from.version()
        ));
    }
    field::Decode::validate(&t.to, policy.context())?;
    Ok([
        authorize.then_some(HookSide::Authorize),
        policy.is_contract(&t.to).then_some(HookSide::Receive),
    ]
    .into_iter()
    .flatten())
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct P2shUnlock {
    pub codeconf: u8,
    pub stuff: Vec<u8>,
    pub witness: Vec<u8>,
}

/// Diagnostics are explicitly enabled by a simulation. Mainnet creates no
/// observer, performs no locking and never shares the machine with the caller.
#[derive(Default)]
pub struct Observation {
    /// VM bucket deltas since the last take, including failed calls and
    /// deferred callbacks. Transaction charges and rebates live on the meter.
    pub gas: GasBuckets,
    /// Successful outer VM entries, including their synchronous hooks. Historical
    /// simulation receipts excluded failed entries and deferred callbacks.
    pub successful_call_gas: GasBuckets,
    pub exit: Option<ExitObservation>,
    pub failure: Option<Error>,
}

impl Observation {
    // Entry calls can reenter the VM. Count each outer delta exactly once.
    fn record_gas(&mut self, before: GasBuckets, vm: &Machine, successful_call: bool) {
        if let Some(delta) = vm.gas_buckets().checked_sub(before) {
            self.gas = self.gas.checked_add(&delta).unwrap_or(self.gas);
            if successful_call {
                self.successful_call_gas = self
                    .successful_call_gas
                    .checked_add(&delta)
                    .unwrap_or(self.successful_call_gas);
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct ObservationHandle(Arc<Mutex<Observation>>);

impl ObservationHandle {
    pub fn take(&self) -> Observation {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

pub struct HvmTx {
    shared: Arc<HvmConfig>,
    vm: Option<Box<Machine>>,
    snapshots: Vec<VolatileState>,
    observer: Option<ObservationHandle>,
    diag: VmDiagLevel,
    debug: bool,
}

impl HvmTx {
    pub fn new(shared: Arc<HvmConfig>) -> Self {
        Self {
            shared,
            vm: None,
            snapshots: Vec::new(),
            observer: None,
            diag: VmDiagLevel::Off,
            debug: false,
        }
    }


    pub fn observe(&mut self) -> ObservationHandle {
        self.observer
            .get_or_insert_with(ObservationHandle::default)
            .clone()
    }
    pub fn set_diag_level(&mut self, level: VmDiagLevel) {
        self.diag = level;
        if let Some(vm) = &mut self.vm {
            vm.set_diag_level(level);
        }
    }
    pub fn set_debug_logs(&mut self, debug: bool) {
        self.debug = debug;
        if let Some(vm) = &mut self.vm {
            vm.set_debug_logs(debug);
        }
    }

    pub(super) fn machine(&mut self) -> &mut Machine {
        self.vm.get_or_insert_with(|| {
            let mut vm = self.shared.create_vm();
            vm.set_diag_level(self.diag);
            vm.set_debug_logs(self.debug);
            Box::new(vm)
        })
    }

    /// Execute an outer request. Do not apply this transaction gate to an
    /// ordinary transfer, nested host call, or a disposable simulation.
    pub(crate) fn invoke(
        &mut self,
        ledger: &mut dyn Ledger,
        gas: Gas<'_>,
        f: impl FnOnce(&mut Machine, &mut dyn Ledger, Gas<'_>) -> Rerr,
    ) -> Rerr {
        self.shared.check_policy(&ledger.env().address_policy)?;
        let ty = ledger.env().tx.ty;
        if ty < base::types::TX_TYPE_3 {
            return Err(sys::errf!(
                "current transaction type {} too low for vm entry, requires at least 3",
                ty
            ));
        }
        let observer = self.observer.as_ref().cloned();
        let vm = self.machine();
        vm.runtime.clear_diagnostics();
        let before = vm.gas_buckets();
        let result = f(vm, ledger, gas);
        if let Some(observer) = observer {
            let mut obs = observer.0.lock().unwrap_or_else(|e| e.into_inner());
            obs.record_gas(before, vm, result.is_ok());
            obs.failure = result.as_ref().err().cloned();
            obs.exit = vm.take_exit_observation();
        }
        result
    }
}

impl TxExtension for HvmTx {
    fn on_account_op(
        &mut self,
        ledger: &mut dyn Ledger,
        mut gas: Gas<'_>,
        op: &AccountOperation,
    ) -> Rerr {
        self.shared.check_policy(&ledger.env().address_policy)?;
        let AccountOperation::Transfer(t) = op;
        for side in hook_plan(t, &self.shared.policy)? {
            self.invoke(ledger, gas.reborrow(), |vm, ledger, gas| {
                vm.entry(ledger, gas).run_transfer_hook(t, side, None)?;
                Ok(())
            })?;
        }
        Ok(())
    }

    fn begin_scope(&mut self) -> Rerr {
        if let Some(vm) = &self.vm {
            self.snapshots.push(vm.runtime.snapshot());
        }
        Ok(())
    }

    fn end_scope(&mut self, exit: Result<(), ErrorKind>) -> Rerr {
        if let Some(vm) = &mut self.vm {
            // A VM never becomes cold again. Warm scopes are therefore
            // always a suffix of the open scopes, even after a child revert.
            let snapshot = self.snapshots.pop();
            if exit == Err(ErrorKind::Revert) {
                let state = snapshot
                    .unwrap_or_else(|| VolatileState::with_cap(&vm.config.cap, &vm.config.policy));
                vm.runtime.restore(state);
                if let Some(observer) = &self.observer {
                    let mut obs = observer.0.lock().unwrap_or_else(|e| e.into_inner());
                    obs.failure = None;
                    obs.exit = None;
                }
            }
        }
        Ok(())
    }

    fn after_actions(&mut self, ledger: &mut dyn Ledger, gas: Gas<'_>) -> Rerr {
        let Some(vm) = &mut self.vm else {
            return Ok(());
        };
        let Some(observer) = &self.observer else {
            return vm.drain_callbacks(ledger, gas);
        };
        let before = vm.gas_buckets();
        let result = vm.drain_callbacks(ledger, gas);
        let mut obs = observer.0.lock().unwrap_or_else(|e| e.into_inner());
        obs.record_gas(before, vm, false);
        if let Err(error) = &result {
            obs.failure = Some(error.clone());
            obs.exit = vm.take_exit_observation();
        }
        result
    }
}

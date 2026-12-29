//! Dispatch a validated entry and apply the chain return policy. Simulation stops at run_main_body.

use super::{entry_error, EntryRequest, VmEntry};
use crate::contract::FnObj;
use crate::frame::boundary;
use crate::gas::GasBuckets;
use crate::rt::{EntryKind, ExecCtx, FrameBindings, Value};

use sys::{Error, Ret};
use vmwire::rt::callsite::EffectMode;

impl VmEntry<'_> {
    pub(crate) fn run_main_body(&mut self, code: FnObj) -> Ret<(GasBuckets, Value)> {
        self.with_entry(EntryKind::Main, None, |vm| {
            let (exec, bindings) = vm.root_shapes(EffectMode::Edit);
            let value = vm.run_program(exec, bindings, &code, None, None)?;
            boundary::check_vm_boundary_retv(&value)?;
            Ok(value)
        })
        .map_err(entry_error)
    }

    pub(crate) fn enter(&mut self, entry: EntryRequest) -> Ret<(GasBuckets, Value)> {
        let (kind, target) = match &entry {
            EntryRequest::Main(_) => (EntryKind::Main, None),
            EntryRequest::Abst { contract, .. } => (EntryKind::Abst, Some(contract.to_addr())),
            EntryRequest::P2sh { owner, .. } => (EntryKind::P2sh, Some(*owner)),
        };
        let (cost, value, label) = match entry {
            EntryRequest::Main(code) => {
                let (cost, value) = self.run_main_body(code)?;
                (cost, value, "main call".to_owned())
            }
            EntryRequest::Abst {
                contract,
                selector,
                scope,
                param,
            } => {
                let (cost, value) = self
                    .with_entry(EntryKind::Abst, Some(contract.to_addr()), |vm| {
                        vm.abst_call_raw(contract, selector, scope, param)
                    })
                    .map_err(entry_error)?;
                (
                    cost,
                    value,
                    format!("call {}.{selector:?}", contract.to_readable()),
                )
            }
            EntryRequest::P2sh {
                owner,
                context,
                libraries,
                code,
                scope,
                param,
            } => {
                let (cost, value) = self
                    .with_entry(EntryKind::P2sh, Some(owner), |vm| {
                        let exec = ExecCtx::p2sh();
                        vm.check_entry_param(exec, &param)?;
                        let bindings =
                            FrameBindings::root(context, libraries).with_intent_scope(scope);
                        vm.run_program(exec, bindings, &code, None, Some(param))
                    })
                    .map_err(entry_error)?;
                (
                    cost,
                    value,
                    format!("p2sh transfer authorize {}", owner.to_readable()),
                )
            }
        };
        if let Err(error) = boundary::check_vm_boundary_retv(&value) {
            // Callback and script returns cross this boundary after their
            // entry has settled. Preserve the inner error before a transfer
            // hook translates it to an action error.
            let error = entry_error(error);
            if let Some(diag) = self.runtime.diag.as_deref_mut() {
                diag.fail(
                    kind,
                    target,
                    crate::diag::ExitKind::of(&error),
                    error.code,
                    Some(cost),
                    None,
                );
            }
            return Err(error);
        }
        if let Some(detail) = Self::zero_return_reject_detail(&value) {
            if let Some(diag) = self.runtime.diag.as_deref_mut() {
                diag.fail(
                    kind,
                    target,
                    crate::diag::ExitKind::Revert,
                    crate::diag::DIAG_CODE_NONE,
                    Some(cost),
                    Some(value),
                );
            }
            return Err(Error::revert(format!("{label} return error {detail}")));
        }
        Ok((cost, value))
    }

    pub(in crate::machine) fn check_entry_param(
        &self,
        exec: ExecCtx,
        param: &Value,
    ) -> vmwire::rt::VmrtRes<()> {
        exec.ensure_call_depth(self.cap)?;
        boundary::check_vm_boundary_argv(param)?;
        boundary::check_caps(param, self.cap)
    }
}

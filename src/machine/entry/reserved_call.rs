//! Resolve reserved contract callbacks, including inherited implementations.

use super::VmEntry;

use crate::rt::{
    AbstCall, ContractAddress, EntryKind, ExecCtx, FrameBindings, IntentScope, ItrErr, ItrErrCode,
    Value,
};

impl VmEntry<'_> {
    /// Look up a reserved selector in the contract or its parents and enforce the
    /// zero-return rule.
    pub fn abst_call(
        &mut self,
        contract_addr: ContractAddress,
        selector: AbstCall,
        param: Value,
    ) -> vmwire::rt::VmrtRes<Value> {
        let (_, value) = self.with_entry(EntryKind::Abst, Some(contract_addr.to_addr()), |vm| {
            vm.abst_call_raw(contract_addr, selector, None, param)
        })?;
        let label = format!("call {}.{selector:?}", contract_addr.to_readable());
        Self::check_entry_status(&value, &label, super::returns::can_revert(selector))?;
        Ok(value)
    }

    pub(in crate::machine) fn abst_call_raw(
        &mut self,
        contract_addr: ContractAddress,
        selector: AbstCall,
        intent_scope: IntentScope,
        param: Value,
    ) -> vmwire::rt::VmrtRes<Value> {
        let exec = ExecCtx::abst();
        self.check_entry_param(exec, &param)?;
        let resolved = crate::contract::resolve::resolve_abstfn(self, &contract_addr, selector)?
            .ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::CallNotExist,
                    &format!(
                        "abst call {selector:?} not found in {}",
                        contract_addr.to_readable()
                    ),
                )
            })?;
        let bindings = FrameBindings::contract(contract_addr, resolved.owner, resolved.libraries)
            .with_intent_scope(intent_scope);
        let defer_auth = selector.can_register_defer().then_some(contract_addr);
        let previous_auth = self
            .volatile()
            .deferred_registry
            .replace_defer_auth(defer_auth);
        let result = self.run_program(exec, bindings, &resolved.function, None, Some(param));
        self.volatile()
            .deferred_registry
            .replace_defer_auth(previous_auth);
        result
    }
}

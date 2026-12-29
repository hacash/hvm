//! Invoke a named function by signature, using a supplied record or the deployed contract.

use super::VmEntry;
use crate::contract::{library_table, load_contract, load_contract_from, lookup_user};

use crate::rt::{
    ContractAddress, ContractSto, EntryKind, ExecCtx, FrameBindings, ItrErr, ItrErrCode, Value,
};
use vmwire::rt::callsite::EffectMode;

impl VmEntry<'_> {
    /// Resolve a four-byte selector against the supplied contract and enter it as a
    /// callback.
    /// See [Self::contract_user_call] to load the deployed record instead.
    pub fn contract_main_call(
        &mut self,
        sto: &ContractSto,
        sign: [u8; 4],
        param: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        self.with_entry(self.kind, None, |vm| {
            let obj = load_contract(sto, vm.cap)?;
            let f =
                lookup_user(&obj, sign).ok_or_else(|| ItrErr::code(ItrErrCode::CallNotExist))?;
            let caddr =
                ContractAddress::from_addr(*vm.context_addr(), &vm.ledger().env().address_policy)
                    .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            let bindings = FrameBindings::contract(caddr, caddr, library_table(&obj.sto));
            let (exec, _) = vm.root_shapes(EffectMode::Edit);
            vm.run_program(exec, bindings, f.as_ref(), Some(sign), param)
        })
        .map(|(_, value)| value)
    }

    /// Standalone tools only. Read the supplied ledger directly, without
    /// warming the transaction cache or charging a contract load fee.
    pub fn contract_user_call(
        &mut self,
        addr: ContractAddress,
        sign: [u8; 4],
        param: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        self.with_entry(EntryKind::Abst, Some(addr.to_addr()), |vm| {
            let sto = {
                let vs = crate::state::VMStateRead::wrap(vm.ledger().layer());
                vs.contract(&addr)?
                    .ok_or_else(|| ItrErr::code(ItrErrCode::NotFindContract))?
            };
            let obj = load_contract_from(std::borrow::Cow::Owned(sto), vm.cap)?;
            let f =
                lookup_user(&obj, sign).ok_or_else(|| ItrErr::code(ItrErrCode::CallNotExist))?;
            let bindings = FrameBindings::contract(addr, addr, library_table(&obj.sto));
            let exec = ExecCtx::abst();
            vm.run_program(exec, bindings, f.as_ref(), Some(sign), param)
        })
        .map(|(_, value)| value)
    }
}

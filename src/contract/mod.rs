//! Contract validation and editing. The loader checks editions. The resolver selects functions and bindings.

pub use hvm_codegen::contract::{
    check_contract_self_reference, code_conf_bytecode, convert_and_check, fn_conf_is_external,
    lookup_abst, lookup_user,
};

pub type ContractObj = hvm_codegen::contract::ContractObj<crate::calc::Kernel>;
pub type FnObj = hvm_codegen::contract::FnObj<crate::calc::Kernel>;

/// All HVM loads, including direct calls by signature, mount the same backend.
pub fn load_contract(
    sto: &ContractSto,
    cap: &crate::rt::SpaceCap,
) -> crate::rt::VmrtRes<ContractObj> {
    load_contract_from(std::borrow::Cow::Borrowed(sto), cap)
}

pub(crate) fn load_contract_from(
    sto: std::borrow::Cow<'_, ContractSto>,
    cap: &crate::rt::SpaceCap,
) -> crate::rt::VmrtRes<ContractObj> {
    hvm_codegen::contract::load_contract_from(sto, cap, crate::calc::prepare)
}

use crate::rt::{ContractSto, VmrtErr};

pub use crate::contract_vm::CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES;

pub(crate) fn library_table(sto: &ContractSto) -> std::sync::Arc<[field::Address]> {
    sto.library
        .as_list()
        .iter()
        .map(crate::rt::ContractAddress::to_addr)
        .collect()
}

/// Billable bytes for a deployment.
pub fn contract_deploy_charge_bytes(contract: &ContractSto) -> usize {
    contract.size() + CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES
}

/// Check the contract contents against the active height and limits.
pub fn contract_check(
    sto: &ContractSto,
    height: u64,
    cap: &crate::rt::SpaceCap,
    policy: &chain_policy::ChainPolicy,
) -> VmrtErr {
    hvm_codegen::contract::check_content(sto, height, cap, policy)
}

/// Validate an edit and apply it to the in-memory record.
pub fn contract_apply_edit(
    sto: &mut ContractSto,
    edit: &crate::rt::ContractEdit,
    height: u64,
    cap: &crate::rt::SpaceCap,
    policy: &chain_policy::ChainPolicy,
) -> crate::rt::VmrtRes<bool> {
    hvm_codegen::contract::apply_edit(sto, edit, height, cap, policy)
}

/// The retired calcfuncs record must be empty at every boundary.
pub fn reject_calcfuncs(len: usize) -> VmrtErr {
    ContractSto::reject_calcfuncs(len)
}

mod admission;
mod cache;
pub mod call;
mod loader;
pub(crate) mod policy;
pub(crate) mod resolve;
mod static_calls;

pub(crate) use admission::{analyze_contract_store, effective_userfn_lookup_changed};
pub(crate) use cache::ContractCache;

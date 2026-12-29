//! Resolve inherited selectors and build the bindings for a nested call.
use super::cache::CachedContract;
use super::{lookup_abst, lookup_user, FnObj};
use crate::contract::policy;
use crate::machine::VmEntry;

use crate::rt::{
    itr_err_fmt, AbstCall, CallSpec, ContractAddress, FnSign, FrameBindings, ItrErr, ItrErrCode,
};
use field::Address;
use std::sync::Arc;
use vmwire::rt::callsite::EffectMode;

/// Stop at the first match or load error. Admission reads function metadata,
/// while execution resolves and charges each visited contract.
pub(super) fn find_user_function<T, E>(
    call: &CallSpec,
    anchor: ContractAddress,
    parents: &[ContractAddress],
    mut lookup: impl FnMut(ContractAddress, FnSign) -> Result<Option<T>, E>,
) -> Result<Option<T>, E> {
    for owner in call.candidates(anchor, parents) {
        if let Some(found) = lookup(owner, call.selector())? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

/// Both admission and execution enforce these rules in this order. Each
/// caller keeps its own error code and diagnostic context.
pub(super) enum CallAccessError {
    NotExternal,
    RequiresPure,
}

pub(super) fn check_call_access(
    call: &CallSpec,
    is_external: bool,
    is_rv64im: bool,
) -> Result<(), CallAccessError> {
    if policy::requires_external_visibility(call) && !is_external {
        return Err(CallAccessError::NotExternal);
    }
    if is_rv64im
        && !matches!(
            call,
            CallSpec::Invoke {
                effect: EffectMode::Pure,
                ..
            }
        )
    {
        return Err(CallAccessError::RequiresPure);
    }
    Ok(())
}

pub(crate) struct ResolvedFunction {
    pub owner: ContractAddress,
    pub function: Arc<FnObj>,
    pub libraries: Arc<[Address]>,
}

impl CachedContract {
    fn bind(&self, owner: ContractAddress, function: Arc<FnObj>) -> ResolvedFunction {
        ResolvedFunction {
            owner,
            function,
            libraries: Arc::clone(&self.libraries),
        }
    }
}

fn resolve_user_call(
    host: &mut VmEntry<'_>,
    call: &CallSpec,
    anchor: ContractAddress,
) -> vmwire::rt::VmrtRes<ResolvedFunction> {
    let inherited;
    let parents: &[ContractAddress] = if call.needs_inherit_chain() {
        inherited = super::loader::resolve_contract(host, &anchor)?;
        inherited.obj.sto.inherit.as_list()
    } else {
        &[]
    };
    find_user_function(
        call,
        anchor,
        parents,
        |owner, selector| -> vmwire::rt::VmrtRes<_> {
            let cached = super::loader::resolve_contract(host, &owner)?;
            Ok(lookup_user(&cached.obj, selector).map(|function| cached.bind(owner, function)))
        },
    )?
    .ok_or_else(|| ItrErr::code(ItrErrCode::CallNotExist))
}

/// Resolve the target and build the bindings for its frame.
pub(crate) fn plan_user_call(
    host: &mut VmEntry<'_>,
    call: &CallSpec,
    bindings: &FrameBindings,
    policy: &chain_policy::ChainPolicy,
) -> vmwire::rt::VmrtRes<ResolvedCallPlan> {
    let anchor = call.resolve_anchor_from(
        bindings.this_contract.as_ref(),
        bindings.code_contract.as_ref(),
        &bindings.lib_table,
        policy,
    )?;
    let ResolvedFunction {
        owner,
        function: fnobj,
        libraries: lib_table,
    } = resolve_user_call(host, call, anchor)?;
    match check_call_access(call, fnobj.is_external(), fnobj.is_rv64im()) {
        Ok(()) => {}
        Err(CallAccessError::NotExternal) => {
            let impl_in = if anchor == owner {
                String::new()
            } else {
                format!(" (impl in {})", owner.to_readable())
            };
            return itr_err_fmt!(
                ItrErrCode::CallNotExternal,
                "contract {}{} func sign {}",
                anchor.to_readable(),
                impl_in,
                sys::ToHex::to_hex(&call.selector())
            );
        }
        Err(CallAccessError::RequiresPure) => {
            return itr_err_fmt!(
                ItrErrCode::CallInvalid,
                "rv64im function 0x{} requires pure call",
                sys::ToHex::to_hex(&call.selector())
            );
        }
    }
    let next_bindings =
        bindings.next_after_call(policy::switches_context(call), anchor, owner, lib_table);
    Ok(ResolvedCallPlan {
        next_bindings,
        fnobj,
        sign: call.selector(),
    })
}

/// The reserved selector on the contract
/// itself, then each inherit parent.
pub(crate) fn resolve_abstfn(
    host: &mut VmEntry<'_>,
    addr: &ContractAddress,
    selector: AbstCall,
) -> vmwire::rt::VmrtRes<Option<ResolvedFunction>> {
    let cached = super::loader::resolve_contract(host, addr)?;
    if let Some(function) = lookup_abst(&cached.obj, selector) {
        return Ok(Some(cached.bind(*addr, function)));
    }
    for parent in cached.obj.sto.inherit.as_list() {
        let parent_contract = super::loader::resolve_contract(host, parent)?;
        if let Some(function) = lookup_abst(&parent_contract.obj, selector) {
            return Ok(Some(parent_contract.bind(*parent, function)));
        }
    }
    Ok(None)
}

/// Function and bindings selected for a nested call.
pub(crate) struct ResolvedCallPlan {
    pub(crate) next_bindings: FrameBindings,
    pub(crate) fnobj: Arc<FnObj>,
    pub(crate) sign: FnSign,
}

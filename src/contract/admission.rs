//! Validate inheritance, linked contracts and constructor availability on deploy or update.

use crate::state::VMStateRead;
use base::ledger::Ledger;
use hvm_codegen::contract::{check_contract_self_reference, AbstCall, ContractSto};
use std::borrow::Cow;
use std::collections::HashMap;
use sys::{codes, errc, errf, Error, Ret};
use vmwire::rt::{ContractAddress, FnSign};

/// Read dependencies from the ledger, but resolve self against the proposed
/// record. Admission never warms a contract or charges a runtime load fee.
pub(super) struct Admission<'a> {
    pub(super) address: &'a ContractAddress,
    pub(super) root: &'a ContractSto,
    state: VMStateRead<'a>,
}

/// Validate dependencies and report whether a constructor is available.
pub(crate) fn analyze_contract_store(
    ctx: &mut dyn Ledger,
    address: &ContractAddress,
    root: &ContractSto,
) -> Ret<bool> {
    check_contract_self_reference(address, root).map_err(Error::from)?;
    let policy = ctx.env().address_policy.clone();
    let admission = Admission {
        address,
        root,
        state: VMStateRead::wrap(ctx.layer()),
    };
    admission.check_links_and_parents()?;
    let has_construct = admission.has_abst_effective(AbstCall::Construct)?;
    admission.check_static_call_targets(&policy)?;
    Ok(has_construct)
}

impl Admission<'_> {
    pub(super) fn load(&self, addr: &ContractAddress, role: &str) -> Ret<Cow<'_, ContractSto>> {
        if addr == self.address {
            return Ok(Cow::Borrowed(self.root));
        }
        match self.state.contract(addr)? {
            Some(c) => Ok(Cow::Owned(c)),
            None => Err(errf!(
                "{} contract {} does not exist",
                role,
                addr.to_readable()
            )),
        }
    }

    /// Search the contract and inherited implementations for a reserved selector.
    fn has_abst_effective(&self, abst: AbstCall) -> Ret<bool> {
        if self.root.have_abst_call(abst) {
            return Ok(true);
        }
        for parent in self.root.inherit.as_list() {
            let sto = self.load(parent, "inherit")?;
            if sto.have_abst_call(abst) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Verify linked contracts and the composition of inherited libraries and
    /// hooks.
    fn check_links_and_parents(&self) -> Ret<()> {
        for a in self.root.library.as_list() {
            let _ = self.load(a, "library")?;
        }
        let mut parent_libraries = Vec::with_capacity(self.root.inherit.length());
        let mut parent_hooks = Vec::with_capacity(self.root.inherit.length());
        for p in self.root.inherit.as_list() {
            let sto = self.load(p, "inherit")?;
            if sto.inherit.length() > 0 {
                return Err(errf!(
                    "inherit parent {} cannot have parent inherit",
                    p.to_readable()
                ));
            }
            if sto.have_abst_call(AbstCall::Change) || sto.have_abst_call(AbstCall::Append) {
                return Err(errf!(
                    "inherit parent {} must be update-locked",
                    p.to_readable()
                ));
            }
            parent_libraries.push(sto.library.as_list().to_vec());
            parent_hooks.push(
                sto.abstcalls
                    .as_list()
                    .iter()
                    .map(|h| h.sign[0])
                    .collect::<Vec<u8>>(),
            );
        }
        if let Some(reason) = linked_parent_composition_error(
            self.root.inherit.as_list(),
            &parent_libraries,
            &parent_hooks,
        ) {
            return Err(errf!("invalid linked inherit composition: {}", reason));
        }
        Ok(())
    }
}

/// Parent libraries must be instance
/// inherit members and (only then) hooks must be parent-unique.
fn linked_parent_composition_error(
    members: &[ContractAddress],
    parent_libraries: &[Vec<ContractAddress>],
    parent_hooks: &[Vec<u8>],
) -> Option<String> {
    let has_parent_library = parent_libraries.iter().any(|libs| !libs.is_empty());
    for (parent_index, libs) in parent_libraries.iter().enumerate() {
        for lib in libs {
            if !members.contains(lib) {
                return Some(format!(
                    "inherit parent at index {} links library {}, which is not an instance inherit member",
                    parent_index,
                    lib.to_readable()
                ));
            }
        }
    }
    if !has_parent_library {
        return None;
    }
    let mut hook_owner = std::collections::HashMap::new();
    for (parent_index, hooks) in parent_hooks.iter().enumerate() {
        for hook in hooks {
            let clash = hook_owner.insert(*hook, parent_index);
            if let Some(previous) = clash {
                if previous != parent_index {
                    return Some(format!(
                        "hook {} is declared by inherit parents at indexes {} and {}",
                        hook, previous, parent_index
                    ));
                }
            }
        }
    }
    None
}

/// Check whether an edit moves any selector to a different owner. Search the
/// contract first, then its parents in declaration order.
pub(crate) fn effective_userfn_lookup_changed(
    vs: &VMStateRead,
    root_addr: &ContractAddress,
    old_contract: &ContractSto,
    new_contract: &ContractSto,
) -> Ret<bool> {
    fn collect(
        vs: &VMStateRead,
        root_addr: &ContractAddress,
        sto: &ContractSto,
    ) -> Ret<HashMap<FnSign, ContractAddress>> {
        let mut owners = HashMap::new();
        let mut record = |addr, contract: &ContractSto| {
            for f in contract.userfuncs.as_list() {
                owners.entry(f.sign.into_array()).or_insert(addr);
            }
        };
        record(*root_addr, sto);
        for parent in sto.inherit.as_list() {
            if parent == root_addr {
                record(*parent, sto);
            } else {
                let p = vs
                    .contract(parent)?
                    .ok_or_else(|| errc(codes::NOT_FOUND, "parent missing"))?;
                record(*parent, &p);
            }
        }
        Ok(owners)
    }
    let old_table = collect(vs, root_addr, old_contract)?;
    let new_table = collect(vs, root_addr, new_contract)?;
    // Additional selectors alone still use Append.
    Ok(old_table
        .iter()
        .any(|(sign, owner)| new_table.get(sign) != Some(owner)))
}

//! Validate inheritance, linked contracts and constructor availability on deploy or update.

use crate::state::VMStateRead;
use base::ledger::Ledger;
use hvm_codegen::contract::{check_contract_self_reference, AbstCall, ContractSto};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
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
    dependency_limit: usize,
) -> Ret<bool> {
    check_contract_self_reference(address, root).map_err(Error::from)?;
    let policy = ctx.env().address_policy.clone();
    let admission = Admission {
        address,
        root,
        state: VMStateRead::wrap(ctx.layer()),
    };
    admission.check_links_and_parents(dependency_limit)?;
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

    /// Only explicit parents provide inherited selectors. Their dependencies
    /// must be immutable, but do not join the instance's lookup order.
    fn check_links_and_parents(&self, dependency_limit: usize) -> Ret<()> {
        for a in self.root.library.as_list() {
            let _ = self.load(a, "library")?;
        }
        let parents = self.root.inherit.as_list();
        let mut seen: HashSet<_> = parents.iter().copied().collect();
        let mut pending = Vec::new();
        let mut parent_hooks = Vec::with_capacity(parents.len());
        for p in parents {
            let sto = self.load(p, "inherit")?;
            if sto.inherit.length() > 0 {
                return Err(errf!(
                    "inherit parent {} cannot have parent inherit",
                    p.to_readable()
                ));
            }
            require_locked(p, &sto, "inherit parent")?;
            enqueue_dependencies(&sto, &mut seen, &mut pending, dependency_limit)?;
            parent_hooks.push(
                sto.abstcalls
                    .as_list()
                    .iter()
                    .map(|h| h.sign[0])
                    .collect::<Vec<u8>>(),
            );
        }
        // The active library limit is a separate budget for the whole graph
        // beyond direct parents. Visit in declared order, never hash order.
        let mut next = 0;
        while next < pending.len() {
            let addr = pending[next];
            next += 1;
            let sto = self.load(&addr, "inherited dependency")?;
            require_locked(&addr, &sto, "inherited dependency")?;
            enqueue_dependencies(&sto, &mut seen, &mut pending, dependency_limit)?;
        }
        if let Some(reason) = duplicate_parent_hook(&parent_hooks) {
            return Err(errf!("invalid inherit composition: {}", reason));
        }
        Ok(())
    }
}

fn require_locked(addr: &ContractAddress, sto: &ContractSto, role: &str) -> Ret<()> {
    if sto.have_abst_call(AbstCall::Change) || sto.have_abst_call(AbstCall::Append) {
        return Err(errf!(
            "{} {} must be update-locked",
            role,
            addr.to_readable()
        ));
    }
    Ok(())
}

fn enqueue_dependencies(
    sto: &ContractSto,
    seen: &mut HashSet<ContractAddress>,
    pending: &mut Vec<ContractAddress>,
    limit: usize,
) -> Ret<()> {
    // A library can itself use inherited implementations. Include both tables.
    for addr in sto.library.as_list().iter().chain(sto.inherit.as_list()) {
        if seen.insert(*addr) {
            if pending.len() >= limit {
                return Err(errf!("inherited dependency count exceeds {}", limit));
            }
            pending.push(*addr);
        }
    }
    Ok(())
}

fn duplicate_parent_hook(parent_hooks: &[Vec<u8>]) -> Option<String> {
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

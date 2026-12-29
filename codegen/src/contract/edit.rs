//! Merge an update into a stored contract and revalidate the result.

use super::admission::{
    check_content_with_actions, checked_bytes, verify_user_func_code_with_actions,
};
use super::{AbstCall, ContractAbstCallList, ContractEdit, ContractSto, ContractUserFuncList};
use field::Uint2;
use std::collections::HashSet;
use vmwire::itr_err_fmt;
use vmwire::rt::{Bytecode, ItrErr, ItrErrCode, SpaceCap, VmrtErr, VmrtRes};

fn list_replace<T>(list: &mut [T], idx: usize, value: T, err: ItrErrCode) -> VmrtErr {
    if idx >= list.len() {
        return Err(ItrErr::code(err));
    }
    list[idx] = value;
    Ok(())
}

fn merge_abst_funcs(dst: &mut ContractAbstCallList, src: &ContractAbstCallList) -> VmrtRes<bool> {
    let mut edit = false;
    for func in src.as_list() {
        let mut replaced = false;
        for item in dst.as_mut() {
            if item.sign == func.sign {
                *item = func.clone();
                replaced = true;
                edit = true;
                break;
            }
        }
        if !replaced {
            dst.push(func.clone())
                .map_err(|e| ItrErr::new(ItrErrCode::ContractUpgradeErr, &e.msg))?;
        }
    }
    Ok(edit)
}

fn merge_user_funcs(dst: &mut ContractUserFuncList, src: &ContractUserFuncList) -> VmrtRes<bool> {
    let mut edit = false;
    for func in src.as_list() {
        let mut replaced = false;
        for item in dst.as_mut() {
            if item.sign == func.sign {
                *item = func.clone();
                replaced = true;
                edit = true;
                break;
            }
        }
        if !replaced {
            dst.push(func.clone())
                .map_err(|e| ItrErr::new(ItrErrCode::ContractUpgradeErr, &e.msg))?;
        }
    }
    Ok(edit)
}

/// Apply an update edit in memory. Returns whether
/// the edit structurally changed the contract (replaced functions or
/// slot replacements) as opposed to a purely additive one.
pub fn apply_edit(
    sto: &mut ContractSto,
    edit: &ContractEdit,
    height: u64,
    cap: &SpaceCap,
    policy: &chain_policy::ChainPolicy,
) -> VmrtRes<bool> {
    apply_edit_with_actions(sto, edit, height, cap, &mut |_, _| Ok(()), policy)
}

pub fn apply_edit_with_actions(
    sto: &mut ContractSto,
    edit: &ContractEdit,
    height: u64,
    cap: &SpaceCap,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
    policy: &chain_policy::ChainPolicy,
) -> VmrtRes<bool> {
    let old_rev = sto.metas.revision.uint();
    let Some(next_rev) = old_rev.checked_add(1) else {
        return itr_err_fmt!(ItrErrCode::ContractError, "contract revision overflow");
    };
    if edit.new_revision.uint() != next_rev {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "contract revision mismatch: requested new_revision {} but next revision must be {}",
            edit.new_revision.uint(),
            next_rev
        );
    }

    // Inheritance is fixed at deployment. Keep the encoded edit fields.
    if edit.inherit_add.length() > 0 || edit.inherit_replace_at.length() > 0 {
        return itr_err_fmt!(
            ItrErrCode::InheritError,
            "contract inherit cannot be changed after deployment"
        );
    }

    let edit_empty = edit.inherit_add.length() == 0
        && edit.inherit_replace_at.length() == 0
        && edit.library_add.length() == 0
        && edit.library_replace_at.length() == 0
        && edit.abstcalls.length() == 0
        && edit.userfuncs.length() == 0
        && edit.calcfuncs.length() == 0;
    if edit_empty {
        return itr_err_fmt!(ItrErrCode::ContractError, "contract edit is empty");
    }
    let mut did_change = false;

    ContractSto::reject_calcfuncs(edit.calcfuncs.length())?;

    let inh_len = sto.inherit.length();
    let lib_len = sto.library.length();

    if edit.inherit_replace_at.length() > 0 {
        did_change = true;
        let mut idxs = HashSet::new();
        for r in edit.inherit_replace_at.as_list() {
            r.addr
                .check(policy)
                .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            let idx = r.idx.uint() as usize;
            if !idxs.insert(r.idx.uint()) {
                return itr_err_fmt!(
                    ItrErrCode::InheritError,
                    "inherit replace index already exists"
                );
            }
            if idx >= inh_len {
                return itr_err_fmt!(ItrErrCode::InheritError, "inherit replace index overflow");
            }
            list_replace(sto.inherit.as_mut(), idx, r.addr, ItrErrCode::InheritError)?;
        }
    }

    if edit.library_replace_at.length() > 0 {
        did_change = true;
        let mut idxs = HashSet::new();
        for r in edit.library_replace_at.as_list() {
            r.addr
                .check(policy)
                .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
            let idx = r.idx.uint() as usize;
            if !idxs.insert(r.idx.uint()) {
                return itr_err_fmt!(
                    ItrErrCode::LibraryError,
                    "library replace index already exists"
                );
            }
            if idx >= lib_len {
                return itr_err_fmt!(ItrErrCode::LibraryError, "library replace index overflow");
            }
            list_replace(sto.library.as_mut(), idx, r.addr, ItrErrCode::LibraryError)?;
        }
    }

    if sto.inherit.length() + edit.inherit_add.length() > cap.inherit {
        return itr_err_fmt!(ItrErrCode::InheritError, "inherit number overflow");
    }
    if sto.library.length() + edit.library_add.length() > cap.library {
        return itr_err_fmt!(ItrErrCode::LibraryError, "library link number overflow");
    }

    if edit.inherit_add.length() > 0 {
        for a in edit.inherit_add.as_list() {
            a.check(policy)
                .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
        }
        for a in edit.inherit_add.as_list() {
            sto.inherit
                .push(*a)
                .map_err(|e| ItrErr::new(ItrErrCode::InheritError, &e.msg))?;
        }
    }
    if edit.library_add.length() > 0 {
        for a in edit.library_add.as_list() {
            a.check(policy)
                .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
        }
        for a in edit.library_add.as_list() {
            sto.library
                .push(*a)
                .map_err(|e| ItrErr::new(ItrErrCode::LibraryError, &e.msg))?;
        }
    }

    if edit.abstcalls.length() > 0 {
        did_change = true;
        let mut seen = HashSet::new();
        for a in edit.abstcalls.as_list() {
            if a.sign[0] == AbstCall::Construct.as_u8() {
                return itr_err_fmt!(
                    ItrErrCode::ContractUpgradeErr,
                    "contract update cannot carry Construct abstcall"
                );
            }
            if !seen.insert(a.sign[0]) {
                return itr_err_fmt!(
                    ItrErrCode::ContractUpgradeErr,
                    "abstcall sign already exists in edit"
                );
            }
        }
        for a in edit.abstcalls.as_list() {
            a.check(height)?;
            AbstCall::check(a.sign[0])?;
            checked_bytes(cap, &a.code_stuff, check_action)?;
        }
        merge_abst_funcs(&mut sto.abstcalls, &edit.abstcalls)?;
    }

    if edit.userfuncs.length() > 0 {
        let mut seen = HashSet::new();
        for a in edit.userfuncs.as_list() {
            let key: [u8; 4] = a.sign.into_array();
            if !seen.insert(key) {
                return itr_err_fmt!(
                    ItrErrCode::ContractUpgradeErr,
                    "userfunc sign already exists in edit"
                );
            }
        }
        for a in edit.userfuncs.as_list() {
            a.check(height)?;
            verify_user_func_code_with_actions(cap, a, check_action)?;
        }
        if merge_user_funcs(&mut sto.userfuncs, &edit.userfuncs)? {
            did_change = true;
        }
    }

    sto.metas.revision = Uint2::from(next_rev);
    check_content_with_actions(sto, height, cap, check_action, policy)?;
    Ok(did_change)
}

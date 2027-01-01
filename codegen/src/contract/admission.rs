//! Verify code for its engine and check the contract as a whole.

use super::{AbstCall, ContractSto, ContractUserFunc};
use std::borrow::Cow;
use std::collections::HashSet;
use vmwire::itr_err_fmt;
use vmwire::rt::verify::VerifyEntryStack;
use vmwire::rt::{
    calc, verify, Bytecode, CodeStuff, CodeType, FuncArgvTypes, ItrErr, ItrErrCode, SpaceCap,
    ValueTy, VmrtErr, VmrtRes,
};

/// Borrow VM bytecode and compile IR for verification or call-site scanning.
/// A contract function receives a packed argument. Borrowed bytecode
/// still requires verification before execution.
pub fn executable_bytes(ctype: CodeType, data: &[u8]) -> VmrtRes<Cow<'_, [u8]>> {
    match ctype {
        CodeType::Bytecode => Ok(Cow::Borrowed(data)),
        CodeType::IRNode => {
            crate::convert_ir_to_runtime_bytecode_with_entry(data, VerifyEntryStack::Argv)
                .map(Cow::Owned)
        }
        CodeType::RV64IM => itr_err_fmt!(
            ItrErrCode::CodeTypeError,
            "calc code type is only valid on contract user functions"
        ),
    }
}

pub(super) fn convert_and_verify<'a>(
    cap: &SpaceCap,
    ctype: CodeType,
    data: &'a [u8],
    entry: VerifyEntryStack,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Cow<'a, [u8]>> {
    let bytecodes = match ctype {
        CodeType::IRNode => Cow::Owned(crate::generate_stored(data, entry)?),
        _ => executable_bytes(ctype, data)?,
    };
    if bytecodes.len() > cap.function_size {
        return itr_err_fmt!(
            ItrErrCode::CodeTooLong,
            "code is {} bytes, over this chain's function cap of {} bytes \
             (SpaceCap::function_size)",
            bytecodes.len(),
            cap.function_size
        );
    }
    if ctype == CodeType::IRNode {
        verify::verify_ir_bytecodes_with_actions(&bytecodes, cap.value_size, check_action)?;
    } else {
        verify::verify_bytecodes_for_cap_with_actions(&bytecodes, cap.value_size, check_action)?;
    }
    Ok(bytecodes)
}

/// Convert one code payload to executable bytecode and verify it against
/// the function cap.
pub fn convert_and_check(cap: &SpaceCap, code_stuff: &CodeStuff) -> VmrtRes<Vec<u8>> {
    convert_and_check_with_actions(cap, code_stuff, &mut |_, _| Ok(()))
}

/// Convert and verify a code payload against the chain's host catalog.
pub fn convert_and_check_with_actions(
    cap: &SpaceCap,
    code_stuff: &CodeStuff,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    checked_bytes(cap, code_stuff, check_action).map(Cow::into_owned)
}

pub(super) fn checked_bytes<'a>(
    cap: &SpaceCap,
    stuff: &'a CodeStuff,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Cow<'a, [u8]>> {
    convert_and_verify(
        cap,
        stuff.parse_conf()?.code_type(),
        &stuff.data,
        VerifyEntryStack::Argv,
        check_action,
    )
}

pub(super) fn reject_calc_image(len: usize, cap: &SpaceCap) -> VmrtErr {
    // One rule, shared with the calc packers: the encoded container is
    // admitted under `calc_image_max` (also capped by the u16 body prefix).
    calc::reject_image_len(len, cap)
}

pub(super) fn reject_calc_hvm_io(c: &calc::container::CalcContainer, cap: &SpaceCap) -> VmrtErr {
    if c.input_max as usize > cap.call_data_size {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "calcfunc input_max exceeds call_data_size"
        );
    }
    if c.output_max as usize > cap.value_size {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "calcfunc output_max exceeds HVM value_size"
        );
    }
    Ok(())
}

pub(super) fn check_rv64im_pmdf(pmdf: &FuncArgvTypes) -> VmrtErr {
    let params = pmdf
        .param_types()
        .map_err(|e| ItrErr::new(ItrErrCode::ContractError, &e.1))?;
    match params.as_slice() {
        [] | [ValueTy::Bytes] => {}
        _ => {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "calc pmdf params must be empty or one bytes"
            );
        }
    }
    match pmdf
        .output_type()
        .map_err(|e| ItrErr::new(ItrErrCode::ContractError, &e.1))?
    {
        None | Some(ValueTy::Bytes) => Ok(()),
        _ => itr_err_fmt!(
            ItrErrCode::ContractError,
            "calc pmdf output must be none or bytes"
        ),
    }
}

/// User-function code verification incl. the calc record rules (old
/// `verify_user_func_code`).
pub fn verify_user_func_code(cap: &SpaceCap, func: &ContractUserFunc) -> VmrtErr {
    verify_user_func_code_with_actions(cap, func, &mut |_, _| Ok(()))
}

pub(super) fn verify_user_func_code_with_actions(
    cap: &SpaceCap,
    func: &ContractUserFunc,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtErr {
    let ctype = func.code_stuff.parse_conf()?.code_type();
    let data = &func.code_stuff.data;
    match ctype {
        CodeType::Bytecode | CodeType::IRNode => {
            convert_and_verify(cap, ctype, data, VerifyEntryStack::Argv, check_action).map(|_| ())
        }
        CodeType::RV64IM => {
            if func.fncnf[0] != 0 {
                return itr_err_fmt!(
                    ItrErrCode::ContractError,
                    "calc function cannot be external"
                );
            }
            reject_calc_image(data.len(), cap)?;
            let (c, _used) = calc::container::CalcContainer::decode(data).map_err(|e| {
                ItrErr::new(
                    ItrErrCode::ContractError,
                    &format!("calcfunc container: {}", e.1),
                )
            })?;
            reject_calc_hvm_io(&c, cap)?;
            check_rv64im_pmdf(&func.pmdf)?;
            calc::verify::verify_container_with_cap(&c, cap).map_err(|e| {
                ItrErr::new(
                    ItrErrCode::ContractError,
                    &format!("calcfunc verify: {}", e.1),
                )
            })?;
            Ok(())
        }
    }
}

/// Validate deployed and updated contract data.
pub fn check_content(
    sto: &ContractSto,
    height: u64,
    cap: &SpaceCap,
    policy: &chain_policy::ChainPolicy,
) -> VmrtErr {
    check_content_with_actions(sto, height, cap, &mut |_, _| Ok(()), policy)
}

pub fn check_content_with_actions(
    sto: &ContractSto,
    height: u64,
    cap: &SpaceCap,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
    policy: &chain_policy::ChainPolicy,
) -> VmrtErr {
    sto.metas.check(height)?;
    if sto.morextend.uint() != 0 {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "morextend reserved, must be zero"
        );
    }
    if sto.size() > cap.contract_size {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "contract size overflow, max {}",
            cap.contract_size
        );
    }
    ContractSto::reject_calcfuncs(sto.calcfuncs.length())?;
    if sto.inherit.length() > cap.inherit {
        return itr_err_fmt!(ItrErrCode::InheritError, "inherit number overflow");
    }
    if sto.library.length() > cap.library {
        return itr_err_fmt!(ItrErrCode::LibraryError, "library link number overflow");
    }

    let mut inhset = HashSet::new();
    for a in sto.inherit.as_list() {
        a.check(policy)
            .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
        if !inhset.insert(*a) {
            return itr_err_fmt!(ItrErrCode::InheritError, "inherit already exists");
        }
    }
    let mut libset = HashSet::new();
    for a in sto.library.as_list() {
        a.check(policy)
            .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))?;
        if !libset.insert(*a) {
            return itr_err_fmt!(ItrErrCode::LibraryError, "library already exists");
        }
    }

    let mut abst_seen = HashSet::new();
    for a in sto.abstcalls.as_list() {
        if !abst_seen.insert(a.sign[0]) {
            return itr_err_fmt!(ItrErrCode::ContractError, "abstcall sign already exists");
        }
        a.check(height)?;
        AbstCall::check(a.sign[0])?;
        checked_bytes(cap, &a.code_stuff, check_action)?;
    }

    let mut user_seen = HashSet::new();
    for a in sto.userfuncs.as_list() {
        let key: [u8; 4] = a.sign.into_array();
        if !user_seen.insert(key) {
            return itr_err_fmt!(ItrErrCode::ContractError, "userfunc sign already exists");
        }
        a.check(height)?;
        verify_user_func_code_with_actions(cap, a, check_action)?;
    }

    Ok(())
}

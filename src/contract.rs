//! Contract runtime facade over the vmwire admission core: the deploy /
//! update admission (convert, verify, check, apply_edit) lives in
//! `vmwire::rt::contract` (wire-adjacent, no hvm-only inputs); this module
//! is the hvm-side seam for the executing chain, including the loaded
//! object lookup helpers and the deploy charge accounting, ported from
//! `old/vm/src/action/contract_exec.rs` (the parts that do not need the
//! chain-side storage-fee boundary, which stays with the engine, E-T2).

pub use crate::rt::contract::{
    check_contract_self_reference, code_conf_bytecode, convert_and_check, fn_conf_is_external,
    load_contract, lookup_abst, lookup_user, ContractObj, FnObj,
};

use crate::rt::{ContractSto, ItrErrCode, VmrtErr};

/// Old `CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES`: stable protocol accounting
/// overhead for creating a new contract object.
pub const CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES: usize = 64;

/// Billable bytes for a deployment (old `contract_deploy_charge_bytes`).
pub fn contract_deploy_charge_bytes(contract: &ContractSto) -> usize {
    contract.size() + CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES
}

/// Deploy admission (old `contract.check(...)`): thin alias keeping the
/// hvm-facing name.
pub fn contract_check(sto: &ContractSto, height: u64, cap: &crate::rt::SpaceCap) -> VmrtErr {
    sto.check_content(height, cap)
}

/// Update admission + in-memory apply (old `apply_edit`): thin alias.
pub fn contract_apply_edit(
    sto: &mut ContractSto,
    edit: &crate::rt::ContractEdit,
    height: u64,
    cap: &crate::rt::SpaceCap,
) -> crate::rt::VmrtRes<bool> {
    sto.apply_edit(edit, height, cap)
}

/// The retired calcfuncs record must be empty at every boundary.
pub fn reject_calcfuncs(len: usize) -> VmrtErr {
    let _ = ItrErrCode::NeverError;
    ContractSto::reject_calcfuncs(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rt::{
        AbstCall, CodeStuff, ContractEdit, ContractUserFunc, ContractUserFuncList, SpaceCap,
        FN_CONF_EXTERNAL,
    };
    use field::{BytesW2, Fixed1, Fixed3, Fixed4, Uint1, Uint2};

    fn cap() -> SpaceCap {
        SpaceCap::new(0)
    }

    fn code_stuff(bytes: &[u8]) -> CodeStuff {
        CodeStuff {
            conf: Uint1::from(0u8),
            data: BytesW2::from(bytes.to_vec()).unwrap(),
        }
    }

    fn user_func(sign: [u8; 4], body: &[u8]) -> ContractUserFunc {
        ContractUserFunc {
            sign: Fixed4::from(sign),
            mark: Fixed3::default(),
            fncnf: Fixed1::from([0u8]),
            pmdf: crate::rt::FuncArgvTypes::from_types(None, vec![]).unwrap(),
            code_stuff: code_stuff(body),
        }
    }

    fn sto_with(body: &[u8]) -> ContractSto {
        let mut s = ContractSto::default();
        s.userfuncs.push(user_func([1, 2, 3, 4], body)).unwrap();
        s
    }

    /// Deploy admission: a well-formed bytecode function passes; empty,
    /// non-terminal and duplicate-sign records reject with the old codes.
    #[test]
    fn deploy_check_paths() {
        let cap = cap();
        let sto = sto_with(&[0x24, 0xee]);
        assert!(contract_check(&sto, 100, &cap).is_ok());

        let sto = sto_with(&[]);
        assert_eq!(contract_check(&sto, 100, &cap).unwrap_err().0, ItrErrCode::CodeEmpty);

        let sto = sto_with(&[0x24, 0x24]);
        assert_eq!(contract_check(&sto, 100, &cap).unwrap_err().0, ItrErrCode::CodeNotWithEnd);

        let mut sto = sto_with(&[0x24, 0xee]);
        sto.userfuncs
            .push(user_func([1, 2, 3, 4], &[0xee]))
            .unwrap();
        assert_eq!(contract_check(&sto, 100, &cap).unwrap_err().0, ItrErrCode::ContractError);
    }

    /// IRNode bodies compile and verify at admission; malformed IR still
    /// rejects through the old parser/verifier codes, and a malformed RV64IM
    /// calc container rejects at container decode.
    #[test]
    fn ir_and_calc_verification() {
        let cap = cap();
        // Raw IR stream: CU8(P0), END -> compiled runtime bytecode verifies.
        let mut sto = ContractSto::default();
        let mut f = user_func([9, 9, 9, 9], &[0x30, 0x24, 0xef]);
        f.code_stuff.conf = Uint1::from(1u8);
        sto.userfuncs.push(f).unwrap();
        assert!(
            contract_check(&sto, 100, &cap).is_ok(),
            "IRNode body must compile and verify"
        );

        // Malformed IR (unknown opcode) rejects with the old InstInvalid code.
        let mut sto = ContractSto::default();
        let mut f = user_func([9, 9, 9, 8], &[0x01]);
        f.code_stuff.conf = Uint1::from(1u8);
        sto.userfuncs.push(f).unwrap();
        let e = contract_check(&sto, 100, &cap).unwrap_err();
        assert_eq!(e.0, ItrErrCode::InstInvalid);
        assert!(e.1.contains("bytecode 0x01 is invalid"), "got {}", e.1);

        let mut sto = ContractSto::default();
        let mut f = user_func([8, 8, 8, 8], &[0xee]);
        f.code_stuff.conf = Uint1::from(2u8);
        sto.userfuncs.push(f).unwrap();
        let e = contract_check(&sto, 100, &cap).unwrap_err();
        assert_eq!(e.0, ItrErrCode::ContractError);
        assert!(e.1.contains("calcfunc container"), "got {}", e.1);
    }

    /// Update flow: revision must be exactly old+1; a same-sign userfunc
    /// replacement is a Change, an additive append is not.
    #[test]
    fn apply_edit_semantics() {
        let cap = cap();
        let mut sto = sto_with(&[0x24, 0xee]);

        let edit = ContractEdit {
            new_revision: Uint2::from(5),
            inherit_add: Default::default(),
            inherit_replace_at: Default::default(),
            library_add: Default::default(),
            library_replace_at: Default::default(),
            abstcalls: Default::default(),
            userfuncs: ContractUserFuncList::from(vec![user_func([5, 5, 5, 5], &[0xee])]).unwrap(),
            calcfuncs: Default::default(),
        };
        let e = contract_apply_edit(&mut sto, &edit, 100, &cap).unwrap_err();
        assert!(e.1.contains("revision mismatch"));

        let edit = ContractEdit {
            new_revision: Uint2::from(1),
            inherit_add: Default::default(),
            inherit_replace_at: Default::default(),
            library_add: Default::default(),
            library_replace_at: Default::default(),
            abstcalls: Default::default(),
            userfuncs: ContractUserFuncList::from(vec![user_func([5, 5, 5, 5], &[0xee])]).unwrap(),
            calcfuncs: Default::default(),
        };
        let changed = contract_apply_edit(&mut sto, &edit, 100, &cap).unwrap();
        assert!(!changed, "fresh sign is an Append");
        assert_eq!(sto.userfuncs.length(), 2);
        assert_eq!(sto.metas.revision.uint(), 1);

        let edit = ContractEdit {
            new_revision: Uint2::from(2),
            inherit_add: Default::default(),
            inherit_replace_at: Default::default(),
            library_add: Default::default(),
            library_replace_at: Default::default(),
            abstcalls: Default::default(),
            userfuncs: ContractUserFuncList::from(vec![user_func([5, 5, 5, 5], &[0x24, 0xee])])
                .unwrap(),
            calcfuncs: Default::default(),
        };
        let changed = contract_apply_edit(&mut sto, &edit, 100, &cap).unwrap();
        assert!(changed, "same sign selects Change");
        assert_eq!(sto.userfuncs.length(), 2, "replaced in place");
        assert_eq!(sto.metas.revision.uint(), 2);

        // An empty edit rejects.
        let edit = ContractEdit {
            new_revision: Uint2::from(3),
            inherit_add: Default::default(),
            inherit_replace_at: Default::default(),
            library_add: Default::default(),
            library_replace_at: Default::default(),
            abstcalls: Default::default(),
            userfuncs: Default::default(),
            calcfuncs: Default::default(),
        };
        let e = contract_apply_edit(&mut sto, &edit, 100, &cap).unwrap_err();
        assert!(e.1.contains("contract edit is empty"));
    }

    /// Loading indexes functions by selector/sign; the external bit reads.
    #[test]
    fn load_contract_indexes() {
        let cap = cap();
        let sto = sto_with(&[0x24, 0xee]);
        let obj = load_contract(&sto, &cap).unwrap();
        let f = lookup_user(&obj, [1, 2, 3, 4]).expect("user func indexed");
        assert_eq!(f.codes.as_slice(), &[0x24, 0xee]);
        assert!(!f.is_external());
        assert!(lookup_abst(&obj, AbstCall::Construct).is_none());
        assert!(fn_conf_is_external(FN_CONF_EXTERNAL));
        assert!(!fn_conf_is_external(0));
        assert_eq!(code_conf_bytecode(), 0);
    }

    /// Charge bytes: record size + the fixed 64-byte overhead; the retired
    /// record check stays available.
    #[test]
    fn deploy_charge_bytes_and_reserved_record() {
        let sto = sto_with(&[0x24, 0xee]);
        assert_eq!(contract_deploy_charge_bytes(&sto), sto.size() + 64);
        assert!(reject_calcfuncs(0).is_ok());
        assert!(reject_calcfuncs(1).is_err());
    }
}

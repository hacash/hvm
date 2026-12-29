//! Resolve statically known call targets before admitting a contract.

use super::admission::Admission;
use super::resolve::{check_call_access, find_user_function, CallAccessError};
use super::{fn_conf_is_external, library_table};
use field::Address;
use sys::ToHex as _;
use sys::{errf, Error, Ret};
use vmwire::rt::contract::ContractSto;
use vmwire::rt::{
    decode_user_call_site, Bytecode, CallSpec, CodeStuff, CodeType, ContractAddress, FnSign,
};

impl Admission<'_> {
    /// Resolve calls against the contract being stored. Compile IR before scanning.
    /// RV64IM bodies contain no VM call sites.
    pub(super) fn check_static_call_targets(&self, policy: &chain_policy::ChainPolicy) -> Ret<()> {
        let libraries = library_table(self.root);
        let check_body = |stuff: &CodeStuff, tag: String, user: bool| -> Ret<()> {
            let ctype = stuff.parse_conf()?.code_type();
            if ctype == CodeType::RV64IM {
                if user {
                    return Ok(());
                }
                return Err(errf!(
                    "calc code type is only valid on contract user functions"
                ));
            }
            let codes = hvm_codegen::contract::executable_bytes(ctype, &stuff.data)?;
            scan_call_sites(&codes, |inst, params| {
                let call = decode_user_call_site(inst, params).map_err(Error::from)?;
                self.check_call_target(&libraries, &tag, &call, policy)
            })
        };
        for f in self.root.userfuncs.as_list() {
            check_body(&f.code_stuff, format!("userfn 0x{}", f.sign.to_hex()), true)?;
        }
        for f in self.root.abstcalls.as_list() {
            check_body(&f.code_stuff, format!("abstcall {}", f.sign[0]), false)?;
        }
        Ok(())
    }

    /// Check visibility and effect permissions on the resolved target.
    fn check_call_target(
        &self,
        libraries: &[Address],
        tag: &str,
        call: &CallSpec,
        policy: &chain_policy::ChainPolicy,
    ) -> Ret<()> {
        let sign = call.selector();
        let anchor = call
            .resolve_anchor_from(Some(self.address), Some(self.address), libraries, policy)
            .map_err(|e| Error::fault(format!("{}: {:?}", tag, e)))?;
        if call.lib_index().is_some() {
            let _ = self.load(&anchor, "lookup")?;
        }
        let inherited;
        let parents: &[ContractAddress] = if call.needs_inherit_chain() {
            inherited = self.load(&anchor, "inherit")?;
            inherited.inherit.as_list()
        } else {
            &[]
        };
        let found = find_user_function(call, anchor, parents, |owner, selector| -> Ret<_> {
            let sto = self.load(&owner, "lookup")?;
            Ok(contract_userfn_meta(&sto, &selector).map(|meta| (owner, meta)))
        })?;
        let Some((owner, meta)) = found else {
            return Err(errf!(
                "{}: call target function 0x{} not found",
                tag,
                sign.to_hex()
            ));
        };
        match check_call_access(call, meta.is_external, meta.is_rv64im) {
            Ok(()) => Ok(()),
            Err(CallAccessError::NotExternal) => Err(errf!(
                "{}: target function 0x{} resolved in {} is not external",
                tag,
                sign.to_hex(),
                owner.to_readable()
            )),
            Err(CallAccessError::RequiresPure) => Err(errf!(
                "{}: rv64im function 0x{} resolved in {} requires pure call",
                tag,
                sign.to_hex(),
                owner.to_readable()
            )),
        }
    }
}

/// Only bytecode and IR functions can carry the external visibility flag.
#[derive(Clone, Copy)]
struct UserfnMeta {
    is_external: bool,
    is_rv64im: bool,
}

fn contract_userfn_meta(contract: &ContractSto, sign: &FnSign) -> Option<UserfnMeta> {
    let f = contract
        .userfuncs
        .as_list()
        .iter()
        .find(|f| f.sign.into_array() == *sign)?;
    let is_rv64im = f
        .code_stuff
        .parse_conf()
        .is_ok_and(|c| c.code_type() == CodeType::RV64IM);
    Some(UserfnMeta {
        is_external: !is_rv64im && fn_conf_is_external(f.fncnf[0]),
        is_rv64im,
    })
}

/// Visit calls without interpreting bytes in a PBUF/PBUFL payload.
fn scan_call_sites(codes: &[u8], mut check: impl FnMut(Bytecode, &[u8]) -> Ret<()>) -> Ret<()> {
    for inst in vmwire::rt::bytecode::instructions(codes) {
        let inst = inst.map_err(Error::from)?;
        if inst.opcode.is_user_call_inst() {
            check(inst.opcode, inst.operands)?;
        }
    }
    Ok(())
}

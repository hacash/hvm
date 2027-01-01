//! Load executable functions and cache compiled IR without changing wire bytes.

use super::admission::{
    check_rv64im_pmdf, convert_and_verify, reject_calc_hvm_io, reject_calc_image,
};
use super::{fn_conf_is_external, AbstCall, ContractSto};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use vmwire::itr_err_fmt;
use vmwire::rt::verify::VerifyEntryStack;
use vmwire::rt::{
    calc, Bytecode, CodePkg, CodeType, ContractAddress, FnSign, FuncArgvTypes, ItrErr, ItrErrCode,
    SpaceCap, VmrtErr, VmrtRes,
};

#[derive(Debug)]
struct Compiled {
    entry: VerifyEntryStack,
    bytes: Arc<Vec<u8>>,
}

impl Compiled {
    fn covers(&self, requested: VerifyEntryStack) -> bool {
        use VerifyEntryStack::*;
        // An extra unknown prefix preserves input windows and equal-height
        // joins. Limit this shortcut to VM-sized stacks. Synthetic large
        // heights must still go through checked stack arithmetic.
        self.entry == requested
            || match (self.entry, requested) {
                (Empty | Argv, OptionalArgv) | (Empty, Argv) => true,
                (Empty | Argv, Shared(n)) => (1..=SpaceCap::new(0).stack_slot).contains(&n),
                _ => false,
            }
    }
}

/// Original function data, execution metadata and reusable native or VM code.
#[derive(Debug, Clone)]
pub struct FnObj<K = calc::verify::VerifiedKernel> {
    pub confs: u8,
    pub agvty: Option<FuncArgvTypes>,
    /// Engine selector of the raw `codes` payload.
    pub ctype: CodeType,
    /// Original payload. IR fees depend on this length, even on cache hits.
    pub codes: Arc<Vec<u8>>,
    /// May be initialized during admission or on first use.
    compiled: Arc<OnceLock<Compiled>>,
    /// Backend representation of a verified RV64IM kernel.
    rv64im: Option<Arc<K>>,
}

impl<K> FnObj<K> {
    /// Keep a decoded package with deferred code generation.
    pub fn create(fncnf: u8, pkg: CodePkg, agvty: Option<FuncArgvTypes>) -> VmrtRes<Self> {
        let ctype = pkg.code_type()?;
        Ok(Self::plain(ctype, pkg.data, fncnf, agvty))
    }

    /// Validate and prepare an HVM function as a single operation. Callers
    /// supply only its source bytes. The cache always matches those bytes.
    pub fn prepare(
        fncnf: u8,
        pkg: CodePkg,
        agvty: Option<FuncArgvTypes>,
        cap: &SpaceCap,
        check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
    ) -> VmrtRes<Self> {
        Self::prepare_with_entry(fncnf, pkg, agvty, cap, VerifyEntryStack::Argv, check_action)
    }

    /// Verify an entry point with its actual initial operand stack.
    pub fn prepare_with_entry(
        fncnf: u8,
        pkg: CodePkg,
        agvty: Option<FuncArgvTypes>,
        cap: &SpaceCap,
        entry: VerifyEntryStack,
        check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
    ) -> VmrtRes<Self> {
        let ctype = pkg.code_type()?;
        let compiled = match convert_and_verify(cap, ctype, &pkg.data, entry, check_action)? {
            Cow::Borrowed(_) => None,
            Cow::Owned(bytes) => Some(bytes),
        };
        let obj = Self::plain(ctype, pkg.data, fncnf, agvty);
        if let Some(compiled) = compiled {
            let _ = obj.compiled.set(Compiled {
                entry,
                bytes: Arc::new(compiled),
            });
        }
        Ok(obj)
    }

    /// Attach an already verified kernel without decoding the package again.
    pub fn create_with_rv64im(
        fncnf: u8,
        pkg: CodePkg,
        agvty: Option<FuncArgvTypes>,
        rv64im: Arc<K>,
    ) -> VmrtRes<Self> {
        let ctype = pkg.code_type()?;
        if ctype != CodeType::RV64IM {
            return Err(ItrErr::code(ItrErrCode::CodeTypeError));
        }
        Ok(Self {
            confs: fncnf,
            agvty,
            ctype,
            codes: pkg.data.into(),
            compiled: Arc::new(OnceLock::new()),
            rv64im: Some(rv64im),
        })
    }

    /// Create a function from an unwrapped payload.
    pub fn plain(
        ctype: CodeType,
        codes: impl Into<Arc<Vec<u8>>>,
        confs: u8,
        agvty: Option<FuncArgvTypes>,
    ) -> Self {
        Self {
            confs,
            agvty,
            ctype,
            codes: codes.into(),
            compiled: Arc::new(OnceLock::new()),
            rv64im: None,
        }
    }

    /// Whether the function is externally callable.
    pub fn is_external(&self) -> bool {
        fn_conf_is_external(self.confs)
    }

    pub fn is_irnode(&self) -> bool {
        matches!(self.ctype, CodeType::IRNode)
    }

    pub fn is_rv64im(&self) -> bool {
        matches!(self.ctype, CodeType::RV64IM)
    }

    /// Verified calc kernel attached to this function, if any.
    pub fn rv64im_fn(&self) -> Option<&Arc<K>> {
        self.rv64im.as_ref()
    }

    /// Return VM code, filling the IR cache once. RV64 runs in its own engine.
    pub fn exec_bytecodes(&self) -> VmrtRes<Arc<Vec<u8>>> {
        self.exec_bytecodes_with_entry(VerifyEntryStack::OptionalArgv)
    }

    pub fn exec_bytecodes_with_entry(&self, entry: VerifyEntryStack) -> VmrtRes<Arc<Vec<u8>>> {
        match self.ctype {
            CodeType::RV64IM => Err(ItrErr::code(ItrErrCode::CodeTypeError)),
            CodeType::Bytecode => Ok(self.codes.clone()),
            CodeType::IRNode => {
                if let Some(cached) = self.compiled.get().filter(|c| c.covers(entry)) {
                    return Ok(cached.bytes.clone());
                }
                let bytes = Arc::new(crate::convert_ir_to_runtime_bytecode_with_entry(
                    self.codes.as_slice(),
                    entry,
                )?);
                // Another entry may already be cached. Both have now
                // passed verification and produce identical bytes.
                let cached = self.compiled.get_or_init(|| Compiled { entry, bytes });
                Ok(cached.bytes.clone())
            }
        }
    }
}

/// Loaded contract and its executable functions.
#[derive(Debug, Clone)]
pub struct ContractObj<K = calc::verify::VerifiedKernel> {
    pub sto: ContractSto,
    /// Reserved-selector hooks by selector byte.
    pub abstfns: HashMap<u8, Arc<FnObj<K>>>,
    /// User functions by 4-byte signature.
    pub userfns: HashMap<FnSign, Arc<FnObj<K>>>,
}

/// Prepare all executable bodies while preserving the record used for gas
/// accounting. RV64 kernels can be verified without an execution backend.
pub fn load_contract(sto: &ContractSto, cap: &SpaceCap) -> VmrtRes<ContractObj> {
    load_contract_with(sto, cap, Ok)
}

/// Attach the caller's executable representation once per verified kernel.
pub fn load_contract_with<K>(
    sto: &ContractSto,
    cap: &SpaceCap,
    prepare_kernel: impl Fn(calc::verify::VerifiedKernel) -> VmrtRes<K>,
) -> VmrtRes<ContractObj<K>> {
    load_contract_from(Cow::Borrowed(sto), cap, prepare_kernel)
}

/// Keep the decoded ledger record when loading an owned contract.
pub fn load_contract_from<K>(
    sto: Cow<'_, ContractSto>,
    cap: &SpaceCap,
    prepare_kernel: impl Fn(calc::verify::VerifiedKernel) -> VmrtRes<K>,
) -> VmrtRes<ContractObj<K>> {
    ContractSto::reject_calcfuncs(sto.calcfuncs.length())?;
    let mut abstfns = HashMap::with_capacity(sto.abstcalls.length());
    for a in sto.abstcalls.as_list() {
        let pkg = CodePkg::try_from(&a.code_stuff)?;
        let obj = FnObj::prepare(a.fncnf[0], pkg, None, cap, &mut |_, _| Ok(()))?;
        abstfns.insert(a.sign[0], Arc::new(obj));
    }
    let mut userfns = HashMap::with_capacity(sto.userfuncs.length());
    for a in sto.userfuncs.as_list() {
        let pkg = CodePkg::try_from(&a.code_stuff)?;
        let obj = if pkg.code_type()? == CodeType::RV64IM {
            if a.fncnf[0] != 0 {
                return itr_err_fmt!(
                    ItrErrCode::ContractError,
                    "calc function cannot be external"
                );
            }
            reject_calc_image(pkg.data.len(), cap)?;
            let (c, _) = calc::container::CalcContainer::decode(&pkg.data)?;
            reject_calc_hvm_io(&c, cap)?;
            check_rv64im_pmdf(&a.pmdf)?;
            let built = prepare_kernel(calc::verify::VerifiedKernel::new(c, cap)?)?;
            FnObj::create_with_rv64im(a.fncnf[0], pkg, Some(a.pmdf.clone()), Arc::new(built))?
        } else {
            FnObj::prepare(a.fncnf[0], pkg, Some(a.pmdf.clone()), cap, &mut |_, _| {
                Ok(())
            })?
        };
        let sign: [u8; 4] = a.sign.into_array();
        userfns.insert(sign, Arc::new(obj));
    }
    Ok(ContractObj {
        sto: sto.into_owned(),
        abstfns,
        userfns,
    })
}

/// Reject direct references to the current contract.
pub fn check_contract_self_reference(
    root_addr: &ContractAddress,
    root_contract: &ContractSto,
) -> VmrtErr {
    let to_addr = root_addr.to_addr();
    if root_contract
        .inherit
        .as_list()
        .iter()
        .any(|a| a.to_addr() == to_addr)
    {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "contract cannot inherit itself {}",
            root_addr.to_readable()
        );
    }
    if root_contract
        .library
        .as_list()
        .iter()
        .any(|a| a.to_addr() == to_addr)
    {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "contract cannot link itself as library {}",
            root_addr.to_readable()
        );
    }
    Ok(())
}

/// Function lookup by reserved selector.
pub fn lookup_abst<K>(obj: &ContractObj<K>, sel: AbstCall) -> Option<Arc<FnObj<K>>> {
    obj.abstfns.get(&sel.as_u8()).cloned()
}

/// Function lookup by user signature.
pub fn lookup_user<K>(obj: &ContractObj<K>, sign: FnSign) -> Option<Arc<FnObj<K>>> {
    obj.userfns.get(&sign).cloned()
}

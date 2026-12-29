//! Consensus records shared by deployment, update and persistent storage.

use crate::itr_err_fmt;
use crate::rt::{
    CodeConf, CodeStuff, CodeType, ContractAddress, FuncArgvTypes, ItrErr, ItrErrCode, ValueTy,
    VmrtErr, VmrtRes,
};
use field::{
    Decode, Encode, Fixed1, Fixed2, Fixed3, Fixed4, Hash, ListW1, ListW2, Reader, Uint1, Uint2,
    Uint4, Uint8,
};
use sys::Ret;

pub type ContractAddrListW1 = ListW1<ContractAddress>;
pub type ContractAbstCallList = ListW1<ContractAbstCall>;
pub type ContractUserFuncList = ListW2<ContractUserFunc>;
pub type ContractCalcFuncList = ListW2<ContractCalcFunc>;
pub type ContractAddrReplaceAtList = ListW1<ContractAddrReplaceAt>;

/// Reserved abstract-call selector bytes (old `AbstCall`). The numbering IS
/// the one-byte sign of every `ContractSto.abstcalls` record (consensus
/// wire): `old/vm/src/rt/abst_call.rs` pins
/// Construct=0, Change=1, Append=2, Deferred=50, PermitHAC=55, PermitSAT=56,
/// PermitHACD=57, PermitAsset=58, PayableHAC=65, PayableSAT=66,
/// PayableHACD=67, PayableAsset=68.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AbstCall {
    Construct = 0,
    Change = 1,
    Append = 2,
    Deferred = 50,
    PermitHAC = 55,
    PermitSAT = 56,
    PermitHACD = 57,
    PermitAsset = 58,
    PayableHAC = 65,
    PayableSAT = 66,
    PayableHACD = 67,
    PayableAsset = 68,
}

impl AbstCall {
    /// The known reserved selector bytes (old `AbstCall::check` set).
    pub const ALL: [AbstCall; 12] = [
        AbstCall::Construct,
        AbstCall::Change,
        AbstCall::Append,
        AbstCall::Deferred,
        AbstCall::PermitHAC,
        AbstCall::PermitSAT,
        AbstCall::PermitHACD,
        AbstCall::PermitAsset,
        AbstCall::PayableHAC,
        AbstCall::PayableSAT,
        AbstCall::PayableHACD,
        AbstCall::PayableAsset,
    ];

    /// Spelling of a reserved FitSH hook.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Construct => "Construct",
            Self::Change => "Change",
            Self::Append => "Append",
            Self::Deferred => "Deferred",
            Self::PermitHAC => "PermitHAC",
            Self::PermitSAT => "PermitSAT",
            Self::PermitHACD => "PermitHACD",
            Self::PermitAsset => "PermitAsset",
            Self::PayableHAC => "PayableHAC",
            Self::PayableSAT => "PayableSAT",
            Self::PayableHACD => "PayableHACD",
            Self::PayableAsset => "PayableAsset",
        }
    }

    pub fn from_name(name: &str) -> VmrtRes<Self> {
        Self::ALL
            .into_iter()
            .find(|call| call.name() == name)
            .ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::AbstTypeError,
                    &format!("AbstCall name {name} not found"),
                )
            })
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parse a reserved selector byte (old `AbstCall::try_from_u8`).
    pub fn try_from_u8(v: u8) -> VmrtRes<Self> {
        Self::ALL
            .iter()
            .find(|c| c.as_u8() == v)
            .copied()
            .ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::AbstTypeError,
                    &format!("abstract call type 0x{v:02x} not found"),
                )
            })
    }

    /// Validation of one abstcall sign byte (old `AbstCall::check`).
    pub fn check(v: u8) -> VmrtErr {
        Self::try_from_u8(v).map(|_| ())
    }

    /// Selector is above the Deferred boundary (old `can_register_defer`):
    /// only Permit*/Payable* hooks may register deferred registrations.
    pub const fn can_register_defer(self) -> bool {
        self.as_u8() > AbstCall::Deferred.as_u8()
    }

    /// Declared parameter types (old `AbstCall::param_types`). Abstcall
    /// records carry no `pmdf`; this table is the fixed ABI of each hook.
    pub fn param_types(self) -> Vec<ValueTy> {
        use ValueTy::*;
        match self {
            AbstCall::Construct => vec![Bytes],
            AbstCall::Change | AbstCall::Append | AbstCall::Deferred => vec![],
            AbstCall::PermitHAC | AbstCall::PayableHAC => vec![Address, Bytes],
            AbstCall::PermitSAT | AbstCall::PayableSAT => vec![Address, U64],
            AbstCall::PermitHACD | AbstCall::PayableHACD => vec![Address, U32, Bytes],
            AbstCall::PermitAsset | AbstCall::PayableAsset => vec![Address, U64, U64],
        }
    }
}

// `FuncArgvTypes` lives in `func_argv.rs` (nibble-packed wire, verbatim
// old codec) and is re-exported from the `rt` module root.

/// Contract header record (old `ContractMeta`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractMeta {
    pub vrsn: Fixed1,
    pub revision: Uint2,
    pub mark: Fixed3,
    pub mext: Fixed4,
}

/// Abstract (reserved-selector) function record (old `ContractAbstCall`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractAbstCall {
    pub sign: Fixed1,
    pub mark: Fixed2,
    pub fncnf: Fixed1,
    pub code_stuff: CodeStuff,
}

/// User function record (old `ContractUserFunc`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractUserFunc {
    pub sign: Fixed4,
    pub mark: Fixed3,
    pub fncnf: Fixed1,
    pub pmdf: FuncArgvTypes,
    pub code_stuff: CodeStuff,
}

/// Permanently retired wire record, kept only for codec stability — it will
/// never be activated. Calc kernels are `ContractUserFunc` values whose
/// `code_stuff` uses `CodeType::RV64IM`; `ContractSto.calcfuncs` must stay
/// empty forever.
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractCalcFunc {
    pub sign: Fixed4,
    pub mark: Fixed1,
    pub fncnf: Fixed1,
    pub code_stuff: CodeStuff,
}

/// Library/inherit slot replacement entry (old `ContractAddrReplaceAt`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractAddrReplaceAt {
    pub idx: Uint1,
    pub addr: ContractAddress,
}

/// Contract update payload (old `ContractEdit`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractEdit {
    pub new_revision: Uint2,
    pub inherit_add: ContractAddrListW1,
    pub inherit_replace_at: ContractAddrReplaceAtList,
    pub library_add: ContractAddrListW1,
    pub library_replace_at: ContractAddrReplaceAtList,
    pub abstcalls: ContractAbstCallList,
    pub userfuncs: ContractUserFuncList,
    pub calcfuncs: ContractCalcFuncList,
}

/// The contract object: tx payload of a deploy AND the persistent state
/// record at state namespace 0xc9 (old `ContractSto`).
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct ContractSto {
    pub metas: ContractMeta,
    pub inherit: ContractAddrListW1,
    pub library: ContractAddrListW1,
    pub abstcalls: ContractAbstCallList,
    pub userfuncs: ContractUserFuncList,
    pub calcfuncs: ContractCalcFuncList,
    pub morextend: Uint8,
}

/// Content commitment of the stored contract object (old `ContractEdition`),
/// the state record at namespace 0xca.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractEdition {
    pub revision: Uint2,
    pub raw_size: Uint4,
    pub hash: Hash,
}

impl Encode for ContractEdition {
    fn size(&self) -> usize {
        Encode::size(&self.revision) + Encode::size(&self.raw_size) + Encode::size(&self.hash)
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.revision.encode_to(out);
        self.raw_size.encode_to(out);
        self.hash.encode_to(out);
    }
}

impl<C: Copy> Decode<C> for ContractEdition {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut r = Reader::new(buf, ());
        let revision = r.read()?;
        let raw_size = r.read()?;
        let hash = r.read()?;
        Ok((
            Self {
                revision,
                raw_size,
                hash,
            },
            r.used(),
        ))
    }
}

/// Function config flag: the only defined bit (old `FnConf::External`).
pub const FN_CONF_EXTERNAL: u8 = 0x80;

impl ContractMeta {
    /// Header validation (old `ContractMeta::check`).
    pub fn check(&self, _height: u64) -> VmrtErr {
        if !self.vrsn.is_zero() || !self.mark.is_zero() || !self.mext.is_zero() {
            return itr_err_fmt!(ItrErrCode::ContractError, "contract format invalid");
        }
        Ok(())
    }
}

impl ContractAbstCall {
    /// Record validation (old `ContractAbstCall::check`).
    pub fn check(&self, _height: u64) -> VmrtErr {
        if !self.mark.is_zero() || !self.fncnf.is_zero() {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract ContractAbstCall format invalid"
            );
        }
        Ok(())
    }
}

impl ContractUserFunc {
    /// Record validation (old `ContractUserFunc::check`).
    pub fn check(&self, _height: u64) -> VmrtErr {
        if !self.mark.is_zero() {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract ContractUserFunc format invalid"
            );
        }
        let known = FN_CONF_EXTERNAL;
        if self.fncnf[0] & !known != 0 {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "contract ContractUserFunc format invalid"
            );
        }
        Ok(())
    }
}

impl ContractSto {
    /// Content commitment (old `calc_edition`): revision, encoded size and
    /// the sha3-256 of the encoded record.
    pub fn calc_edition(&self) -> ContractEdition {
        ContractEdition {
            revision: self.metas.revision,
            raw_size: Uint4::from(Encode::size(self) as u32),
            hash: Hash::from(sys::calculate_hash(self.encode())),
        }
    }

    pub fn have_abst_call(&self, ac: AbstCall) -> bool {
        self.abstcalls
            .as_list()
            .iter()
            .any(|a| ac.as_u8() == a.sign[0])
    }

    /// The retired `calcfuncs` wire record must be empty at every boundary
    /// (old `reject_calcfuncs`).
    pub fn reject_calcfuncs(len: usize) -> VmrtErr {
        if len > 0 {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "calcfuncs reserved, must be empty"
            );
        }
        Ok(())
    }

    /// Total wire size (old `ContractSto::size`).
    pub fn size(&self) -> usize {
        Encode::size(self)
    }
}

impl ContractEdit {
    /// The retired record must be empty here too.
    pub fn reject_calcfuncs(&self) -> VmrtErr {
        Self::reject_calcfuncs_static(self.calcfuncs.length())
    }

    fn reject_calcfuncs_static(len: usize) -> VmrtErr {
        if len > 0 {
            return itr_err_fmt!(
                ItrErrCode::ContractError,
                "calcfuncs reserved, must be empty"
            );
        }
        Ok(())
    }
}

/// The external-config byte helper (old `FnConf::External` bit).
pub fn fn_conf_is_external(fncnf: u8) -> bool {
    fncnf & FN_CONF_EXTERNAL != 0
}

/// CodeConf helper for callers building wire records.
pub fn code_conf_bytecode() -> u8 {
    CodeConf::from_type(CodeType::Bytecode).raw()
}

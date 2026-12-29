//! Function selectors, call effects and rules for resolving a target against frame
//! bindings.

mod codec;
pub use codec::{
    decode_call_body, decode_splice_body, decode_user_call_site, encode_call_body,
    encode_splice_body, encode_user_call_site, CALL_BODY_WIDTH, SPLICE_BODY_WIDTH,
};

use super::bytecode::Bytecode;
use super::error::{itr_err_code, itr_err_fmt, ItrErr, ItrErrCode, VmrtRes};
use super::value::ContractAddress;
use field::Address;

pub use super::selector::*;

/// Execution effect declared at the call site (old `EffectMode`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EffectMode {
    Edit,
    View,
    Pure,
}

/// Resolved call destination (old `CallTarget`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CallTarget {
    This,
    Self_,
    Upper,
    Super,
    Ext(u8),
    Use(u8),
}

/// Decoded call site (old `CallSpec`).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum CallSpec {
    /// `CODE_CALL`: library splice by library index.
    Splice { lib: u8, selector: FnSign },
    /// All invoke forms.
    Invoke {
        target: CallTarget,
        effect: EffectMode,
        selector: FnSign,
    },
}

/// Old `AnchorSource` (private in the old tree; resolution face of a tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnchorSource {
    StateThis,
    CodeOwner,
    Lib(u8),
}

/// Old `CandidateSet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateSet {
    AnchorOnly,
    ParentsOnly,
    AnchorAndParents,
}

impl CallSpec {
    pub const fn callext(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Ext(libidx), EffectMode::Edit, selector)
    }

    pub const fn callextview(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Ext(libidx), EffectMode::View, selector)
    }

    pub const fn callextpure(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Ext(libidx), EffectMode::Pure, selector)
    }

    pub const fn calluseview(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Use(libidx), EffectMode::View, selector)
    }

    pub const fn callusepure(libidx: u8, selector: FnSign) -> Self {
        Self::invoke(CallTarget::Use(libidx), EffectMode::Pure, selector)
    }

    pub const fn callthis(selector: FnSign) -> Self {
        Self::invoke(CallTarget::This, EffectMode::Edit, selector)
    }

    pub const fn callself(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Self_, EffectMode::Edit, selector)
    }

    pub const fn callupper(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Upper, EffectMode::Edit, selector)
    }

    pub const fn callsuper(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Super, EffectMode::Edit, selector)
    }

    pub const fn callselfview(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Self_, EffectMode::View, selector)
    }

    pub const fn callselfpure(selector: FnSign) -> Self {
        Self::invoke(CallTarget::Self_, EffectMode::Pure, selector)
    }

    pub const fn codecall(libidx: u8, selector: FnSign) -> Self {
        Self::splice(libidx, selector)
    }

    pub const fn invoke(target: CallTarget, effect: EffectMode, selector: FnSign) -> Self {
        CallSpec::Invoke {
            target,
            effect,
            selector,
        }
    }

    pub const fn splice(lib: u8, selector: FnSign) -> Self {
        CallSpec::Splice { lib, selector }
    }

    /// Old `CallSpec::anchor_semantics`.
    fn anchor_semantics(&self) -> (AnchorSource, CandidateSet) {
        match *self {
            CallSpec::Invoke {
                target: CallTarget::This,
                ..
            } => (AnchorSource::StateThis, CandidateSet::AnchorAndParents),
            CallSpec::Invoke {
                target: CallTarget::Self_,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::AnchorOnly),
            CallSpec::Invoke {
                target: CallTarget::Upper,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::AnchorAndParents),
            CallSpec::Invoke {
                target: CallTarget::Super,
                ..
            } => (AnchorSource::CodeOwner, CandidateSet::ParentsOnly),
            CallSpec::Invoke {
                target: CallTarget::Ext(lib),
                ..
            } => (AnchorSource::Lib(lib), CandidateSet::AnchorAndParents),
            CallSpec::Invoke {
                target: CallTarget::Use(lib),
                ..
            } => (AnchorSource::Lib(lib), CandidateSet::AnchorOnly),
            CallSpec::Splice { lib, .. } => (AnchorSource::Lib(lib), CandidateSet::AnchorOnly),
        }
    }

    /// Old `CallSpec::selector`.
    pub const fn selector(&self) -> FnSign {
        match *self {
            CallSpec::Invoke { selector, .. } | CallSpec::Splice { selector, .. } => selector,
        }
    }

    /// Old `CallSpec::resolve_anchor_from` (shared with the static
    /// deploy-time precheck, which binds `this` to the stored contract).
    pub fn resolve_anchor_from(
        &self,
        this_contract: Option<&ContractAddress>,
        code_contract: Option<&ContractAddress>,
        lib_table: &[Address],
        policy: &chain_policy::ChainPolicy,
    ) -> VmrtRes<ContractAddress> {
        let (src, _) = self.anchor_semantics();
        match src {
            AnchorSource::StateThis => this_contract
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CallInvalid)),
            AnchorSource::CodeOwner => code_contract
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CallInvalid)),
            AnchorSource::Lib(lib) => {
                let libidx = lib as usize;
                if libidx >= lib_table.len() {
                    return itr_err_code!(ItrErrCode::CallLibIdxOverflow);
                }
                ContractAddress::from_addr(lib_table[libidx], policy)
                    .map_err(|e| ItrErr::new(ItrErrCode::ContractAddrErr, &e.msg))
            }
        }
    }

    /// Resolve in declaration order without allocating a candidate list.
    pub fn candidates<'a>(
        &self,
        anchor: ContractAddress,
        parents: &'a [ContractAddress],
    ) -> impl Iterator<Item = ContractAddress> + 'a {
        let (_, set) = self.anchor_semantics();
        let first = (!matches!(set, CandidateSet::ParentsOnly)).then_some(anchor);
        let rest = if matches!(set, CandidateSet::AnchorOnly) {
            &[][..]
        } else {
            parents
        };
        first.into_iter().chain(rest.iter().copied())
    }

    pub fn resolve_candidates(
        &self,
        anchor: &ContractAddress,
        parents: &[ContractAddress],
    ) -> Vec<ContractAddress> {
        self.candidates(*anchor, parents).collect()
    }

    /// Old `CallSpec::needs_inherit_chain`.
    pub fn needs_inherit_chain(&self) -> bool {
        let (_, set) = self.anchor_semantics();
        matches!(
            set,
            CandidateSet::ParentsOnly | CandidateSet::AnchorAndParents
        )
    }

    /// Old `CallSpec::lib_index`.
    pub fn lib_index(&self) -> Option<u8> {
        let (src, _) = self.anchor_semantics();
        match src {
            AnchorSource::Lib(l) => Some(l),
            _ => None,
        }
    }
}

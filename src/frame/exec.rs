//! Execution mode, caller bindings and intent scope for one active frame.

use std::sync::Arc;

use field::Address;

use crate::rt::{
    itr_err_code, ContractAddress, EffectMode, ItrErr, ItrErrCode, SpaceCap, VmrtErr, VmrtRes,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryKind {
    #[default]
    Main,
    P2sh,
    Abst,
}

impl EntryKind {
    /// Charged on exit, on success and failure alike.
    pub fn call_base(self, main: i64, p2sh: i64, abst: i64) -> i64 {
        match self {
            EntryKind::Main => main,
            EntryKind::P2sh => p2sh,
            EntryKind::Abst => abst,
        }
    }

    pub const fn root_exec(self) -> ExecCtx {
        match self {
            EntryKind::Main => ExecCtx::main(),
            EntryKind::P2sh => ExecCtx::p2sh(),
            EntryKind::Abst => ExecCtx::abst(),
        }
    }
}

/// Entry kind, effect and depth of the active frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecCtx {
    pub entry: EntryKind,
    pub effect: EffectMode,
    pub call_depth: usize,
}

impl Default for ExecCtx {
    fn default() -> Self {
        Self::main()
    }
}

impl ExecCtx {
    pub const fn new(entry: EntryKind, effect: EffectMode, call_depth: usize) -> Self {
        ExecCtx {
            entry,
            effect,
            call_depth,
        }
    }

    pub const fn main() -> Self {
        Self::new(EntryKind::Main, EffectMode::Edit, 0)
    }

    pub const fn p2sh() -> Self {
        Self::new(EntryKind::P2sh, EffectMode::Edit, 0)
    }

    pub const fn abst() -> Self {
        Self::new(EntryKind::Abst, EffectMode::Edit, 1)
    }

    pub const fn is_outer_entry(self) -> bool {
        self.call_depth == 0
    }

    pub fn ensure_call_depth(self, cap: &SpaceCap) -> VmrtErr {
        if self.call_depth >= cap.call_depth {
            return itr_err_code!(ItrErrCode::OutOfCallDepth);
        }
        Ok(())
    }

    pub fn enter_call(self, effect: EffectMode, cap: &SpaceCap) -> VmrtRes<Self> {
        let next = self
            .call_depth
            .checked_add(1)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfCallDepth))?;
        let next = Self::new(self.entry, effect, next);
        next.ensure_call_depth(cap)?;
        Ok(next)
    }
}

/// An explicit binding slot (`None` = no bound intent).
pub type BoundIntentId = Option<usize>;
/// Entry base scope (`None` = no scope pushed,
/// `Some(binding)` = base binding, which itself may be unbound).
pub type IntentScope = Option<BoundIntentId>;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FrameBindings {
    pub code_contract: Option<ContractAddress>,
    pub this_contract: Option<ContractAddress>,
    pub context_addr: Address,
    pub intent_scope: IntentScope,
    pub lib_table: Arc<[Address]>,
}

impl FrameBindings {
    pub fn root(context_addr: Address, lib_table: Arc<[Address]>) -> Self {
        FrameBindings {
            code_contract: None,
            this_contract: None,
            context_addr,
            intent_scope: None,
            lib_table,
        }
    }

    pub fn contract(
        this_contract: ContractAddress,
        code_contract: ContractAddress,
        lib_table: Arc<[Address]>,
    ) -> Self {
        FrameBindings {
            context_addr: this_contract.to_addr(),
            this_contract: Some(this_contract),
            code_contract: Some(code_contract),
            intent_scope: None,
            lib_table,
        }
    }

    pub fn with_intent_scope(mut self, intent_scope: IntentScope) -> Self {
        self.intent_scope = intent_scope;
        self
    }

    pub fn next_after_call(
        &self,
        switch_context: bool,
        anchor: ContractAddress,
        code_contract: ContractAddress,
        lib_table: Arc<[Address]>,
    ) -> Self {
        if switch_context {
            Self::contract(anchor, code_contract, lib_table).with_intent_scope(self.intent_scope)
        } else {
            FrameBindings {
                code_contract: Some(code_contract),
                this_contract: self.this_contract,
                context_addr: self.context_addr,
                intent_scope: self.intent_scope,
                lib_table,
            }
        }
    }
}

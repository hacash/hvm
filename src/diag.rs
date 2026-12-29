//! Optional per-machine failure diagnostics. Capture takes no part in execution,
//! gas accounting or rollback. Observations describe one failed outermost entry.

use crate::frame::Frame;
use crate::gas::GasBuckets;
use crate::rt::{ContractAddress, EntryKind, FnSign, ItrErrCode, Value};
use field::Address;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VmDiagLevel {
    #[default]
    Off,
    Full,
}

/// Textual failures such as a rejected return have no instruction error code.
pub const DIAG_CODE_NONE: u16 = 0;

pub use hvm_exec::TrapKind;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitKind {
    Revert,
    Fault,
    Abort,
}

impl ExitKind {
    pub fn of(error: &sys::Error) -> Self {
        if error.is_fatal() {
            Self::Abort
        } else if error.is_revert() {
            Self::Revert
        } else {
            Self::Fault
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TrapObservation {
    pub kind: TrapKind,
    pub code: u16,
    pub value: Option<Value>,
    pub depth: u32,
    pub contract: Option<Address>,
    pub code_id: [u8; 32],
    /// Offset of the failing instruction in the executed bytecode.
    pub pc: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FrameSite {
    pub contract: Option<Address>,
    pub code_id: [u8; 32],
    /// Resume cursor immediately after the consumed instruction and operands.
    pub pc: u32,
    pub sign: Option<FnSign>,
}

impl From<&Frame> for FrameSite {
    fn from(frame: &Frame) -> Self {
        Self {
            contract: frame
                .bindings
                .code_contract
                .as_ref()
                .map(ContractAddress::to_addr),
            code_id: sys::calculate_hash(frame.code.as_slice()),
            pc: u32::try_from(frame.work.pc).unwrap_or(u32::MAX),
            sign: frame.sign,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct EntryHop {
    pub depth: u32,
    pub entry: EntryKind,
    pub contract: Option<Address>,
    pub exit_kind: ExitKind,
    pub code: u16,
    /// Active function frames, deepest first.
    pub frames: Vec<FrameSite>,
}

/// A failed Ext-A dispatch or transfer hook before translation to an action error.
/// The action kind is the full (opcode, id) wire pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFailure {
    pub kind: u16,
    pub code: u16,
    pub origin: u8,
    pub class: Option<&'static str>,
    pub revert: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ExitObservation {
    pub host: Option<HostFailure>,
    pub kind: ExitKind,
    pub code: u16,
    pub trap: Option<TrapObservation>,
    pub returned: Option<Value>,
    pub gas: Option<GasBuckets>,
    /// Failed VM entries, innermost first.
    pub chain: Vec<EntryHop>,
}

/// Scratch space for HVM diagnostics. Allocated only when enabled.
#[derive(Default)]
pub(crate) struct DiagState {
    pub(crate) depth: u32,
    pending: Option<TrapObservation>,
    pending_host: Option<HostFailure>,
    host: Option<HostFailure>,
    trap: Option<TrapObservation>,
    pub(crate) frames: Vec<FrameSite>,
    chain: Vec<EntryHop>,
    pub(crate) exit: Option<ExitObservation>,
}

impl DiagState {
    /// An outer settlement fault can supersede a completed child failure.
    /// Never carry that child's trap, host action or frames into the new cause.
    pub(crate) fn discard_cause(&mut self) {
        *self = Self {
            depth: self.depth,
            ..Self::default()
        };
    }

    // Record the opcode here, before AST and ABT are reduced to the same error.
    pub(crate) fn stage(&mut self, frame: &Frame, kind: TrapKind, value: Option<Value>) {
        let site = FrameSite::from(frame);
        self.pending = Some(TrapObservation {
            kind,
            code: if kind == TrapKind::Require {
                ItrErrCode::UserAbort
            } else {
                ItrErrCode::ThrowAbort
            }
            .sys_code(),
            value,
            depth: self.depth,
            contract: site.contract,
            code_id: site.code_id,
            pc: site.pc.saturating_sub(1),
        });
    }

    pub(crate) fn stage_host(&mut self, kind: u16, error: &sys::Error) {
        self.pending_host = Some(HostFailure {
            kind,
            code: error.code,
            origin: error.origin,
            class: error.class(),
            revert: error.is_revert(),
        });
    }

    // A settlement failure on the same step overrides the instruction fault.
    pub(crate) fn commit_pending(&mut self) {
        // A failed hook can supply both a VM trap and its enclosing action.
        // If multiple hooks reenter, retain the innermost origin of each.
        self.trap = self.trap.take().or(self.pending.take());
        self.host = self.host.take().or(self.pending_host.take());
    }

    pub(crate) fn fail(
        &mut self,
        entry: EntryKind,
        contract: Option<Address>,
        kind: ExitKind,
        code: u16,
        gas: Option<GasBuckets>,
        returned: Option<Value>,
    ) {
        self.chain.push(EntryHop {
            depth: self.depth,
            entry,
            contract,
            exit_kind: kind,
            code,
            frames: std::mem::take(&mut self.frames),
        });
        if self.depth == 0 {
            self.exit = Some(ExitObservation {
                kind,
                code,
                trap: self.trap.take(),
                host: self.host.take(),
                returned,
                gas,
                chain: std::mem::take(&mut self.chain),
            });
        }
    }
}

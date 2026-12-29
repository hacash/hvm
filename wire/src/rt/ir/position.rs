//! The same parent determines an operand's role during decoding and encoding.
use crate::itr_err_fmt;
use crate::rt::Bytecode::*;
use crate::rt::ItrErrCode::InstInvalid;
use crate::rt::{Bytecode, ItrErr, VmrtErr, VmrtRes};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Position {
    Statement,
    Operand,
    /// Only the final item of a serialized IRLIST may pack existing stack values.
    ListTail,
    /// Only UNPACK and PUT accept an operand that reads the stack via ROLL0.
    StackValue,
}

impl Position {
    pub(super) fn in_sequence(inst: Bytecode, last: bool) -> Self {
        match inst {
            IRLIST if last => Self::ListTail,
            IRBLOCKR if last => Self::Operand,
            _ => Self::Statement,
        }
    }

    pub(super) fn in_instruction(inst: Bytecode, index: usize) -> Self {
        match (inst, index) {
            (IRIF, 1 | 2) | (IRWHILE, 1) => Self::Statement,
            (UNPACK | PUT, 0) => Self::StackValue,
            _ => Self::Operand,
        }
    }

    pub(super) fn requires_result(self) -> bool {
        matches!(self, Self::Operand | Self::StackValue)
    }

    pub(super) fn check_leave(self) -> VmrtErr {
        if self != Self::Statement {
            return itr_err_fmt!(InstInvalid, "IRLEAVE requires statement position");
        }
        Ok(())
    }
}

pub(super) fn leave_target(blocks: &[Bytecode], depth: u8) -> VmrtRes<Bytecode> {
    blocks
        .iter()
        .rev()
        .nth(depth as usize)
        .copied()
        .ok_or_else(|| {
            ItrErr::new(
                InstInvalid,
                &format!("IRLEAVE depth {} has no enclosing block", depth),
            )
        })
}

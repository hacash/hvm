//! Shared operand roles, nesting limits and loop scope for the prefix codec.
use crate::rt::Bytecode::*;
use crate::rt::ItrErrCode::{IRNodeOverDepth, InstInvalid};
use crate::rt::{Bytecode, ItrErr, VmrtErr, VmrtRes};
use crate::{itr_err_code, itr_err_fmt};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Position {
    Statement,
    Operand,
    /// Only the final item of a serialized list may pack existing stack values.
    ListTail,
    /// Only UNPACK and PUT accept an operand that reads the stack via ROLL0.
    StackValue,
}

impl Position {
    pub(super) fn check_result(self, node: &super::VmIR) -> VmrtErr {
        if matches!(self, Self::Operand | Self::StackValue) {
            if !node.return_value() {
                return itr_err_fmt!(
                    InstInvalid,
                    "irnode {} return value check failed",
                    node.bytecode()
                );
            }
            // ROLL n declares a result but can only reorder existing slots.
            // The dedicated ROLL0 form is checked by validate_stack_access.
            if node.opcode() == Some(ROLL) {
                return itr_err_fmt!(InstInvalid, "ROLL cannot supply an independent operand");
            }
        }
        Ok(())
    }

    pub(super) fn check_leave(self) -> VmrtErr {
        if self != Self::Statement {
            return itr_err_fmt!(InstInvalid, "IRLEAVE requires statement position");
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Context {
    pub position: Position,
    depth: u8,
    in_loop: bool,
}

impl Context {
    /// Each item in the headerless function body is at depth zero.
    pub const ROOT: Self = Self {
        position: Position::Statement,
        depth: 0,
        in_loop: false,
    };

    pub fn check_depth(self) -> VmrtErr {
        if self.depth > 32 {
            return itr_err_code!(IRNodeOverDepth);
        }
        Ok(())
    }

    pub fn check_loop(self, inst: Bytecode) -> VmrtErr {
        if matches!(inst, IRBREAK | IRCONTINUE) && !self.in_loop {
            return itr_err_fmt!(
                InstInvalid,
                "{:?} is only valid inside a while loop body",
                inst
            );
        }
        Ok(())
    }

    pub fn in_sequence(self, inst: Bytecode, last: bool) -> Self {
        let position = match inst {
            IRLIST | IRLISTR if last => Position::ListTail,
            IRBLOCKR if last => Position::Operand,
            _ => Position::Statement,
        };
        // Even the independent value tail inherits the block's visible loop.
        Self {
            position,
            depth: self.depth + 1,
            in_loop: self.in_loop,
        }
    }

    pub fn in_instruction(self, inst: Bytecode, index: usize) -> Self {
        let (position, in_loop) = match (inst, index) {
            (IRIF, 1 | 2) => (Position::Statement, self.in_loop),
            (IRWHILE, 1) => (Position::Statement, true),
            (UNPACK | PUT, 0) => (Position::StackValue, false),
            _ => (Position::Operand, false),
        };
        Self {
            position,
            depth: self.depth + 1,
            in_loop,
        }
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

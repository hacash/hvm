//! Track stack depth and statically known operands while walking a bytecode stream.

use super::{itr_err_code, itr_err_fmt, Bytecode, ItrErrCode, VerifyEntryStack, VmrtRes};
use crate::rt::bytecode::{instructions, Instruction};

/// Abstract operand stack, relative to the current entry.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct StackShape {
    min_depth: i32,
    max_depth: i32,
    top_const_u16: Option<u16>,
}

impl StackShape {
    pub fn new(entry_stack: VerifyEntryStack) -> Self {
        let (min_depth, max_depth) = match entry_stack {
            VerifyEntryStack::Empty => (0, 0),
            VerifyEntryStack::Argv => (1, 1),
            VerifyEntryStack::OptionalArgv => (0, 1),
        };
        Self {
            min_depth,
            max_depth,
            top_const_u16: None,
        }
    }

    fn push_unknown(&mut self) {
        self.min_depth += 1;
        self.max_depth += 1;
        self.top_const_u16 = None;
    }

    fn push_const(&mut self, value: u16) {
        self.min_depth += 1;
        self.max_depth += 1;
        self.top_const_u16 = Some(value);
    }

    fn apply_effect(&mut self, inst: Bytecode, input: i32, output: i32) -> VmrtRes<()> {
        if self.max_depth < input {
            return Err(stack_underflow(inst, input, self.max_depth));
        }
        let surviving_min = if self.min_depth < input {
            input
        } else {
            self.min_depth
        };
        self.min_depth = surviving_min - input + output;
        self.max_depth = self.max_depth - input + output;
        self.top_const_u16 = None;
        Ok(())
    }
}

fn stack_underflow(inst: Bytecode, input: i32, available: i32) -> crate::rt::error::ItrErr {
    crate::rt::error::ItrErr::new(
        ItrErrCode::StackError,
        &format!(
            "bytecode {:?} requires {} stack values but only {} available",
            inst, input, available
        ),
    )
}

fn is_external_stack_boundary(inst: Bytecode) -> bool {
    use Bytecode::*;
    matches!(
        inst,
        ACTION
            | ACTENV
            | ACTVIEW
            | NTENV
            | NTCTL
            | NTFUNC
            | CODE_CALL
            | CALL
            | CALLEXT
            | CALLEXTVIEW
            | CALLUSEVIEW
            | CALLUSEPURE
            | CALLTHIS
            | CALLSELF
            | CALLSUPER
            | CALLSELFVIEW
            | CALLSELFPURE
    )
}

impl StackShape {
    /// Exact height when all paths agree.
    pub fn height(&self) -> Option<i32> {
        (self.min_depth == self.max_depth).then_some(self.max_depth)
    }

    /// Intersect top-of-stack facts, rejecting different incoming heights.
    /// Returns true when a successor needs to be analyzed again.
    pub fn merge(&mut self, other: Self) -> VmrtRes<bool> {
        if self.max_depth != other.max_depth || self.min_depth != other.min_depth {
            return itr_err_fmt!(
                ItrErrCode::StackError,
                "inconsistent stack height at branch target"
            );
        }
        let changed = self.top_const_u16.is_some() && self.top_const_u16 != other.top_const_u16;
        if changed {
            self.top_const_u16 = None;
        }
        Ok(changed)
    }

    /// Apply one decoded instruction. False means that arity cannot be
    /// determined statically. Each verifier decides where to stop at jumps,
    /// host boundaries or an unknown arity.
    pub fn step(&mut self, ins: Instruction<'_>) -> VmrtRes<bool> {
        use Bytecode::*;
        let inst = ins.opcode;
        let meta = inst.metadata();

        match inst {
            P0 => self.push_const(0),
            P1 => self.push_const(1),
            P2 => self.push_const(2),
            P3 => self.push_const(3),
            PU8 => self.push_const(ins.operands[0] as u16),
            PU16 => self.push_const(u16::from_be_bytes([ins.operands[0], ins.operands[1]])),
            PBUF | PBUFL | PNIL | PNBUF | PTRUE | PFALSE | NEWLIST | NEWMAP | GET | GET0 | GET1
            | GET2 | GET3 | HREADUL | HREADU => {
                self.push_unknown();
            }
            DUP => {
                let top = self.top_const_u16;
                self.apply_effect(inst, 1, 2)?;
                self.top_const_u16 = top;
            }
            DUPN => {
                let n = ins.operands[0] as i32;
                if n < 2 {
                    return itr_err_fmt!(
                        ItrErrCode::StackError,
                        "inst dupn param must be at least 2"
                    );
                }
                let top = self.top_const_u16;
                self.apply_effect(inst, n, n * 2)?;
                self.top_const_u16 = top;
            }
            POP => self.apply_effect(inst, 1, 0)?,
            POPN => self.apply_effect(inst, ins.operands[0] as i32, 0)?,
            ROLL0 => self.apply_effect(inst, 1, 1)?,
            ROLL => {
                self.apply_effect(inst, ins.operands[0] as i32 + 1, ins.operands[0] as i32 + 1)?
            }
            REV => {
                let n = ins.operands[0] as i32;
                if n < 2 {
                    return itr_err_fmt!(
                        ItrErrCode::StackError,
                        "inst reverse param must be at least 2"
                    );
                }
                self.apply_effect(inst, n, n)?;
            }
            JOIN => {
                let n = ins.operands[0] as i32;
                if n < 3 {
                    return itr_err_fmt!(
                        ItrErrCode::StackError,
                        "inst join param must be at least 3"
                    );
                }
                self.apply_effect(inst, n, 1)?;
            }
            PACKLIST | PACKMAP | PACKTUPLE => {
                let Some(arity) = self.top_const_u16 else {
                    self.apply_effect(inst, 1, 1)?;
                    return Ok(false);
                };
                if arity == 0 {
                    return itr_err_code!(ItrErrCode::CompoPackError);
                }
                self.apply_effect(inst, arity as i32 + 1, 1)?;
            }
            _ => {
                if meta.input == 255 || meta.output == 255 {
                    return Ok(false);
                }
                self.apply_effect(inst, meta.input as i32, meta.output as i32)?;
            }
        }
        Ok(true)
    }
}

/// Check only the straight-line prefix of an ordinary runtime body.
pub(super) fn verify_linear_stack_effects(
    codes: &[u8],
    entry_stack: VerifyEntryStack,
) -> VmrtRes<()> {
    use Bytecode::*;
    let mut state = StackShape::new(entry_stack);
    for instruction in instructions(codes) {
        let ins = instruction?;
        if is_external_stack_boundary(ins.opcode) || matches!(ins.opcode, JMPL | JMPS | JMPSL) {
            return Ok(());
        }
        if !state.step(ins)? || matches!(ins.opcode, BRL | BRS | BRSL | BRSLN) {
            return Ok(());
        }
    }
    Ok(())
}

/// Lightweight literal FIN stack sanity check (old
/// `verify_literal_fin_stack_prefix`).
pub(super) fn verify_literal_fin_stack_prefix(codes: &[u8]) -> VmrtRes<()> {
    use Bytecode::*;
    const ENTRY_STACK_ALLOWANCE: i32 = 1;
    let mut depth: i32 = ENTRY_STACK_ALLOWANCE;
    for instruction in instructions(codes) {
        let inst = instruction?.opcode;
        let meta = inst.metadata();

        if matches!(
            inst,
            PU8 | PU16 | PBUF | PBUFL | P0 | P1 | P2 | P3 | PNIL | PNBUF | PTRUE | PFALSE
        ) {
            depth += 1;
            continue;
        }

        if inst.is_fin_family() {
            let input = meta.input as i32;
            if depth < input {
                return Err(stack_underflow(inst, input, depth));
            }
        }
        break;
    }
    Ok(())
}

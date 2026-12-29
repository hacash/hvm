//! Validate stack inputs, dynamic arity and list tails against the IR node position.

use super::{
    InstInvalid, Position, DUP, IR, IRBLOCK, IRBLOCKR, IRBYTECODE, IRLIST, P0, P1, P2, P3,
    PACKLIST, PACKMAP, PACKTUPLE, POP, PU16, PU8, ROLL0,
};
use crate::itr_err_fmt;
use crate::rt::{Bytecode, BytecodeMetadata, ItrErr, VmrtErr};

pub(super) fn validate_stack_access(
    inst: Bytecode,
    meta: BytecodeMetadata,
    context: Position,
) -> VmrtErr {
    if meta.output > 1 {
        // I-11: opcodes whose runtime output > 1 (incl. the `255` DUPN/REV marker) cannot be a
        // single IRNode (a tree node has at most one stack result); wrap them in a raw `IRBYTECODE`.
        return itr_err_fmt!(
            InstInvalid,
            "{:?} has multi-output and is not representable in IRNode",
            inst
        );
    }
    if meta.input == 255 && !is_dynamic_stack_opcode_allowed(inst, context) {
        return itr_err_fmt!(
            InstInvalid,
            "{:?} has dynamic stack input and is not representable as a standalone IRNode",
            inst
        );
    }
    if is_hidden_stack_input_opcode(inst) && !is_stack_value_opcode_allowed(inst, context) {
        return itr_err_fmt!(
            InstInvalid,
            "{:?} reads an existing stack value and is not representable as a standalone IRNode",
            inst
        );
    }
    Ok(())
}

fn is_ir_container_opcode(inst: Bytecode) -> bool {
    matches!(inst, IRBYTECODE | IRLIST | IRBLOCK | IRBLOCKR)
}

fn is_stack_list_tail_opcode(inst: Bytecode) -> bool {
    matches!(inst, PACKLIST | PACKMAP | PACKTUPLE)
}

// These instructions read the existing stack top without declaring it in their metadata.
fn is_hidden_stack_input_opcode(inst: Bytecode) -> bool {
    matches!(inst, DUP | ROLL0)
}

// I-3: only `ROLL0` is allowed in a `StackValue` slot, keeping IR round-trips deterministic
// (`DUP`/`ROLL n` would be ambiguous about which stack value the surrounding op reads).
fn is_stack_value_opcode_allowed(inst: Bytecode, context: Position) -> bool {
    context == Position::StackValue && inst == ROLL0
}

// I-1: opcodes with `meta.input == 255` (dynamic stack input) can't stand alone as IRNodes — only as
// `POP`, IR containers, or `PACKLIST/PACKMAP/PACKTUPLE` at an IRLIST tail; otherwise raw `IRBYTECODE`.
fn is_dynamic_stack_opcode_allowed(inst: Bytecode, context: Position) -> bool {
    inst == POP
        || is_ir_container_opcode(inst)
        || (context == Position::ListTail && is_stack_list_tail_opcode(inst))
}

fn irnode_const_usize<X>(node: &IR<X>) -> Option<usize> {
    if let Some(leaf) = node.as_leaf() {
        return match leaf.inst {
            P0 => Some(0),
            P1 => Some(1),
            P2 => Some(2),
            P3 => Some(3),
            _ => None,
        };
    }
    if let Some(param1) = node.as_param1() {
        if param1.inst == PU8 {
            return Some(param1.para as usize);
        }
    }
    if let Some(param2) = node.as_param2() {
        if param2.inst == PU16 {
            return Some(u16::from_be_bytes(param2.para) as usize);
        }
    }
    None
}

pub fn validate_irlist_stack_tail<X: crate::rt::ir::IRExtension>(list: &[Box<IR<X>>]) -> VmrtErr {
    let Some(last) = list.last() else {
        return Ok(());
    };
    let inst = Bytecode::try_from_u8(last.bytecode())?;
    if !is_stack_list_tail_opcode(inst) {
        return Ok(());
    }
    if list.len() < 2 {
        return itr_err_fmt!(InstInvalid, "{:?} requires a preceding item count", inst);
    }
    let elem_count = list.len() - 2;
    let count = irnode_const_usize(&**list.get(elem_count).unwrap()).ok_or_else(|| {
        ItrErr::new(
            InstInvalid,
            &format!("{:?} item count must be a literal", inst),
        )
    })?;
    if count != elem_count {
        return itr_err_fmt!(
            InstInvalid,
            "{:?} item count mismatch: expected {} got {}",
            inst,
            elem_count,
            count
        );
    }
    if count == 0 {
        return itr_err_fmt!(InstInvalid, "{:?} item count cannot be zero", inst);
    }
    if inst == PACKMAP && count % 2 != 0 {
        return itr_err_fmt!(InstInvalid, "PACKMAP item count must be even");
    }
    Ok(())
}

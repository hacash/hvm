//! Validate stack inputs, dynamic arity and list tails against the IR node position.

use super::{InstInvalid, Position, IR, P0, P1, P2, P3, PACKMAP, PU16, PU8};
use crate::itr_err_fmt;
use crate::rt::bytecode::IrForm;
use crate::rt::{Bytecode, BytecodeMetadata, ItrErr, VmrtErr};

pub(in crate::rt::ir) fn validate_stack_access(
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
    let form = inst.ir_form();
    if meta.input == 255
        && !matches!(form, IrForm::Pop | IrForm::Bytecodes | IrForm::Array)
        && !(form == IrForm::ListTail && context == Position::ListTail)
    {
        return itr_err_fmt!(
            InstInvalid,
            "{:?} has dynamic stack input and is not representable as a standalone IRNode",
            inst
        );
    }
    // After the multi-output and dynamic-input checks, DUP is the
    // remaining raw-only instruction. ROLL0 needs a stack-value operand.
    if form == IrForm::RawOnly || (form == IrForm::StackValue && context != Position::StackValue) {
        return itr_err_fmt!(
            InstInvalid,
            "{:?} reads an existing stack value and is not representable as a standalone IRNode",
            inst
        );
    }
    Ok(())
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
    if inst.ir_form() != IrForm::ListTail {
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

//! Bytecode constraints specific to IR fragments and generated bodies.
use crate::rt::verify::{check_ir_opcode, check_ir_operands, verify_ir_bytecodes_with_actions};
use crate::rt::{bytecode::Instruction, Bytecode, VmrtErr};

/// Check the static layout of a generated body without selecting a chain's
/// push-buffer limit or host catalog. The stack proof needs the original tree.
pub fn verify_ir_runtime_safe_bytecodes(codes: &[u8]) -> VmrtErr {
    verify_ir_bytecodes_with_actions(codes, usize::from(u16::MAX), &mut |_, _| Ok(())).map(drop)
}

/// A raw payload can be empty or nonterminal. Its jumps are linked only
/// after emission, but every instruction must be complete and legal now.
pub fn verify_ir_bytecode_stream_fragment(codes: &[u8]) -> VmrtErr {
    let mut i = 0;
    while i < codes.len() {
        let inst = Bytecode::try_from_u8(codes[i])?;
        check_ir_opcode(inst)?;
        let ins = Instruction::after_opcode(codes, i, inst)?;
        check_ir_operands(inst, ins.operands)?;
        i = ins.end();
    }
    Ok(())
}

/// Ordinary prefix nodes can represent instructions which cannot be
/// emitted in VmIR. Apply the same restrictions in both emission inputs.
pub(super) fn check_for_emission(inst: Bytecode, operands: &[u8]) -> VmrtErr {
    if !inst.is_ir_node() {
        check_ir_opcode(inst)?;
        check_ir_operands(inst, operands)?;
    }
    Ok(())
}

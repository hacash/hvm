//! Bytecode constraints specific to IR fragments and generated bodies.
use crate::rt::verify::ensure_terminal_instruction;
use crate::rt::Bytecode::*;
use crate::rt::ItrErrCode::*;
use crate::rt::{bytecode::Instruction, Bytecode, VmrtErr};
use crate::{itr_err_code, itr_err_fmt};

pub fn verify_ir_runtime_safe_bytecodes(codes: &[u8]) -> VmrtErr {
    verify_ir_bytecode_stream(codes, /*require_terminal=*/ true)
}

/// Verify an IR bytecode sub-stream (payload of an `IRNodeBytecodes`); may be non-terminal/empty,
/// but opcode validity, no IR-only opcodes/absolute jumps, and param alignment must still hold.
pub fn verify_ir_bytecode_stream_fragment(codes: &[u8]) -> VmrtErr {
    verify_ir_bytecode_stream(codes, /*require_terminal=*/ false)
}

fn verify_ir_bytecode_stream(codes: &[u8], require_terminal: bool) -> VmrtErr {
    let mut i = 0usize;
    let mut last = None;
    while i < codes.len() {
        let inst = Bytecode::try_from_u8(codes[i])?;
        last = Some(inst);
        // IR-only opcodes must have been lowered by codegen; a stray one here (e.g. IRBREAK
        // with `meta.param=0`) would shift the rest of the stream, so reject it.
        if inst.is_ir_node() {
            return itr_err_fmt!(
                InstInvalid,
                "IR bytecode {:?} leaked into runtime stream",
                inst
            );
        }
        if matches!(inst, JMPL | BRL) {
            return itr_err_fmt!(
                InstInvalid,
                "absolute jumps are not allowed in IRNode code; use relative jumps"
            );
        }
        i = Instruction::after_opcode(codes, i, inst)?.end();
    }
    if require_terminal {
        let Some(last) = last else {
            return itr_err_code!(CodeEmpty);
        };
        ensure_terminal_instruction(last)?;
    }
    Ok(())
}

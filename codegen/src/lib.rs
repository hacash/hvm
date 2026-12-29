//! Deterministic lowering of HVM protocol IR. No language, database or runtime dependency.
//!
//! Stored IR is a sequence without an outer block header. Its implicit root
//! discards unused expression results, but cannot be targeted by IRLEAVE.
//! Tools may request byte ranges for diagnostics. The emitter and generated
//! bytes are identical whether or not an observer needs those ranges.

#![forbid(unsafe_code)]

use std::ops::Range;
use vmwire::rt::ir::{parse_ir_block, verify_ir_runtime_safe_bytecodes, VmIR};
use vmwire::rt::{verify, VmrtRes};

pub mod contract;
mod emit;
mod exits;

/// Emit a VM tree or an individual instruction fragment. Admission of a
/// complete function also requires runtime and chain-specific verification.
pub fn codegen(ir: &VmIR) -> VmrtRes<Vec<u8>> {
    emit::generate(ir, false).map(|(bytes, _)| bytes)
}

/// Also return a half-open byte range for each input node, in preorder
/// (including the root). Children follow source tree order even when the
/// runtime places the else arm before the then arm. Offsets are absolute
/// within the emitted function. A parent owns any POP it inserts.
pub fn codegen_traced(ir: &VmIR) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    emit::generate(ir, true)
}

/// Check an in-memory function against the same limits as an ordinary
/// bytecode body. Validation consumes a transient, untraced instruction
/// buffer because the verifier checks actual jump offsets and byte lengths.
pub fn verify_body(ir: &VmIR) -> VmrtRes<()> {
    verify::verify_bytecodes(&codegen(ir)?)?;
    Ok(())
}

/// Parse an entire stored IR body and emit the corresponding instructions.
pub fn convert_ir_to_bytecode(bytes: &[u8]) -> VmrtRes<Vec<u8>> {
    let block = parse_ir_block(bytes, &mut 0)?;
    codegen(&VmIR::Array(block))
}

/// The common entry point for execution, contract admission and offline builds.
pub fn convert_ir_to_runtime_bytecode(bytes: &[u8]) -> VmrtRes<Vec<u8>> {
    let codes = convert_ir_to_bytecode(bytes)?;
    verify_ir_runtime_safe_bytecodes(&codes)?;
    verify::verify_bytecodes(&codes)?;
    Ok(codes)
}

pub use convert_ir_to_runtime_bytecode as runtime_irs_to_exec_bytecodes;

//! Deterministic lowering of HVM protocol IR. No language, database or runtime dependency.
//!
//! Stored IR is a sequence without an outer block header. Its implicit root
//! discards unused expression results, but cannot be targeted by IRLEAVE.
//! Tools may request byte ranges for diagnostics. The emitter and generated
//! bytes are identical whether or not an observer needs those ranges.

#![forbid(unsafe_code)]

use std::ops::Range;
use vmwire::rt::ir::{parse_ir_body, VmIR};
use vmwire::rt::verify::{self, VerifyEntryStack};
use vmwire::rt::{ItrErr, ItrErrCode, SpaceCap, VmrtRes};

pub mod contract;
mod emit;
mod exits;

/// Emit a VM tree or an individual instruction fragment. Admission of a
/// complete function also requires runtime and chain-specific verification.
pub fn codegen(ir: &VmIR) -> VmrtRes<Vec<u8>> {
    fragment(ir, false).map(|(bytes, _)| bytes)
}

/// Also return a half-open byte range for each input node, in preorder
/// (including the root). Children follow source tree order even when the
/// runtime places the else arm before the then arm. Offsets are absolute
/// within the emitted function. A parent owns any POP it inserts.
pub fn codegen_traced(ir: &VmIR) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    fragment(ir, true)
}

fn fragment(ir: &VmIR, traced: bool) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    if matches!(ir, VmIR::IRBLOCK(_)) {
        validate_root(ir)?;
    } else {
        ir.validate_node()?;
    }
    emit::generate(ir, traced)
}

fn validate_root(ir: &VmIR) -> VmrtRes<()> {
    let VmIR::IRBLOCK(body) = ir else {
        return Err(ItrErr::new(
            ItrErrCode::CompileError,
            "expected an implicit IRBLOCK function body",
        ));
    };
    body.validate_body()
}

/// A complete in-memory body uses an implicit IRBLOCK root. To target an
/// explicit block with IRLEAVE, put that block under the implicit root.
pub fn codegen_body(ir: &VmIR, entry: VerifyEntryStack) -> VmrtRes<Vec<u8>> {
    body(ir, entry, false).map(|(bytes, _)| bytes)
}

/// Same admission and layout as codegen_body, with preorder source ranges.
pub fn codegen_body_traced(
    ir: &VmIR,
    entry: VerifyEntryStack,
) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    body(ir, entry, true)
}

fn body(ir: &VmIR, entry: VerifyEntryStack, traced: bool) -> VmrtRes<(Vec<u8>, Vec<Range<usize>>)> {
    validate_root(ir)?;
    let result = emit::generate_body(ir, traced, entry)?;
    verify_emitted(&result.0)?;
    Ok(result)
}

fn verify_emitted(bytes: &[u8]) -> VmrtRes<()> {
    verify::verify_ir_bytecodes_with_actions(bytes, SpaceCap::new(0).value_size, &mut |_, _| {
        Ok(())
    })?;
    Ok(())
}

pub fn verify_body_with_entry(ir: &VmIR, entry: VerifyEntryStack) -> VmrtRes<()> {
    codegen_body(ir, entry).map(drop)
}

/// For offline callers without an entry contract. Success means at least
/// one of Empty and Argv works. Execution must select the actual entry.
pub fn verify_body(ir: &VmIR) -> VmrtRes<()> {
    verify_body_with_entry(ir, VerifyEntryStack::OptionalArgv)
}

/// Parse a stored sequence and emit a fragment, without function admission.
pub fn convert_ir_to_bytecode(bytes: &[u8]) -> VmrtRes<Vec<u8>> {
    let block = parse_ir_body(bytes)?;
    emit::generate(&VmIR::from(block), false).map(|(bytes, _)| bytes)
}

// The parser already checked the wire shape. Callers must still validate
// the emitted stream with the appropriate size limits and host catalog.
fn generate_stored(bytes: &[u8], entry: VerifyEntryStack) -> VmrtRes<Vec<u8>> {
    let block = parse_ir_body(bytes)?;
    emit::generate_body(&VmIR::from(block), false, entry).map(|(bytes, _)| bytes)
}

pub fn convert_ir_to_runtime_bytecode_with_entry(
    bytes: &[u8],
    entry: VerifyEntryStack,
) -> VmrtRes<Vec<u8>> {
    let codes = generate_stored(bytes, entry)?;
    verify_emitted(&codes)?;
    Ok(codes)
}

/// Offline counterpart of verify_body for a stored function.
pub fn convert_ir_to_runtime_bytecode(bytes: &[u8]) -> VmrtRes<Vec<u8>> {
    convert_ir_to_runtime_bytecode_with_entry(bytes, VerifyEntryStack::OptionalArgv)
}

pub use convert_ir_to_runtime_bytecode as runtime_irs_to_exec_bytecodes;

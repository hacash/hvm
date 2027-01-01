//! Validate bytecode in order. Check instruction boundaries and jumps before
//! applying the stack rules. Execution callers may supply their own action catalog.

use super::bytecode::Bytecode;
use super::error::{itr_err_code, itr_err_fmt, ItrErrCode, VmrtRes};
mod instruction;
pub mod native_catalog;
pub(crate) use instruction::{check_ir_opcode, check_ir_operands};
use instruction::{verify_jump_dests, verify_valid_instruction, StreamKind};

mod stack;
pub use stack::{infer_fragment_stack, StackShape};
use stack::{verify_linear_stack_effects, verify_literal_fin_stack_prefix};

/// Initial operand-stack shape assumed by verification (old
/// `VerifyEntryStack`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum VerifyEntryStack {
    Empty,
    Argv,
    OptionalArgv,
    /// Exact total height at a CODE_CALL handover, including the argument.
    Shared(usize),
}

/// Old `rt::ensure_terminal_instruction`: RET/END/ERR/ABT or a user-call
/// instruction (tail call) terminate a code stream. Shared with the IR
/// runtime-stream verification path.
pub fn ensure_terminal_instruction(cur: Bytecode) -> VmrtRes<()> {
    use Bytecode::*;
    if matches!(cur, RET | END | ERR | ABT) || cur.is_user_call_inst() {
        return Ok(());
    }
    itr_err_code!(ItrErrCode::CodeNotWithEnd)
}

/// Full verification pass. Returns the instruction-start table (one byte
/// per code position, 1 = instruction start), as the old verifier does.
pub fn verify_bytecodes_with_limits(
    codes: &[u8],
    max_push_buf_len: usize,
    entry_stack: VerifyEntryStack,
) -> VmrtRes<Vec<u8>> {
    verify_with_actions(codes, max_push_buf_len, entry_stack, &mut |_, _| Ok(()))
}

fn verify_with_actions(
    codes: &[u8],
    max_push_buf_len: usize,
    entry_stack: VerifyEntryStack,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    let instable = verify_stream(codes, max_push_buf_len, check_action, StreamKind::Bytecode)?;
    verify_linear_stack_effects(codes, entry_stack)?;
    verify_literal_fin_stack_prefix(codes)?;
    Ok(instable)
}

/// Static validation for a complete, emitted VmIR body. The code generator
/// verifies stack paths and logical jump ownership using the source tree.
/// Neither can be reconstructed from the returned instruction boundaries.
pub fn verify_ir_bytecodes_with_actions(
    codes: &[u8],
    max_push_buf_len: usize,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    verify_stream(codes, max_push_buf_len, check_action, StreamKind::VmIR)
}

fn verify_stream(
    codes: &[u8],
    max_push_buf_len: usize,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
    kind: StreamKind,
) -> VmrtRes<Vec<u8>> {
    let cl = codes.len();
    if cl == 0 {
        return itr_err_code!(ItrErrCode::CodeEmpty);
    }
    if cl > u16::MAX as usize {
        return itr_err_fmt!(
            ItrErrCode::CodeTooLong,
            "compiled code is {} bytes, over the 65535-byte (u16) code \
             segment ceiling — split the function into smaller functions",
            cl
        );
    }
    let (instable, jumpdests) =
        verify_valid_instruction(codes, max_push_buf_len, check_action, kind)?;
    verify_jump_dests(&instable, &jumpdests)?;
    Ok(instable)
}

/// The old default verify entry (max push buf 1280, optional argv).
pub fn verify_bytecodes(codes: &[u8]) -> VmrtRes<Vec<u8>> {
    const VERIFY_MAX_PUSH_BUF_LEN: usize = 1280;
    verify_bytecodes_with_limits(
        codes,
        VERIFY_MAX_PUSH_BUF_LEN,
        VerifyEntryStack::OptionalArgv,
    )
}

/// Deploy/maincall path: push-buf limit follows `SpaceCap::value_size`.
pub fn verify_bytecodes_for_cap(codes: &[u8], max_push_buf_len: usize) -> VmrtRes<Vec<u8>> {
    verify_bytecodes_with_limits(codes, max_push_buf_len, VerifyEntryStack::OptionalArgv)
}

/// Verify the full instruction stream against the execution host catalog.
pub fn verify_bytecodes_for_cap_with_actions(
    codes: &[u8],
    max_push_buf_len: usize,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<Vec<u8>> {
    verify_with_actions(
        codes,
        max_push_buf_len,
        VerifyEntryStack::OptionalArgv,
        check_action,
    )
}

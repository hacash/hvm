//! Scan instructions and immediates once. Check jump targets after all instruction
//! boundaries are known.

use super::{ensure_terminal_instruction, native_catalog};
use crate::rt::bytecode::{Bytecode, DecodeError, Instruction};
use crate::rt::error::{itr_err_code, itr_err_fmt, ItrErrCode, VmrtRes};
use crate::rt::value::{parse_cto_target_ty_param, parse_value_ty_param};

/// FIN sub-op membership: the FIN families carry a one-byte sub id checked
/// against the EXACT `FinSpec` table (old `verify_fin_runtime_supported`).
/// The E-T5 placeholder accepted any `sub <= 15` per family; fixed in
/// E-T5b (survey finding 3).
fn verify_fin_runtime_supported(inst: Bytecode, sub: u8) -> VmrtRes<()> {
    crate::rt::fin::verify_fin_runtime_supported(inst, sub)
}

pub(super) fn verify_valid_instruction(
    codes: &[u8],
    max_push_buf_len: usize,
    check_action: &mut dyn FnMut(Bytecode, u8) -> VmrtRes<()>,
) -> VmrtRes<(Vec<u8>, Vec<isize>)> {
    use Bytecode::*;
    let cdlen = codes.len();
    let mut instable = vec![0u8; cdlen];
    let mut jumpdest = vec![];
    let mut i = 0usize;
    let mut cur = END;
    while i < cdlen {
        let inst = Bytecode::try_from_u8(codes[i])?;
        if inst.is_ir_node() {
            return itr_err_fmt!(
                ItrErrCode::InstInvalid,
                "IR bytecode {:?} is not allowed",
                inst
            );
        }
        cur = inst;
        instable[i] = 1;
        let instruction = match Instruction::after_opcode(codes, i, inst) {
            Ok(ins) => ins,
            // An excessive declared size takes precedence even on truncation.
            Err(DecodeError::Truncated {
                start,
                end,
                payload: true,
                ..
            }) if end - start > max_push_buf_len => {
                return itr_err_fmt!(
                    ItrErrCode::InstParamsErr,
                    "{:?} size {} too large",
                    inst,
                    end - start
                );
            }
            Err(e) => return Err(e.into()),
        };
        let args = instruction.operands;
        i = instruction.end();
        match inst {
            PBUF | PBUFL if instruction.payload.len() > max_push_buf_len => {
                return itr_err_fmt!(
                    ItrErrCode::InstParamsErr,
                    "{:?} size {} too large",
                    inst,
                    instruction.payload.len()
                );
            }
            ACTION | ACTENV | ACTVIEW => check_action(inst, args[0])?,
            NTFUNC => {
                let idx = args[0];
                if !native_catalog::has_func(idx) {
                    return itr_err_fmt!(
                        ItrErrCode::NativeFuncError,
                        "native func idx {} not found",
                        idx
                    );
                }
            }
            NTCTL => {
                let idx = args[0];
                if !native_catalog::has_ctl(idx) {
                    return itr_err_fmt!(
                        ItrErrCode::NativeCtlError,
                        "native ctl idx {} not found",
                        idx
                    );
                }
            }
            NTENV => {
                let idx = args[0];
                if !native_catalog::has_env(idx) {
                    return itr_err_fmt!(
                        ItrErrCode::NativeEnvError,
                        "native env idx {} not found",
                        idx
                    );
                }
            }
            _ if inst.is_fin_family() => {
                let sub = args[0];
                verify_fin_runtime_supported(inst, sub)?;
            }
            CTO => {
                let _ = parse_cto_target_ty_param(args[0])?;
            }
            TIS => {
                let _ = parse_value_ty_param(args[0])?;
            }
            _ if inst.is_user_call_inst() => {
                let _ = crate::rt::callsite::decode_user_call_site(inst, args)?;
            }
            _ => {
                if let Some(dest) = instruction.jump_target() {
                    jumpdest.push(dest);
                }
            }
        }
    }
    ensure_terminal_instruction(cur)?;
    Ok((instable, jumpdest))
}

pub(super) fn verify_jump_dests(instable: &[u8], jumpdests: &[isize]) -> VmrtRes<()> {
    let right = instable.len() as isize - 1;
    for jp in jumpdests {
        let j = *jp;
        if j < 0 || j > right {
            return itr_err_code!(ItrErrCode::JumpOverflow);
        }
        if 0 == instable[j as usize] {
            return itr_err_code!(ItrErrCode::JumpInDataSeg);
        }
    }
    Ok(())
}

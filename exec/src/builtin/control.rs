//! Branch, halt, revert or return a value to the caller.

use crate::Work;
use crate::{LocalCost, Prices};
use crate::{Trap, TrapKind};

use vmwire::rt::{itr_err_code, itr_err_fmt, Bytecode, ItrErrCode, SpaceCap, Value};

pub(super) fn execute(
    inst: Bytecode,
    code: &[u8],
    frame: &mut Work,
    diag: Option<&mut Option<Trap>>,
    cap: &SpaceCap,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtRes<Option<vmwire::rt::Value>> {
    use Bytecode::*;
    match inst {
        JMPL => {
            let t = frame.read_u16(code)?;
            frame.pc = t as usize;
        }
        JMPS => {
            let t = frame.read_u8(code)? as i8;
            // Relative offsets start after the immediate operands.
            frame.jump_relative(t as isize)?;
        }
        JMPSL => {
            let t = frame.read_u16(code)? as i16;
            frame.jump_relative(t as isize)?;
        }
        BRL => {
            // The target is an absolute u16 offset.
            let t = frame.read_u16(code)?;
            let cond = frame.pop()?.extract_bool()?;
            if cond {
                frame.pc = t as usize;
            }
        }
        BRS => {
            let t = frame.read_u8(code)? as i8;
            let cond = frame.pop()?.extract_bool()?;
            if cond {
                frame.jump_relative(t as isize)?;
            }
        }
        BRSL => {
            let t = frame.read_u16(code)? as i16;
            let cond = frame.pop()?.extract_bool()?;
            if cond {
                frame.jump_relative(t as isize)?;
            }
        }
        BRSLN => {
            let t = frame.read_u16(code)? as i16;
            let cond = frame.pop()?.extract_bool()?;
            if !cond {
                frame.jump_relative(t as isize)?;
            }
        }
        REQ => {
            // `require <errorValue>, <condition>`: condition on top.
            let condition = frame.pop()?.extract_bool()?;
            let error_value = frame.pop()?;
            validate_error_scalar(&error_value, cap)?;
            if !condition {
                if let Some(d) = diag {
                    *d = Some((TrapKind::Require, Some(error_value.clone())));
                }
                return itr_err_fmt!(
                    ItrErrCode::UserAbort,
                    "require failed: {}",
                    error_value.render()
                );
            }
        }
        AST => {
            if !frame.pop()?.extract_bool()? {
                if let Some(d) = diag {
                    *d = Some((TrapKind::Assert, None));
                }
                return itr_err_fmt!(ItrErrCode::ThrowAbort, "VM return failed: nil");
            }
        }
        ERR => {
            let v = frame.pop()?;
            validate_error_scalar(&v, cap)?;
            if let Some(d) = diag {
                *d = Some((TrapKind::Throw, Some(v.clone())));
            }
            return itr_err_fmt!(ItrErrCode::ThrowAbort, "VM return failed: {}", v.render());
        }
        ABT => {
            if let Some(d) = diag {
                *d = Some((TrapKind::Abort, None));
            }
            return itr_err_fmt!(ItrErrCode::ThrowAbort, "VM return failed: nil");
        }
        RET => {
            let v = frame.pop()?;
            return Ok(Some(v));
        }
        END => return Ok(Some(Value::Nil)),

        BURN => {
            let raw = frame.read_u16(code)?;
            let extra = gst.burn_extra(raw as i64);
            step_gas.resource(extra);
        }
        NOP => {}
        NT => return itr_err_code!(ItrErrCode::InstNeverTouch),
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(None)
}

fn validate_error_scalar(val: &Value, cap: &SpaceCap) -> vmwire::rt::VmrtRes<()> {
    val.check_non_nil_scalar(ItrErrCode::CastBeValueFail)?;
    let val_len = val.extract_bytes_len_with_error_code(ItrErrCode::OutOfValueSize)?;
    if !SpaceCap::scalar_field_len_fits(val_len, cap.value_size) {
        let eff_max = cap.value_size.min(SpaceCap::FIELD_BYTES_SERIALIZE_MAX);
        return itr_err_fmt!(
            ItrErrCode::OutOfValueSize,
            "value too long, max {} bytes but got {}",
            eff_max,
            val_len
        );
    }
    Ok(())
}

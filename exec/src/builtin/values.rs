//! Push literal operands and convert stack values between VM types.

use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{itr_err_code, Bytecode, ItrErrCode, SpaceCap, Value, ValueTy};

pub(super) fn execute(
    inst: Bytecode,
    code: &[u8],
    frame: &mut Work,
    cap: &SpaceCap,
    gst: &Prices,
    step_gas: &mut LocalCost,
    policy: &chain_policy::ChainPolicy,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        PU8 => {
            let v = frame.read_u8(code)?;
            frame.push(Value::U8(v))?;
        }
        PU16 => {
            let v = frame.read_u16(code)?;
            frame.push(Value::U16(v))?;
        }
        PBUF => {
            let len = frame.read_u8(code)? as usize;
            let v = frame.read_buffer(code, len)?;
            v.check_value_cap(cap)?;
            step_gas.resource(gst.stack_copy(v.val_size()));
            frame.push(v)?;
        }
        PBUFL => {
            let len = frame.read_u16(code)? as usize;
            let v = frame.read_buffer(code, len)?;
            v.check_value_cap(cap)?;
            step_gas.resource(gst.stack_copy(v.val_size()));
            frame.push(v)?;
        }
        P0 | P1 | P2 | P3 => frame.push(Value::U8(inst as u8 - P0 as u8))?,
        PNBUF => frame.push(Value::Bytes(vec![]))?,
        PNIL => frame.push(Value::Nil)?,
        PTRUE => frame.push(Value::Bool(true))?,
        PFALSE => frame.push(Value::Bool(false))?,

        CU8 => frame.peek()?.cast_width(8)?,
        CU16 => frame.peek()?.cast_width(16)?,
        CU32 => frame.peek()?.cast_width(32)?,
        CU64 => frame.peek()?.cast_width(64)?,
        CU128 => frame.peek()?.cast_width(128)?,
        CBYTES => frame.peek()?.cast_bytes()?,
        CTO => {
            let ty = vmwire::rt::parse_cto_target_ty_param(frame.read_u8(code)?)?;
            frame.peek()?.cast_to(ty as u8, policy)?;
        }
        TNIL => {
            let t = frame.peek()?.ty();
            *frame.peek()? = Value::Bool(t == ValueTy::Nil);
        }
        TLIST => {
            let is = matches!(frame.peek()?, Value::Compo(c) if c.is_list());
            *frame.peek()? = Value::Bool(is);
        }
        TMAP => {
            let is = matches!(frame.peek()?, Value::Compo(c) if c.is_map());
            *frame.peek()? = Value::Bool(is);
        }
        TIS => {
            let ty = vmwire::rt::parse_value_ty_param(frame.read_u8(code)?)?;
            let t = frame.peek()?.ty();
            *frame.peek()? = Value::Bool(t == ty);
        }
        TID => {
            let n = frame.peek()?.ty_num();
            *frame.peek()? = Value::U8(n);
        }

        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

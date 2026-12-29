//! Allocate and access local slots. XLG and XOP delegate to operators.rs.

mod operators;

use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{itr_err_code, Bytecode, ItrErr, ItrErrCode, SpaceCap};

pub(super) fn execute(
    inst: Bytecode,
    code: &[u8],
    frame: &mut Work,
    cap: &SpaceCap,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        XLG => {
            let mark = frame.read_u8(code)?;
            let (opt, lidx) = vmwire::rt::decode_local_logic_mark(mark);
            let base = frame
                .locals
                .get(lidx as usize)
                .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
            let top = frame
                .ops
                .last_mut()
                .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
            if matches!(opt, vmwire::rt::LxLg::Eq | vmwire::rt::LxLg::Ne) {
                step_gas.resource(gst.stack_cmp(crate::value_compare_fee(
                    base,
                    top,
                    gst.container_cmp_header,
                )));
            }
            operators::local_logic(opt.bytecode(), base, top)?;
        }
        XOP => {
            let mark = frame.read_u8(code)?;
            let mut rhs = frame.pop()?;
            let (op, lidx) = vmwire::rt::decode_local_operand_mark(mark);
            let slot = frame.local_slot_mut(lidx as usize)?;
            operators::local_operand(op.bytecode(), slot, &mut rhs)?;
            step_gas.resource(gst.stack_write(slot.val_size()));
        }
        GET | GET0 | GET1 | GET2 | GET3 | GETX => {
            let idx = match inst {
                GET => frame.read_u8(code)? as usize,
                GETX => frame.peek()?.extract_u16()? as usize,
                _ => (inst as u8 - GET0 as u8) as usize,
            };
            let v = frame.local_load(idx)?.into_valid_with_cap(cap)?;
            step_gas.resource(gst.stack_copy(v.dup_size()));
            if inst == GETX {
                *frame.peek()? = v;
            } else {
                frame.push(v)?;
            }
        }
        PUT | PUTX => {
            let v = frame.pop()?.into_valid_with_cap(cap)?;
            step_gas.resource(gst.stack_write(v.val_size()));
            let idx = if inst == PUT {
                frame.read_u8(code)? as u16
            } else {
                frame.pop()?.extract_u16()?
            };
            frame.local_save(idx, v)?;
        }
        ALLOC => {
            let num = frame.read_u8(code)?;
            frame.local_alloc(num)?;
            step_gas.resource(gst.one_local_alloc.saturating_mul(num as i64));
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

//! Rearrange stack operands and select between two values.

use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{itr_err_code, itr_err_fmt, Bytecode, ItrErr, ItrErrCode};

pub(super) fn execute(
    inst: Bytecode,
    code: &[u8],
    frame: &mut Work,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        DUP => {
            let top = frame
                .ops
                .last()
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
            step_gas.resource(gst.stack_copy(top.dup_size()));
            frame.push(top)?;
        }
        DUPN => {
            let n = frame.read_u8(code)?;
            let m = frame.ops.len();
            let nsz = n as usize;
            let mut bsz = 0usize;
            if nsz <= m {
                for v in &frame.ops[m - nsz..m] {
                    bsz += v.dup_size();
                }
            }
            step_gas.resource(gst.stack_copy(bsz));
            frame.dupn(n)?;
        }
        POP => {
            frame.pop()?;
        }
        POPN => {
            let n = frame.read_u8(code)?;
            step_gas.resource(gst.stack_move_items(n as usize));
            if n as usize > frame.ops.len() {
                return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
            }
            let len = frame.ops.len();
            frame.ops.truncate(len - n as usize);
        }
        ROLL0 => {
            step_gas.resource(gst.stack_move_items(1));
            frame.roll(0)?;
        }
        ROLL => {
            let n = frame.read_u8(code)?;
            step_gas.resource(gst.stack_move_items(n as usize + 1));
            frame.roll(n)?;
        }
        SWAP => {
            step_gas.resource(gst.stack_move_items(2));
            let len = frame.ops.len();
            if len < 2 {
                return itr_err_fmt!(ItrErrCode::StackError, "Read empty stack");
            }
            frame.ops.swap(len - 1, len - 2);
        }
        REV => {
            let n = frame.read_u8(code)?;
            step_gas.resource(gst.stack_move_items(n as usize));
            frame.reverse(n)?;
        }
        CHOOSE => {
            let l = frame.ops.len();
            if l < 3 {
                return itr_err_code!(ItrErrCode::OutOfStack);
            }
            let c = l - 3;
            let pick = if frame.ops[c].extract_bool()? {
                c + 1
            } else {
                c + 2
            };
            step_gas.resource(gst.stack_move_items(2));
            frame.ops.swap(c, pick);
            frame.ops.truncate(l - 2);
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

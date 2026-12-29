//! Concatenate, slice, inspect and update byte buffers.

use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{itr_err_code, itr_err_fmt, Bytecode, ItrErr, ItrErrCode, SpaceCap, Value};

pub(super) fn execute(
    inst: Bytecode,
    code: &[u8],
    fitsh: bool,
    frame: &mut Work,
    cap: &SpaceCap,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        CAT => {
            let len = frame.ops.len();
            let a_sz = frame
                .ops
                .get(len.wrapping_sub(2))
                .map(|v| v.val_size())
                .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
            let b_sz = frame
                .ops
                .get(len.wrapping_sub(1))
                .map(|v| v.val_size())
                .ok_or_else(|| ItrErr::code(ItrErrCode::StackError))?;
            step_gas.resource(gst.stack_op(a_sz + b_sz));
            let y = frame.pop()?;
            let x = frame.peek()?;
            let av = x.bytes_view(ItrErrCode::BytesHandle)?;
            let bv = y.bytes_view(ItrErrCode::BytesHandle)?;
            let total = av
                .len()
                .checked_add(bv.len())
                .filter(|n| *n <= cap.value_size)
                .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfValueSize))?;
            let mut buf = Vec::with_capacity(total);
            buf.extend_from_slice(&av);
            buf.extend_from_slice(&bv);
            *x = Value::Bytes(buf).into_valid_with_cap(cap)?;
        }
        JOIN => {
            let n = frame.read_u8(code)?;
            let l = frame.ops.len();
            if n as usize > l {
                return itr_err_code!(ItrErrCode::OutOfStack);
            }
            let bsz: usize = frame.ops[l - n as usize..]
                .iter()
                .map(|v| v.val_size())
                .sum();
            step_gas.resource(gst.stack_op(bsz));
            if n < 3 {
                return itr_err_fmt!(ItrErrCode::StackError, "inst join param must be at least 3");
            }
            let buf = join_bytes(frame.ops[l - n as usize..].iter(), cap)?;
            frame.ops.truncate(l - n as usize);
            frame.push(Value::Bytes(buf).into_valid_with_cap(cap)?)?;
        }
        BYTE => {
            let l = frame.ops.len();
            let bsz = frame
                .ops
                .get(l.wrapping_sub(2))
                .map(|v| v.val_size())
                .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
            step_gas.resource(gst.stack_op(bsz));
            let i = frame.pop()?.extract_u16()?;
            let x = frame.peek()?;
            let buf = x.bytes_view(ItrErrCode::BytesHandle)?;
            let b = match buf.get(i as usize) {
                Some(b) => Value::U8(*b),
                None => return itr_err_fmt!(ItrErrCode::StackError, "read buf byte overflow"),
            };
            *x = b;
        }
        CUT => {
            let l = frame.pop()?;
            let o = frame.pop()?;
            step_gas.resource(gst.stack_op(frame.peek()?.val_size()));
            let len = l.extract_u16()? as usize;
            let ost = o.extract_u16()? as usize;
            let x = frame.peek()?;
            let val = x.bytes_view(ItrErrCode::BytesHandle)?;
            let end = len
                .checked_add(ost)
                .ok_or_else(|| ItrErr::new(ItrErrCode::StackError, "cutout buf index overflow"))?;
            if end > val.len() {
                return itr_err_fmt!(ItrErrCode::StackError, "cutout buf overflow");
            }
            *x = Value::Bytes(val[ost..end].to_vec());
        }
        LEFT | RIGHT | LDROP | RDROP => {
            step_gas.resource(gst.stack_op(frame.peek()?.val_size()));
            let n = frame.read_u8(code)? as usize;
            let x = frame.peek()?;
            let buf = x.bytes_view(ItrErrCode::BytesHandle)?;
            let out = match inst {
                LEFT => {
                    if n > buf.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "cut buf left overflow");
                    }
                    buf[..n].to_vec()
                }
                RIGHT => {
                    let spx = buf.len().checked_sub(n).ok_or_else(|| {
                        ItrErr::new(ItrErrCode::StackError, "cut buf right overflow")
                    })?;
                    buf[spx..].to_vec()
                }
                LDROP => {
                    if n > buf.len() {
                        return itr_err_fmt!(ItrErrCode::StackError, "drop buf left overflow");
                    }
                    buf[n..].to_vec()
                }
                _ => {
                    let spx = buf.len().checked_sub(n).ok_or_else(|| {
                        ItrErr::new(ItrErrCode::StackError, "drop buf right overflow")
                    })?;
                    buf[..spx].to_vec()
                }
            };
            *x = Value::Bytes(out);
        }
        SIZE => {
            let n = frame.peek()?.can_get_size()?;
            *frame.peek()? = Value::U16(n);
        }

        BUFSET => {
            if !fitsh {
                return itr_err_code!(ItrErrCode::InstDisabled);
            }
            let src = frame.pop()?;
            let ost = frame.pop()?;
            step_gas.resource(gst.stack_op(frame.peek()?.val_size()));
            let data = src.bytes_view(ItrErrCode::BytesHandle)?;
            let start = ost.extract_u16()? as usize;
            let x = frame.peek()?;
            let end = start
                .checked_add(data.len())
                .ok_or_else(|| ItrErr::new(ItrErrCode::StackError, "bufset buf index overflow"))?;
            let write = |buf: &mut [u8]| {
                if end > buf.len() {
                    return itr_err_fmt!(ItrErrCode::StackError, "bufset buf overflow");
                }
                buf[start..end].copy_from_slice(&data);
                Ok(())
            };
            if let Value::Bytes(buf) = x {
                write(buf)?;
            } else {
                let mut buf = x.extract_bytes_with_error_code(ItrErrCode::BytesHandle)?;
                write(&mut buf)?;
                *x = Value::Bytes(buf);
            }
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

/// JOIN and ITEMCAT check type and cumulative size in operand order.
pub(super) fn join_bytes<'a>(
    items: impl Iterator<Item = &'a Value> + Clone,
    cap: &SpaceCap,
) -> vmwire::rt::VmrtRes<Vec<u8>> {
    let mut total = 0usize;
    for v in items.clone() {
        let len = v.extract_bytes_len_with_error_code(ItrErrCode::BytesHandle)?;
        total = total
            .checked_add(len)
            .filter(|n| *n <= cap.value_size)
            .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfValueSize))?;
    }
    let mut buf = Vec::with_capacity(total);
    for v in items {
        buf.extend_from_slice(&v.bytes_view(ItrErrCode::BytesHandle)?);
    }
    Ok(buf)
}

//! Read, write and grow frame-local heap bytes. Range checks live in frame/heap.rs.

use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{itr_err_code, Bytecode, ItrErr, ItrErrCode, SpaceCap, Value};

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
        HREADUL => {
            let mark = frame.read_u16(code)?;
            let v = frame.heap_read_uint((mark >> 13) as u16, mark & 0b0001_1111_1111_1111)?;
            step_gas.resource(gst.heap_read(v.val_size()));
            frame.push(v)?;
        }
        HREADU => {
            let mark = frame.read_u8(code)?;
            let v = frame.heap_read_uint((mark >> 6) as u16, (mark & 0b0011_1111) as u16)?;
            step_gas.resource(gst.heap_read(v.val_size()));
            frame.push(v)?;
        }
        HWRITEXL => {
            let v = frame.pop()?;
            step_gas.resource(gst.heap_write(v.val_size()));
            let off = frame.read_u16(code)? as usize;
            heap_write(frame, off, v)?;
        }
        HWRITEX => {
            let v = frame.pop()?;
            step_gas.resource(gst.heap_write(v.val_size()));
            let off = frame.read_u8(code)? as usize;
            heap_write(frame, off, v)?;
        }
        HREAD => {
            let n = frame.pop()?;
            let len = n.extract_u16()? as usize;
            step_gas.resource(gst.heap_read(len));
            let start = frame.peek()?.extract_u32()? as usize;
            let right = frame.heap_checked_right(start, len, "read overflow")?;
            let bytes = frame.heap[start..right].to_vec();
            *frame.peek()? = Value::Bytes(bytes).into_valid_with_cap(cap)?;
        }
        HWRITE => {
            // Value is stack TOP, the
            // offset sits below it; gas is charged before the offset read.
            let v = frame.pop()?;
            step_gas.resource(gst.heap_write(v.val_size()));
            let off = frame.pop()?.extract_u32()? as usize;
            heap_write(frame, off, v)?;
        }
        HGROW => {
            let seg = frame.read_u8(code)?;
            let gas = frame.heap_grow(seg, cap.heap_grow_segment, cap.heap_segment, gst)?;
            step_gas.resource(gas);
        }

        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

fn heap_write(frame: &mut Work, off: usize, v: Value) -> vmwire::rt::VmrtRes<()> {
    let data = v
        .bytes_view(ItrErrCode::CastBeBytesFail)
        .map_err(|e| ItrErr::new(ItrErrCode::HeapError, &e.1))?;
    let right = frame.heap_checked_right(off, data.len(), "write overflow")?;
    frame.heap[off..right].copy_from_slice(&data);
    Ok(())
}

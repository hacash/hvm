//! Read message and blob data in the transaction's original action order.

use super::{out, TxBlob, TxBlobNum, TxBlobSize, TxMessage, TxMessageNum, TxMessageSingle};
use base::{ActOut, Ledger};
use sys::{codes, Ret};

fn no_siblings() -> sys::Error {
    sys::errc(
        codes::UNSUPPORTED,
        "message/blob syscalls need the sibling adapter of the execution session",
    )
}

pub fn tx_message(action: &TxMessage, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let idx = action.idx.uint();
    let messages = ctx.sibling_messages().ok_or_else(no_siblings)?;
    let Some(data) = messages.get(idx as usize) else {
        return Err(sys::errf!("transaction message index {} out of range", idx));
    };
    out(action, data.to_vec())
}

pub fn tx_message_single(action: &TxMessageSingle, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let messages = ctx.sibling_messages().ok_or_else(no_siblings)?;
    let [message] = messages.as_slice() else {
        return Err(sys::errf!("transaction must contain exactly one message"));
    };
    out(action, message.to_vec())
}

fn blob(ctx: &dyn Ledger, idx: u8) -> Ret<&[u8]> {
    let blobs = ctx.sibling_blobs().ok_or_else(no_siblings)?;
    let Some(data) = blobs.get(idx as usize) else {
        return Err(sys::errf!("transaction blob index {} out of range", idx));
    };
    Ok(data)
}

pub fn tx_blob(action: &TxBlob, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let data = blob(ctx, action.idx.uint())?;
    let start = action.start.uint() as usize;
    let end = action.end.uint() as usize;
    let Some(slice) = data.get(start..end) else {
        return Err(sys::errf!(
            "blob range [{}..{}] out of range for size {}",
            start,
            end,
            data.len()
        ));
    };
    out(action, slice.to_vec())
}

pub fn tx_blob_size(action: &TxBlobSize, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let idx = action.idx.uint();
    let len = blob(ctx, idx)?.len();
    if len > u16::MAX as usize {
        return Err(sys::errf!(
            "transaction blob {} size {} exceeds u16::MAX",
            idx,
            len
        ));
    }
    out(action, (len as u16).to_be_bytes().to_vec())
}

pub fn tx_message_num(action: &TxMessageNum, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let n = ctx.sibling_messages().ok_or_else(no_siblings)?.len();
    if n > u8::MAX as usize {
        return Err(sys::errf!("message count exceeds u8"));
    }
    out(action, vec![n as u8])
}

pub fn tx_blob_num(action: &TxBlobNum, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let n = ctx.sibling_blobs().ok_or_else(no_siblings)?.len();
    if n > u8::MAX as usize {
        return Err(sys::errf!("blob count exceeds u8"));
    }
    out(action, vec![n as u8])
}

//! Inspect container keys, extract elements and unpack contents onto the stack.

use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{itr_err_code, Bytecode, CompoItem, ItrErr, ItrErrCode, SpaceCap, Value};

pub(in crate::builtin) fn execute(
    inst: Bytecode,
    frame: &mut Work,
    cap: &SpaceCap,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        LENGTH => {
            let x = frame.peek()?;
            let len = match &*x {
                Value::Tuple(t) => {
                    if t.len() > cap.tuple_length {
                        return itr_err_code!(ItrErrCode::OutOfCompoLen);
                    }
                    t.len()
                }
                Value::Compo(c) => {
                    let n = c.len()?;
                    if n > cap.compo_length {
                        return itr_err_code!(ItrErrCode::OutOfCompoLen);
                    }
                    n
                }
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            *x = Value::U32(len as u32);
        }
        HASKEY => {
            let k = frame.pop()?;
            let x = frame.peek()?;
            let has = match &*x {
                Value::Tuple(t) => {
                    let idx = k.extract_u32()? as usize;
                    idx < t.len()
                }
                Value::Compo(c) if c.is_list() => {
                    let idx = k.extract_u32()? as usize;
                    idx < c.len()?
                }
                Value::Compo(c) => {
                    let key = k.extract_key_bytes()?;
                    c.with_map(|m| Ok(m.contains_key(&key)))?
                }
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let len = container_len_of(x)?;
            step_gas.resource(gst.compo_items_read(len));
            *x = Value::Bool(has);
        }
        ITEMGET => {
            let k = frame.pop()?;
            let x = frame.peek()?;
            let v = match &*x {
                Value::Tuple(t) => {
                    let idx = k.extract_u32()? as usize;
                    match t.as_slice().get(idx) {
                        Some(v) => v.clone(),
                        None => return itr_err_code!(ItrErrCode::CompoNoFindItem),
                    }
                }
                Value::Compo(c) => compo_item_get(c, k)?,
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let v = v.into_valid_with_cap(cap)?;
            let len = container_len_of(frame.peek()?)?;
            step_gas.resource(gst.compo_items_read(len));
            step_gas.resource(gst.compo_bytes(v.val_size()));
            *frame.peek()? = v;
        }
        KEYS | VALUES => {
            let x = frame.peek()?;
            let c = match &*x {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let (items, len, bsz) = if inst == KEYS {
                c.with_map(|m| {
                    let mut bsz = 0usize;
                    let mut keys = Vec::with_capacity(m.len());
                    for k in m.keys() {
                        bsz = bsz.saturating_add(k.len());
                        let key = Value::Bytes(k.clone());
                        key.can_get_size()?;
                        keys.push(key);
                    }
                    Ok((keys, m.len(), bsz))
                })?
            } else {
                c.with_map(|m| {
                    let mut bsz = 0usize;
                    let mut vals = Vec::with_capacity(m.len());
                    for v in m.values() {
                        bsz = bsz.saturating_add(v.val_size());
                        vals.push(v.clone());
                    }
                    Ok((vals, m.len(), bsz))
                })?
            };
            let list = CompoItem::from_list_with_limit(items, cap.compo_length)?;
            step_gas.resource(gst.compo_items_read(len));
            step_gas.resource(gst.compo_bytes(bsz));
            *x = Value::Compo(list);
        }
        UNPACK => {
            let i = frame.pop()?.extract_u8()? as usize;
            let len = container_len_of(frame.peek()?)?;
            step_gas.resource(gst.compo_items_read(len));
            let items: Vec<Value> = match &*frame.peek()? {
                Value::Tuple(t) => t.to_vec(),
                Value::Compo(c) => match c.with_list(|l| Ok(l.iter().cloned().collect())) {
                    Ok(v) => v,
                    Err(_) => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
                },
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let end = i
                .checked_add(items.len())
                .ok_or_else(|| ItrErr::code(ItrErrCode::OutOfStack))?;
            if frame.locals.len() < end {
                return itr_err_code!(ItrErrCode::OutOfStack);
            }
            let mut write_gas = 0i64;
            for (n, item) in items.into_iter().enumerate() {
                let item = item.into_valid_with_cap(cap)?;
                crate::check_container_cap(&item, cap)?;
                write_gas = write_gas.wrapping_add(gst.stack_write(item.val_size()));
                let idx = u8::try_from(i + n).map_err(|_| ItrErr::code(ItrErrCode::OutOfStack))?;
                frame.local_save(idx as u16, item)?;
            }
            step_gas.resource(write_gas);
            frame.pop()?;
        }

        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

fn container_len_of(v: &Value) -> vmwire::rt::VmrtRes<usize> {
    match v {
        Value::Tuple(t) => Ok(t.len()),
        Value::Compo(c) => c.len(),
        _ => itr_err_code!(ItrErrCode::CompoOpNotMatch),
    }
}

fn compo_item_get(c: &CompoItem, k: Value) -> vmwire::rt::VmrtRes<Value> {
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list(|l| {
            l.get(idx)
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CompoNoFindItem))
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map(|m| {
            m.get(&key)
                .cloned()
                .ok_or_else(|| ItrErr::code(ItrErrCode::CompoNoFindItem))
        })
    }
}

//! Update existing lists and maps.

use super::mutation::{compo_insert, compo_item_set, compo_merge, compo_remove};
use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{itr_err_code, Bytecode, ItrErr, ItrErrCode, SpaceCap, Value};

pub(in crate::builtin) fn execute(
    inst: Bytecode,
    fitsh: bool,
    frame: &mut Work,
    cap: &SpaceCap,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        INSERT => {
            let v = frame.pop()?;
            let k = frame.pop()?;
            let c = match frame.peek()? {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let ksz = if c.is_map() {
                k.extract_key_bytes()?.len()
            } else {
                0
            };
            let len = c.len()?;
            step_gas.resource(gst.compo_items_edit(len));
            step_gas.resource(gst.compo_bytes(ksz));
            step_gas.resource(gst.compo_bytes(v.val_size()));
            compo_insert(&c, cap, k, v)?;
        }
        REMOVE => {
            let k = frame.pop()?;
            let c = match frame.peek()? {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let len = c.len()?;
            step_gas.resource(gst.compo_items_edit(len));
            compo_remove(&c, k)?;
        }
        CLEAR => {
            let c = match frame.peek()? {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let len = c.len()?;
            let bsz = c.val_size()?;
            step_gas.resource(gst.compo_items_edit(len));
            step_gas.resource(gst.compo_bytes(bsz));
            if c.is_list() {
                c.with_list_mut(|l| {
                    l.clear();
                    Ok(())
                })?;
            } else {
                c.with_map_mut(|m| {
                    m.clear();
                    Ok(())
                })?;
            }
        }
        MERGE => {
            let a = frame.pop()?;
            let (src_len, src_bsz) = match &a {
                Value::Compo(c) => (c.len()?, c.val_size()?),
                _ => (0, 0),
            };
            step_gas.resource(gst.compo_items_copy(src_len));
            step_gas.resource(gst.compo_bytes(src_bsz));
            let dst = match frame.peek()? {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let src = match a {
                Value::Compo(c) => c,
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            compo_merge(&dst, cap, &src)?;
        }

        TAKEFIRST | TAKELAST => {
            let x = frame.pop()?;
            let c = match &x {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let len = c.len()?;
            let v = c.with_list_mut(|l| {
                let v = if inst == TAKEFIRST {
                    l.pop_front()
                } else {
                    l.pop_back()
                };
                v.ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpOverflow))
            })?;
            let v = v.into_valid_with_cap(cap)?;
            step_gas.resource(gst.compo_items_edit(len));
            step_gas.resource(gst.compo_bytes(v.val_size()));
            frame.push(v)?;
        }
        APPEND => {
            let v = frame.pop()?;
            let c = match frame.peek()? {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let len = c.len()?;
            step_gas.resource(gst.compo_items_edit(len));
            step_gas.resource(gst.compo_bytes(v.val_size()));
            v.check_scalar()?;
            if !c.is_list() {
                return itr_err_code!(ItrErrCode::CompoOpInvalid);
            }
            if len >= cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            c.with_list_mut(|l| {
                l.push_back(v);
                Ok(())
            })?;
        }
        ITEMSET => {
            if !fitsh {
                return itr_err_code!(ItrErrCode::InstDisabled);
            }
            let v = frame.pop()?;
            let k = frame.pop()?;
            let c = match frame.peek()? {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let len = c.len()?;
            step_gas.resource(gst.compo_items_edit(len));
            step_gas.resource(gst.compo_bytes(v.val_size()));
            compo_item_set(&c, k, v)?;
        }
        ITEMCAT => {
            if !fitsh {
                return itr_err_code!(ItrErrCode::InstDisabled);
            }
            let x = frame.peek()?;
            let c = match &*x {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            // Only nested values need another lock for size accounting.
            // Keep their handles until the list lock has been released.
            let mut nested = Vec::new();
            let (len, mut size, buf) = c
                .with_list(|items| {
                    let mut size = 0usize;
                    for item in items {
                        if matches!(item, Value::Compo(_) | Value::Tuple(_)) {
                            nested.push(item.clone());
                        } else {
                            size = size.saturating_add(item.val_size());
                        }
                    }
                    let buf = super::super::bytes::join_bytes(items.iter(), cap);
                    Ok((items.len(), size, buf))
                })
                .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
            for item in nested {
                size = size.saturating_add(item.val_size());
            }
            step_gas.resource(gst.stack_op(size));
            let v = Value::Bytes(buf?).into_valid_with_cap(cap)?;
            step_gas.resource(gst.compo_items_read(len));
            *x = v;
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

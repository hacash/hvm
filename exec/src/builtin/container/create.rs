//! Construct, clone and convert lists, maps and tuples.

use crate::Work;
use crate::{LocalCost, Prices};

use vmwire::rt::{
    itr_err_code, itr_err_fmt, Bytecode, CompoItem, ItrErr, ItrErrCode, SpaceCap, TupleItem, Value,
};

pub(in crate::builtin) fn execute(
    inst: Bytecode,
    frame: &mut Work,
    cap: &SpaceCap,
    gst: &Prices,
    step_gas: &mut LocalCost,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        NEWLIST => frame.push(Value::Compo(CompoItem::new_list()))?,
        NEWMAP => frame.push(Value::Compo(CompoItem::new_map()))?,
        PACKLIST => {
            let n = frame.pop()?.extract_u16()? as usize;
            if n == 0 {
                return itr_err_code!(ItrErrCode::CompoPackError);
            }
            if n > cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            if n > frame.ops.len() {
                return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
            }
            let items: Vec<Value> = frame.ops.split_off(frame.ops.len() - n);
            for item in &items {
                item.check_scalar()?;
            }
            let c = CompoItem::from_list_with_limit(items, cap.compo_length)?;
            step_gas.resource(gst.compo_items_edit(n));
            frame.push(Value::Compo(c))?;
        }
        PACKMAP => {
            let n = frame.pop()?.extract_u16()? as usize;
            if n == 0 {
                return itr_err_code!(ItrErrCode::CompoPackError);
            }
            if n > cap.compo_length.saturating_mul(2) {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            if n > frame.ops.len() {
                return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
            }
            let mut map = std::collections::BTreeMap::new();
            {
                let mut items = frame.ops.drain(frame.ops.len() - n..);
                if !n.is_multiple_of(2) {
                    return itr_err_code!(ItrErrCode::CompoPackError);
                }
                while let (Some(key), Some(value)) = (items.next(), items.next()) {
                    let key = key.extract_key_bytes()?;
                    value.check_scalar()?;
                    if map.insert(key, value).is_some() {
                        return itr_err_fmt!(
                            ItrErrCode::CompoPackError,
                            "duplicate key in pack_map"
                        );
                    }
                }
            }
            let c = CompoItem::from_map_with_limit(map, cap.compo_length)?;
            step_gas.resource(gst.compo_items_edit(n));
            frame.push(Value::Compo(c))?;
        }
        CLONE => {
            let x = frame.peek()?;
            let c = match &*x {
                Value::Compo(c) => c.clone(),
                _ => return itr_err_code!(ItrErrCode::CompoOpNotMatch),
            };
            let len = c.len()?;
            let bsz = c.val_size()?;
            let copy = c.clone_deep_with_limit(cap.compo_length)?;
            step_gas.resource(gst.compo_items_copy(len));
            step_gas.resource(gst.compo_bytes(bsz));
            *x = Value::Compo(copy);
        }
        PACKTUPLE => {
            let n = frame.pop()?.extract_u16()? as usize;
            if n == 0 {
                return itr_err_code!(ItrErrCode::CompoPackError);
            }
            if n > cap.tuple_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            if n > frame.ops.len() {
                return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
            }
            let items: Vec<Value> = frame.ops.split_off(frame.ops.len() - n);
            for item in &items {
                item.check_tuple_item()?;
            }
            let t = TupleItem::new(items)?;
            step_gas.resource(gst.compo_items_edit(n));
            frame.push(Value::Tuple(t))?;
        }
        TUPLE2LIST => {
            let x = frame.peek()?;
            let Value::Tuple(t) = &*x else {
                return itr_err_code!(ItrErrCode::CastFail);
            };
            let items = t.to_vec();
            let len = items.len();
            if len > cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            let mut bsz = 0usize;
            for item in &items {
                bsz = bsz.saturating_add(item.val_size());
                if let Err(e) = item.check_scalar() {
                    if e.0 == ItrErrCode::CastBeValueFail {
                        return itr_err_code!(ItrErrCode::CastFail);
                    }
                    return Err(e);
                }
            }
            let list = CompoItem::from_list_with_limit(items, cap.compo_length).map_err(|e| {
                if e.0 == ItrErrCode::CastBeValueFail {
                    ItrErr::code(ItrErrCode::CastFail)
                } else {
                    e
                }
            })?;
            step_gas.resource(gst.compo_items_copy(len));
            step_gas.resource(gst.compo_bytes(bsz));
            *x = Value::Compo(list);
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

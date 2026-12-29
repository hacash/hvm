//! Apply checked container mutations after decoding stack operands.

use vmwire::rt::{itr_err_code, itr_err_fmt, CompoItem, ItrErr, ItrErrCode, SpaceCap, Value};

pub(super) fn compo_insert(
    c: &CompoItem,
    cap: &SpaceCap,
    k: Value,
    v: Value,
) -> vmwire::rt::VmrtRes<()> {
    v.check_scalar()?;
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list_mut(|l| {
            if idx > l.len() {
                return itr_err_code!(ItrErrCode::CompoOpOverflow);
            }
            if l.len() >= cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            l.insert(idx, v);
            Ok(())
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map_mut(|m| {
            if !m.contains_key(&key) && m.len() >= cap.compo_length {
                return itr_err_code!(ItrErrCode::OutOfCompoLen);
            }
            m.insert(key, v);
            Ok(())
        })
    }
}

pub(super) fn compo_remove(c: &CompoItem, k: Value) -> vmwire::rt::VmrtRes<()> {
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list_mut(|l| {
            if idx >= l.len() {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            l.remove(idx);
            Ok(())
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map_mut(|m| {
            if m.remove(&key).is_none() {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            Ok(())
        })
    }
}

pub(super) fn compo_merge(
    c: &CompoItem,
    cap: &SpaceCap,
    src: &CompoItem,
) -> vmwire::rt::VmrtRes<()> {
    if c == src {
        return itr_err_code!(ItrErrCode::CompoOpInvalid);
    }
    if c.is_list() {
        let sl = src.with_list(|l| Ok(l.clone()))?;
        let new_len = c.len()? + sl.len();
        if new_len > cap.compo_length {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        for v in sl.iter() {
            v.check_scalar()?;
        }
        c.with_list_mut(|dl| {
            dl.extend(sl);
            Ok(())
        })
    } else {
        let sm = src.with_map(|m| Ok(m.clone()))?;
        for (k, v) in sm.iter() {
            v.check_scalar()?;
            if c.with_map(|m| Ok(m.contains_key(k)))? {
                return itr_err_fmt!(ItrErrCode::CompoPackError, "duplicate key in merge");
            }
        }
        let new_len = c.len()? + sm.len();
        if new_len > cap.compo_length {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        c.with_map_mut(|dm| {
            dm.extend(sm);
            Ok(())
        })
    }
}

pub(super) fn compo_item_set(c: &CompoItem, k: Value, v: Value) -> vmwire::rt::VmrtRes<()> {
    v.check_scalar()
        .map_err(|e| ItrErr::new(ItrErrCode::CastBeValueFail, &e.1))?;
    if c.is_list() {
        let idx = k.extract_u32()? as usize;
        c.with_list_mut(|l| {
            if idx >= l.len() {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            l[idx] = v;
            Ok(())
        })
    } else {
        let key = k.extract_key_bytes()?;
        c.with_map_mut(|m| {
            if !m.contains_key(&key) {
                return itr_err_code!(ItrErrCode::CompoNoFindItem);
            }
            m.insert(key, v);
            Ok(())
        })
    }
}

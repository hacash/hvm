//! Price equality checks by the scalar bytes, map keys and container headers visited.

use std::collections::VecDeque;
use vmwire::rt::value::{TupleItem, Value};

/// Charge a header at each container level and the duplicated size of each
/// scalar. Map comparisons also pay for the key bytes visited.
pub fn value_compare_fee(lhs: &Value, rhs: &Value, container_header_fee: usize) -> usize {
    match (lhs, rhs) {
        (Value::Tuple(l), Value::Tuple(r)) => tuple_compare_fee(l, r, container_header_fee),
        (Value::Compo(l), Value::Compo(r)) => compo_compare_fee(l, r, container_header_fee),
        _ => lhs.dup_size().saturating_add(rhs.dup_size()),
    }
}

// Read each list under its own lock. A pair only recurses when both
// items are containers. Otherwise its fee is the sum of the two dup sizes.
struct ListSnapshot {
    len: usize,
    dup_size: usize,
    nested: Option<VecDeque<Value>>,
}

fn list_snapshot(items: &VecDeque<Value>) -> ListSnapshot {
    let mut dup_size = 0usize;
    let mut nested = false;
    for item in items {
        dup_size = dup_size.saturating_add(item.dup_size());
        nested |= matches!(item, Value::Tuple(_) | Value::Compo(_));
    }
    ListSnapshot {
        len: items.len(),
        dup_size,
        nested: nested.then(|| items.clone()),
    }
}

fn compo_compare_fee(
    l: &vmwire::rt::CompoItem,
    r: &vmwire::rt::CompoItem,
    container_header_fee: usize,
) -> usize {
    if l == r {
        return container_header_fee;
    }
    let l_list = l.with_list(|lv| Ok(list_snapshot(lv)));
    let r_list = r.with_list(|rv| Ok(list_snapshot(rv)));
    match (l_list, r_list) {
        (Ok(lv), Ok(rv)) => {
            if lv.len != rv.len {
                return container_header_fee;
            }
            let (Some(lv), Some(rv)) = (&lv.nested, &rv.nested) else {
                return container_header_fee
                    .saturating_add(lv.dup_size)
                    .saturating_add(rv.dup_size);
            };
            let mut fee = container_header_fee;
            for (a, b) in lv.iter().zip(rv.iter()) {
                fee = fee.saturating_add(value_compare_fee(a, b, container_header_fee));
                if fee == usize::MAX {
                    break;
                }
            }
            return fee;
        }
        (Err(_), Err(_)) => {}
        _ => return container_header_fee,
    }
    let Ok(lm) = l.with_map(|m| Ok(m.clone())) else {
        return container_header_fee;
    };
    let Ok(rm) = r.with_map(|m| Ok(m.clone())) else {
        return container_header_fee;
    };
    if lm.len() != rm.len() {
        return container_header_fee;
    }
    let mut fee = container_header_fee;
    for (key, lval) in lm.iter() {
        fee = fee.saturating_add(key.len());
        if fee == usize::MAX {
            break;
        }
        let Some(rval) = rm.get(key) else {
            break;
        };
        fee = fee.saturating_add(value_compare_fee(lval, rval, container_header_fee));
        if fee == usize::MAX {
            break;
        }
    }
    fee
}

fn tuple_compare_fee(l: &TupleItem, r: &TupleItem, container_header_fee: usize) -> usize {
    if l.ptr_eq(r) {
        return container_header_fee;
    }
    if l.len() != r.len() {
        return container_header_fee;
    }
    let mut fee = container_header_fee;
    for (a, b) in l.as_slice().iter().zip(r.as_slice().iter()) {
        fee = fee.saturating_add(value_compare_fee(a, b, container_header_fee));
        if fee == usize::MAX {
            break;
        }
    }
    fee
}

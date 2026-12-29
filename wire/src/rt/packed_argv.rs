//! Packed NTFUNC argv accounting (old `rt/packed_argv.rs`, frozen shapes).

use crate::rt::value::Value;
use field::Address;

/// Packed NTFUNC argv payload size for `nt_bytes` (frozen). Does not use
/// `Value::val_size()`, `REF_DUP_SIZE`, or `stack_move_items`.
pub fn packed_payload_bytes(v: &Value) -> usize {
    match v {
        Value::Nil => 0,
        Value::Bool(_) | Value::U8(_) => 1,
        Value::U16(_) => 2,
        Value::U32(_) => 4,
        Value::U64(_) => 8,
        Value::U128(_) => 16,
        Value::Bytes(b) => b.len(),
        Value::Address(_) => Address::SIZE,
        Value::Tuple(t) => {
            let mut sum = 0usize;
            for item in t.as_slice() {
                sum = sum.saturating_add(packed_payload_bytes(item));
            }
            sum
        }
        Value::Compo(c) => {
            let list = c
                .with_list(|l| Ok(l.iter().map(packed_payload_bytes).sum::<usize>()))
                .unwrap_or(0);
            if list > 0 {
                return list;
            }
            let mapped = c
                .with_map(|m| Ok(m.values().map(packed_payload_bytes).sum::<usize>()))
                .unwrap_or(0);
            if mapped > 0 {
                return mapped;
            }
            0
        }
        Value::Handle(_) => 0,
    }
}

/// Packed NTFUNC argv item count for `compo_items_read` (frozen).
pub fn packed_item_count(v: &Value) -> usize {
    match v {
        Value::Tuple(t) => t.len(),
        Value::Compo(c) => c
            .len()
            .map(|len| if c.is_list() { len } else { 1 })
            .unwrap_or(1),
        _ => 1,
    }
}

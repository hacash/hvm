//! Immutable tuples shared between frames.

use super::{value_content_eq, Value};
use crate::itr_err_code;
use crate::rt::{ItrErrCode, VmrtRes};
use std::fmt;
use std::sync::Arc;

/// Immutable shared tuple payload (old `Rc<[Value]>`, `Send` face).
#[derive(Default, Debug, Clone, PartialEq)]
pub struct TupleItem {
    items: Arc<[Value]>,
}

impl TupleItem {
    pub fn new(items: Vec<Value>) -> VmrtRes<Self> {
        if items.is_empty() {
            return itr_err_code!(ItrErrCode::CompoPackError);
        }
        Ok(Self {
            items: Arc::from(items.into_boxed_slice()),
        })
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Old `ptr_eq`: Arc identity (the gas fast path of the compare fee).
    pub fn ptr_eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.items, &other.items)
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn as_slice(&self) -> &[Value] {
        &self.items
    }

    pub fn to_vec(&self) -> Vec<Value> {
        self.items.to_vec()
    }

    /// Value-by-value content equality (old `TupleItem::content_eq`).
    pub fn content_eq(&self, other: &TupleItem) -> VmrtRes<bool> {
        if self.ptr_eq(other) {
            return Ok(true);
        }
        if self.len() != other.len() {
            return Ok(false);
        }
        for (l, r) in self.as_slice().iter().zip(other.as_slice().iter()) {
            if !value_content_eq(l, r)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn val_size(&self) -> usize {
        let mut sum = 0usize;
        for item in self.items.iter() {
            sum = sum.saturating_add(item.val_size());
            if sum == usize::MAX {
                break;
            }
        }
        sum
    }
}

impl fmt::Display for TupleItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.items.iter().map(Value::render).collect();
        f.write_str(&format!("({})", parts.join(",")))
    }
}

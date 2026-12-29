//! Mutable, shared list and map values. Cloning a handle preserves identity.

use super::{value_content_eq, Value};
use crate::itr_err_code;
use crate::rt::{ItrErr, ItrErrCode, VmrtRes};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

/// Mutable shared compo payload: list or `BTreeMap` keyed by raw key bytes
/// (deterministic iteration order — KEYS/VALUES/ITEMCAT are consensus
/// visible). `Arc<Mutex<_>>` keeps old `Rc<RefCell<_>>` reference sharing
/// while staying `Send`.
#[derive(Debug, Default)]
pub struct CompoInner {
    list: Option<VecDeque<Value>>,
    map: Option<BTreeMap<Vec<u8>, Value>>,
}

impl CompoInner {
    fn as_list(&self) -> VmrtRes<&VecDeque<Value>> {
        self.list
            .as_ref()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }

    fn as_list_mut(&mut self) -> VmrtRes<&mut VecDeque<Value>> {
        self.list
            .as_mut()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }

    fn as_map(&self) -> VmrtRes<&BTreeMap<Vec<u8>, Value>> {
        self.map
            .as_ref()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }

    fn as_map_mut(&mut self) -> VmrtRes<&mut BTreeMap<Vec<u8>, Value>> {
        self.map
            .as_mut()
            .ok_or_else(|| ItrErr::code(ItrErrCode::CompoOpNotMatch))
    }
}

/// Shared compo handle (old `CompoItem(Rc<RefCell<Compo>>)`).
#[derive(Debug, Clone, Default)]
pub struct CompoItem {
    inner: Arc<Mutex<CompoInner>>,
}

impl PartialEq for CompoItem {
    fn eq(&self, other: &Self) -> bool {
        // Old semantics: Rust `==` is NOT contract-visible comparison for
        // compo values (use `value_content_eq`).
        Arc::ptr_eq(&self.inner, &other.inner)
    }
}

impl Eq for CompoItem {}

impl CompoItem {
    pub fn new_list() -> Self {
        CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: Some(VecDeque::new()),
                map: None,
            })),
        }
    }

    pub fn new_map() -> Self {
        CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: None,
                map: Some(BTreeMap::new()),
            })),
        }
    }

    pub fn from_list(items: Vec<Value>) -> VmrtRes<Self> {
        Self::from_list_with_limit(items, crate::rt::cap::SpaceCap::DEFAULT_COMPO_LEN_MAX)
    }

    pub fn from_list_with_limit(items: Vec<Value>, limit: usize) -> VmrtRes<Self> {
        if items.len() > limit {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        Ok(CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: Some(items.into()),
                map: None,
            })),
        })
    }

    pub fn from_map(map: BTreeMap<Vec<u8>, Value>) -> VmrtRes<Self> {
        Self::from_map_with_limit(map, crate::rt::cap::SpaceCap::DEFAULT_COMPO_LEN_MAX)
    }

    pub fn from_map_with_limit(map: BTreeMap<Vec<u8>, Value>, limit: usize) -> VmrtRes<Self> {
        if map.len() > limit {
            return itr_err_code!(ItrErrCode::OutOfCompoLen);
        }
        Ok(CompoItem {
            inner: Arc::new(Mutex::new(CompoInner {
                list: None,
                map: Some(map),
            })),
        })
    }

    pub fn is_list(&self) -> bool {
        self.inner.lock().map(|g| g.list.is_some()).unwrap_or(false)
    }

    pub fn is_map(&self) -> bool {
        self.inner.lock().map(|g| g.map.is_some()).unwrap_or(false)
    }

    pub fn len(&self) -> VmrtRes<usize> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        Ok(if let Some(l) = &g.list {
            l.len()
        } else {
            g.as_map()?.len()
        })
    }

    pub fn with_list<R>(&self, f: impl FnOnce(&VecDeque<Value>) -> VmrtRes<R>) -> VmrtRes<R> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_list()?)
    }

    pub fn with_map<R>(
        &self,
        f: impl FnOnce(&BTreeMap<Vec<u8>, Value>) -> VmrtRes<R>,
    ) -> VmrtRes<R> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_map()?)
    }

    pub fn with_list_mut<R>(
        &self,
        f: impl FnOnce(&mut VecDeque<Value>) -> VmrtRes<R>,
    ) -> VmrtRes<R> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_list_mut()?)
    }

    pub fn with_map_mut<R>(
        &self,
        f: impl FnOnce(&mut BTreeMap<Vec<u8>, Value>) -> VmrtRes<R>,
    ) -> VmrtRes<R> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        f(g.as_map_mut()?)
    }

    /// Deep copy (old `Compo::clone_deep` face used by the CLONE opcode).
    pub fn clone_deep(&self) -> VmrtRes<CompoItem> {
        self.clone_deep_with_limit(crate::rt::cap::SpaceCap::DEFAULT_COMPO_LEN_MAX)
    }

    pub fn clone_deep_with_limit(&self, limit: usize) -> VmrtRes<CompoItem> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        if let Some(l) = &g.list {
            CompoItem::from_list_with_limit(l.iter().cloned().collect(), limit)
        } else {
            CompoItem::from_map_with_limit(g.as_map()?.clone(), limit)
        }
    }

    /// Content equality (old `Compo::content_eq` face).
    pub fn content_eq(&self, other: &CompoItem) -> VmrtRes<bool> {
        let a = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        // The VM counts a shared list/map as one reference. Check identity
        // after the first lock to preserve poison errors, but before locking
        // the same non-reentrant mutex a second time through an alias.
        if Arc::ptr_eq(&self.inner, &other.inner) {
            return Ok(true);
        }
        let b = other
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        if let (Some(la), Some(lb)) = (&a.list, &b.list) {
            if la.len() != lb.len() {
                return Ok(false);
            }
            for (l, r) in la.iter().zip(lb.iter()) {
                if !value_content_eq(l, r)? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        if let (Some(ma), Some(mb)) = (&a.map, &b.map) {
            if ma.len() != mb.len() {
                return Ok(false);
            }
            for (k, v) in ma.iter() {
                match mb.get(k) {
                    Some(v2) => {
                        if !value_content_eq(v, v2)? {
                            return Ok(false);
                        }
                    }
                    None => return Ok(false),
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn val_size(&self) -> VmrtRes<usize> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ItrErr::code(ItrErrCode::CompoOpInvalid))?;
        if let Some(l) = &g.list {
            let mut sum = 0usize;
            for v in l.iter() {
                sum = sum.saturating_add(v.val_size());
                if sum == usize::MAX {
                    break;
                }
            }
            Ok(sum)
        } else {
            let mut sum = 0usize;
            for (k, v) in g.as_map()?.iter() {
                sum = sum.saturating_add(k.len());
                if sum == usize::MAX {
                    break;
                }
                sum = sum.saturating_add(v.val_size());
                if sum == usize::MAX {
                    break;
                }
            }
            Ok(sum)
        }
    }
}

impl fmt::Display for CompoItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.inner.lock();
        let Ok(g) = g else {
            return f.write_str("compo(<poisoned>)");
        };
        if let Some(l) = &g.list {
            let parts: Vec<String> = l.iter().map(Value::render).collect();
            f.write_str(&format!("[{}]", parts.join(",")))
        } else if let Some(m) = &g.map {
            let parts: Vec<String> = m
                .iter()
                .map(|(k, v)| format!("0x{}:{}", sys::ToHex::to_hex(k.as_slice()), v.render()))
                .collect();
            f.write_str(&format!("{{{}}}", parts.join(",")))
        } else {
            f.write_str("compo(?)")
        }
    }
}

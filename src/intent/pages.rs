//! Page through intent keys in deterministic order.

use super::IntentRuntime;
use crate::rt::{itr_err_fmt, ContractAddress, ItrErrCode, Value, VmrtRes};

/// Intent read result: optional blob payload plus per-call data pages.
type IntentReadOut = (Option<Vec<u8>>, Vec<Vec<u8>>);

impl IntentRuntime {
    pub fn keys_page(
        &self,
        owner: &ContractAddress,
        id: usize,
        cursor: usize,
        limit: usize,
    ) -> VmrtRes<(Option<usize>, Vec<Vec<u8>>)> {
        if limit == 0 {
            return itr_err_fmt!(
                ItrErrCode::IntentPageLimit,
                "intent keys page limit must be positive"
            );
        }
        let keys = self.require_ref(owner, id)?.data.sorted_keys();
        if cursor > keys.len() {
            return itr_err_fmt!(
                ItrErrCode::IntentPageCursor,
                "intent keys page cursor out of range"
            );
        }
        let end = cursor.saturating_add(limit).min(keys.len());
        let next = if end < keys.len() { Some(end) } else { None };
        Ok((next, keys[cursor..end].iter().copied().cloned().collect()))
    }

    pub fn keys_after(
        &self,
        owner: &ContractAddress,
        id: usize,
        start: Option<&Value>,
        limit: usize,
    ) -> VmrtRes<IntentReadOut> {
        if limit == 0 {
            return itr_err_fmt!(
                ItrErrCode::IntentPageLimit,
                "intent keys from limit must be positive"
            );
        }
        let start_key = start.map(|k| self.intent_key(k)).transpose()?;
        let keys = self.require_ref(owner, id)?.data.sorted_keys();
        let from = start_key.map_or(0, |key| {
            keys.partition_point(|k| k.as_slice() <= key.as_ref())
        });
        let end = from.saturating_add(limit).min(keys.len());
        let page = keys[from..end].iter().copied().cloned().collect();
        let next = (end < keys.len()).then(|| keys[end - 1].clone());
        Ok((next, page))
    }

    pub fn open_ids_by_kind(&self, owner: &ContractAddress, kind: &[u8]) -> VmrtRes<Vec<usize>> {
        let Some(bucket) = self.buckets.get(owner) else {
            return Ok(Vec::new());
        };
        let mut ids = Vec::new();
        for (id, entry) in bucket {
            if entry.kind == kind {
                ids.push(*id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub fn open_kind_page(
        &self,
        owner: &ContractAddress,
        after: Option<usize>,
        limit: usize,
    ) -> VmrtRes<(Option<usize>, Vec<Vec<u8>>)> {
        if limit == 0 {
            return itr_err_fmt!(
                ItrErrCode::IntentPageLimit,
                "intent open page limit must be positive"
            );
        }
        let Some(bucket) = self.buckets.get(owner) else {
            return Ok((None, Vec::new()));
        };
        let mut ids: Vec<usize> = bucket.keys().copied().collect();
        ids.sort_unstable();
        let start = match after {
            None => 0usize,
            Some(cursor) => ids.partition_point(|id| *id <= cursor),
        };
        let end = start.saturating_add(limit).min(ids.len());
        let mut kinds = Vec::with_capacity(end.saturating_sub(start));
        for id in &ids[start..end] {
            if let Some(entry) = bucket.get(id) {
                kinds.push(entry.kind.clone());
            }
        }
        let next = if end < ids.len() {
            Some(ids[end - 1])
        } else {
            None
        };
        Ok((next, kinds))
    }
}

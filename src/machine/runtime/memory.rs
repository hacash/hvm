//! Per-address contract memory, shared across frames in a transaction.

use field::Address;
use std::borrow::Cow;
use std::collections::HashMap;
use vmwire::rt::{itr_err_code, itr_err_fmt, ItrErrCode, SpaceCap, Value};

/// Per-context contract memory map: entries are
/// scoped by the executing frame's `context_addr`; each address has its own
/// `cap.memory` key limit.
#[derive(Clone)]
pub struct ContractMemory {
    policy: chain_policy::ChainPolicy,
    datas: HashMap<Address, HashMap<Vec<u8>, Value>>,
}

impl ContractMemory {
    pub fn new(policy: chain_policy::ChainPolicy) -> Self {
        Self {
            policy,
            datas: HashMap::new(),
        }
    }
    fn check_addr(&self, addr: &Address) -> vmwire::rt::VmrtRes<()> {
        if !addr.is_supported_by(self.policy.admission()) {
            return itr_err_fmt!(
                ItrErrCode::MemoryError,
                "memory use must be in effective address but version {}",
                addr.version()
            );
        }
        Ok(())
    }

    pub fn clear(&mut self) {
        self.datas.clear();
    }

    pub fn get(&self, addr: &Address, key: &[u8]) -> vmwire::rt::VmrtRes<Value> {
        Ok(self.get_ref(addr, key)?.cloned().unwrap_or(Value::Nil))
    }

    pub(crate) fn get_ref(
        &self,
        addr: &Address,
        key: &[u8],
    ) -> vmwire::rt::VmrtRes<Option<&Value>> {
        self.check_addr(addr)?;
        Ok(self.datas.get(addr).and_then(|m| m.get(key)))
    }

    pub fn contains(&self, addr: &Address, key: &[u8]) -> vmwire::rt::VmrtRes<bool> {
        Ok(self.get_ref(addr, key)?.is_some())
    }

    pub fn remove(&mut self, addr: &Address, key: &[u8]) -> vmwire::rt::VmrtRes<()> {
        self.take(addr, key).map(drop)
    }

    pub(crate) fn take(
        &mut self,
        addr: &Address,
        key: &[u8],
    ) -> vmwire::rt::VmrtRes<Option<Value>> {
        self.check_addr(addr)?;
        Ok(self.datas.get_mut(addr).and_then(|m| m.remove(key)))
    }

    pub fn put_checked(
        &mut self,
        addr: &Address,
        key: Vec<u8>,
        val: Value,
        cap: &SpaceCap,
    ) -> vmwire::rt::VmrtRes<()> {
        self.check_addr(addr)?;
        let m = self.datas.entry(*addr).or_default();
        if m.len() >= cap.memory && !m.contains_key(&key) {
            return itr_err_code!(ItrErrCode::OutOfMemory);
        }
        m.insert(key, val);
        Ok(())
    }
}

pub(crate) fn volatile_key<'a>(
    k: &'a Value,
    cap: &SpaceCap,
    ec: ItrErrCode,
) -> vmwire::rt::VmrtRes<Cow<'a, [u8]>> {
    let key_bytes = k.key_view(ec)?;
    if key_bytes.len() > cap.kv_key_size {
        return itr_err_fmt!(
            ec,
            "key too long, max {} bytes but got {}",
            cap.kv_key_size,
            key_bytes.len()
        );
    }
    Ok(key_bytes)
}

pub(crate) fn volatile_check_put(
    k: &Value,
    v: &Value,
    cap: &SpaceCap,
    allow_nil: bool,
    ec: ItrErrCode,
) -> vmwire::rt::VmrtRes<Vec<u8>> {
    let key = volatile_key(k, cap, ec)?;
    if !allow_nil || !v.is_nil() {
        crate::value_validation::validate_volatile_scalar_put(v, cap.value_size, ec)?;
    }
    Ok(key.into_owned())
}

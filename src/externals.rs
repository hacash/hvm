//! Local library bindings for VM unit tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use base::port::VmHost;
use sys::Ret;
use vmwire::rt::Value;

/// Ext-B function: `(selector, effect, args, height) -> ret`.
pub type LibFn<V = Value> =
    dyn Fn(&[u8; 4], u8, &[V], u64) -> Ret<V> + Send + Sync;

/// Ext-B callback with a short borrow of the ledger.
pub type LedgerLibFn<V = Value> =
    dyn Fn(&mut VmHost<'_>, &[u8; 4], u8, &[V], u64) -> Ret<V> + Send + Sync;

/// Machine-side Ext-B injection point.
#[derive(Clone)]
pub struct TestExternals<V = Value> {
    /// Injected libs by slot; a `LibCall` to a registered slot never reaches Ext-A.
    pub(crate) libs: BTreeMap<u8, Arc<LedgerLibFn<V>>>,
    /// Test-runtime log tolerance flag (unused by the machine itself).
    pub log_relaxed: bool,
}

impl<V> Default for TestExternals<V> {
    fn default() -> Self {
        Self::none()
    }
}

impl<V> TestExternals<V> {
    /// No injected libs.
    pub fn none() -> Self {
        TestExternals {
            libs: BTreeMap::new(),
            log_relaxed: false,
        }
    }

    /// Register a callback that receives the borrowed ledger host.
    pub fn with_ledger_lib(mut self, slot: u8, f: Arc<LedgerLibFn<V>>) -> Self {
        self.libs.insert(slot, f);
        self
    }
}

impl<V: 'static> TestExternals<V> {
    /// Register a callback that only needs its supplied execution inputs.
    pub fn with_lib(self, slot: u8, f: Arc<LibFn<V>>) -> Self {
        self.with_ledger_lib(slot, Arc::new(move |_, sign, effect, args, height| {
            f(sign, effect, args, height)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn none_and_with_lib() {
        let ext = TestExternals::<Value>::none();
        assert!(ext.libs.is_empty());

        let a: Arc<LibFn> = Arc::new(|_sel, _eff, _args, _h| Ok(Value::U64(1)));
        let b: Arc<LibFn> = Arc::new(|_sel, _eff, _args, _h| Ok(Value::U64(2)));
        let ext = TestExternals::none().with_lib(254, a).with_lib(255, b);
        assert_eq!(ext.libs.len(), 2);
        let mut ledger = base::context::TestContext::new();
        let mut host = VmHost::new(&mut ledger);
        assert_eq!(
            ext.libs[&255](&mut host, &[0; 4], 0, &[], 9).unwrap(),
            Value::U64(2)
        );
    }
}

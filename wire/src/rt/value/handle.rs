//! Opaque runtime handles with pointer identity.

use std::any::Any;
use std::fmt;
use std::sync::Arc;

/// Intent handle payload (old `value/handle.rs` `IntentId`): the id is the
/// `IntentRuntime` slot carried inside a `Value::Handle` returned by
/// `intent_new` / `intent_new_flat_kv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentId(pub usize);

/// Runtime reference handle (old `HandleItem(Rc<dyn Any>)`). `Arc` keeps the
/// old pointer-identity equality while remaining `Send + Sync` for the
/// machine port.
#[derive(Clone)]
pub struct HandleItem(Arc<dyn Any + Send + Sync>);

impl HandleItem {
    pub fn new<T: Any + Send + Sync>(value: T) -> Self {
        Self(Arc::new(value))
    }

    pub fn is<T: Any + Send + Sync>(&self) -> bool {
        self.0.is::<T>()
    }

    pub fn downcast_ref<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.0.downcast_ref::<T>()
    }

    pub fn downcast<T: Any + Send + Sync>(self) -> Result<Arc<T>, Self> {
        self.0.downcast::<T>().map_err(Self)
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for HandleItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Handle(..)")
    }
}

impl PartialEq for HandleItem {
    fn eq(&self, other: &Self) -> bool {
        // Intentionally pointer identity (old handle equality law): handles
        // are runtime references, not comparable content values.
        self.ptr_eq(other)
    }
}

impl Eq for HandleItem {}

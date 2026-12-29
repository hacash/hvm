//! Runtime values and the subset that can be stored on chain.
//!
//! [`Value`] defines the variants, rendering, size accounting and semantic
//! equality. Use `tag.rs` and `storage.rs` for the wire format, `extract.rs`
//! and `cast.rs` for conversions, and `shape.rs` for argument packing.
//! Tuples, shared containers and opaque handles each have their own module.
//!
//! Cloning a container shares its contents. [`Value::content_eq`] compares
//! values as the VM sees them, while Rust equality uses container identity.

mod address;
mod cast;
mod container;
mod extract;
mod handle;
mod promotion;
mod shape;
mod storage;
mod tag;

mod tuple;

pub use address::ContractAddress;
pub use container::{CompoInner, CompoItem};
pub use handle::{HandleItem, IntentId};
pub use shape::{classify_call_args_len, CallArgsPack};
pub use storage::ValueKey;
pub use tag::{
    bytes_try_to_readable_string, decode_canonical_bool_byte, encode_canonical_bool_byte,
    fit_be_bytes, parse_cto_target_ty_param, parse_value_ty_param, trim_leading_zero_bytes,
    uint_key_bytes, ValueTy,
};
pub use tuple::TupleItem;

use crate::rt::{ItrErrCode, VmrtRes};
use crate::{itr_err_code, itr_err_fmt};
use field::Address;
use std::any::Any;
use std::fmt;

/// The old-VM value. `Handle` carries runtime handles (intent ids) and
/// never serializes to storage.
#[derive(Default, Debug, Clone, PartialEq)]
pub enum Value {
    #[default]
    Nil,
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    Bytes(Vec<u8>),
    Address(Address),
    Tuple(TupleItem),
    Compo(CompoItem),
    Handle(HandleItem),
}

use Value::*;

// `Eq` marker: `==` is reflexive (scalars by content; container faces by
// identity, the old `Rc`-equality law). VM semantic equality is
// [`Value::content_eq`], not this trait.
impl Eq for Value {}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

impl Value {
    /// Rendered text (old `Display`).
    pub fn render(&self) -> String {
        match self {
            Nil => "nil".to_owned(),
            Bool(true) => "true".to_owned(),
            Bool(false) => "false".to_owned(),
            U8(n) => format!("{n}u8"),
            U16(n) => format!("{n}u16"),
            U32(n) => format!("{n}u32"),
            U64(n) => format!("{n}u64"),
            U128(n) => format!("{n}u128"),
            Bytes(b) => match bytes_try_to_readable_string(b) {
                Some(s) => format!("\"{s}\""),
                None => format!("0x{}", sys::ToHex::to_hex(b.as_slice())),
            },
            Address(a) => a.to_readable(),
            Tuple(a) => format!("{a}"),
            Compo(a) => format!("compo({}){}", a.len().unwrap_or(0), a),
            Handle(..) => "handle".to_owned(),
        }
    }

    pub fn ty(&self) -> ValueTy {
        match self {
            Nil => ValueTy::Nil,
            Bool(..) => ValueTy::Bool,
            U8(..) => ValueTy::U8,
            U16(..) => ValueTy::U16,
            U32(..) => ValueTy::U32,
            U64(..) => ValueTy::U64,
            U128(..) => ValueTy::U128,
            Bytes(..) => ValueTy::Bytes,
            Address(..) => ValueTy::Address,
            Tuple(..) => ValueTy::Tuple,
            Compo(..) => ValueTy::Compo,
            Handle(..) => ValueTy::Handle,
        }
    }

    pub fn ty_num(&self) -> u8 {
        self.ty() as u8
    }

    pub fn is_nil(&self) -> bool {
        matches!(self, Nil)
    }

    pub fn is_uint(&self) -> bool {
        self.ty().is_uint()
    }

    pub fn is_bytes(&self) -> bool {
        matches!(self, Bytes(..))
    }

    pub fn bytes(b: Vec<u8>) -> Self {
        Bytes(b)
    }

    /// Wrap a runtime handle payload (old `Value::handle`).
    pub fn handle<T: Any + Send + Sync>(value: T) -> Self {
        Value::Handle(HandleItem::new(value))
    }

    /// Borrow the handle payload, if this is a handle value (old
    /// `Value::match_handle`).
    pub fn match_handle(&self) -> Option<&HandleItem> {
        match self {
            Value::Handle(handle) => Some(handle),
            _ => None,
        }
    }

    /// Representation bytes for field serialization (fixed-width uint BE);
    /// `None` for containers (old `scalar_bytes`).
    pub fn scalar_bytes(&self) -> Option<Vec<u8>> {
        self.with_scalar_bytes(<[u8]>::to_vec)
    }

    /// Lend fixed-width scalar bytes without allocating a temporary Vec.
    fn with_scalar_bytes<R>(&self, consume: impl FnOnce(&[u8]) -> R) -> Option<R> {
        Some(match self {
            Nil => consume(&[]),
            Bool(n) => consume(&[encode_canonical_bool_byte(*n)]),
            U8(n) => consume(&n.to_be_bytes()),
            U16(n) => consume(&n.to_be_bytes()),
            U32(n) => consume(&n.to_be_bytes()),
            U64(n) => consume(&n.to_be_bytes()),
            U128(n) => consume(&n.to_be_bytes()),
            Bytes(buf) => consume(buf),
            Address(a) => consume(a.as_bytes()),
            Tuple(..) | Handle(..) | Compo(..) => return None,
        })
    }

    /// Runtime value byte size (old `val_size`).
    pub fn val_size(&self) -> usize {
        match self {
            Nil => 0,
            Bool(..) => 1,
            U8(..) => 1,
            U16(..) => 2,
            U32(..) => 4,
            U64(..) => 8,
            U128(..) => 16,
            Bytes(b) => b.len(),
            Address(..) => Address::SIZE,
            Tuple(a) => a.val_size(),
            Compo(c) => c.val_size().unwrap_or(0),
            Handle(..) => super::REF_DUP_SIZE,
        }
    }

    /// Duplication accounting size (containers count as one reference,
    /// old `dup_size`).
    pub fn dup_size(&self) -> usize {
        match self {
            Tuple(..) | Compo(..) | Handle(..) => super::REF_DUP_SIZE,
            other => other.val_size(),
        }
    }

    /// Storage-admissible scalar size or `ItemNoSize` for containers
    /// (old `can_get_size`).
    pub fn can_get_size(&self) -> VmrtRes<u16> {
        if let Tuple(..) | Compo(..) | Handle(..) = self {
            return itr_err_code!(ItrErrCode::ItemNoSize);
        }
        let n = self.val_size();
        if n >= u16::MAX as usize {
            return itr_err_code!(ItrErrCode::OutOfValueSize);
        }
        Ok(n as u16)
    }
}

/// VM semantic equality (old `value_content_eq`).
pub fn value_content_eq(lhs: &Value, rhs: &Value) -> VmrtRes<bool> {
    if lhs.is_uint() && rhs.is_uint() {
        return Ok(lhs.extract_u128()? == rhs.extract_u128()?);
    }
    if let (Bytes(l), Address(r)) | (Address(r), Bytes(l)) = (lhs, rhs) {
        if l.len() == Address::SIZE {
            return Ok(l.as_slice() == r.as_bytes());
        }
    }
    if lhs.ty() != rhs.ty() {
        return itr_err_fmt!(
            ItrErrCode::Arithmetic,
            "cannot compare different types {} and {}",
            lhs.render(),
            rhs.render()
        );
    }
    match (lhs, rhs) {
        (Nil, Nil) => Ok(true),
        (Bool(l), Bool(r)) => Ok(l == r),
        (Bytes(l), Bytes(r)) => Ok(l == r),
        (Address(l), Address(r)) => Ok(l == r),
        (Tuple(l), Tuple(r)) => l.content_eq(r),
        (Compo(l), Compo(r)) => CompoItem::content_eq(l, r),
        (Handle(..), Handle(..)) => {
            itr_err_fmt!(
                ItrErrCode::Arithmetic,
                "cannot compare {:?} and {:?}",
                lhs,
                rhs
            )
        }
        (U8(l), U8(r)) => Ok(l == r),
        (U16(l), U16(r)) => Ok(l == r),
        (U32(l), U32(r)) => Ok(l == r),
        (U64(l), U64(r)) => Ok(l == r),
        (U128(l), U128(r)) => Ok(l == r),
        _ => itr_err_fmt!(
            ItrErrCode::Arithmetic,
            "cannot compare {} and {}",
            lhs.render(),
            rhs.render()
        ),
    }
}

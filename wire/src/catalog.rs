//! Host catalog description types (D15).
//!
//! Rows come from the chain or SDK assembly.
//! Interpreters, verifiers and the disassembler read an injected sealed
//! catalog; nothing may keep a hardcoded or fallback copy. Sealing fails when
//! an expected row is missing: assembly fails loudly instead of diverging.

use std::collections::BTreeMap;

use sys::diagnostic::{codes, errc};
use sys::Ret;

use crate::rt::ValueTy;

mod interface;
pub mod standard;
pub use interface::{HostInterface, HostVersion, MAINNET};
pub use standard::HostBinding;

/// Ext-A identity and return type. HVM passes a raw byte body to the registered
/// action decoder. Only that decoder knows the input serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRowDesc {
    pub id: u8,
    /// Opcode family. Different families may share the same ID.
    pub family: u8,
    pub name: &'static str,
    /// Fitsh compiler metadata only. Empty does not imply a zero-length wire body.
    pub params: &'static [ValueTy],
    pub ret: ValueTy,
}

impl HostRowDesc {
    /// HVM Ext-A accepts the raw action body, without a typed argument list.
    pub const fn raw(kind: u16, name: &'static str, ret: ValueTy) -> Self {
        let [family, id] = kind.to_be_bytes();
        Self {
            family,
            id,
            name,
            params: &[],
            ret,
        }
    }

    /// Full Ext-A kind `(family << 8) | id`.
    pub const fn kind(&self) -> u16 {
        u16::from_be_bytes([self.family, self.id])
    }
}

#[derive(Clone, Debug, Default)]
pub struct HostCatalog {
    rows: BTreeMap<u16, HostRowDesc>,
}

impl HostCatalog {
    pub fn builder() -> HostCatalogBuilder {
        HostCatalogBuilder::new()
    }

    /// Exact family+id lookup (mainnet Ext-A: `kind = (family << 8) | id`).
    pub fn get_kind(&self, kind: u16) -> Option<&HostRowDesc> {
        self.rows.get(&kind)
    }

    /// Resolve a row's full kind by name.
    pub fn find_kind(&self, name: &str) -> Option<u16> {
        self.rows
            .values()
            .find(|r| r.name == name)
            .map(|r| r.kind())
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn rows(&self) -> impl Iterator<Item = &HostRowDesc> {
        self.rows.values()
    }
}

pub struct HostCatalogBuilder {
    rows: BTreeMap<u16, HostRowDesc>,
}

impl Default for HostCatalogBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl HostCatalogBuilder {
    pub fn new() -> Self {
        HostCatalogBuilder {
            rows: BTreeMap::new(),
        }
    }

    /// Register one row. Registering the same `(family, id)` or the same
    /// name twice fails (`ALREADY_REGISTERED`); there is no silent overwrite
    /// and no ambiguous name lookup.
    pub fn add(&mut self, row: HostRowDesc) -> Ret<()> {
        let key = row.kind();
        if self.rows.contains_key(&key) {
            return Err(errc(
                codes::ALREADY_REGISTERED,
                format!("host row {} ({}) already registered", row.id, row.name),
            ));
        }
        if let Some(existing) = self.rows.values().find(|r| r.name == row.name) {
            return Err(errc(
                codes::ALREADY_REGISTERED,
                format!(
                    "host row name {} already registered (id {})",
                    row.name, existing.id
                ),
            ));
        }
        self.rows.insert(key, row);
        Ok(())
    }

    /// Freeze the catalog with expected full kinds `(family << 8) | id`
    /// (mainnet Ext-A rows, where ids collide across families).
    pub fn seal_kinds(self, expected: &[u16]) -> Ret<HostCatalog> {
        for kind in expected {
            if !self.rows.contains_key(kind) {
                return Err(errc(
                    codes::MISSING_REGISTRY_ENTRY,
                    format!("host catalog missing required row kind {kind:#06x}"),
                ));
            }
        }
        Ok(HostCatalog { rows: self.rows })
    }
}

//! Offline, immutable source ABI. Each chain publishes these declarations
//! alongside its version. No callback, ledger or execution permission lives here.
use super::{
    standard::{HostBinding, HOSTS},
    HostCatalog, HostRowDesc,
};
use crate::rt::{Bytecode, ValueTy};
use sys::{errf, Ret};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostVersion {
    pub chain_id: u32,
    pub revision: u32,
}

pub const MAINNET: HostVersion = HostVersion {
    chain_id: 0,
    revision: 1,
};

/// Each parameter is converted to its declared scalar type and concatenated in
/// order (integers are big endian). Bytes are already encoded field data.
/// The standard preset retains its historical raw-argument encoding.
impl HostBinding {
    pub const fn typed(
        kind: u16,
        name: &'static str,
        source_name: &'static str,
        params: &'static [ValueTy],
        ret: ValueTy,
    ) -> Self {
        let [family, id] = kind.to_be_bytes();
        Self {
            row: HostRowDesc {
                id,
                family,
                name,
                params,
                ret,
            },
            source_name,
            source_arity: params.len(),
        }
    }
}

/// Cheap to copy across compile passes and independent simultaneous targets.
#[derive(Clone, Copy, Debug)]
pub struct HostInterface {
    version: HostVersion,
    rows: &'static [HostBinding],
}

impl Default for HostInterface {
    fn default() -> Self {
        Self::mainnet()
    }
}

impl HostInterface {
    pub const fn mainnet() -> Self {
        Self {
            version: MAINNET,
            rows: HOSTS,
        }
    }
    pub fn declare(version: HostVersion, rows: &'static [HostBinding]) -> Ret<Self> {
        if version.revision == 0 || version == MAINNET {
            return Err(errf!("invalid or reserved host interface version"));
        }
        let mut names = std::collections::BTreeSet::new();
        let mut catalog = HostCatalog::builder();
        for binding in rows {
            let row = &binding.row;
            let source = binding.source_name;
            if row.name.trim().is_empty()
                || source.is_empty()
                || !source.is_ascii()
                || source.as_bytes()[0].is_ascii_digit()
                || !source
                    .bytes()
                    .all(|b| b == b'_' || b.is_ascii_alphanumeric())
                || !names.insert(source)
            {
                return Err(errf!("invalid or duplicate host name '{source}'"));
            }
            let opcode =
                Bytecode::try_from_u8(row.family).map_err(|_| errf!("invalid host family"))?;
            if !matches!(
                opcode,
                Bytecode::ACTION | Bytecode::ACTVIEW | Bytecode::ACTENV
            ) || (opcode == Bytecode::ACTENV && binding.source_arity != 0)
                || (opcode == Bytecode::ACTION) != (row.ret == ValueTy::Nil)
                || matches!(row.ret, ValueTy::Tuple | ValueTy::Compo | ValueTy::Handle)
                || row.params.iter().any(|ty| {
                    matches!(
                        ty,
                        ValueTy::Nil | ValueTy::Tuple | ValueTy::Compo | ValueTy::Handle
                    )
                })
                || (binding.source_arity != row.params.len() && !binding.is_standard())
            {
                return Err(errf!("invalid host signature for '{source}'"));
            }
            catalog.add(row.clone())?;
        }
        Ok(Self { version, rows })
    }
    pub fn require(self, expected: HostVersion) -> Ret<Self> {
        if self.version != expected {
            return Err(errf!(
                "host interface mismatch: expected {:?}, selected {:?}",
                expected,
                self.version
            ));
        }
        Ok(self)
    }
    pub const fn version(self) -> HostVersion {
        self.version
    }
    pub const fn rows(self) -> &'static [HostBinding] {
        self.rows
    }
    pub fn by_name(self, name: &str) -> Option<&'static HostBinding> {
        self.rows.iter().find(|b| b.source_name == name)
    }
    pub fn by_kind(self, kind: u16) -> Option<&'static HostBinding> {
        self.rows.iter().find(|b| b.row.kind() == kind)
    }
    pub fn catalog(self) -> HostCatalog {
        let mut b = HostCatalog::builder();
        for binding in self.rows {
            b.add(binding.row.clone())
                .expect("validated host declaration");
        }
        b.seal_kinds(&[]).expect("all declarations present")
    }

    /// Static deployment preflight on instruction boundaries, never on embedded
    /// literals. This intentionally does not grant runtime permissions.
    pub fn check_bytecode(self, code: &[u8]) -> Ret<()> {
        for inst in crate::rt::bytecode::instructions(code) {
            let inst = inst.map_err(|e| errf!("invalid instruction: {e:?}"))?;
            if inst.opcode.is_ir_node() {
                return Err(errf!("IR in bytecode at {}", inst.offset));
            }
            if matches!(
                inst.opcode,
                Bytecode::ACTION | Bytecode::ACTVIEW | Bytecode::ACTENV
            ) {
                let kind = u16::from_be_bytes([inst.opcode as u8, inst.operands[0]]);
                if self.by_kind(kind).is_none() {
                    return Err(errf!("undeclared host {kind:#06x} at {}", inst.offset));
                }
            }
        }
        Ok(())
    }
}

impl HostBinding {
    pub fn is_standard(&self) -> bool {
        super::standard::binding(self.row.kind()).is_some_and(|b| b == self)
    }
}

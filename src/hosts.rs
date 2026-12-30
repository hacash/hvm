//! The standard ABI is a preset. Each chain seals its own callable rows at startup.
mod bridge;

use base::{ActOut, Ledger};
pub(crate) use bridge::{
    action_spec, map_action_error, map_host_fault, missing_action, verify_action,
};

use sys::{codes, errc, Ret};
use vmwire::{
    catalog::{standard::HOSTS, HostInterface, HostVersion},
    rt::Bytecode,
    HostCatalog, HostRowDesc,
};

/// Ext-A allowed-call policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtPolicy {
    /// Any non-pure call site.
    Any,
    /// Main entry, Edit effect, call depth 0 only (transfer ACTION hosts).
    TopOnly,
    /// Edit or View call sites (not Pure).
    ViewOnly,
    /// Edit effect at any entry kind or call depth.
    EditOnly,
}

/// Runtime Ext-A row metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtSpec {
    pub policy: ExtPolicy,
    pub ret: vmwire::rt::ValueTy,
}

/// Registered Action implementations accept the body without the two-byte kind.
pub type ActionCall = fn(&mut dyn Ledger, &[u8]) -> Ret<ActOut>;

/// One runtime Ext-A host row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostSpec {
    pub name: &'static str,
    /// Full Ext-A kind `(family << 8) | id` (rt VM: ACTION=0x00,
    /// ACTVIEW=0x06, ACTENV=0x07).
    pub kind: u16,
    /// Allowed-call policy.
    pub policy: ExtPolicy,
    /// Return value type.
    pub ret: vmwire::rt::ValueTy,
}

/// Opt in to the complete standard ABI (mainnet and its development chain).
pub const fn assert_hosts(rows: &[(u16, &'static str)]) {
    assert!(
        rows.len() == HOSTS.len(),
        "incomplete HVM host registration"
    );
    assert_bindings(rows, host_specs());
}

/// Match a declared ABI to the macro-generated CALL / CALL_ONLY actions.
/// A chain can intentionally expose fewer rows than its action set.
pub const fn assert_bindings(rows: &[(u16, &'static str)], specs: &[HostSpec]) {
    let mut i = 0;
    while i < specs.len() {
        let kind = specs[i].kind;
        let mut j = 0;
        while j < rows.len() && rows[j].0 != kind {
            j += 1;
        }
        assert!(j < rows.len(), "incomplete HVM host registration");
        let expected = specs[i].name.as_bytes();
        let name = rows[j].1.as_bytes();
        assert!(
            expected.len() == name.len(),
            "HVM host action name mismatch"
        );
        let mut j = 0;
        while j < name.len() {
            assert!(expected[j] == name[j], "HVM host action name mismatch");
            j += 1;
        }
        let mut k = 0;
        while k < i {
            assert!(kind != specs[k].kind, "duplicate HVM host action kind");
            k += 1;
        }
        i += 1;
    }
}

const fn spec(row: &HostRowDesc) -> HostSpec {
    let policy = match row.family {
        op if op == Bytecode::ACTION as u8 => ExtPolicy::TopOnly,
        op if op == Bytecode::ACTENV as u8 => ExtPolicy::Any,
        op if op == Bytecode::ACTVIEW as u8 => ExtPolicy::ViewOnly,
        _ => panic!("standard host family has no mainnet policy"),
    };
    HostSpec {
        name: row.name,
        kind: row.kind(),
        policy,
        ret: row.ret,
    }
}

pub const fn host_specs() -> &'static [HostSpec] {
    const ROWS: [HostSpec; HOSTS.len()] = {
        let mut rows = [spec(&HOSTS[0].row); HOSTS.len()];
        let mut i = 1;
        while i < rows.len() {
            rows[i] = spec(&HOSTS[i].row);
            i += 1;
        }
        rows
    };
    &ROWS
}

/// Standard catalog for offline tools. Live chains use HvmConfig::host_catalog.
pub fn host_catalog() -> HostCatalog {
    let mut builder = HostCatalog::builder();
    for host in HOSTS {
        builder
            .add(host.row.clone())
            .expect("mainnet host rows are unique");
    }
    let expected: Vec<_> = host_specs().iter().map(|spec| spec.kind).collect();
    builder
        .seal_kinds(&expected)
        .expect("valid standard host rows")
}

/// Metadata and execution are frozen together. No second resolver lookup at
/// instruction time, even if the chain supplied a stateful resolver.
pub struct HostTable(Hosts);

struct ChainHosts {
    catalog: HostCatalog,
    entries: Box<[Option<(ExtSpec, ActionCall)>]>,
}

impl ChainHosts {
    fn lookup(&self, kind: u16) -> Ret<(ExtSpec, ActionCall)> {
        self.entries
            .get(usize::from(kind))
            .copied()
            .flatten()
            .ok_or_else(|| missing(kind))
    }
}

enum Hosts {
    Chain(ChainHosts),
    Sandbox(&'static str, HostInterface),
    Disabled,
    #[cfg(all(test, feature = "builtin"))]
    #[allow(dead_code)]
    Test(Box<dyn TestBridge>),
}

impl HostTable {
    /// Bind the complete versioned preset used by the mainnet node.
    pub fn bind_standard(resolve: fn(u16) -> Option<ActionCall>) -> Ret<Self> {
        Self::bind_interface(
            HostInterface::mainnet(),
            vmwire::catalog::MAINNET,
            host_specs(),
            resolve,
        )
    }

    /// Freeze the selected offline interface alongside its execution policies.
    /// Every declaration must have exactly one matching implementation.
    pub fn bind_interface(
        target: HostInterface,
        expected: HostVersion,
        policies: &[HostSpec],
        resolve: fn(u16) -> Option<ActionCall>,
    ) -> Ret<Self> {
        target.require(expected)?;
        if target.rows().len() != policies.len() {
            return Err(sys::errf!("host declarations and runtime policies differ"));
        }
        for policy in policies {
            let row = &target
                .by_kind(policy.kind)
                .ok_or_else(|| missing(policy.kind))?
                .row;
            if row.name != policy.name || row.ret != policy.ret {
                return Err(sys::errf!("host binding mismatch for {:#06x}", policy.kind));
            }
        }
        let mut table = Self::bind(policies, resolve)?;
        if let Hosts::Chain(chain) = &mut table.0 {
            chain.catalog = target.catalog();
        }
        Ok(table)
    }

    /// Keep target metadata in the sandbox. Calls still have no chain side.
    pub fn sandbox_for(name: &'static str, target: HostInterface) -> Self {
        Self(Hosts::Sandbox(name, target))
    }

    /// Bind exactly these rows, rejecting any missing implementation.
    pub fn bind(rows: &[HostSpec], resolve: fn(u16) -> Option<ActionCall>) -> Ret<Self> {
        Self::assemble(Some(rows), resolve)
    }

    /// When no explicit ABI is supplied, select the implemented standard rows.
    pub(crate) fn assemble(
        required: Option<&[HostSpec]>,
        resolve: fn(u16) -> Option<ActionCall>,
    ) -> Ret<Self> {
        let mut catalog = HostCatalog::builder();
        let mut entries = Vec::new();
        for row in required.unwrap_or(host_specs()) {
            let Some(call) = resolve(row.kind) else {
                if required.is_some() {
                    return Err(missing(row.kind));
                }
                continue;
            };
            let desc = HostRowDesc::raw(row.kind, row.name, row.ret);
            if ![Bytecode::ACTION, Bytecode::ACTVIEW, Bytecode::ACTENV]
                .iter()
                .any(|op| *op as u8 == desc.family)
            {
                return Err(sys::errf!("invalid HVM host family for {}", row.name));
            }
            catalog.add(desc)?;
            let index = usize::from(row.kind);
            if index >= entries.len() {
                entries.resize(index + 1, None);
            }
            entries[index] = Some((
                ExtSpec {
                    policy: row.policy,
                    ret: row.ret,
                },
                call,
            ));
        }
        Ok(Self(Hosts::Chain(ChainHosts {
            catalog: catalog.seal_kinds(&[])?,
            entries: entries.into_boxed_slice(),
        })))
    }

    pub(crate) fn catalog(&self) -> HostCatalog {
        match &self.0 {
            Hosts::Chain(chain) => chain.catalog.clone(),
            Hosts::Sandbox(_, target) => target.catalog(),
            _ => HostCatalog::default(),
        }
    }

    pub const fn disabled() -> Self {
        Self(Hosts::Disabled)
    }
    pub(crate) fn sandbox(name: &'static str) -> Self {
        Self::sandbox_for(name, HostInterface::mainnet())
    }

    pub(crate) fn ext_spec(&self, kind: u16) -> Ret<Option<ExtSpec>> {
        match &self.0 {
            Hosts::Disabled => Ok(None),
            #[cfg(all(test, feature = "builtin"))]
            Hosts::Test(test) => test.ext_spec(kind),
            Hosts::Chain(chain) => Ok(Some(chain.lookup(kind)?.0)),
            Hosts::Sandbox(_, target) => {
                let row = spec(&target.by_kind(kind).ok_or_else(|| missing(kind))?.row);
                Ok(Some(ExtSpec {
                    policy: row.policy,
                    ret: row.ret,
                }))
            }
        }
    }

    pub(crate) fn ext_call(
        &self,
        ledger: &mut dyn Ledger,
        #[cfg(all(test, feature = "builtin"))] frame: &HostFrame,
        kind: u16,
        body: &[u8],
    ) -> Ret<ActOut> {
        match &self.0 {
            Hosts::Disabled => Err(errc(codes::UNSUPPORTED, "host action unavailable")),
            Hosts::Sandbox(name, _) => {
                Err(sys::errf!("{name}: action {kind:04x} has no chain side"))
            }
            Hosts::Chain(chain) => {
                let (_, call) = chain.lookup(kind)?;
                call(ledger, body)
            }
            #[cfg(all(test, feature = "builtin"))]
            Hosts::Test(test) => test.ext_call(ledger, frame, kind, body),
        }
    }
}

fn missing(kind: u16) -> sys::Error {
    errc(
        codes::MISSING_REGISTRY_ENTRY,
        format!("host action row kind {kind:#06x} is not on the leaf host-call table"),
    )
}

#[cfg(all(test, feature = "builtin"))]
use crate::rt::{ContractAddress, ExecCtx};

#[cfg(all(test, feature = "builtin"))]
use field::Address;

#[cfg(all(test, feature = "builtin"))]
/// The active HVM frame at the runtime host instruction.
///
/// HVM supplies these values from its frame bindings and execution context.
/// The instruction body is a separate, caller-controlled argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFrame {
    /// Address used for the active frame's state access.
    pub context_addr: Address,
    /// Contract whose context the frame uses, if any.
    pub this_contract: Option<ContractAddress>,
    /// Contract that owns the running code, if any.
    pub code_contract: Option<ContractAddress>,
    /// Entry kind, effect, and call depth.
    pub exec: ExecCtx,
}

#[cfg(all(test, feature = "builtin"))]
pub(crate) trait TestBridge: Send + Sync {
    fn ext_spec(&self, kind: u16) -> Ret<Option<ExtSpec>>;
    fn ext_call(
        &self,
        ctx: &mut dyn Ledger,
        frame: &HostFrame,
        kind: u16,
        body: &[u8],
    ) -> Ret<ActOut>;
}

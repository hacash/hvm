//! HVM address interpretation, independent of wire admission and transaction signing.
#![forbid(unsafe_code)]
use chain_policy::{AddressExtension, AddressRule, ChainPolicy};
use field::Address;
use std::sync::Arc;
use sys::{Error, Ret};

/// Implementations must be deterministic. The stable ID must commit to all
/// implementation and parameter changes affecting recognition or derivation.
pub trait VmAddressPolicy: Send + Sync {
    fn identity(&self) -> [u8; 32];
    fn is_contract(&self, address: &Address) -> bool;
    fn is_scriptmh(&self, address: &Address) -> bool;
    fn derive_contract(&self, digest: [u8; 20]) -> Address;
    fn derive_script(&self, digest: [u8; 20]) -> Address;
}

/// A custom rule must own its configuration. Borrowed policy objects cannot
/// escape into transactions, engines or caches.
#[derive(Clone)]
pub enum VmPolicy {
    Versions { contract: u8, script: u8 },
    Custom(Arc<dyn VmAddressPolicy>),
}
impl VmPolicy {
    pub fn bind_versions(chain: ChainPolicy, contract: u8, script: u8) -> Option<ChainPolicy> {
        Self::Versions { contract, script }.bind(chain)
    }
    pub fn bind(self, chain: ChainPolicy) -> Option<ChainPolicy> {
        let (contract, script, identity) = match self {
            Self::Versions { contract, script } => {
                if !chain.accepts(contract) || !chain.accepts(script) {
                    return None;
                }
                // Preserve the deployed profile digest for explicit version rules.
                (
                    Rule::Version(contract),
                    Rule::Version(script),
                    vec![contract, script],
                )
            }
            Self::Custom(vm) => {
                let mut identity = vec![254];
                identity.extend(vm.identity());
                (Rule::Contract(vm.clone()), Rule::Script(vm), identity)
            }
        };
        Some(chain.with_extension(Arc::new(Binding {
            contract,
            script,
            identity,
        })))
    }
}
const CONTRACT: &str = "hvm.contract";
const SCRIPT: &str = "hvm.scriptmh";

struct Binding {
    contract: Rule,
    script: Rule,
    identity: Vec<u8>,
}
impl AddressExtension for Binding {
    fn identity(&self) -> Vec<u8> {
        self.identity.clone()
    }
    fn rule(&self, name: &str) -> Option<&dyn AddressRule> {
        match name {
            CONTRACT => Some(&self.contract),
            SCRIPT => Some(&self.script),
            _ => None,
        }
    }
}

enum Rule {
    Version(u8),
    Contract(Arc<dyn VmAddressPolicy>),
    Script(Arc<dyn VmAddressPolicy>),
}
impl AddressRule for Rule {
    fn version(&self) -> Option<u8> {
        if let Self::Version(v) = self {
            Some(*v)
        } else {
            None
        }
    }
    fn matches(&self, a: &Address) -> bool {
        match self {
            Self::Version(v) => a.version() == *v,
            Self::Contract(vm) => vm.is_contract(a),
            Self::Script(vm) => vm.is_scriptmh(a),
        }
    }
    fn derive(&self, body: [u8; 20]) -> Address {
        match self {
            Self::Version(v) => {
                let mut raw = [*v; 21];
                raw[1..].copy_from_slice(&body);
                Address::from(raw)
            }
            Self::Contract(vm) => vm.derive_contract(body),
            Self::Script(vm) => vm.derive_script(body),
        }
    }
}

pub struct VmRules<'a> {
    contract: &'a dyn AddressRule,
    script: &'a dyn AddressRule,
}
impl VmRules<'_> {
    pub fn versions(&self) -> Option<(u8, u8)> {
        Some((self.contract.version()?, self.script.version()?))
    }
}

pub trait VmPolicyExt {
    fn vm(&self) -> Ret<VmRules<'_>>;
    fn is_contract(&self, a: &Address) -> bool;
    fn is_scriptmh(&self, a: &Address) -> bool;
    fn derive_contract(&self, payload: [u8; 20]) -> Ret<Address>;
    fn derive_script(&self, payload: [u8; 20]) -> Ret<Address>;
}
impl VmPolicyExt for ChainPolicy {
    fn vm(&self) -> Ret<VmRules<'_>> {
        let missing = || Error::fault("missing VM address policy");
        Ok(VmRules {
            contract: self.rule(CONTRACT).ok_or_else(missing)?,
            script: self.rule(SCRIPT).ok_or_else(missing)?,
        })
    }
    fn is_contract(&self, a: &Address) -> bool {
        self.accepts(a.version()) && self.rule(CONTRACT).is_some_and(|r| r.matches(a))
    }
    fn is_scriptmh(&self, a: &Address) -> bool {
        self.accepts(a.version()) && self.rule(SCRIPT).is_some_and(|r| r.matches(a))
    }
    fn derive_contract(&self, payload: [u8; 20]) -> Ret<Address> {
        let a = self.vm()?.contract.derive(payload);
        if !self.is_contract(&a) {
            return Err(Error::fault("invalid derived contract address"));
        }
        Ok(a)
    }
    fn derive_script(&self, payload: [u8; 20]) -> Ret<Address> {
        let a = self.vm()?.script.derive(payload);
        if !self.is_scriptmh(&a) {
            return Err(Error::fault("invalid derived script address"));
        }
        Ok(a)
    }
}

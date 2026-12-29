//! Storage fee configuration and the persisted discount record.

use base::state::{StateLayer, StateRead};
use field::{Decode, Encode, Reader, Uint1, Uint12};
use sys::{codes, errc, Error, Ret};

use super::ContractStorageFeeConfig;

/// The engine's storage-fee configuration: `Ok(Some(..))` when the table
/// carries the section, `Ok(None)` when it does not (mechanism not
/// configured = legacy no-op lifecycle). A PRESENT section that fails
/// validation is an error, never silently disabled.
pub fn storage_fee_config(
    params: &base::params::ParamTable,
) -> Ret<Option<ContractStorageFeeConfig>> {
    match params.get_shared::<ContractStorageFeeConfig>() {
        Ok(cfg) => {
            cfg.validate()?;
            Ok(Some((*cfg).clone()))
        }
        Err(e) if e.is(codes::MISSING_PARAM_SECTION) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Persistent budget record: numeric namespace byte (unused: 0x12).
pub const KEY_CONTRACT_STORAGE_BUDGET: u8 = 0x12;

/// `state_version` of the persisted budget record encoding.
pub const CONTRACT_STORAGE_BUDGET_VERSION_V1: u8 = 1;

/// The persisted contract storage discount budget (old section 4.1). Field
/// order is a state codec boundary; extensions are append-only with a
/// bumped version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContractStorageBudget {
    pub state_version: Uint1,
    /// `B`: remaining discount capacity in bytes.
    pub remaining_bytes: Uint12,
    /// The capacity `C` this record has already been applied against.
    pub applied_capacity_bytes: Uint12,
}

impl Encode for ContractStorageBudget {
    fn size(&self) -> usize {
        self.state_version.size() + self.remaining_bytes.size() + self.applied_capacity_bytes.size()
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        self.state_version.encode_to(out);
        self.remaining_bytes.encode_to(out);
        self.applied_capacity_bytes.encode_to(out);
    }
}

impl<C: Copy> Decode<C> for ContractStorageBudget {
    fn validate(&self, _ctx: C) -> sys::Ret<()> {
        Ok(())
    }
    fn decode(buf: &[u8], _ctx: C) -> Ret<(Self, usize)> {
        let mut reader = Reader::new(buf, ());
        let value = Self {
            state_version: reader.read()?,
            remaining_bytes: reader.read()?,
            applied_capacity_bytes: reader.read()?,
        };
        if reader.remaining() != 0 {
            return Err(errc(
                codes::INVALID_FORMAT,
                format!(
                    "contract storage budget decode: trailing {} bytes",
                    reader.remaining()
                ),
            ));
        }
        Ok((value, reader.used()))
    }
}

/// Budget state and lifecycle invariants use the legacy fatal decode class.
pub(super) fn budget_fatal(msg: impl std::fmt::Display) -> Error {
    errc(
        codes::STATE_DECODE_FAILED,
        format!("contract storage budget: {msg}"),
    )
    .with_extra_class(crate::budget::BUDGET_INVARIANT)
}

/// Read the persisted budget record (state decode failures surface as
/// faults).
pub fn read_contract_storage_budget(read: &dyn StateRead) -> Ret<Option<ContractStorageBudget>> {
    match read.get(&[KEY_CONTRACT_STORAGE_BUDGET])? {
        None => Ok(None),
        Some(raw) => {
            let (record, used) = ContractStorageBudget::decode(&raw, ()).map_err(|e| {
                errc(
                    codes::STATE_DECODE_FAILED,
                    format!("contract storage budget record failed decode: {}", e.msg),
                )
            })?;
            if used != raw.len() {
                return Err(budget_fatal(format!(
                    "budget record has {} trailing bytes",
                    raw.len() - used
                )));
            }
            Ok(Some(record))
        }
    }
}

/// Write the persisted budget record.
pub fn set_contract_storage_budget(layer: &mut dyn StateLayer, budget: &ContractStorageBudget) {
    let mut out = Vec::new();
    budget.encode_to(&mut out);
    layer.set(&[KEY_CONTRACT_STORAGE_BUDGET], out);
}

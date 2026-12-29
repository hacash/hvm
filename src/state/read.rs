//! Read-only queries for contract metadata, status and rented slots.

use super::status::{StatusMap, StatusSto};
use super::storage::ValueSto;
use super::{
    state_get, VMState, VMStateRead, KEY_CONTRACT, KEY_CONTRACT_EDITION, KEY_CONTRACT_KV,
    KEY_CONTRACT_STATUS,
};
use crate::gas::GasExtra;
use crate::rt::{
    itr_err_code, ContractAddress, ContractEdition, ContractSto, ItrErrCode, SpaceCap, Value,
    ValueKey, VmrtRes,
};
use base::state::StateRead;
use field::Address;

impl<'a> VMStateRead<'a> {
    pub fn wrap(sta: &'a dyn StateRead) -> Self {
        Self { sta }
    }

    pub fn contract(&self, key: &ContractAddress) -> VmrtRes<Option<ContractSto>> {
        state_get(self.sta, KEY_CONTRACT, key)
    }

    pub fn contract_edition(&self, key: &ContractAddress) -> VmrtRes<Option<ContractEdition>> {
        state_get(self.sta, KEY_CONTRACT_EDITION, key)
    }

    pub fn ctrtkvdb(&self, key: &ValueKey) -> VmrtRes<Option<ValueSto>> {
        state_get(self.sta, KEY_CONTRACT_KV, key)
    }

    pub fn ctrtstatus(&self, key: &ContractAddress) -> VmrtRes<Option<StatusSto>> {
        state_get(self.sta, KEY_CONTRACT_STATUS, key)
    }

    pub(super) fn status_load_by_contract(
        &self,
        cap: &SpaceCap,
        caddr: &ContractAddress,
    ) -> VmrtRes<StatusMap> {
        match self.ctrtstatus(caddr)? {
            Some(sto) => {
                let status = sto.into_status_map()?;
                status
                    .validate_key_lengths(VMState::status_key_max(cap), ItrErrCode::StorageError)?;
                Ok(status)
            }
            None => Ok(StatusMap::default()),
        }
    }

    pub fn status_get(
        &self,
        cap: &SpaceCap,
        addr: &ContractAddress,
        key: &Value,
    ) -> VmrtRes<Value> {
        let key = VMState::status_key_bytes(cap, key)?;
        Ok(self.status_load_by_contract(cap, addr)?.get(&key))
    }

    /// Settle a copy for inspection, without charging or writing the live state.
    pub fn storage_get(
        &self,
        cap: &SpaceCap,
        gst: &GasExtra,
        height: u64,
        addr: &ContractAddress,
        key: &Value,
    ) -> VmrtRes<Option<ValueSto>> {
        let sk = VMState::skey(
            &addr.to_addr(),
            key,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(mut value) = self.ctrtkvdb(&sk)? else {
            return Ok(None);
        };
        value.settle(height, gst)?;
        Ok((!value.is_absent()).then_some(value))
    }

    /// Apply SLOAD rent rules to a copy without writing it back. The host supplies
    /// the configured base size for each stored value.
    pub fn contract_kv_verdict(
        &self,
        value_base_size: u64,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<ContractKvVerdict> {
        let sk = VMState::skey(
            cadr,
            k,
            cap.kv_key_size,
            self.sta.decode_context().address_policy,
        )?;
        let Some(mut v) = self.ctrtkvdb(&sk)? else {
            return Ok(ContractKvVerdict::Nil);
        };
        let unit = (v.data.can_get_size()? as u64).saturating_add(value_base_size);
        v.settle_with_unit(curhei, unit)?;
        if v.is_absent() {
            Ok(ContractKvVerdict::Nil)
        } else if v.is_recoverable() {
            Ok(ContractKvVerdict::Recoverable(v.data))
        } else {
            Ok(ContractKvVerdict::Active(v.data))
        }
    }
}

/// Slot status after rent settlement at the requested height.
#[derive(Debug, Clone, PartialEq)]
pub enum ContractKvVerdict {
    /// No slot on disk, or the rent settled to zero.
    Nil,
    /// Live credit remains.
    Active(Value),
    /// Live credit burnt, recover credit remains — a contract read faults
    /// `StorageNotActive` here.
    Recoverable(Value),
}

impl ContractKvVerdict {
    /// The exact `sload` outcome for this slot.
    pub fn into_sload_result(self) -> VmrtRes<Value> {
        match self {
            ContractKvVerdict::Nil => Ok(Value::Nil),
            ContractKvVerdict::Active(v) => Ok(v),
            ContractKvVerdict::Recoverable(_) => itr_err_code!(ItrErrCode::StorageNotActive),
        }
    }
}

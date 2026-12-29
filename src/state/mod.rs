//! Persistent records behind VMState and VMStateRead. Contract objects and editions
//! share a lifecycle. Status maps and rented slots have distinct formats.

use crate::rt::{
    ContractAddress, ContractEdition, ContractSto, ItrErr, ItrErrCode, ValueKey, VmrtRes,
};
use base::state::{StateLayer, StateRead};
use field::{Decode, Encode};

mod keys;
pub mod patch;
mod read;
pub mod status;
pub mod storage;

pub use patch::{apply_patch_checked, decode_and_apply, decode_patch_set, encode_patch_set};
pub use status::{status_get_gas, StatusMap, StatusSto};
pub use storage::{
    clamp_credit_to_cap, credit_cap_for_blocks, parse_period, period_credit,
    refund_for_live_credit, rest_blocks, u64_to_i64_sat, ValueSto,
};

pub use read::ContractKvVerdict;

pub use keys::{
    encode_ctrt_kv_slot, is_contract_state_key, split_ctrt_kv_slot, state_key, KEY_CONTRACT,
    KEY_CONTRACT_EDITION, KEY_CONTRACT_KV, KEY_CONTRACT_STATUS,
};

fn state_get<K: Encode, V: for<'p> Decode<chain_policy::DecodeContext<'p>>>(
    sta: &dyn StateRead,
    idx: u8,
    key: &K,
) -> VmrtRes<Option<V>> {
    let k = state_key(idx, key);
    let bytes = sta
        .get(&k)
        .map_err(|e| ItrErr::new(ItrErrCode::StateReadFailed, &e.msg))?;
    match bytes {
        Some(b) => match V::decode(&b, sta.decode_context()) {
            Ok((v, _)) => Ok(Some(v)),
            Err(e) => Err(ItrErr::new(ItrErrCode::StateDecodeFailed, &e.msg)),
        },
        None => Ok(None),
    }
}

fn state_set<K: Encode, V: Encode>(sta: &mut dyn StateLayer, idx: u8, key: &K, v: &V) {
    let k = state_key(idx, key);
    sta.set(&k, v.encode());
}

fn state_del<K: Encode>(sta: &mut dyn StateLayer, idx: u8, key: &K) {
    let k = state_key(idx, key);
    sta.del(&k);
}

/// Read-only VM state face.
pub struct VMStateRead<'a> {
    sta: &'a dyn StateRead,
}

/// Mutable VM state face.
pub struct VMState<'a> {
    sta: &'a mut dyn StateLayer,
}

impl<'a> VMState<'a> {
    pub fn wrap(sta: &'a mut dyn StateLayer) -> Self {
        Self { sta }
    }

    pub fn contract(&self, key: &ContractAddress) -> VmrtRes<Option<ContractSto>> {
        VMStateRead::wrap(self.sta).contract(key)
    }

    pub fn contract_set(&mut self, key: &ContractAddress, v: &ContractSto) {
        state_set(self.sta, KEY_CONTRACT, key, v);
    }

    pub fn contract_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT, key);
    }

    pub fn contract_edition(&self, key: &ContractAddress) -> VmrtRes<Option<ContractEdition>> {
        VMStateRead::wrap(self.sta).contract_edition(key)
    }

    pub fn contract_edition_set(&mut self, key: &ContractAddress, v: &ContractEdition) {
        state_set(self.sta, KEY_CONTRACT_EDITION, key, v);
    }

    pub fn contract_edition_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT_EDITION, key);
    }

    pub fn ctrtkvdb(&self, key: &ValueKey) -> VmrtRes<Option<ValueSto>> {
        VMStateRead::wrap(self.sta).ctrtkvdb(key)
    }

    pub fn ctrtkvdb_set(&mut self, key: &ValueKey, v: &ValueSto) {
        state_set(self.sta, KEY_CONTRACT_KV, key, v);
    }

    pub fn ctrtkvdb_del(&mut self, key: &ValueKey) {
        state_del(self.sta, KEY_CONTRACT_KV, key);
    }

    pub fn ctrtstatus(&self, key: &ContractAddress) -> VmrtRes<Option<StatusSto>> {
        VMStateRead::wrap(self.sta).ctrtstatus(key)
    }

    pub fn ctrtstatus_set(&mut self, key: &ContractAddress, v: &StatusSto) {
        state_set(self.sta, KEY_CONTRACT_STATUS, key, v);
    }

    pub fn ctrtstatus_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT_STATUS, key);
    }

    /// Write the contract and its freshly calculated edition together.
    pub fn contract_set_sync_edition(&mut self, addr: &ContractAddress, sto: &ContractSto) {
        self.contract_set(addr, sto);
        self.contract_edition_set(addr, &sto.calc_edition());
    }
}

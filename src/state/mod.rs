//! The VM state namespace (E-T5 flesh): the ONLY place the mainnet
//! contract-state key layout appears in the new tree, ported from
//! `old/vm/src/state/state.rs`.
//!
//! Key layout (byte-exact with the old chain state):
//! - `0xc9 ++ addr21`          -> contract object (`ContractSto`)
//! - `0xca ++ addr21`          -> contract edition (`ContractEdition`)
//! - `0xcd ++ slot`            -> contract KV slot (`ValueSto`)
//! - `0xce ++ addr21`          -> contract status (`StatusSto`)
//! where `slot = [0x00] ++ addr21 ++ key` when `addr||key <= 32` bytes and
//! `[0x01] ++ sha3(addr||key)` otherwise (old `encode_ctrt_kv_slot`).
//!
//! Reads/writes go through the injected `base::StateLayer`; corrupt trusted
//! state fails loudly (`StateDecodeFailed`), backend read failures are
//! fatal (`StateReadFailed`).

pub mod patch;
pub mod status;
pub mod storage;

pub use patch::{apply_patch_checked, decode_and_apply, decode_patch_set, encode_patch_set};
pub use status::{status_get_gas, StatusMap, StatusSto};
pub use storage::{
    clamp_credit_to_cap, credit_cap_for_blocks, parse_period, period_credit, refund_for_live_credit,
    rest_blocks, u64_to_i64_sat, ValueSto,
};

use base::state::{StateLayer, StateRead};
use field::{Address, Decode, Encode};

use crate::gasextra::GasExtra;
use crate::rt::{
    itr_err_code, itr_err_fmt, ContractAddress, ContractEdition, ContractSto, ItrErr, ItrErrCode,
    ValueKey, VmrtErr, VmrtRes, Value,
};
use crate::rt::SpaceCap;

/// State namespace bytes (old `numeric_state_prefix` values). The state key
/// space starts at 0x01; 0x5f is reserved for textual keys.
pub const KEY_CONTRACT: u8 = 0xc9;
pub const KEY_CONTRACT_EDITION: u8 = 0xca;
pub const KEY_CONTRACT_KV: u8 = 0xcd;
pub const KEY_CONTRACT_STATUS: u8 = 0xce;

/// Whether a raw state key names the contract object or its edition — the
/// two namespaces a contract CALL must read before executing anything
/// (old `is_contract_state_key`).
pub fn is_contract_state_key(key: &[u8]) -> bool {
    matches!(key.first(), Some(&KEY_CONTRACT) | Some(&KEY_CONTRACT_EDITION))
}

/// `prefix ++ key-encoding` (old `numeric_state_key`).
pub fn state_key<K: Encode>(idx: u8, key: &K) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + Encode::size(key));
    out.push(idx);
    key.encode_to(&mut out);
    out
}

/// Disk tag for `addr||key` stored verbatim (`concat.len() <= 32`).
const SKEY_TAG_PLAIN: u8 = 0x00;
/// Disk tag for `sha3(addr||key)` (`concat.len() > 32`).
const SKEY_TAG_HASHED: u8 = 0x01;

/// The 0xCD inner slot key derivation (old `encode_ctrt_kv_slot`).
pub fn encode_ctrt_kv_slot(cadr: &[u8], key: &[u8]) -> Vec<u8> {
    let concat_len = cadr.len().saturating_add(key.len());
    if concat_len > sys::HASH_SIZE {
        let mut stuff = Vec::with_capacity(concat_len);
        stuff.extend_from_slice(cadr);
        stuff.extend_from_slice(key);
        let mut out = Vec::with_capacity(1 + sys::HASH_SIZE);
        out.push(SKEY_TAG_HASHED);
        out.extend_from_slice(&sys::calculate_hash(stuff));
        out
    } else {
        let mut out = Vec::with_capacity(1 + concat_len);
        out.push(SKEY_TAG_PLAIN);
        out.extend_from_slice(cadr);
        out.extend_from_slice(key);
        out
    }
}

fn state_get<K: Encode, V: Decode>(sta: &dyn StateRead, idx: u8, key: &K) -> VmrtRes<Option<V>> {
    let k = state_key(idx, key);
    let bytes = sta
        .get(&k)
        .map_err(|e| ItrErr::new(ItrErrCode::StateReadFailed, &e.msg))?;
    match bytes {
        Some(b) => match V::decode(&b) {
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

/// Read-only VM state face (old `VMStateRead`).
pub struct VMStateRead<'a> {
    sta: &'a dyn StateRead,
}

/// Mutable VM state face (old `VMState`).
pub struct VMState<'a> {
    sta: &'a mut dyn StateLayer,
}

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

    fn status_load_by_contract(&self, cap: &SpaceCap, caddr: &ContractAddress) -> VmrtRes<StatusMap> {
        match self.ctrtstatus(caddr)? {
            Some(sto) => {
                let status = sto.to_status_map()?;
                status.validate_key_lengths(VMState::status_key_max(cap), ItrErrCode::StorageError)?;
                Ok(status)
            }
            None => Ok(StatusMap::default()),
        }
    }

    pub fn status_get(&self, cap: &SpaceCap, addr: &ContractAddress, key: &Value) -> VmrtRes<Value> {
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
        let sk = VMState::skey(&addr.to_addr(), key, cap.kv_key_size)?;
        let Some(mut value) = self.ctrtkvdb(&sk)? else { return Ok(None) };
        value.settle(height, gst)?;
        Ok((!value.is_absent()).then_some(value))
    }

    /// Read-only classification of one persistent contract KV slot with the
    /// exact `sload` decision logic and no write-back (old
    /// `contract_kv_verdict`). `value_base_size` is the host's configured
    /// `GasExtra::storege_value_base_size`.
    pub fn contract_kv_verdict(
        &self,
        value_base_size: u64,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<ContractKvVerdict> {
        let sk = VMState::skey(cadr, k, cap.kv_key_size)?;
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

/// Read-only classification of one persistent contract KV slot (old
/// `ContractKvVerdict`).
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
    /// The exact `sload` outcome for this slot (old `into_sload_result`).
    pub fn into_sload_result(self) -> VmrtRes<Value> {
        match self {
            ContractKvVerdict::Nil => Ok(Value::Nil),
            ContractKvVerdict::Active(v) => Ok(v),
            ContractKvVerdict::Recoverable(_) => itr_err_code!(ItrErrCode::StorageNotActive),
        }
    }
}

impl<'a> VMState<'a> {
    pub fn wrap(sta: &'a mut dyn StateLayer) -> Self {
        Self { sta }
    }

    pub fn contract(&self, key: &ContractAddress) -> VmrtRes<Option<ContractSto>> {
        state_get(self.sta, KEY_CONTRACT, key)
    }

    pub fn contract_set(&mut self, key: &ContractAddress, v: &ContractSto) {
        state_set(self.sta, KEY_CONTRACT, key, v);
    }

    pub fn contract_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT, key);
    }

    pub fn contract_edition(&self, key: &ContractAddress) -> VmrtRes<Option<ContractEdition>> {
        state_get(self.sta, KEY_CONTRACT_EDITION, key)
    }

    pub fn contract_edition_set(&mut self, key: &ContractAddress, v: &ContractEdition) {
        state_set(self.sta, KEY_CONTRACT_EDITION, key, v);
    }

    pub fn contract_edition_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT_EDITION, key);
    }

    pub fn ctrtkvdb(&self, key: &ValueKey) -> VmrtRes<Option<ValueSto>> {
        state_get(self.sta, KEY_CONTRACT_KV, key)
    }

    pub fn ctrtkvdb_set(&mut self, key: &ValueKey, v: &ValueSto) {
        state_set(self.sta, KEY_CONTRACT_KV, key, v);
    }

    pub fn ctrtkvdb_del(&mut self, key: &ValueKey) {
        state_del(self.sta, KEY_CONTRACT_KV, key);
    }

    pub fn ctrtstatus(&self, key: &ContractAddress) -> VmrtRes<Option<StatusSto>> {
        state_get(self.sta, KEY_CONTRACT_STATUS, key)
    }

    pub fn ctrtstatus_set(&mut self, key: &ContractAddress, v: &StatusSto) {
        state_set(self.sta, KEY_CONTRACT_STATUS, key, v);
    }

    pub fn ctrtstatus_del(&mut self, key: &ContractAddress) {
        state_del(self.sta, KEY_CONTRACT_STATUS, key);
    }

    /// Store the contract object and its fresh edition together (old
    /// `contract_set_sync_edition`).
    pub fn contract_set_sync_edition(&mut self, addr: &ContractAddress, sto: &ContractSto) {
        self.contract_set(addr, sto);
        self.contract_edition_set(addr, &sto.calc_edition());
    }

    fn status_key_max(cap: &SpaceCap) -> usize {
        cap.kv_key_size
    }

    fn status_contract_addr(cadr: &Address) -> VmrtRes<ContractAddress> {
        ContractAddress::from_addr(*cadr).map_err(|e| {
            ItrErr::new(
                ItrErrCode::StorageError,
                &format!(
                    "status storage must be in contract address but got {} ({})",
                    cadr.to_readable(),
                    e.msg
                ),
            )
        })
    }

    fn status_key_bytes(cap: &SpaceCap, key: &Value) -> VmrtRes<Vec<u8>> {
        let key = key.extract_key_bytes_with_error_code(ItrErrCode::StorageKeyInvalid)?;
        let key_max = Self::status_key_max(cap);
        if key.len() > key_max {
            return itr_err_fmt!(
                ItrErrCode::StorageKeyInvalid,
                "status key too long, max {} bytes but got {}",
                key_max,
                key.len()
            );
        }
        Ok(key)
    }

    fn status_load_by_contract(&self, cap: &SpaceCap, caddr: &ContractAddress) -> VmrtRes<StatusMap> {
        VMStateRead::wrap(self.sta).status_load_by_contract(cap, caddr)
    }

    fn status_load(&self, cap: &SpaceCap, cadr: &Address) -> VmrtRes<StatusMap> {
        let caddr = Self::status_contract_addr(cadr)?;
        self.status_load_by_contract(cap, &caddr)
    }

    fn status_save_by_contract(
        &mut self,
        cap: &SpaceCap,
        caddr: &ContractAddress,
        status: &StatusMap,
    ) -> VmrtRes<()> {
        if status.is_empty() {
            self.ctrtstatus_del(caddr);
            return Ok(());
        }
        status.ensure_save_bounds(cap)?;
        let sto = StatusSto::from_status_map(status)
            .map_err(|e| ItrErr::new(ItrErrCode::StorageError, &e.msg))?;
        self.ctrtstatus_set(caddr, &sto);
        Ok(())
    }

    /// `SGET` gas price (old `status_get_gas`).
    pub fn status_put_gas(gst: &GasExtra, cap: &SpaceCap, key: &Value, value: &Value) -> VmrtRes<i64> {
        let (kbytes, vlen) = Self::status_put_prepare(cap, key, value)?;
        Ok(gst.status_write(kbytes.len(), vlen))
    }

    fn status_put_prepare(cap: &SpaceCap, key: &Value, value: &Value) -> VmrtRes<(Vec<u8>, usize)> {
        let kbytes = Self::status_key_bytes(cap, key)?;
        let vlen = if matches!(value, Value::Nil) {
            0usize
        } else {
            value.check_scalar()?;
            let vlen = value.extract_bytes_len_with_error_code(ItrErrCode::StorageValSizeErr)?;
            if !SpaceCap::scalar_field_len_fits(vlen, cap.value_size) {
                let eff_max = cap.value_size.min(SpaceCap::FIELD_BYTES_SERIALIZE_MAX);
                return itr_err_fmt!(
                    ItrErrCode::StorageValSizeErr,
                    "value too long, max {} bytes but got {}",
                    eff_max,
                    vlen
                );
            }
            vlen
        };
        Ok((kbytes, vlen))
    }

    /// `SGET` (old `VMState::sget`).
    pub fn sget(&self, cap: &SpaceCap, cadr: &Address, k: &Value) -> VmrtRes<Value> {
        let key = Self::status_key_bytes(cap, k)?;
        Ok(self.status_load(cap, cadr)?.get(&key))
    }

    /// `SPUT` (old `VMState::sput`).
    pub fn sput(&mut self, cap: &SpaceCap, cadr: &Address, k: Value, v: Value) -> VmrtErr {
        let caddr = Self::status_contract_addr(cadr)?;
        let (key, _vlen) = Self::status_put_prepare(cap, &k, &v)?;
        let mut status = self.status_load_by_contract(cap, &caddr)?;
        status.set_or_remove(key, v)?;
        self.status_save_by_contract(cap, &caddr, &status)
    }

    /// Persistent KV slot key derivation (old `VMState::skey`).
    pub fn skey(cadr: &Address, key: &Value, key_max: usize) -> VmrtRes<ValueKey> {
        if !cadr.is_supported() {
            return itr_err_fmt!(
                ItrErrCode::StorageError,
                "storage must be in effective address but got {}",
                cadr.to_readable()
            );
        }
        let k = key.extract_key_bytes_with_error_code(ItrErrCode::StorageKeyInvalid)?;
        if k.len() > key_max {
            return itr_err_fmt!(
                ItrErrCode::StorageKeyInvalid,
                "storage key too long, max {} bytes but got {}",
                key_max,
                k.len()
            );
        }
        Ok(ValueKey::from(encode_ctrt_kv_slot(
            cadr.as_bytes(),
            &k,
        )))
    }

    /// Fetch + settle + write-back (old `VMState::sfetch`): a fully burnt
    /// slot is deleted (its tombstone is part of consensus state).
    fn sfetch(&mut self, curhei: u64, gst: &GasExtra, sk: &ValueKey) -> VmrtRes<Option<ValueSto>> {
        let Some(mut v) = self.ctrtkvdb(sk)? else {
            return Ok(None);
        };
        v.settle(curhei, gst)?;
        if v.is_absent() {
            self.ctrtkvdb_del(sk);
            return Ok(None);
        }
        self.ctrtkvdb_set(sk, &v);
        Ok(Some(v))
    }

    /// `SSTAT` (old `VMState::sstat`): `(live_rest_blocks, recover_rest_blocks)`.
    pub fn sstat(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<Value> {
        let sk = Self::skey(cadr, k, cap.kv_key_size)?;
        let Some(v) = self.sfetch(curhei, gst, &sk)? else {
            return Ok(Value::Nil);
        };
        let live = v.live_rest_blocks(gst)?;
        let recover = v.recover_rest_blocks(gst)?;
        Value::pack_call_args(vec![Value::U64(live), Value::U64(recover)])
    }

    /// `SLOAD` (old `VMState::sload`).
    pub fn sload(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: &Value,
    ) -> VmrtRes<Value> {
        let sk = Self::skey(cadr, k, cap.kv_key_size)?;
        let Some(v) = self.sfetch(curhei, gst, &sk)? else {
            return Ok(Value::Nil);
        };
        if v.is_recoverable() {
            return itr_err_code!(ItrErrCode::StorageNotActive);
        }
        Ok(v.data)
    }

    /// `SNEW` (old `VMState::snew`): create a live slot; returns the gas.
    pub fn snew(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        v: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        v.check_non_nil_scalar(ItrErrCode::StorageNilNotAllowed)?;
        status::validate_scalar_payload_len(&v, cap.value_size, ItrErrCode::StorageValSizeErr)?;
        let period = parse_period(p, cap.storage_live_max_periods)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        if self.sfetch(curhei, gst, &sk)?.is_some() {
            return itr_err_code!(ItrErrCode::StorageKeyExists);
        }
        let unit = ValueSto::unit_for(gst, &v)?;
        let live_credit = period_credit(unit, period, cap.storage_period)?;
        let vobj = ValueSto::new(curhei, v, live_credit, 0)?;
        self.ctrtkvdb_set(&sk, &vobj);
        let gas = gst
            .storage_key_cost
            .saturating_add(u64_to_i64_sat(unit).saturating_mul(period as i64));
        Ok(gas)
    }

    /// Commit an edited slot (old `commit_edit`): reset charge, clamp the
    /// credits to the configured block budgets, return `(fee, rebate)`.
    fn commit_edit(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        sk: &ValueKey,
        mut old: ValueSto,
    ) -> VmrtRes<(i64, i64)> {
        old.charge = field::BlockHeight::from(curhei);
        let unit = ValueSto::unit_for(gst, &old.data)?;
        let live_cap = credit_cap_for_blocks(
            unit,
            cap.storage_live_max_blocks(),
            "live credit cap overflow",
        )?;
        let recover_cap = credit_cap_for_blocks(
            unit,
            cap.storage_recv_max_blocks(),
            "recover credit cap overflow",
        )?;
        let (live_credit, trimmed_live) =
            clamp_credit_to_cap(old.live_credit.uint() as u64, live_cap);
        let (recover_credit, _) = clamp_credit_to_cap(old.recover_credit.uint() as u64, recover_cap);
        old.live_credit = field::Uint4::from(ValueSto::credit_u32(
            live_credit,
            "edit live credit overflow",
        )?);
        old.recover_credit = field::Uint4::from(ValueSto::credit_u32(
            recover_credit,
            "edit recover credit overflow",
        )?);
        self.ctrtkvdb_set(sk, &old);
        let fee = u64_to_i64_sat(unit).saturating_mul(gst.storage_edit_mul);
        let rebate = refund_for_live_credit(trimmed_live, cap.storage_period);
        Ok((fee, rebate))
    }

    /// `SEDIT` (old `VMState::sedit`): replace an active slot's value.
    pub fn sedit(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        v: Value,
    ) -> VmrtRes<(i64, i64)> {
        v.check_non_nil_scalar(ItrErrCode::StorageNilNotAllowed)?;
        status::validate_scalar_payload_len(&v, cap.value_size, ItrErrCode::StorageValSizeErr)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut old) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        if !old.is_active() {
            return itr_err_code!(ItrErrCode::StorageNotActive);
        }
        old.data = v;
        self.commit_edit(gst, cap, curhei, &sk, old)
    }

    /// `SPATCH` (old `VMState::spatch`): compare-current patch of an active
    /// bytes slot; returns `(digest, fee, rebate, final_len)`.
    pub fn spatch(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        expected: Value,
        patch_set: Value,
    ) -> VmrtRes<(Value, i64, i64, usize)> {
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut old) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        if !old.is_active() {
            return itr_err_code!(ItrErrCode::StorageNotActive);
        }
        let Value::Bytes(old_b) = &old.data else {
            return itr_err_code!(ItrErrCode::StoragePatchInvalid);
        };
        let (final_bytes, digest) =
            apply_patch_checked(old_b.as_slice(), &expected, &patch_set, cap, gst)?;
        let digest = Value::Bytes(digest);
        let final_len = final_bytes.len();
        old.data = Value::Bytes(final_bytes);
        let (fee, rebate) = self.commit_edit(gst, cap, curhei, &sk, old)?;
        Ok((digest, fee, rebate, final_len))
    }

    /// `SRENT` (old `VMState::srent`): extend live credit; returns the gas.
    pub fn srent(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        let period = parse_period(p, cap.storage_live_max_periods)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut v) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        let unit = v.unit(gst)?;
        let add_credit = period_credit(unit, period, cap.storage_period)?;
        let add_blocks = period
            .checked_mul(cap.storage_period)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "rent blocks overflow"))?;
        let cur_blocks = rest_blocks(v.live_credit.uint() as u64, unit)?;
        let next_blocks = cur_blocks
            .checked_add(add_blocks)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "rent overflow"))?;
        if next_blocks > cap.storage_live_max_blocks() {
            return itr_err_fmt!(
                ItrErrCode::StoragePeriodErr,
                "live block budget exceeded, max {} blocks",
                cap.storage_live_max_blocks()
            );
        }
        let next_credit = (v.live_credit.uint() as u64)
            .checked_add(add_credit)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "rent credit overflow"))?;
        v.live_credit = field::Uint4::from(ValueSto::credit_u32(next_credit, "rent credit overflow")?);
        v.charge = field::BlockHeight::from(curhei);
        self.ctrtkvdb_set(&sk, &v);
        Ok(u64_to_i64_sat(unit).saturating_mul(period as i64))
    }

    /// `SRECV` (old `VMState::srecv`): extend recover credit; the gas is a
    /// third of the equivalent rent price.
    pub fn srecv(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
        p: Value,
    ) -> VmrtRes<i64> {
        let period = parse_period(p, cap.storage_recv_max_periods)?;
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut v) = self.sfetch(curhei, gst, &sk)? else {
            return itr_err_code!(ItrErrCode::StorageKeyNotFind);
        };
        let unit = v.unit(gst)?;
        let add_credit = period_credit(unit, period, cap.storage_period)?;
        let add_blocks = period
            .checked_mul(cap.storage_period)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "recover blocks overflow"))?;
        let cur_blocks = rest_blocks(v.recover_credit.uint() as u64, unit)?;
        let next_blocks = cur_blocks
            .checked_add(add_blocks)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "recover overflow"))?;
        if next_blocks > cap.storage_recv_max_blocks() {
            return itr_err_fmt!(
                ItrErrCode::StoragePeriodErr,
                "recover block budget exceeded, max {} blocks",
                cap.storage_recv_max_blocks()
            );
        }
        let next_credit = (v.recover_credit.uint() as u64)
            .checked_add(add_credit)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "recover credit overflow"))?;
        v.recover_credit = field::Uint4::from(ValueSto::credit_u32(
            next_credit,
            "recover credit overflow",
        )?);
        v.charge = field::BlockHeight::from(curhei);
        self.ctrtkvdb_set(&sk, &v);
        Ok(u64_to_i64_sat(unit)
            .saturating_mul(period as i64)
            .saturating_div(3))
    }

    /// `SDEL` (old `VMState::sdel`): delete a slot, refunding its live
    /// credit plus the key cost.
    pub fn sdel(
        &mut self,
        gst: &GasExtra,
        cap: &SpaceCap,
        curhei: u64,
        cadr: &Address,
        k: Value,
    ) -> VmrtRes<i64> {
        let sk = Self::skey(cadr, &k, cap.kv_key_size)?;
        let Some(mut v) = self.ctrtkvdb(&sk)? else {
            return Ok(0);
        };
        v.settle(curhei, gst)?;
        if v.is_absent() {
            self.ctrtkvdb_del(&sk);
            return Ok(0);
        }
        let refund = refund_for_live_credit(v.live_credit.uint() as u64, cap.storage_period);
        self.ctrtkvdb_del(&sk);
        let refund = refund
            .checked_add(gst.storage_key_cost)
            .ok_or_else(|| ItrErr::new(ItrErrCode::StorageError, "delete refund overflow"))?;
        Ok(refund)
    }
}

#[cfg(test)]
mod tests {
    use base::state::LayeredState;
    use field::Fixed1;
    use std::sync::Arc;

    use super::*;
    use crate::rt::{ContractMeta, ContractSto};

    fn layer() -> LayeredState {
        LayeredState::new(Arc::new(base::state::MemState::new()))
    }

    fn contract_addr(n: u8) -> Address {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1] = n;
        Address::from(raw)
    }

    fn gst() -> GasExtra {
        GasExtra::default()
    }

    fn cap() -> SpaceCap {
        SpaceCap::new(0)
    }

    fn empty_sto() -> ContractSto {
        ContractSto {
            metas: ContractMeta {
                vrsn: Fixed1::default(),
                revision: field::Uint2::from(0),
                mark: field::Fixed3::default(),
                mext: field::Fixed4::default(),
            },
            inherit: crate::rt::ContractAddrListW1::from(vec![]).unwrap(),
            library: crate::rt::ContractAddrListW1::from(vec![]).unwrap(),
            abstcalls: crate::rt::ContractAbstCallList::from(vec![]).unwrap(),
            userfuncs: crate::rt::ContractUserFuncList::from(vec![]).unwrap(),
            calcfuncs: crate::rt::ContractCalcFuncList::from(vec![]).unwrap(),
            morextend: field::Uint8::from(0u64),
        }
    }

    /// State key layout: exact prefixes and slot tags, byte-for-byte with
    /// the old chain state namespace.
    #[test]
    fn state_key_layout() {
        let addr = contract_addr(0x42);
        let sto = empty_sto();
        let mut st = layer();
        VMState::wrap(&mut st).contract_set_sync_edition(&ContractAddress::from_addr(addr).unwrap(), &sto);

        let mut want = vec![KEY_CONTRACT];
        want.extend_from_slice(addr.as_bytes());
        assert_eq!(st.get(&want).unwrap(), Some(sto.encode()));

        let mut want_ed = vec![KEY_CONTRACT_EDITION];
        want_ed.extend_from_slice(addr.as_bytes());
        assert!(st.get(&want_ed).unwrap().is_some(), "edition stored beside the object");
        let (ed, _) = ContractEdition::decode(&st.get(&want_ed).unwrap().unwrap()).unwrap();
        assert_eq!(ed, sto.calc_edition());

        // KV slot tags: plain up to 32 bytes of addr||key, hashed beyond.
        let key11 = Value::Bytes(vec![0xab; 11]);
        let sk11 = VMState::skey(&addr, &key11, 128).unwrap();
        assert_eq!(sk11.encode()[0], SKEY_TAG_PLAIN);
        assert_eq!(sk11.encode().len(), 1 + Address::SIZE + 11);
        let key12 = Value::Bytes(vec![0xab; 12]);
        let sk12 = VMState::skey(&addr, &key12, 128).unwrap();
        assert_eq!(sk12.encode()[0], SKEY_TAG_HASHED);
        assert_eq!(
            sk12.encode()[1..],
            sys::calculate_hash([addr.as_bytes(), key12.extract_key_bytes().unwrap().as_slice()].concat())[..]
        );
        assert!(is_contract_state_key(&want));
        assert!(is_contract_state_key(&want_ed));
        assert!(!is_contract_state_key(b""));
    }

    /// snew/sload/sedit/sdel round trip with the rent accounting faces.
    #[test]
    fn snew_sload_sedit_sdel() {
        let cap = cap();
        let gst = gst();
        let addr = contract_addr(1);
        let key = Value::Bytes(b"k".to_vec());
        let mut st = layer();

        let gas = VMState::wrap(&mut st)
            .snew(&gst, &cap, 100, &addr, key.clone(), Value::U64(7), Value::U8(10))
            .unwrap();
        // key cost 1024 + unit(8+20=28) * 10 periods
        assert_eq!(gas, 1024 + 28 * 10);

        let v = VMState::wrap(&mut st).sload(&gst, &cap, 100, &addr, &key).unwrap();
        assert_eq!(v, Value::U64(7));

        // Double-create rejects.
        let e = VMState::wrap(&mut st)
            .snew(&gst, &cap, 100, &addr, key.clone(), Value::U64(8), Value::U8(10))
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::StorageKeyExists);

        // Edit replaces the value and charges unit * edit_mul.
        let (fee, rebate) = VMState::wrap(&mut st)
            .sedit(&gst, &cap, 110, &addr, key.clone(), Value::U64(9))
            .unwrap();
        assert_eq!(fee, 28 * 4);
        assert!(rebate >= 0, "decay may refund");

        // Delete refunds the key cost plus the remaining live credit
        // remainder in whole periods: credit 28000 burnt down to 27720,
        // 27720 / storage_period(100) = 277.
        let refund = VMState::wrap(&mut st).sdel(&gst, &cap, 110, &addr, key).unwrap();
        assert_eq!(refund, 1024 + 277);
    }

    /// Status namespace: sput/sget with the exact record bytes at 0xce.
    #[test]
    fn status_roundtrip() {
        let cap = cap();
        let addr = contract_addr(2);
        let mut st = layer();
        VMState::wrap(&mut st)
            .sput(&cap, &addr, Value::Bytes(b"kk".to_vec()), Value::U64(42))
            .unwrap();

        let caddr = ContractAddress::from_addr(addr).unwrap();
        let mut want = vec![KEY_CONTRACT_STATUS];
        want.extend_from_slice(addr.as_bytes());
        assert!(st.get(&want).unwrap().is_some());

        let got = VMState::wrap(&mut st).sget(&cap, &addr, &Value::Bytes(b"kk".to_vec())).unwrap();
        assert_eq!(got, Value::U64(42));
        assert_eq!(VMState::wrap(&mut st).sget(&cap, &addr, &Value::Bytes(b"zz".to_vec())).unwrap(), Value::Nil);

        // Removing (Nil value) deletes the record entirely.
        VMState::wrap(&mut st)
            .sput(&cap, &addr, Value::Bytes(b"kk".to_vec()), Value::Nil)
            .unwrap();
        assert!(st.get(&want).unwrap().is_none());
        let _ = caddr;
    }

    /// SPATCH digest/final length faces (already covered in patch.rs; here
    /// the storage-level flow).
    #[test]
    fn spatch_flow() {
        let cap = cap();
        let gst = gst();
        let addr = contract_addr(3);
        let key = Value::Bytes(b"doc".to_vec());
        let mut st = layer();
        VMState::wrap(&mut st)
            .snew(&gst, &cap, 1, &addr, key.clone(), Value::Bytes(b"hello".to_vec()), Value::U8(10))
            .unwrap();
        let patch = Value::Bytes(encode_patch_set(&[(0, 1, b"H")]).unwrap());
        let (digest, _fee, _rebate, final_len) = VMState::wrap(&mut st)
            .spatch(&gst, &cap, 1, &addr, key.clone(), Value::Bytes(b"hello".to_vec()), patch)
            .unwrap();
        assert_eq!(final_len, 5);
        assert_eq!(digest, Value::Bytes(sys::sha2_256(b"Hello").to_vec()));
        let loaded = VMState::wrap(&mut st).sload(&gst, &cap, 1, &addr, &key).unwrap();
        assert_eq!(loaded, Value::Bytes(b"Hello".to_vec()));
    }

    /// The read-only verdict decides exactly like sload with no write-back.
    #[test]
    fn verdict_matches_sload_without_writeback() {
        let cap = cap();
        let addr = contract_addr(4);
        let key = Value::Bytes(b"k".to_vec());
        let mut st = layer();
        let base = 20u64;
        let _unit = 8 + base; // U64(7) is 8 bytes (unit 28 in the comment below)
        {
            let mut vs = VMState::wrap(&mut st);
            // period 1 = storage_period (100) blocks of credit = 2800.
            vs.snew(&GasExtra::default(), &cap, 1000, &addr, key.clone(), Value::U64(7), Value::U8(1))
                .unwrap();
        }
        // Credit 2800 = unit 28 x 100 blocks: live at 1099, Nil at 1100.
        let v = VMStateRead::wrap(&st)
            .contract_kv_verdict(base, &cap, 1099, &addr, &key)
            .unwrap();
        assert_eq!(v, ContractKvVerdict::Active(Value::U64(7)));
        let v = VMStateRead::wrap(&st)
            .contract_kv_verdict(base, &cap, 1100, &addr, &key)
            .unwrap();
        assert_eq!(v, ContractKvVerdict::Nil);
        // Reads never rewrite the raw slot (lazy decay).
        let sk = VMState::skey(&addr, &key, cap.kv_key_size).unwrap();
        let raw1 = st.get(&state_key(KEY_CONTRACT_KV, &sk)).unwrap().unwrap();
        let _ = VMStateRead::wrap(&st).contract_kv_verdict(base, &cap, 1049, &addr, &key).unwrap();
        let raw2 = st.get(&state_key(KEY_CONTRACT_KV, &sk)).unwrap().unwrap();
        assert_eq!(raw1, raw2);
    }
}

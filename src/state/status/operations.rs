//! Read and update individual keys in a contract's status map.

use super::StatusMap;
use crate::gas::GasExtra;
use crate::rt::{
    itr_err_fmt, ContractAddress, ItrErr, ItrErrCode, SpaceCap, Value, VmrtErr, VmrtRes,
};
use crate::state::{VMState, VMStateRead};
use field::Address;
use std::borrow::Cow;

/// Hold exactly the bytes and value that were checked before charging SPUT.
pub(crate) struct StatusWrite {
    key: Vec<u8>,
    value: Value,
    value_len: usize,
}

impl StatusWrite {
    pub(crate) fn prepare(cap: &SpaceCap, key: &Value, value: Value) -> VmrtRes<Self> {
        let (key, value_len) = VMState::status_put_prepare(cap, key, &value)?;
        Ok(Self {
            key: key.into_owned(),
            value,
            value_len,
        })
    }

    pub(crate) fn gas(&self, gst: &GasExtra) -> i64 {
        gst.status_write(self.key.len(), self.value_len)
    }

    pub(crate) fn apply(self, vs: &mut VMState, cap: &SpaceCap, addr: &Address) -> VmrtErr {
        let caddr = VMState::status_contract_addr(addr, vs.sta.decode_context().address_policy)?;
        vs.status_commit(cap, &caddr, self)
    }
}

impl<'a> VMState<'a> {
    pub(in crate::state) fn status_key_max(cap: &SpaceCap) -> usize {
        cap.kv_key_size
    }

    fn status_contract_addr(
        cadr: &Address,
        policy: &chain_policy::ChainPolicy,
    ) -> VmrtRes<ContractAddress> {
        ContractAddress::from_addr(*cadr, policy).map_err(|e| {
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

    pub(in crate::state) fn status_key_bytes<'k>(
        cap: &SpaceCap,
        key: &'k Value,
    ) -> VmrtRes<Cow<'k, [u8]>> {
        let key = key.key_view(ItrErrCode::StorageKeyInvalid)?;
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

    fn status_load_by_contract(
        &self,
        cap: &SpaceCap,
        caddr: &ContractAddress,
    ) -> VmrtRes<StatusMap> {
        VMStateRead::wrap(self.sta).status_load_by_contract(cap, caddr)
    }

    fn status_load(&self, cap: &SpaceCap, cadr: &Address) -> VmrtRes<StatusMap> {
        let caddr = Self::status_contract_addr(cadr, self.sta.decode_context().address_policy)?;
        self.status_load_by_contract(cap, &caddr)
    }

    fn status_save_by_contract(
        &mut self,
        cap: &SpaceCap,
        caddr: &ContractAddress,
        status: StatusMap,
    ) -> VmrtRes<()> {
        if status.is_empty() {
            self.ctrtstatus_del(caddr);
            return Ok(());
        }
        status.ensure_save_bounds(cap)?;
        let sto = status
            .into_storage()
            .map_err(|e| ItrErr::new(ItrErrCode::StorageError, &e.msg))?;
        self.ctrtstatus_set(caddr, &sto);
        Ok(())
    }

    /// Gas charged for SPUT, including both key and value bytes.
    pub fn status_put_gas(
        gst: &GasExtra,
        cap: &SpaceCap,
        key: &Value,
        value: &Value,
    ) -> VmrtRes<i64> {
        let (kbytes, vlen) = Self::status_put_prepare(cap, key, value)?;
        Ok(gst.status_write(kbytes.len(), vlen))
    }

    fn status_put_prepare<'k>(
        cap: &SpaceCap,
        key: &'k Value,
        value: &Value,
    ) -> VmrtRes<(Cow<'k, [u8]>, usize)> {
        let kbytes = Self::status_key_bytes(cap, key)?;
        let vlen = if matches!(value, Value::Nil) {
            0usize
        } else {
            value.check_scalar()?;
            crate::value_validation::checked_scalar_payload_len(
                value,
                cap.value_size,
                ItrErrCode::StorageValSizeErr,
            )?
        };
        Ok((kbytes, vlen))
    }

    /// `SGET`.
    pub fn sget(&self, cap: &SpaceCap, cadr: &Address, k: &Value) -> VmrtRes<Value> {
        let key = Self::status_key_bytes(cap, k)?;
        Ok(self.status_load(cap, cadr)?.get(&key))
    }

    /// `SPUT`.
    pub fn sput(&mut self, cap: &SpaceCap, cadr: &Address, k: Value, v: Value) -> VmrtErr {
        let caddr = Self::status_contract_addr(cadr, self.sta.decode_context().address_policy)?;
        let write = StatusWrite::prepare(cap, &k, v)?;
        self.status_commit(cap, &caddr, write)
    }

    fn status_commit(
        &mut self,
        cap: &SpaceCap,
        caddr: &ContractAddress,
        write: StatusWrite,
    ) -> VmrtErr {
        let mut status = self.status_load_by_contract(cap, caddr)?;
        status.set_or_remove(write.key, write.value)?;
        self.status_save_by_contract(cap, caddr, status)
    }
}

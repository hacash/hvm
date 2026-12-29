//! Dynamic gas prices. The chain supplies three bucket limits. Byte prices and
//! divisors are protocol constants.

use crate::rt::EntryKind;

/// Limits and rates used to calculate dynamic instruction charges.
#[derive(Debug, Clone, Copy)]
pub struct GasExtra {
    pub local: hvm_exec::Prices,
    pub compute_limit: i64,
    pub resource_limit: i64,
    pub storage_limit: i64,
    pub new_contract_load: i64,
    pub main_call_base: i64,
    pub p2sh_call_base: i64,
    pub abst_call_base: i64,
    // Space alloc
    pub memory_key_cost: i64,
    pub global_key_cost: i64,
    pub storege_value_base_size: i64,
    pub storage_key_cost: i64,
    pub storage_edit_mul: i64,
    // Status dynamic gas is independently priced from storage gas.
    pub status_read_byte_mul: i64,
    pub status_write_key_byte_mul: i64,
    pub status_write_value_byte_mul: i64,
    // Dynamic, resource-based gas parameters.
    log_div: i64,
    compile_div: i64,
    contract_div: i64,
    ntfunc_div: i64,
    // Patch decode + sha2 work, shared by SPATCH (storage) and MPATCH (memory).
    patch_div: i64,
    act_div: i64,
}

impl Default for GasExtra {
    fn default() -> Self {
        Self::new(0, i64::MAX, i64::MAX, i64::MAX)
    }
}

impl GasExtra {
    pub(crate) fn entry_base(&self, kind: EntryKind) -> i64 {
        kind.call_base(
            self.main_call_base,
            self.p2sh_call_base,
            self.abst_call_base,
        )
    }

    /// Combine fixed protocol rates with the three limits supplied by the machine.
    #[allow(clippy::too_many_arguments)]
    pub fn new(_hei: u64, compute_limit: i64, resource_limit: i64, storage_limit: i64) -> Self {
        Self {
            local: hvm_exec::Prices::default(),
            compute_limit,
            resource_limit,
            storage_limit,
            // Load or alloc
            new_contract_load: 32,  // base gas for loading a new contract
            main_call_base: 3 * 16, // 48
            p2sh_call_base: 4 * 16, // 64
            abst_call_base: 5 * 16, // 80
            // Space alloc
            memory_key_cost: 20,
            global_key_cost: 32,
            storege_value_base_size: 20,
            storage_key_cost: 1024,
            storage_edit_mul: 4,
            status_read_byte_mul: 8,
            status_write_key_byte_mul: 32,
            status_write_value_byte_mul: 32,
            // Dynamic divisors (byte/N, item/N)
            log_div: 1,
            compile_div: 20,
            contract_div: 64,
            ntfunc_div: 16,
            act_div: 12,
            patch_div: 32,
        }
    }

    #[inline(always)]
    fn linear_bytes(len: usize, mul: i64) -> i64 {
        if mul <= 0 || len == 0 {
            return 0;
        }
        let len = i64::try_from(len).unwrap_or(i64::MAX);
        len.saturating_mul(mul)
    }

    pub fn nt_bytes(&self, len: usize) -> i64 {
        hvm_exec::Prices::div_op(len, self.ntfunc_div)
    }

    /// Patch decode + apply + sha2 work over `expected + patch_set + final` bytes.
    pub fn patch_bytes(&self, len: usize) -> i64 {
        hvm_exec::Prices::div_op(len, self.patch_div)
    }

    pub fn act_bytes(&self, len: usize) -> i64 {
        hvm_exec::Prices::div_op(len, self.act_div)
    }

    pub fn log_bytes(&self, total_bytes: usize) -> i64 {
        hvm_exec::Prices::div_op(total_bytes, self.log_div)
    }

    pub fn storage_read(&self, val_len: usize) -> i64 {
        (val_len as i64).saturating_add(self.storege_value_base_size.max(0))
    }

    pub fn storage_write(&self, val_len: usize) -> i64 {
        self.storage_read(val_len).saturating_mul(2)
    }

    pub fn status_read(&self, val_len: usize) -> i64 {
        Self::linear_bytes(val_len, self.status_read_byte_mul)
    }

    pub fn status_write(&self, key_len: usize, val_len: usize) -> i64 {
        Self::linear_bytes(key_len, self.status_write_key_byte_mul).saturating_add(
            Self::linear_bytes(val_len, self.status_write_value_byte_mul),
        )
    }

    pub fn compile_bytes(&self, len: usize) -> i64 {
        hvm_exec::Prices::div_op(len, self.compile_div)
    }

    /// Price compilation at frame entry using the serialized IR length.
    pub fn ir_format_bytes(&self, raw_ir_len: usize) -> i64 {
        hvm_exec::Prices::div_op(raw_ir_len, self.compile_div)
    }

    pub fn contract_bytes(&self, len: usize) -> i64 {
        hvm_exec::Prices::div_op(len, self.contract_div)
    }
}

impl std::ops::Deref for GasExtra {
    type Target = hvm_exec::Prices;
    fn deref(&self) -> &Self::Target {
        &self.local
    }
}

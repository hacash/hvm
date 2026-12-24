//! `GasExtra`: the dynamic gas parameter set, ported from
//! `old/vm/src/rt/gas.rs` (`GasExtra::new`). Every multiplier/divisor here is
//! a fixed consensus constant in the old code; ONLY the three limit fields
//! came from chain-injected budget tables (`VmExecutionParams` decode of the
//! `compute_limit_byte` / `resource_limit_byte` / `storage_limit_byte`
//! vocabulary). The chain supplies these three budgets to `GasExtra::new`.

/// Old `GasExtra`. Field names keep the old spellings (including the
/// historical `storege_value_base_size` typo) for evidence parity.
#[derive(Debug, Clone, Copy)]
pub struct GasExtra {
    pub compute_limit: i64,
    pub resource_limit: i64,
    pub storage_limit: i64,
    pub one_local_alloc: i64,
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
    pub container_cmp_header: usize,
    stack_move_item: i64,
    // Dynamic, resource-based gas parameters.
    stack_copy_div: i64,
    stack_write_div: i64,
    stack_cmp_div: i64,
    stack_op_div: i64,
    heap_read_div: i64,
    heap_write_div: i64,
    log_div: i64,
    compile_div: i64,
    contract_div: i64,
    compo_byte_div: i64,
    compo_item_read_div: i64,
    compo_item_edit_div: i64,
    compo_item_copy_div: i64,
    ntfunc_div: i64,
    // Patch decode + sha2 work, shared by SPATCH (storage) and MPATCH (memory).
    patch_div: i64,
    act_div: i64,
    burn_div: i64,
    rpow_exp_bit_mul: i64,
    rpow_exp_base: i64,
    heap_grow_exp_segments: usize,
    heap_grow_linear_seg: u64,
}

impl Default for GasExtra {
    fn default() -> Self {
        Self::new(0, i64::MAX, i64::MAX, i64::MAX)
    }
}

impl GasExtra {
    /// Old `GasExtra::new` constants with caller-supplied budget limits
    /// (`<= 0` means disabled in the old code; this port takes the limits
    /// from the machine configuration).
    #[allow(clippy::too_many_arguments)]
    pub fn new(_hei: u64, compute_limit: i64, resource_limit: i64, storage_limit: i64) -> Self {
        Self {
            compute_limit,
            resource_limit,
            storage_limit,
            // Load or alloc
            one_local_alloc: 5,    // 5 * num
            new_contract_load: 32, // base gas for loading a new contract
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
            container_cmp_header: 12,
            // Dynamic divisors (byte/N, item/N)
            stack_copy_div: 32,
            stack_write_div: 28,
            stack_cmp_div: 24,
            stack_op_div: 20,
            stack_move_item: 1,
            heap_read_div: 16,
            heap_write_div: 12,
            log_div: 1,
            compile_div: 20,
            contract_div: 64,
            ntfunc_div: 16,
            act_div: 12,
            burn_div: 1,
            rpow_exp_bit_mul: 8,
            rpow_exp_base: 1,
            heap_grow_exp_segments: 8,
            heap_grow_linear_seg: 256,
            // Compo
            compo_byte_div: 40,
            compo_item_read_div: 4,
            compo_item_edit_div: 2,
            compo_item_copy_div: 1,
            patch_div: 32,
        }
    }

    #[inline(always)]
    fn div_op(len: usize, div: i64) -> i64 {
        if div <= 0 || len == 0 {
            return 0;
        }
        (len as i64 - 1) / div + 1
    }

    #[inline(always)]
    fn linear_bytes(len: usize, mul: i64) -> i64 {
        if mul <= 0 || len == 0 {
            return 0;
        }
        let len = i64::try_from(len).unwrap_or(i64::MAX);
        len.saturating_mul(mul)
    }

    pub fn stack_copy(&self, len: usize) -> i64 {
        Self::div_op(len, self.stack_copy_div)
    }

    pub fn stack_write(&self, len: usize) -> i64 {
        Self::div_op(len, self.stack_write_div)
    }

    pub fn stack_cmp(&self, len: usize) -> i64 {
        Self::div_op(len, self.stack_cmp_div)
    }

    pub fn stack_op(&self, len: usize) -> i64 {
        Self::div_op(len, self.stack_op_div)
    }

    pub fn stack_move_items(&self, n: usize) -> i64 {
        if n == 0 {
            return 0;
        }
        self.stack_move_item.saturating_mul(n as i64)
    }

    pub fn nt_bytes(&self, len: usize) -> i64 {
        Self::div_op(len, self.ntfunc_div)
    }

    /// Patch decode + apply + sha2 work over `expected + patch_set + final` bytes.
    pub fn patch_bytes(&self, len: usize) -> i64 {
        Self::div_op(len, self.patch_div)
    }

    pub fn act_bytes(&self, len: usize) -> i64 {
        Self::div_op(len, self.act_div)
    }

    pub fn heap_read(&self, len: usize) -> i64 {
        Self::div_op(len, self.heap_read_div)
    }

    pub fn heap_write(&self, len: usize) -> i64 {
        Self::div_op(len, self.heap_write_div)
    }

    pub fn log_bytes(&self, total_bytes: usize) -> i64 {
        Self::div_op(total_bytes, self.log_div)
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
        Self::linear_bytes(key_len, self.status_write_key_byte_mul)
            .saturating_add(Self::linear_bytes(val_len, self.status_write_value_byte_mul))
    }

    pub fn compile_bytes(&self, len: usize) -> i64 {
        Self::div_op(len, self.compile_div)
    }

    /// Old `GasExtra::ir_format_bytes`: IR-format/compile cost charged at
    /// frame entry from the raw serialized-IR length.
    pub fn ir_format_bytes(&self, raw_ir_len: usize) -> i64 {
        Self::div_op(raw_ir_len, self.compile_div)
    }

    pub fn compo_items_read(&self, n: usize) -> i64 {
        Self::div_op(n, self.compo_item_read_div)
    }

    pub fn compo_items_edit(&self, n: usize) -> i64 {
        Self::div_op(n, self.compo_item_edit_div)
    }

    pub fn compo_items_copy(&self, n: usize) -> i64 {
        Self::div_op(n, self.compo_item_copy_div)
    }

    pub fn compo_bytes(&self, len: usize) -> i64 {
        Self::div_op(len, self.compo_byte_div)
    }

    pub fn contract_bytes(&self, len: usize) -> i64 {
        Self::div_op(len, self.contract_div)
    }

    pub fn burn_extra(&self, raw: i64) -> i64 {
        Self::div_op(raw.max(0) as usize, self.burn_div)
    }

    pub fn rpow_extra(&self, exp_bits: i64) -> i64 {
        if exp_bits <= 0 {
            return 0;
        }
        exp_bits
            .saturating_mul(self.rpow_exp_bit_mul)
            .saturating_add(self.rpow_exp_base)
    }

    /// Heap grow pricing over the newly added segments (old
    /// `heap_grow_gas`): exponential for the first segments, linear after.
    pub fn heap_grow_gas(&self, oldseg: usize, seg: usize, limit: usize) -> crate::rt::VmrtRes<i64> {
        use crate::rt::{ItrErr, ItrErrCode};
        let newseg = match oldseg.checked_add(seg) {
            Some(n) => n,
            None => {
                return Err(ItrErr::new(ItrErrCode::OutOfHeap, "heap segment overflow"));
            }
        };
        if newseg > limit {
            return Err(ItrErr::new(ItrErrCode::OutOfHeap, "out of heap"));
        }
        let mut gas: u64 = 0;
        for s in oldseg..newseg {
            let add = if s < self.heap_grow_exp_segments {
                1u64.checked_shl((s + 1) as u32).unwrap_or(u64::MAX)
            } else {
                self.heap_grow_linear_seg
            };
            gas = match gas.checked_add(add) {
                Some(g) => g,
                None => {
                    return Err(ItrErr::new(ItrErrCode::HeapError, "heap grow gas overflow"));
                }
            };
        }
        i64::try_from(gas).map_err(|_| ItrErr::new(ItrErrCode::HeapError, "heap grow gas overflow"))
    }
}

/// `vmerror!`: an old-code-tagged [`crate::rt::ItrErr`] with a formatted tip.
#[macro_export]
macro_rules! vmerror {
    ($code: expr) => {
        $crate::rt::ItrErr($code, String::new())
    };
    ($code: expr, $($v: expr),+) => {
        $crate::rt::ItrErr::new($code, &format!($($v),+))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed constants survive the port (the patch divisor pins the
    /// shared SPATCH/MPATCH byte pricing).
    #[test]
    fn constants_and_patch_divisor() {
        let gst = GasExtra::default();
        assert_eq!(gst.storege_value_base_size, 20);
        assert_eq!(gst.storage_key_cost, 1024);
        assert_eq!(gst.main_call_base, 48);
        assert_eq!(gst.p2sh_call_base, 64);
        assert_eq!(gst.abst_call_base, 80);
        assert_eq!(gst.patch_bytes(0), 0);
        assert_eq!(gst.patch_bytes(1), 1);
        assert_eq!(gst.patch_bytes(32), 1);
        assert_eq!(gst.patch_bytes(33), 2);
        assert_eq!(gst.status_write(1, 1), 64);
        assert_eq!(gst.storage_read(8), 28);
    }

    /// Heap grow pricing: exponential head, linear tail.
    #[test]
    fn heap_grow_pricing() {
        let gst = GasExtra::default();
        assert_eq!(gst.heap_grow_gas(0, 1, 64).unwrap(), 2);
        assert_eq!(gst.heap_grow_gas(0, 3, 64).unwrap(), 2 + 4 + 8);
        assert_eq!(gst.heap_grow_gas(8, 1, 64).unwrap(), 256);
        assert!(gst.heap_grow_gas(60, 8, 64).is_err(), "over the segment limit");
    }
}

//! Shared price formulas for frame-local computation.
#[derive(Clone, Copy, Debug)]
pub struct Prices {
    pub one_local_alloc: i64,
    pub container_cmp_header: usize,
    stack_move_item: i64,
    stack_copy_div: i64,
    stack_write_div: i64,
    stack_cmp_div: i64,
    stack_op_div: i64,
    heap_read_div: i64,
    heap_write_div: i64,
    compo_byte_div: i64,
    compo_item_read_div: i64,
    compo_item_edit_div: i64,
    compo_item_copy_div: i64,
    burn_div: i64,
    rpow_exp_bit_mul: i64,
    rpow_exp_base: i64,
    heap_grow_exp_segments: usize,
    heap_grow_linear_seg: u64,
}

impl Default for Prices {
    fn default() -> Self {
        Self {
            one_local_alloc: 5, // 5 * num
            container_cmp_header: 12,
            stack_copy_div: 32,
            stack_write_div: 28,
            stack_cmp_div: 24,
            stack_op_div: 20,
            stack_move_item: 1,
            heap_read_div: 16,
            heap_write_div: 12,
            burn_div: 1,
            rpow_exp_bit_mul: 8,
            rpow_exp_base: 1,
            heap_grow_exp_segments: 8,
            heap_grow_linear_seg: 256,
            compo_byte_div: 40,
            compo_item_read_div: 4,
            compo_item_edit_div: 2,
            compo_item_copy_div: 1,
        }
    }
}

impl Prices {
    #[inline(always)]
    pub fn div_op(len: usize, div: i64) -> i64 {
        if div <= 0 || len == 0 {
            return 0;
        }
        (len as i64 - 1) / div + 1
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

    pub fn heap_read(&self, len: usize) -> i64 {
        Self::div_op(len, self.heap_read_div)
    }

    pub fn heap_write(&self, len: usize) -> i64 {
        Self::div_op(len, self.heap_write_div)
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

    /// Price only the new segments. Growth is exponential initially and then linear.
    pub fn heap_grow_gas(
        &self,
        oldseg: usize,
        seg: usize,
        limit: usize,
    ) -> crate::rt::VmrtRes<i64> {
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

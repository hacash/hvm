//! Lay out guest memory, compute the minimum size and enforce segment permissions.

use super::{
    CALC_MEM_KIB_ENGINE_MAX, CALC_MEM_KIB_MIN, CODE_BASE, HALT_STUB, HALT_STUB_LEN, SEG_R, SEG_W,
};
use crate::rt::calc::CALC_MIN_FREE_RW_GAP;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalcLayout {
    pub mem_len: u64,
    pub usable_len: u64,
    pub guest_end: u64,
    pub input_base: u64,
    pub input_max: u64,
    pub output_base: u64,
    pub output_max: u64,
    /// Lowest stack byte. The band `[guest_end, stack_bottom)` is the
    /// stack-overflow guard: unmapped, any load or store that intersects it
    /// traps (see [`crate::rt::calc::CALC_STACK_GUARD`]).
    pub stack_bottom: u64,
    pub stack_top: u64,
}

impl CalcLayout {
    pub const fn fits(&self) -> bool {
        let reserved_end = self
            .guest_end
            .saturating_add(crate::rt::calc::CALC_MIN_FREE_RW_GAP);
        reserved_end <= self.stack_top
            && self.stack_top == self.output_base
            && self.input_base >= CODE_BASE
            && self.output_base >= CODE_BASE
            && self.guest_end >= CODE_BASE
            && self.stack_bottom == self.guest_end + crate::rt::calc::CALC_STACK_GUARD
    }
}

// Input and output are aligned independently, each losing up to 15 bytes.
const IO_ALIGN_MASK: u64 = 15;

/// Conservative budget following a fixed offset from CODE_BASE. Emitters
/// reserve both worst-case alignment losses even when the actual IO sizes
/// would permit a larger guest. Exact admission still uses compute_layout.
pub fn conservative_guest_budget(
    usable_len: u64,
    guest_offset: u64,
    input_max: u64,
    output_max: u64,
) -> u64 {
    usable_len
        .saturating_sub(guest_offset)
        .saturating_sub(input_max)
        .saturating_sub(output_max)
        .saturating_sub(CALC_MIN_FREE_RW_GAP)
        .saturating_sub(2 * IO_ALIGN_MASK)
}

pub fn compute_layout(
    guest_end: u64,
    input_max: u64,
    output_max: u64,
    usable_len: u64,
) -> CalcLayout {
    let mem_len = CODE_BASE.saturating_add(usable_len);
    let input_base = mem_len.saturating_sub(input_max) & !IO_ALIGN_MASK;
    let output_base = input_base.saturating_sub(output_max) & !IO_ALIGN_MASK;
    let stack_top = output_base;
    let stack_bottom = guest_end + crate::rt::calc::CALC_STACK_GUARD;
    CalcLayout {
        mem_len,
        usable_len,
        guest_end,
        input_base,
        input_max,
        output_base,
        output_max,
        stack_bottom,
        stack_top,
    }
}

pub fn min_mem_kib_for(guest_end: u64, input_max: u64, output_max: u64) -> Option<u32> {
    let need_top = guest_end
        .checked_add(CALC_MIN_FREE_RW_GAP)?
        .checked_add(IO_ALIGN_MASK)?
        & !IO_ALIGN_MASK;
    let input_base = need_top
        .checked_add(output_max)?
        .checked_add(IO_ALIGN_MASK)?
        & !IO_ALIGN_MASK;
    let mem_len = input_base.checked_add(input_max)?;
    let mut kib = mem_len.saturating_sub(CODE_BASE).saturating_add(1023) / 1024;
    if kib < CALC_MEM_KIB_MIN as u64 {
        kib = CALC_MEM_KIB_MIN as u64;
    }
    while kib <= CALC_MEM_KIB_ENGINE_MAX as u64 {
        let lay = compute_layout(guest_end, input_max, output_max, kib * 1024);
        if lay.fits() {
            return Some(kib as u32);
        }
        kib += 1;
    }
    None
}

pub fn perm_check(
    lay: &CalcLayout,
    segs: &[(u32, u32, u8)],
    addr: u64,
    end: u64,
    write: bool,
) -> bool {
    if end < addr {
        return false;
    }
    if addr == end {
        return true;
    }
    let mut p = addr;
    while p < end {
        let Some((region_end, r, w)) = perm_at(lay, segs, p) else {
            return false;
        };
        if write {
            if !w {
                return false;
            }
        } else if !r {
            return false;
        }
        let next = region_end.min(end);
        if next <= p {
            return false;
        }
        p = next;
    }
    true
}

/// Homogeneous permission region containing `addr`: `(exclusive_end, read, write)`.
fn perm_at(lay: &CalcLayout, segs: &[(u32, u32, u8)], addr: u64) -> Option<(u64, bool, bool)> {
    if addr >= lay.mem_len {
        return None;
    }
    if addr < HALT_STUB {
        return None;
    }
    if addr < HALT_STUB + HALT_STUB_LEN {
        return Some((HALT_STUB + HALT_STUB_LEN, true, false));
    }
    if addr < CODE_BASE {
        return None;
    }
    for &(vaddr, memsz, flags) in segs {
        let start = vaddr as u64;
        let send = start + memsz as u64;
        if addr >= start && addr < send {
            let r = flags & SEG_R != 0;
            let w = flags & SEG_W != 0;
            return Some((send, r, w));
        }
    }
    if addr < lay.stack_bottom {
        return None;
    }
    // [stack_bottom, mem_len): the RW stack + host IO window. The band
    // [guest_end, stack_bottom) is the stack-overflow guard and falls into
    // the unmapped branch above — loads and stores there both trap.
    Some((lay.mem_len, true, true))
}

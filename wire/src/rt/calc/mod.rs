//! HVM calc func: RV64IM(+C)(+B)(+Zicclsm) pure-compute kernels.
//!
//! v1 admits every B / RVC profile combination (profile bytes 0..=3);
//! profile 0 is the zk-standardized subset (eth-act `riscv64im_zicclsm`).
//! The HASH bit stays unadmitted.
//!
//! HVM rv64 owns interpreter and AOT execution.
pub mod container;
pub mod decode;
pub mod verify;

pub use crate::rt::SpaceCap;

use crate::rt::{ItrErr, ItrErrCode, VmrtRes};

pub use container::{
    profile_admitted, profile_has_bitmanip, profile_has_compressed, profile_has_hash,
    profile_known, CALC_PROFILE_BITMANIP, CALC_PROFILE_COMPRESSED, CALC_PROFILE_HASH,
    CALC_PROFILE_RV64IM, CALC_PROFILE_RV64IMC, CALC_PROFILE_RV64IMC_B, CALC_PROFILE_RV64IM_B,
    CODE_BASE as CALC_CODE_BASE, HALT_STUB as CALC_HALT_STUB,
    IMAGE_ID_DOMAIN as CALC_IMAGE_ID_DOMAIN,
};

mod elf;
mod error;
mod hash;
mod pack;

pub use elf::{load_elf_direct, pack_elf, pack_elf_detailed, pack_elf_min_mem};
pub use error::{PackError, PackReason};
#[cfg(feature = "hash-kernels")]
pub use hash::run_hash;
pub use hash::{sha256_bytes, HashKind};
pub use pack::{pack_code, pack_container, pack_regions, pack_verified};

/// Exchange rate: 1 compute = 56 cycles. CONSENSUS CONSTANT: changing this
/// value changes gas results and is a hard fork — do not touch after
/// activation.
///
/// `56` is a chosen policy value, not a unit derivation.
///
/// Calibration (re-measured 2026-11-04 on an i7-8550U, release+LTO,
/// pinned, warm): HVM arithmetic ~33 ns/compute; calc interpreter
/// ~4.1 ns/cycle; x86-64 AOT ~0.38 ns/cycle; lockstep ~4.5 ns/cycle.
/// AOT parity is N ≈ 87, so N=56 prices calc at roughly +55% over AOT
/// hardware cost. It is still roughly 7x cheaper than the
/// interpreter/lockstep. The 200-diamond HIP5 kernel (200,863 cycles)
/// costs 3,587 compute at N=56. Decide the pricing engine and target
/// hardware before activation, then freeze N.
pub const CYCLES_PER_COMPUTE: u64 = 56;

/// Resource charged per declared KiB of calc memory (input bytes, output
/// bytes and declared memory are the only resource charges on the calc path).
/// 2 per KiB: a 64 KiB kernel costs 128 resource per call.
pub const CALC_MEM_RESOURCE_PER_KIB: i64 = 2;

/// Per-call fixed cycle charge, deducted before the first instruction runs.
/// Every invocation costs the host a layout computation, a fresh memory
/// allocation and a full zeroing of the declared memory; without this charge
/// an instant-return kernel could burn that host work for free (resource gas
/// alone does not cover it).
pub const CALC_SETUP_BASE_CYCLES: u64 = 64;

/// Additional setup cycles per declared KiB of calc memory (zeroing cost).
pub const CALC_SETUP_PER_KIB_CYCLES: u64 = 16;

/// Minimum usable stack that must remain between the guard band and
/// `stack_top`. The stack itself is the rest of the gap up to the output
/// region, not a fixed 2 KiB window.
/// CONSENSUS CONSTANT: paired with [`CALC_STACK_GUARD`] it forms the single
/// fit rule [`CALC_MIN_FREE_RW_GAP`].
pub const CALC_STACK_SIZE: u64 = 2 * 1024;

/// Stack-overflow guard band (bytes) directly above the end of the guest
/// image: `[guest_end, guest_end + CALC_STACK_GUARD)` is unmapped and any
/// load or store that intersects it traps. This converts the
/// contiguous-descent stack overflow (call-depth driven — the common kernel
/// failure mode) from silent guest-data corruption into a deterministic
/// trap. It is NOT complete protection: a single frame larger than the band
/// can move `sp` past it in one step and land inside a writable guest
/// segment, so pack tools (`pack_elf_min_mem`, fitshc) must still verify
/// frame budgets against the usable stack.
///
/// CONSENSUS CONSTANT: fully frozen after activation. Raising it turns
/// previously legal stores into traps; lowering it turns traps back into
/// silent writes — both reinterpret the behavior of already-deployed
/// containers, so neither is a relaxation. It is definable only
/// pre-activation, which is why this band ships before the calc channel
/// goes live.
pub const CALC_STACK_GUARD: u64 = 2 * 1024;

/// Minimum free span the layout must leave between the end of the guest
/// image and `stack_top`: the guard band plus the minimum stack. The single
/// fit rule used by wire decode, the verifier and the packers.
/// CONSENSUS CONSTANT: fully frozen after activation — raising it would
/// reject containers that were legal when deployed, lowering it would eat
/// into the guard band or the guaranteed minimum stack.
pub const CALC_MIN_FREE_RW_GAP: u64 = CALC_STACK_GUARD + CALC_STACK_SIZE;

/// ecall a7 = HALT. a0 = exit code (0 = success), a1 = output length.
pub const ECALL_HALT: u64 = 0;
/// Reserved HINT / private-input a7 range. L1 nodes cannot agree on hint
/// content, so these numbers trap until a later activation.
pub const ECALL_HINT_MIN: u64 = 16;
pub const ECALL_HINT_MAX: u64 = 31;

/// ceil(a / b) for non-negative a and positive b.
#[inline(always)]
pub fn ceil_div(a: u64, b: u64) -> u64 {
    a / b + u64::from(!a.is_multiple_of(b))
}

/// Reject an encoded container that exceeds the chain's `calc_image_max`
/// (also capped by the `u16` body prefix the contract code uses).
pub fn reject_image_len(len: usize, cap: &SpaceCap) -> VmrtRes<()> {
    let max = cap.calc_image_max.min(u16::MAX as usize);
    if len > max {
        return Err(ItrErr::new(
            ItrErrCode::ContractError,
            &format!("calcfunc size overflow, max {}", max),
        ));
    }
    Ok(())
}

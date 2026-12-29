//! RV64IM(+C)(+Zba/Zbb/Zbs/Zbc) whitelist decoder. The profile byte is three
//! additive bits: bit 0 bitmanip, bit 1 RVC, bit 2 hash ecalls (which
//! does not change decoding). v1 admits every B / RVC combination; the
//! HASH bit stays rejected at container admission. Branch/JAL immediates
//! stay byte-relative here; the verifier resolves them to absolute guest
//! PCs. Encoding reference: RISC-V unprivileged spec Volume I (I, M, C)
//! and Bitmanip 1.0.0.

use crate::rt::{ItrErr, ItrErrCode};

use compressed::decode_rvc;
use standard::decode_32;

mod compressed;
mod instruction;
mod standard;
mod weights;

pub use instruction::{
    inst_is_bitmanip, BitImmOp, BrKind, ImmAluOp, Inst, LoadOp, RegAluOp, ShiftKind, StoreOp,
    UnAluOp,
};
pub use weights::{inst_cycles, InstWeights, WEIGHTS};

fn bad(t: &str) -> ItrErr {
    ItrErr::new(ItrErrCode::ContractError, t)
}

#[inline]
fn bits(x: u32, hi: u32, lo: u32) -> u32 {
    (x >> lo) & ((1 << (hi - lo + 1)) - 1)
}

#[inline]
fn sext(v: u32, sign_bit: u32) -> i64 {
    // v is a `sign_bit+1` bit value; sign-extend to i64.
    let shift = 63 - sign_bit;
    (((v as u64) << shift) as i64) >> shift
}

/// Decode the instruction at `off`. Returns the instruction and its encoded
/// length in bytes (2 when the profile has RVC and the encoding is
/// compressed, otherwise 4).
pub fn decode_at(code: &[u8], off: usize, profile: u8) -> Result<(Inst, u32), ItrErr> {
    if !crate::rt::calc::container::profile_known(profile) {
        return Err(bad("calc decode: unknown isa profile"));
    }
    let (inst, len) = if crate::rt::calc::container::profile_has_compressed(profile) {
        decode_profile_c(code, off)?
    } else {
        decode_profile_noc(code, off)?
    };
    if !crate::rt::calc::container::profile_has_bitmanip(profile) && inst_is_bitmanip(&inst) {
        return Err(bad("calc decode: bitmanip instruction not in this profile"));
    }
    Ok((inst, len))
}

fn decode_profile_noc(code: &[u8], off: usize) -> Result<(Inst, u32), ItrErr> {
    if !off.is_multiple_of(4) {
        return Err(bad("calc decode: instruction not 4-byte aligned"));
    }
    if off + 4 > code.len() {
        return Err(bad("calc decode: truncated instruction"));
    }
    let w = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
    if w & 0b11 != 0b11 {
        return Err(bad("calc decode: compressed instruction not allowed"));
    }
    decode_32(w)
}

fn decode_profile_c(code: &[u8], off: usize) -> Result<(Inst, u32), ItrErr> {
    if !off.is_multiple_of(2) {
        return Err(bad("calc decode: instruction not 2-byte aligned"));
    }
    if off + 2 > code.len() {
        return Err(bad("calc decode: truncated instruction"));
    }
    let half = u16::from_le_bytes([code[off], code[off + 1]]) as u32;
    if half & 0b11 != 0b11 {
        decode_rvc(half)
    } else {
        if off + 4 > code.len() {
            return Err(bad("calc decode: truncated 32-bit instruction"));
        }
        let w = u32::from_le_bytes([code[off], code[off + 1], code[off + 2], code[off + 3]]);
        decode_32(w)
    }
}

//! Calc container v1: 20-byte header + PT_LOAD-like segment table.
//!
//! Header byte 5 is a profile id — three additive bits: bit 0 bitmanip (B),
//! bit 1 RVC, bit 2 hash ecalls. v1 admits every B / RVC combination
//! (profiles 0..=3); the HASH bit is not admitted. The profile byte is
//! itself the zk declaration: profile 0 is the zk-standardized subset
//! (eth-act `riscv64im_zicclsm`); B / C profiles execute on the same
//! engines but are outside that zk subset. Every guest-visible capability
//! a profile needs (decoder whitelist, gas weights, code alignment) is
//! attached to the profile id, so admission only ever grows.
//!
//! Segments are a lossless projection of ELF `PT_LOAD`. `.bss` is
//! `memsz - filesz` (zero-filled at load, not stored). Host IO/stack sit
//! at the top of `mem_kib`; guest segments must stay below that window.
//!
//! Wire order is two contiguous spans. Bytes `[0, 16)` are the chain policy
//! prefix (magic through `output_max`). The projection starts at `entry`
//! (offset 16), then the segment table, then tightly packed `filesz`
//! payloads. Segment records stay 16 bytes with a 3-byte reserved tail.

mod codec;
mod memory;

pub use memory::{conservative_guest_budget, min_mem_kib_for, CalcLayout};

pub use memory::compute_layout;
pub use memory::perm_check;

pub const CALC_MAGIC: [u8; 4] = *b"HCF1";
pub const CALC_VERSION: u8 = 1;

/// ELF `PF_X`.
pub const SEG_X: u8 = 0x1;
/// ELF `PF_W`.
pub const SEG_W: u8 = 0x2;
/// ELF `PF_R`.
pub const SEG_R: u8 = 0x4;

/// Profile byte bit 0: Zba/Zbb/Zbs/Zbc.
pub const CALC_PROFILE_BITMANIP: u8 = 0b001;
/// Profile byte bit 1: RVC (16-bit) encodings.
pub const CALC_PROFILE_COMPRESSED: u8 = 0b010;
/// Profile byte bit 2: hash ecalls (`a7` = 1..=6) are part of this image.
/// Not admitted in v1: the number stays reserved so hash admission is a
/// distinct hard fork with its own pricing activation.
pub const CALC_PROFILE_HASH: u8 = 0b100;

/// Profile 0: RV64IM + Zicclsm. No C, no B, no hash. zkVM baseline
/// (eth-act `riscv64im_zicclsm`). **admitted.**
pub const CALC_PROFILE_RV64IM: u8 = 0;
/// RV64IM + Zba/Zbb/Zbs/Zbc. **admitted.**
pub const CALC_PROFILE_RV64IM_B: u8 = CALC_PROFILE_BITMANIP;
/// RV64IMC. **admitted.**
pub const CALC_PROFILE_RV64IMC: u8 = CALC_PROFILE_COMPRESSED;
/// RV64IMC + bitmanip. **admitted.**
pub const CALC_PROFILE_RV64IMC_B: u8 = CALC_PROFILE_BITMANIP | CALC_PROFILE_COMPRESSED;

/// Profile bits v1 admits. The HASH bit is deliberately outside: a hash
/// activation must bring its own pricing table on a new profile value.
pub const CALC_PROFILE_ADMITTED_MASK: u8 = CALC_PROFILE_BITMANIP | CALC_PROFILE_COMPRESSED;

const PROFILE_KNOWN_MASK: u8 = CALC_PROFILE_BITMANIP | CALC_PROFILE_COMPRESSED | CALC_PROFILE_HASH;

/// Decoder whitelist (B / C / HASH encodings exist in the tree). Bits
/// 3..=7 are reserved and disabled per SPEC §2: a future fork defines
/// them first, then grows admission to accept them.
pub const fn profile_known(profile: u8) -> bool {
    profile & !PROFILE_KNOWN_MASK == 0
}

/// Wire admission. Every B / RVC combination is admitted; the HASH bit is
/// rejected. Only profiles whose ISA subset is zk-standardized carry zk
/// portability — that property is per-profile, declared by the byte itself.
pub const fn profile_admitted(profile: u8) -> bool {
    profile & !CALC_PROFILE_ADMITTED_MASK == 0
}

pub const fn profile_has_bitmanip(profile: u8) -> bool {
    profile & CALC_PROFILE_BITMANIP != 0
}

pub const fn profile_has_compressed(profile: u8) -> bool {
    profile & CALC_PROFILE_COMPRESSED != 0
}

pub const fn profile_has_hash(profile: u8) -> bool {
    profile & CALC_PROFILE_HASH != 0
}

/// First mappable guest byte. `[0, HALT_STUB)` is unmapped.
/// `HALT_STUB + HALT_STUB_LEN == CODE_BASE` (no gap).
pub const CODE_BASE: u64 = 0x1000;

/// Injected HALT trampoline. `ra` points here at entry so a standard
/// `extern "C"` return becomes HALT with `a0 = 0`, `a1 = returned length`.
pub const HALT_STUB: u64 = 0x0FF0;
pub const HALT_STUB_LEN: u64 = 16;
pub const HALT_STUB_INSTS: usize = 4;
/// `mv a1,a0; li a0,0; li a7,0; ecall`
pub const HALT_STUB_BYTES: [u8; 16] = [
    0x93, 0x05, 0x05, 0x00, // addi a1, a0, 0
    0x13, 0x05, 0x00, 0x00, // addi a0, x0, 0
    0x93, 0x08, 0x00, 0x00, // addi a7, x0, 0
    0x73, 0x00, 0x00, 0x00, // ecall
];

/// Domain tag for the canonical image ID.
pub const IMAGE_ID_DOMAIN: &[u8] = b"hacash-calc-image-v1";

pub const CALC_MEM_KIB_MIN: u32 = 4;
pub use crate::rt::cap::CALC_MEM_KIB_MAX;
/// Frozen consensus ceiling (SPEC §3): the whole guest memory stays
/// within the machine's signed 32-bit address space,
/// `CODE_BASE + mem_kib * 1024 <= 0x7FFF_FFFF`.
pub const CALC_MEM_KIB_ENGINE_MAX: u32 = (((i32::MAX as u64) - CODE_BASE) / 1024) as u32;

pub const HEADER_LEN: usize = 20;
/// Chain-policy prefix: magic through `output_max`. The ELF-derived
/// `entry` word starts at this offset.
pub const POLICY_PREFIX_LEN: usize = 16;
pub const SEG_HDR_LEN: usize = 16;
pub const MAX_SEGS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcSegment {
    pub vaddr: u32,
    pub memsz: u32,
    pub flags: u8,
    pub data: Vec<u8>,
}

impl CalcSegment {
    pub fn filesz(&self) -> u32 {
        self.data.len() as u32
    }

    pub fn end(&self) -> u64 {
        self.vaddr as u64 + self.memsz as u64
    }

    pub fn rx(vaddr: u32, data: Vec<u8>) -> Self {
        let n = data.len() as u32;
        Self {
            vaddr,
            memsz: n,
            flags: SEG_R | SEG_X,
            data,
        }
    }

    pub fn ro(vaddr: u32, data: Vec<u8>) -> Self {
        let n = data.len() as u32;
        Self {
            vaddr,
            memsz: n,
            flags: SEG_R,
            data,
        }
    }

    pub fn rw(vaddr: u32, data: Vec<u8>, memsz: u32) -> Self {
        Self {
            vaddr,
            memsz,
            flags: SEG_R | SEG_W,
            data,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalcContainer {
    pub profile: u8,
    pub mem_kib: u32,
    pub entry: u32,
    pub segs: Vec<CalcSegment>,
    pub input_max: u16,
    pub output_max: u16,
}

impl CalcContainer {
    /// Single RX segment at [`CODE_BASE`]. Used by tests and hand-assembled kernels.
    pub fn from_code(
        profile: u8,
        mem_kib: u32,
        entry: u32,
        code: Vec<u8>,
        input_max: u16,
        output_max: u16,
    ) -> Self {
        Self {
            profile,
            mem_kib,
            entry,
            segs: vec![CalcSegment::rx(CODE_BASE as u32, code)],
            input_max,
            output_max,
        }
    }

    /// Adjacent RX / R / RW segments starting at [`CODE_BASE`], matching the
    /// historical three-region pack for tests that still pass separate blobs.
    // P1 exception (clippy::too_many_arguments): calc container evaluation (consensus-facing)
    #[allow(clippy::too_many_arguments)]
    pub fn from_regions(
        profile: u8,
        mem_kib: u32,
        entry: u32,
        code: Vec<u8>,
        rodata: Vec<u8>,
        init: Vec<u8>,
        input_max: u16,
        output_max: u16,
    ) -> Self {
        let mut segs = Vec::new();
        let mut v = CODE_BASE;
        if !code.is_empty() {
            let n = code.len() as u64;
            segs.push(CalcSegment::rx(v as u32, code));
            v += n;
        }
        if !rodata.is_empty() {
            v = (v + 15) & !15;
            let n = rodata.len() as u64;
            segs.push(CalcSegment::ro(v as u32, rodata));
            v += n;
        }
        if !init.is_empty() {
            v = (v + 15) & !15;
            let n = init.len() as u32;
            segs.push(CalcSegment::rw(v as u32, init, n));
        }
        Self {
            profile,
            mem_kib,
            entry,
            segs,
            input_max,
            output_max,
        }
    }

    /// Grow the last writable segment's `memsz` by `bss_len` (zero-filled at
    /// load, not stored). Grows the DECLARED size — it must never shrink a
    /// segment that already reserves BSS (`memsz > filesz`). If there is no
    /// writable segment, append a RW BSS at `guest_end`.
    pub fn with_bss(mut self, bss_len: u32) -> Self {
        if bss_len == 0 {
            return self;
        }
        match self.segs.iter_mut().rev().find(|s| s.flags & SEG_W != 0) {
            Some(s) => {
                s.memsz = s
                    .memsz
                    .checked_add(bss_len)
                    .expect("calc container: with_bss overflows memsz");
            }
            None => self
                .segs
                .push(CalcSegment::rw(self.guest_end() as u32, vec![], bss_len)),
        }
        self
    }

    pub fn exec_filesz(&self) -> usize {
        self.segs
            .iter()
            .filter(|s| s.flags & SEG_X != 0)
            .map(|s| s.data.len())
            .sum()
    }

    pub fn ro_filesz(&self) -> usize {
        self.segs
            .iter()
            .filter(|s| s.flags & SEG_X == 0 && s.flags & SEG_W == 0)
            .map(|s| s.data.len())
            .sum()
    }

    pub fn rw_filesz(&self) -> usize {
        self.segs
            .iter()
            .filter(|s| s.flags & SEG_W != 0)
            .map(|s| s.data.len())
            .sum()
    }

    pub fn first_rx_data(&self) -> &[u8] {
        self.segs
            .iter()
            .find(|s| s.flags & SEG_X != 0)
            .map(|s| s.data.as_slice())
            .unwrap_or(&[])
    }

    pub fn guest_end(&self) -> u64 {
        self.segs.iter().map(|s| s.end()).max().unwrap_or(CODE_BASE)
    }

    pub fn load_into(&self, mem: &mut [u8]) {
        let stub = HALT_STUB as usize;
        mem[stub..stub + HALT_STUB_LEN as usize].copy_from_slice(&HALT_STUB_BYTES);
        for s in &self.segs {
            let v = s.vaddr as usize;
            let n = s.data.len();
            mem[v..v + n].copy_from_slice(&s.data);
        }
    }

    pub fn can_read(&self, lay: &CalcLayout, addr: u64, end: u64) -> bool {
        perm_check(lay, &self.seg_recs(), addr, end, false)
    }

    pub fn can_write(&self, lay: &CalcLayout, addr: u64, end: u64) -> bool {
        perm_check(lay, &self.seg_recs(), addr, end, true)
    }

    pub fn seg_recs(&self) -> Vec<(u32, u32, u8)> {
        self.segs
            .iter()
            .map(|s| (s.vaddr, s.memsz, s.flags))
            .collect()
    }
}

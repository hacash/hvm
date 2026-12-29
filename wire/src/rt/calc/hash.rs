//! Hash ecalls and the digest helper used by execution receipts.

/// Hash builtin numbers behind `ecall` (a7), aligned with the native hash
/// catalog (`rt/native_catalog.rs`). HALT is 0; 1..=6 are hashes. v1 traps
/// them: [`crate::rt::calc::CALC_PROFILE_HASH`] is not admitted (hash admission is its own
/// hard fork with its own pricing activation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    Sha2 = 1,
    Sha3 = 2,
    Ripemd160 = 3,
    Keccak256 = 4,
    Blake2s256 = 5,
    Blake2b256 = 6,
}

impl HashKind {
    pub fn from_a7(v: u64) -> Option<Self> {
        Some(match v {
            1 => HashKind::Sha2,
            2 => HashKind::Sha3,
            3 => HashKind::Ripemd160,
            4 => HashKind::Keccak256,
            5 => HashKind::Blake2s256,
            6 => HashKind::Blake2b256,
            _ => return None,
        })
    }
    /// Digest length in bytes.
    pub fn digest_len(self) -> u64 {
        match self {
            HashKind::Ripemd160 => 20,
            _ => 32,
        }
    }
    /// Cycles: fixed overhead + per-64-byte block cost.
    ///
    /// Calibrated against portable (non-accelerated) RustCrypto throughput on
    /// consensus-class hardware, so a node without SHA-NI never burns native
    /// cycles far beyond what was charged: roughly 1.5-2 cycles/byte for the
    /// SHA family and RIPEMD-160 (~10-15 native cycles/byte portable) and
    /// ~1 cycle/byte for BLAKE2 (~5-8 native cycles/byte portable). RIPEMD-160
    /// is priced at/above SHA-256, matching its real relative cost. Builtins
    /// stay an order of magnitude cheaper than computing a hash in-kernel
    /// with RV64IM instructions (~700-1300 cycles per SHA-256 block), so the
    /// incentive to use them is preserved.
    pub fn cycles(self, len: u64) -> u64 {
        // Saturating: `u64::MAX` bytes must not panic (runtime lengths are
        // bounded by the 64 KiB memory, but the pricing helper stays total).
        let blocks = len.div_ceil(64);
        let per_block = match self {
            HashKind::Sha2 => 96,
            HashKind::Sha3 => 128,
            HashKind::Ripemd160 => 128,
            HashKind::Keccak256 => 128,
            HashKind::Blake2s256 => 64,
            HashKind::Blake2b256 => 64,
        };
        64u64.saturating_add(blocks.saturating_mul(per_block))
    }
}

/// Run a hash builtin over `input`, appending nothing else: digest written
/// into `out` (must be exactly `digest_len` bytes).
#[cfg(feature = "hash-kernels")]
pub fn run_hash(kind: HashKind, input: &[u8], out: &mut [u8]) {
    use blake2::digest::consts::U32;
    use sha3::Digest as _;
    use tiny_keccak::Hasher as _;
    let dlen = kind.digest_len() as usize;
    debug_assert_eq!(out.len(), dlen);
    match kind {
        HashKind::Sha2 => out.copy_from_slice(&sha2::Sha256::digest(input)),
        HashKind::Sha3 => out.copy_from_slice(&sha3::Sha3_256::digest(input)),
        HashKind::Ripemd160 => out.copy_from_slice(&ripemd::Ripemd160::digest(input)),
        HashKind::Keccak256 => {
            let mut k = tiny_keccak::Keccak::v256();
            k.update(input);
            let mut buf = [0u8; 32];
            k.finalize(&mut buf);
            out.copy_from_slice(&buf);
        }
        HashKind::Blake2s256 => out.copy_from_slice(&blake2::Blake2s256::digest(input)),
        HashKind::Blake2b256 => out.copy_from_slice(&blake2::Blake2b::<U32>::digest(input)),
    }
}

/// SHA-256 of `data` (receipt / image-id helper).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

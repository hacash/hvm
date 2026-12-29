//! Per-opcode base gas table, ported verbatim from `old/vm/src/rt/gas.rs`
//! (`GasTable::new`). The tiers are consensus-visible pricing: changing any
//! entry changes execution gas on mainnet.
//!
//! Arithmetic ladder (old module doc):
//! - 2: add/sub/min/max/inc/dec - single-step integer ops on stack slots.
//! - 4: mul/div/mod, abs diff - widening or division.
//! - 6: div_up/div_exact_op, POW, ADDMOD, CLAMP - extra branches or triple
//!   operands without full mul-div path.
//! - 8: MULADD, MULSUB - one multiply plus add/sub.
//! - 10: MULMOD - multiply then mod.
//! - 12: MULDIV/MULDIVUP - wide multiply and divide.
//! - 6/10/18: FIN* family base decode+dispatch tiers.
//! - 32: FINPOW3 - high base like storage reads; extra per exponent.

use super::bytecode::Bytecode;

#[derive(Clone)]
pub struct GasTable {
    table: [u8; 256],
}

impl Default for GasTable {
    fn default() -> Self {
        Self { table: [1; 256] }
    }
}

impl GasTable {
    pub fn new(_hei: u64) -> Self {
        use Bytecode::*;
        let mut gst = Self { table: [1; 256] };
        gst.set(2, &[BRL, BRS, BRSL, BRSLN, XLG, XOP]);
        gst.set(2, &[AND, OR, EQ, NEQ, LT, GT, LE, GE, NOT]);
        gst.set(3, &[BSHR, BSHL, BXOR, BOR, BAND]);
        gst.set(2, &[ADD, SUB, MAX, MIN, INC, DEC]);
        gst.set(4, &[MUL, DIV, MOD, ABSDIFF]);
        gst.set(5, &[SQRT, SQRTUP]);
        gst.set(6, &[DIVUP, DIVEXACT, POW, ADDMOD, CLAMP, FIN2]);
        gst.set(10, &[FIN3, FINP3, FINP4]);
        gst.set(18, &[FIN4]);
        gst.set(32, &[FINPOW3]);
        gst.set(8, &[MULADD, MULSUB]);
        gst.set(10, &[MULMOD]);
        gst.set(12, &[MULDIV, MULDIVUP]);
        gst.set(4, &[INSERT, REMOVE, TAKEFIRST, TAKELAST, APPEND, ITEMSET]);
        gst.set(5, &[MGET, GGET, NEWLIST, NEWMAP]);
        gst.set(6, &[CLEAR, KEYS, VALUES, TUPLE2LIST, UNPACK]);
        gst.set(8, &[CLONE, MERGE, PACKLIST, PACKMAP, PACKTUPLE]);
        gst.set(10, &[MPUT, GPUT, CALLSELF, CALLSELFVIEW, CALLSELFPURE]);
        gst.set(12, &[MPATCH, MONCE, MTAKE]);
        gst.set(12, &[CALLUSEVIEW, CALLUSEPURE]);
        gst.set(16, &[NTENV, NTCTL, NTFUNC, CALLTHIS, CALLSUPER, CODE_CALL]);
        gst.set(20, &[LOG1, CALLEXTVIEW]);
        gst.set(24, &[LOG2, CALLEXT, CALL]);
        gst.set(28, &[LOG3, ACTENV, SDEL]);
        gst.set(32, &[LOG4, ACTVIEW, SLOAD, SSTAT]);
        gst.set(48, &[ACTION]);
        gst.set(64, &[SNEW, SEDIT, SPATCH, SRENT, SRECV, SGET]);
        gst.set(128, &[SPUT]);
        gst
    }

    fn set(&mut self, gas: u8, btcds: &[Bytecode]) {
        for cd in btcds {
            let i = *cd as usize;
            self.table[i] = gas;
        }
    }

    #[inline(always)]
    pub fn gas(&self, code: u8) -> i64 {
        self.table[code as usize] as i64
    }
}

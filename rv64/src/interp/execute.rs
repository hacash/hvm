//! Run one verified calc program. The same instruction loop serves normal execution,
//! snapshots and lockstep checks.

use super::alu::{reg_alu, sext32_};
use super::{CalcAbort, CalcRun};
use crate::rt::calc::container::{CalcContainer, HALT_STUB, profile_has_hash};
use crate::rt::calc::decode::{
    BitImmOp, BrKind, ImmAluOp, Inst, LoadOp, ShiftKind, StoreOp, UnAluOp,
};

use crate::rt::calc::verify::CalcModule;
use crate::rt::calc::{ECALL_HALT, ECALL_HINT_MAX, ECALL_HINT_MIN, HashKind, run_hash};

#[allow(clippy::type_complexity)]
pub(super) fn run_inner(
    module: &CalcModule,
    container: &CalcContainer,
    input: &[u8],
    cycle_budget: u64,
    mut snap_out: Option<(&mut [u64; 32], &mut Vec<u8>)>,
    mut trace_out: Option<&mut Vec<u64>>,
    deadline: Option<std::time::Instant>,
) -> Result<CalcRun, (CalcAbort, u64)> {
    let lay = module.layout();
    let segs = container.seg_recs();
    let mut mem: Vec<u8> = vec![0u8; lay.mem_len as usize];
    container.load_into(&mut mem);
    if input.len() as u64 > lay.input_max {
        return Err((CalcAbort::trap("calc input exceeds declared input_max"), 0));
    }
    let input_base = lay.input_base as usize;
    mem[input_base..input_base + input.len()].copy_from_slice(input);

    // LP64 C ABI: a0..a3 are the four buffer args, sp is stack_top,
    // ra is the HALT trampoline so `return len` succeeds.
    let mut r = [0u64; 32];
    r[10] = lay.input_base;
    r[11] = input.len() as u64;
    r[12] = lay.output_base;
    r[13] = lay.output_max;
    r[2] = lay.stack_top;
    r[1] = HALT_STUB;

    let insts = module.insts();
    let addrs = module.addrs();
    let blocks = module.blocks();
    let mut cycles = cycle_budget;
    let mut idx = module.entry() as usize;
    let used = |cycles: u64| cycle_budget - cycles;

    macro_rules! snap {
        () => {
            if let Some((ro, mo)) = snap_out.as_mut() {
                ro.copy_from_slice(&r);
                mo.extend_from_slice(&mem);
            }
        };
    }
    macro_rules! trap {
        ($t:expr) => {{
            snap!();
            return Err((CalcAbort::trap($t), used(cycles)));
        }};
    }
    macro_rules! out_of_gas {
        () => {{
            snap!();
            return Err((CalcAbort::OutOfGas, used(cycles)));
        }};
    }
    // Bounds- and alignment-checked little-endian loads.
    macro_rules! load {
        ($addr:expr, $op:expr) => {{
            let addr: u64 = $addr;
            let op: LoadOp = $op;
            let size = op.size();
            let end = match addr.checked_add(size) {
                Some(e) => e,
                None => trap!("calc load address overflow"),
            };
            if !crate::rt::calc::container::perm_check(lay, &segs, addr, end, false) {
                trap!("calc load of unmapped address");
            }
            let b = &mem[addr as usize..end as usize];
            match op {
                LoadOp::Lb => b[0] as i8 as i64 as u64,
                LoadOp::Lh => i16::from_le_bytes([b[0], b[1]]) as i64 as u64,
                LoadOp::Lw => i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64 as u64,
                LoadOp::Ld => u64::from_le_bytes(b.try_into().unwrap()),
                LoadOp::Lbu => b[0] as u64,
                LoadOp::Lhu => u16::from_le_bytes([b[0], b[1]]) as u64,
                LoadOp::Lwu => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
            }
        }};
    }
    macro_rules! store {
        ($addr:expr, $op:expr, $val:expr) => {{
            let addr: u64 = $addr;
            let op: StoreOp = $op;
            let size = op.size();
            let end = match addr.checked_add(size) {
                Some(e) => e,
                None => trap!("calc store address overflow"),
            };
            if !crate::rt::calc::container::perm_check(lay, &segs, addr, end, true) {
                trap!("calc store into read-only or unmapped region");
            }
            let val: u64 = $val;
            let b = &mut mem[addr as usize..end as usize];
            match op {
                StoreOp::Sb => b[0] = val as u8,
                StoreOp::Sh => b[..2].copy_from_slice(&(val as u16).to_le_bytes()),
                StoreOp::Sw => b[..4].copy_from_slice(&(val as u32).to_le_bytes()),
                StoreOp::Sd => b.copy_from_slice(&val.to_le_bytes()),
            }
        }};
    }

    'blocks: loop {
        if let Some(deadline) = deadline {
            if std::time::Instant::now() >= deadline {
                snap!();
                return Err((CalcAbort::Deadline, used(cycles)));
            }
        }
        let blk = &blocks[module.block_of_inst()[idx] as usize];
        // Charge the remaining static cost of this block from the entry
        // instruction. A dynamic `jalr` into the middle of a block must not
        // pay for instructions that were skipped.
        let cost = module.suffix_cycles()[idx];
        if cycles < cost {
            out_of_gas!();
        }
        cycles -= cost;
        let end = blk.end as usize;
        while idx < end {
            let inst = insts[idx];
            if let Some(to) = trace_out.as_mut() {
                to.push(addrs[idx] as u64);
            }
            match inst {
                Inst::Lui { rd, val } => {
                    if rd != 0 {
                        r[rd as usize] = val as u64;
                    }
                }
                Inst::Auipc { rd, val } => {
                    if rd != 0 {
                        r[rd as usize] = (addrs[idx] as u64).wrapping_add(val as u64);
                    }
                }
                Inst::Jal { rd, target } => {
                    if rd != 0 {
                        r[rd as usize] = addrs[idx] as u64 + module.inst_len(idx) as u64;
                    }
                    idx = target as usize;
                    continue 'blocks;
                }
                Inst::Jalr { rd, rs1, imm } => {
                    let dest = r[rs1 as usize].wrapping_add(imm as u64) & !1u64;
                    let ret_addr = addrs[idx] as u64 + module.inst_len(idx) as u64;
                    if rd != 0 {
                        r[rd as usize] = ret_addr;
                    }
                    match module.inst_at_addr(dest) {
                        Some(next) => {
                            idx = next as usize;
                            continue 'blocks;
                        }
                        None => trap!("calc jalr to invalid target"),
                    }
                }
                Inst::Branch {
                    kind,
                    rs1,
                    rs2,
                    target,
                } => {
                    let a = r[rs1 as usize];
                    let b = r[rs2 as usize];
                    let taken = match kind {
                        BrKind::Eq => a == b,
                        BrKind::Ne => a != b,
                        BrKind::Lt => (a as i64) < (b as i64),
                        BrKind::Ge => (a as i64) >= (b as i64),
                        BrKind::Ltu => a < b,
                        BrKind::Geu => a >= b,
                    };
                    if taken {
                        idx = target as usize;
                        continue 'blocks;
                    }
                }
                Inst::Load { op, rd, rs1, imm } => {
                    let v = load!(r[rs1 as usize].wrapping_add(imm as u64), op);
                    if rd != 0 {
                        r[rd as usize] = v;
                    }
                }
                Inst::Store { op, rs1, rs2, imm } => {
                    store!(
                        r[rs1 as usize].wrapping_add(imm as u64),
                        op,
                        r[rs2 as usize]
                    );
                }
                Inst::ImmAlu { op, rd, rs1, imm } => {
                    if rd != 0 {
                        let a = r[rs1 as usize];
                        let v = match op {
                            ImmAluOp::Addi => a.wrapping_add(imm as u64),
                            ImmAluOp::Slti => ((a as i64) < imm) as u64,
                            ImmAluOp::Sltiu => (a < imm as u64) as u64,
                            ImmAluOp::Xori => a ^ imm as u64,
                            ImmAluOp::Ori => a | imm as u64,
                            ImmAluOp::Andi => a & imm as u64,
                            ImmAluOp::Addiw => sext32_(a.wrapping_add(imm as u64)),
                        };
                        r[rd as usize] = v;
                    }
                }
                Inst::ShiftImm {
                    kind,
                    rd,
                    rs1,
                    shamt,
                    word,
                } => {
                    if rd != 0 {
                        let a = r[rs1 as usize];
                        let v = if word {
                            let s = shamt & 31;
                            match kind {
                                ShiftKind::Sll => sext32_(a << s),
                                ShiftKind::Srl => sext32_(((a as u32) >> s) as u64),
                                ShiftKind::Sra => sext32_(((a as i32) >> s) as u64),
                                ShiftKind::Ror => sext32_((a as u32).rotate_right(s as u32) as u64),
                            }
                        } else {
                            match kind {
                                ShiftKind::Sll => a << shamt,
                                ShiftKind::Srl => a >> shamt,
                                ShiftKind::Sra => ((a as i64) >> shamt) as u64,
                                ShiftKind::Ror => a.rotate_right(shamt as u32),
                            }
                        };
                        r[rd as usize] = v;
                    }
                }
                Inst::RegAlu { op, rd, rs1, rs2 } => {
                    if rd != 0 {
                        let a = r[rs1 as usize];
                        let b = r[rs2 as usize];
                        let v = reg_alu(op, a, b);
                        r[rd as usize] = v;
                    }
                }
                Inst::UnAlu { op, rd, rs1 } => {
                    if rd != 0 {
                        let a = r[rs1 as usize];
                        let v = match op {
                            UnAluOp::Clz => a.leading_zeros() as u64,
                            UnAluOp::Ctz => a.trailing_zeros() as u64,
                            UnAluOp::Cpop => a.count_ones() as u64,
                            UnAluOp::Sextb => a as i8 as i64 as u64,
                            UnAluOp::Sexth => a as i16 as i64 as u64,
                            UnAluOp::Zexth => a & 0xFFFF,
                            UnAluOp::Orcb => {
                                let mut v = 0u64;
                                for i in 0..8 {
                                    if (a >> (i * 8)) & 0xFF != 0 {
                                        v |= 0xFFu64 << (i * 8);
                                    }
                                }
                                v
                            }
                            UnAluOp::Rev8 => a.swap_bytes(),
                            UnAluOp::Clzw => (a as u32).leading_zeros() as u64,
                            UnAluOp::Ctzw => (a as u32).trailing_zeros() as u64,
                            UnAluOp::Cpopw => (a as u32).count_ones() as u64,
                        };
                        r[rd as usize] = v;
                    }
                }
                Inst::BitImm { op, rd, rs1, shamt } => {
                    if rd != 0 {
                        let a = r[rs1 as usize];
                        let mask = 1u64 << (shamt & 63);
                        let v = match op {
                            BitImmOp::Set => a | mask,
                            BitImmOp::Clr => a & !mask,
                            BitImmOp::Inv => a ^ mask,
                            BitImmOp::Ext => (a >> (shamt & 63)) & 1,
                        };
                        r[rd as usize] = v;
                    }
                }
                Inst::Slliuw { rd, rs1, shamt } => {
                    if rd != 0 {
                        let a = r[rs1 as usize] as u32 as u64;
                        r[rd as usize] = a << (shamt & 63);
                    }
                }
                // FENCE: ordering is meaningless on this single-hart,
                // in-memory machine — execute as a no-op.
                Inst::Fence => {}
                Inst::Trap => trap!("calc trap instruction"),
                Inst::Ecall => {
                    let a7 = r[17];
                    if a7 == ECALL_HALT {
                        let exit_code = r[10];
                        let n = r[11];
                        if n > lay.output_max {
                            trap!("calc output length exceeds output_max");
                        }
                        if exit_code != 0 {
                            snap!();
                            return Err((CalcAbort::GuestExit(exit_code), used(cycles)));
                        }
                        let out =
                            mem[lay.output_base as usize..(lay.output_base + n) as usize].to_vec();
                        snap!();
                        return Ok(CalcRun {
                            output: out,
                            cycles_used: used(cycles),
                        });
                    }
                    if !profile_has_hash(container.profile) {
                        trap!("calc ecall: hash builtins not declared");
                    }
                    if (ECALL_HINT_MIN..=ECALL_HINT_MAX).contains(&a7) {
                        trap!("calc ecall: hint/private-input not available on L1");
                    }
                    // Charge the hash before checking source and destination
                    // bounds. An insufficient budget fails without a charge.
                    // If the charge succeeds, invalid bounds cause a trap
                    // before the interpreter reads any memory.
                    let kind = match HashKind::from_a7(a7) {
                        Some(k) => k,
                        None => trap!("calc ecall: unknown builtin"),
                    };
                    let cost = kind.cycles(r[11]);
                    if cycles < cost {
                        out_of_gas!();
                    }
                    cycles -= cost;
                    let src = r[10];
                    let len = r[11];
                    let dst = r[12];
                    let dlen = kind.digest_len();
                    let src_end = match src.checked_add(len) {
                        Some(e) => e,
                        None => trap!("calc ecall: input address overflow"),
                    };
                    let dst_end = match dst.checked_add(dlen) {
                        Some(e) => e,
                        None => trap!("calc ecall: output address overflow"),
                    };
                    if src_end > lay.mem_len || dst_end > lay.mem_len {
                        trap!("calc ecall: out of memory bounds");
                    }
                    if !crate::rt::calc::container::perm_check(lay, &segs, src, src_end, false) {
                        trap!("calc ecall: hash src unmapped");
                    }
                    if !crate::rt::calc::container::perm_check(lay, &segs, dst, dst_end, true) {
                        trap!("calc ecall: digest into read-only or unmapped region");
                    }
                    // Digest lengths are 20/32; a stack buffer avoids a heap
                    // allocation per ecall.
                    let mut buf = [0u8; 32];
                    let digest = &mut buf[..dlen as usize];
                    run_hash(kind, &mem[src as usize..src_end as usize], digest);
                    mem[dst as usize..dst_end as usize].copy_from_slice(digest);
                    r[10] = 0;
                }
            }
            // Sequential fetch follows PC, not the concatenated RX stream.
            // A hole between executable segments is unmapped.
            match module.sequential_next(idx) {
                Some(next) => idx = next,
                None => trap!("calc fetch of unmapped address"),
            }
        }
        // Fell through to the next block (normal path): charge it at entry.
    }
}

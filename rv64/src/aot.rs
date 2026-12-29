//! AOT backend for verified calc containers: translates the pre-decoded
//! [`CalcModule`](verify::CalcModule) into x86-64 (SysV) machine code and
//! executes it natively. Semantics mirror `interp.rs` exactly — instruction
//! behavior, link values, div/rem special cases, read-only ranges, bounds
//! checks, and the cycle accounting (charged per dynamic block entry at the
//! entry instruction, so a `jalr` into the middle of a block pays only the
//! remaining instructions, matching `suffix_cycles`).
//!
//! ## Execution model
//! * RV64 registers live in a memory array `[u64; 32]`; each RV64
//!   instruction emits a handful of x86-64 ops through fixed scratch
//!   registers.
//! * Control flow: direct `jcc/jmp` to translated block prologues (branch
//!   and JAL targets are always block leaders after verification); `jalr`
//!   calls a host resolver (address -> instruction index) which returns
//!   either the block prologue (leader target) or a small trampoline that
//!   first charges only the remaining suffix cycles and then jumps to the
//!   target instruction (mid-block target); a miss lands on the invalid-
//!   target trap stub.
//! * Cycle metering is block-level and static, identical to the
//!   interpreter and host-independent: before charging a block the
//!   remaining budget is compared against the entry cost, and on shortfall
//!   the run aborts WITHOUT keeping the failing charge — exactly the
//!   interpreter's `out_of_gas` accounting.
//! * Div/Rem families (all special cases) go through a host helper
//!   mirroring `interp::reg_alu`; `mulh*` use native `mul/imul`.
//! * The `ecall` helper handles HALT and traps on HINT and disabled hash
//!   builtins. `fence` executes as a no-op, matching the interpreter.
//!
//! x86-64 builds run the interpreter and this backend on the same thread
//! unless built with `close-rv64-aot`. A sandbox deadline ends the call in the
//! interpreter. Otherwise the caller compares the two complete stop
//! states and rejects any disagreement. Run the differential suite with
//! `python3 fullnodetest/scripts/test-workspace.py hvm test -p rv64`.

// This module is target-gated to x86-64 in `lib.rs`. The generated
// code uses the System V AMD64 register conventions on every host OS; on
// Windows the entry point and every helper are declared `extern "sysv64"`
// so the Rust side matches that convention (Win64 `extern "C"` would not).

use crate::container::{CalcContainer, CalcLayout, HALT_STUB, perm_check, profile_has_hash};
use crate::decode::{
    BitImmOp, BrKind, ImmAluOp, Inst, LoadOp, RegAluOp, ShiftKind, StoreOp, UnAluOp,
};
use crate::verify::CalcModule;
use crate::{CalcAbortKind, ECALL_HALT, ECALL_HINT_MAX, ECALL_HINT_MIN, HashKind, run_hash};

// Host register numbers (x86-64 encoding order).
const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3; // mem base
const RBP: u8 = 5; // div/rem helper fn
const RSI: u8 = 6;
const RDI: u8 = 7;
const R12: u8 = 12; // regs array base
const R13: u8 = 13; // AotState base
const R14: u8 = 14; // resolve ctx
const R15: u8 = 15; // jalr resolver fn

// AotState field displacements (see the struct below).
const ST_CYCLES: i8 = 0;
const ST_OUT_LEN: i8 = 8;
const ST_ABORTED: i8 = 16;

struct Code {
    b: Vec<u8>,
}

impl Code {
    fn new() -> Self {
        Code { b: Vec::new() }
    }
    fn rex(&mut self, w: bool, r: bool, x: bool, b: bool) {
        self.b
            .push(0x40 | ((w as u8) << 3) | ((r as u8) << 2) | ((x as u8) << 1) | b as u8);
    }
    fn op(&mut self, o: u8) {
        self.b.push(o);
    }
    fn op2(&mut self, o: u8, o2: u8) {
        self.b.push(o);
        self.b.push(o2);
    }
    fn imm8(&mut self, v: i8) {
        self.b.push(v as u8);
    }
    fn imm32(&mut self, v: i32) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    fn imm64(&mut self, v: u64) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }
    fn modrm(&mut self, md: u8, reg: u8, rm: u8) {
        self.b.push(((md & 3) << 6) | ((reg & 7) << 3) | (rm & 7));
    }
    fn sib(&mut self, scale: u8, index: u8, base: u8) {
        self.b
            .push(((scale & 3) << 6) | ((index & 7) << 3) | (base & 7));
    }
    fn len(&self) -> usize {
        self.b.len()
    }
    fn patch32(&mut self, at: usize, rel: i32) {
        self.b[at..at + 4].copy_from_slice(&rel.to_le_bytes());
    }
    fn patch64(&mut self, at: usize, v: u64) {
        self.b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// `mov hdst, qword [r12 + 8*rv]` — load an RV64 register into a host reg.
    fn ld_reg(&mut self, hdst: u8, rv: u8) {
        self.rex(true, hdst >= 8, false, true); // r12 base needs B
        self.op(0x8B);
        self.modrm(2, hdst, 4); // mod=10 disp32, rm=100 -> SIB
        self.sib(0, 4, 4); // index none, base r12
        self.imm32((8 * rv as i64) as i32);
    }
    /// `mov qword [r12 + 8*rv], hsrc`
    fn st_reg(&mut self, rv: u8, hsrc: u8) {
        self.rex(true, hsrc >= 8, false, true);
        self.op(0x89);
        self.modrm(2, hsrc, 4);
        self.sib(0, 4, 4);
        self.imm32((8 * rv as i64) as i32);
    }
    /// `movabs h, imm64`
    fn movabs(&mut self, h: u8, v: u64) -> usize {
        self.rex(true, false, false, h >= 8);
        self.op(0xB8 | (h & 7));
        let at = self.len();
        self.imm64(v);
        at
    }
    /// ALU op with imm32 sign-extended, register destination: `81 /op`.
    fn alu_imm(&mut self, opext: u8, h: u8, imm: i32) {
        self.rex(true, false, false, h >= 8);
        self.op(0x81);
        self.modrm(3, opext, h);
        self.imm32(imm);
    }
    /// ALU op hdst <- hdst OP hsrc (64-bit). add=01 or=09 and=21 sub=29 xor=31
    fn alu_rr(&mut self, base_op: u8, hdst: u8, hsrc: u8) {
        self.rex(true, hsrc >= 8, false, hdst >= 8);
        self.op(base_op);
        self.modrm(3, hsrc, hdst);
    }
    /// `cmp hdst, hsrc` (flags for hdst OP hsrc)
    fn cmp_rr(&mut self, a: u8, b: u8) {
        self.rex(true, b >= 8, false, a >= 8);
        self.op(0x39);
        self.modrm(3, b, a);
    }
    /// `cmp qword [r13 + disp], imm32` — /7 with SIB base r13.
    fn cmp_state_imm32(&mut self, disp: i8, imm: i32) {
        self.rex(true, false, false, true);
        self.op(0x81);
        self.modrm(1, 7, 4);
        self.sib(0, 4, 5);
        self.imm8(disp);
        self.imm32(imm);
    }
    /// `sub qword [r13 + disp], imm32` — /5 with SIB base r13.
    fn sub_state_imm32(&mut self, disp: i8, imm: i32) {
        self.rex(true, false, false, true);
        self.op(0x81);
        self.modrm(1, 5, 4);
        self.sib(0, 4, 5);
        self.imm8(disp);
        self.imm32(imm);
    }
    /// `jcc rel32` — returns the rel32 field offset for patching.
    /// cc: 0=O 1=NO 2=B/C 3=AE 4=E 5=NE 6=BE 7=A 8=S 9=NS A=P B=NP C=L D=GE E=LE F=G
    fn jcc32(&mut self, cc: u8) -> usize {
        self.op2(0x0F, 0x80 + cc);
        let at = self.len();
        self.imm32(0);
        at
    }
    fn jmp32(&mut self) -> usize {
        self.op(0xE9);
        let at = self.len();
        self.imm32(0);
        at
    }
    /// `setcc al` + `movzx rax, al`
    fn setcc_rax(&mut self, cc: u8) {
        self.op2(0x0F, 0x90 + cc);
        self.modrm(3, 0, RAX);
        self.op2(0x0F, 0xB6);
        self.modrm(3, 0, RAX);
    }
    /// Shift h by cl (x86 masks the count by 63 on 64-bit ops, 31 on 32-bit).
    fn shift_cl(&mut self, ext: u8, h: u8, w: bool) {
        self.rex(w, false, false, h >= 8);
        self.op(0xD3);
        self.modrm(3, ext, h);
    }
    /// Shift h by imm8.
    fn shift_imm(&mut self, ext: u8, h: u8, sh: u8, w: bool) {
        self.rex(w, false, false, h >= 8);
        self.op(0xC1);
        self.modrm(3, ext, h);
        self.imm8(sh as i8);
    }
    /// `mov rcx, rax`
    fn mov_rcx_rax(&mut self) {
        self.rex(true, false, false, false);
        self.op(0x89);
        self.modrm(3, RAX, RCX);
    }
    /// Memory data access through `[rbx + rax]`.
    fn rax_to_mem(&mut self, form: MemForm) {
        match form {
            MemForm::Sd => {
                self.rex(true, false, false, false);
                self.op(0x89);
                self.modrm(0, RCX, 4);
                self.sib(0, RAX, RBX);
            }
            MemForm::Sw => {
                self.op(0x89);
                self.modrm(0, RCX, 4);
                self.sib(0, RAX, RBX);
            }
            MemForm::Sh => {
                self.op(0x66);
                self.op(0x89);
                self.modrm(0, RCX, 4);
                self.sib(0, RAX, RBX);
            }
            MemForm::Sb => {
                self.op(0x88);
                self.modrm(0, RCX, 4);
                self.sib(0, RAX, RBX);
            }
            _ => unreachable!("rax_to_mem only for stores"),
        }
    }
    /// `movsxd rax, eax` — sign-extend the 32-bit result in eax.
    fn sext_eax(&mut self) {
        self.rex(true, false, false, false);
        self.op(0x63);
        self.modrm(3, RAX, RAX);
    }
    /// 32-bit ALU with memory source: `op eax, [r12 + 8*rv]`.
    fn alu32_rm_reg(&mut self, base_op: u8, hdst: u8, rv: u8) {
        self.rex(false, hdst >= 8, false, true);
        self.op(base_op);
        self.modrm(2, hdst, 4);
        self.sib(0, 4, 4);
        self.imm32((8 * rv as i64) as i32);
    }
    /// 32-bit load of the low word of an RV64 register, zero-extended:
    /// `mov ehd, [r12 + 8*rv]`.
    fn ld_reg32_zext(&mut self, hdst: u8, rv: u8) {
        self.rex(false, hdst >= 8, false, true);
        self.op(0x8B);
        self.modrm(2, hdst, 4);
        self.sib(0, 4, 4);
        self.imm32((8 * rv as i64) as i32);
    }
    /// `not h` (0xF7 /2).
    fn not_r64(&mut self, h: u8) {
        self.rex(true, false, false, h >= 8);
        self.op(0xF7);
        self.modrm(3, 2, h);
    }
    /// Rotate by cl: ext 0 = rol, 1 = ror (0xD3 /ext; count masked &63 for
    /// 64-bit and &31 for 32-bit, matching the RISC-V semantics).
    fn rot_cl(&mut self, ext: u8, h: u8, w: bool) {
        self.rex(w, false, false, h >= 8);
        self.op(0xD3);
        self.modrm(3, ext, h);
    }
    /// `cmov hdst, hsrc` (0F 40+cc). NOTE: unlike MOV, the CMOVcc
    /// DESTINATION lives in the reg field and the source in r/m.
    fn cmov_rr(&mut self, cc: u8, hdst: u8, hsrc: u8) {
        self.rex(true, hdst >= 8, false, hsrc >= 8);
        self.op2(0x0F, 0x40 + cc);
        self.modrm(3, hdst, hsrc);
    }
    /// BT family: 0F A3 (bt), 0F AB (bts), 0F B3 (btr), 0F BB (btc) on
    /// `hdst` with the count in cl.
    fn bt_group(&mut self, opcode2: u8, hdst: u8) {
        self.rex(true, false, false, hdst >= 8);
        self.op2(0x0F, opcode2);
        self.modrm(3, RCX, hdst);
    }
    /// `imul hdst, qword [r12 + 8*rv]` (0F AF).
    fn imul_rm(&mut self, hdst: u8, rv: u8) {
        self.rex(true, hdst >= 8, false, true);
        self.op2(0x0F, 0xAF);
        self.modrm(2, hdst, 4);
        self.sib(0, 4, 4);
        self.imm32((8 * rv as i64) as i32);
    }
}

#[derive(Clone, Copy)]
enum MemForm {
    Ld,
    LwSext,
    LwZero,
    LhSext,
    LhZero,
    LbSext,
    LbZero,
    Sd,
    Sw,
    Sh,
    Sb,
}

// ---------------------------------------------------------------- runtime

/// Host-side state shared with the generated code.
#[repr(C)]
struct AotState {
    /// Remaining cycle budget (interpreter: `cycles` counter). Always >= 0:
    /// a block is only charged after the pre-check passes.
    cycles: i64,
    /// Output length written by the HALT ecall path.
    out_len: u64,
    /// 0 = ok, 1 = trap, 2 = out of gas, 3 = bad jalr target, 4 = guest exit.
    aborted: u32,
    _pad: u32,
    /// Guest HALT exit code (a0). Meaningful when aborted == 0 or 4.
    exit_code: u64,
}

/// Host tables for the jalr resolver and ecall helper.
struct ResolveCtx {
    inst_addrs: Vec<u32>,
    /// Landing code offset per instruction: block prologues for leaders,
    /// per-instruction suffix-charge stubs for mid-block entries,
    /// `u32::MAX` never (leaders are populated for every block start).
    inst_landing: Vec<u32>,
    /// Generated offset of the invalid-target stub.
    invalid_off: u32,
    has_hash: bool,
    segs: Vec<(u32, u32, u8)>,
    code: *const u8,
    layout: CalcLayout,
}

/// Mirror of `interp::reg_alu` for the ops the generated code routes to the
/// host helper (div/rem families). Validated against `reg_alu_test` by the
/// differential suite at the bottom of this file.
pub fn alu_helper_op(op: u64, a: u64, b: u64) -> u64 {
    match op {
        0 => {
            // Div
            if b == 0 {
                u64::MAX
            } else if a == i64::MIN as u64 && b == u64::MAX {
                a
            } else {
                ((a as i64) / (b as i64)) as u64
            }
        }
        1 => {
            // Divu
            if b == 0 { u64::MAX } else { a / b }
        }
        2 => {
            // Rem
            if b == 0 {
                a
            } else if a == i64::MIN as u64 && b == u64::MAX {
                0
            } else {
                ((a as i64) % (b as i64)) as u64
            }
        }
        3 => {
            // Remu
            if b == 0 { a } else { a % b }
        }
        4 => {
            // Divw
            if (b as u32) == 0 {
                u64::MAX
            } else {
                sext32_((a as u32 as i32).wrapping_div(b as u32 as i32) as u64)
            }
        }
        5 => {
            // Divuw
            if (b as u32) == 0 {
                u64::MAX
            } else {
                sext32_((a as u32 / b as u32) as u64)
            }
        }
        6 => {
            // Remw
            if (b as u32) == 0 {
                sext32_(a)
            } else {
                sext32_((a as u32 as i32).wrapping_rem(b as u32 as i32) as u64)
            }
        }
        7 => {
            // Remuw
            if (b as u32) == 0 {
                sext32_(a)
            } else {
                sext32_((a as u32 % b as u32) as u64)
            }
        }
        // Zbc carryless multiplies (software loop mirroring interp::clmul128;
        // WEIGHTS.clmul charged either way — see decode::WEIGHTS).
        8 => clmul128_(a, b) as u64,          // clmul
        9 => (clmul128_(a, b) >> 64) as u64,  // clmulh
        10 => (clmul128_(a, b) >> 63) as u64, // clmulr
        // Zbb unary ops (b ignored) — same helper entry as div/rem so the
        // generated code needs no extra long-lived register.
        _ => unalu_helper_op(op - 16, a),
    }
}

#[inline(always)]
fn clmul128_(a: u64, b: u64) -> u128 {
    let mut p: u128 = 0;
    for i in 0..64 {
        if (b >> i) & 1 == 1 {
            p ^= (a as u128) << i;
        }
    }
    p
}

/// Zbb unary ops routed through the host (op order matches `UnAluOp`).
pub fn unalu_helper_op(op: u64, a: u64) -> u64 {
    use crate::decode::UnAluOp;
    let kind = match op {
        0 => UnAluOp::Clz,
        1 => UnAluOp::Ctz,
        2 => UnAluOp::Cpop,
        3 => UnAluOp::Sextb,
        4 => UnAluOp::Sexth,
        5 => UnAluOp::Zexth,
        6 => UnAluOp::Orcb,
        7 => UnAluOp::Rev8,
        8 => UnAluOp::Clzw,
        9 => UnAluOp::Ctzw,
        _ => UnAluOp::Cpopw,
    };
    match kind {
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
    }
}

extern "sysv64" fn alu_helper(op: u64, a: u64, b: u64) -> u64 {
    alu_helper_op(op, a, b)
}

/// Host ecall: HALT, hash builtins, HINT trap. Returns 0 = continue,
/// 1 = stop (aborted / halt already recorded on `state`).
/// `state` is the per-call `AotState` held in `R13` at the call site.
extern "sysv64" fn aot_ecall(
    ctx: *const ResolveCtx,
    regs: *mut u64,
    mem: *mut u8,
    state: *mut AotState,
) -> u64 {
    let ctx = unsafe { &*ctx };
    let r = unsafe { std::slice::from_raw_parts_mut(regs, 32) };
    let lay = ctx.layout;
    let state = unsafe { &mut *state };
    let a7 = r[17];
    if a7 == ECALL_HALT {
        let exit_code = r[10];
        let n = r[11];
        if n > lay.output_max {
            state.aborted = 1;
            return 1;
        }
        if exit_code != 0 {
            state.aborted = 4;
            state.exit_code = exit_code;
            return 1;
        }
        state.out_len = n;
        state.exit_code = 0;
        state.aborted = 0;
        return 1;
    }
    if !ctx.has_hash {
        state.aborted = 1;
        return 1;
    }
    if (ECALL_HINT_MIN..=ECALL_HINT_MAX).contains(&a7) {
        state.aborted = 1;
        return 1;
    }
    let kind = match HashKind::from_a7(a7) {
        Some(k) => k,
        None => {
            state.aborted = 1;
            return 1;
        }
    };
    let cost = kind.cycles(r[11]);
    if (state.cycles as u64) < cost {
        state.aborted = 2;
        return 1;
    }
    state.cycles -= cost as i64;
    let src = r[10];
    let len = r[11];
    let dst = r[12];
    let dlen = kind.digest_len();
    let src_end = match src.checked_add(len) {
        Some(e) => e,
        None => {
            state.aborted = 1;
            return 1;
        }
    };
    let dst_end = match dst.checked_add(dlen) {
        Some(e) => e,
        None => {
            state.aborted = 1;
            return 1;
        }
    };
    if src_end > lay.mem_len || dst_end > lay.mem_len {
        state.aborted = 1;
        return 1;
    }
    if !perm_check(&lay, &ctx.segs, src, src_end, false) {
        state.aborted = 1;
        return 1;
    }
    if !perm_check(&lay, &ctx.segs, dst, dst_end, true) {
        state.aborted = 1;
        return 1;
    }
    let mem = unsafe { std::slice::from_raw_parts_mut(mem, lay.mem_len as usize) };
    let mut buf = [0u8; 32];
    let digest = &mut buf[..dlen as usize];
    run_hash(kind, &mem[src as usize..src_end as usize], digest);
    mem[dst as usize..dst_end as usize].copy_from_slice(digest);
    r[10] = 0;
    0
}

extern "sysv64" fn aot_mem_ok(ctx: *const ResolveCtx, addr: u64, end: u64, write: u64) -> u64 {
    let ctx = unsafe { &*ctx };
    if perm_check(&ctx.layout, &ctx.segs, addr, end, write != 0) {
        0
    } else {
        1
    }
}

extern "sysv64" fn resolve_jalr(ctx: *const ResolveCtx, dest: u64) -> u64 {
    let ctx = unsafe { &*ctx };
    // A miss returns the invalid-target stub. That stub writes
    // `aborted = 3` through R13 (the per-call `AotState`) and jumps to Exit,
    // so this helper stays a pure address lookup.
    let invalid = unsafe { ctx.code.add(ctx.invalid_off as usize) as u64 };
    // Mirror `CalcModule::inst_at_addr`: targets above u32::MAX are never
    // valid. Without this the `dest as u32` truncation below would alias
    // 2^32 + <addr> onto <addr> and silently diverge from the interpreter.
    if dest > u32::MAX as u64 {
        return invalid;
    }
    match ctx.inst_addrs.binary_search(&(dest as u32)) {
        Ok(idx) => unsafe { ctx.code.add(ctx.inst_landing[idx] as usize) as u64 },
        Err(_) => invalid,
    }
}

#[inline(always)]
fn sext32_(v: u64) -> u64 {
    (v as u32 as i32) as i64 as u64
}

// ---------------------------------------------------------------- compile

pub struct AotFunc {
    /// RX mapping (kept alive for the lifetime of this object).
    map: (*mut u8, usize),
    /// Resolver tables. Immutable after `aot_compile` returns; each run
    /// passes its own `AotState` in R13.
    ctx: Box<ResolveCtx>,
}

// `AotFunc` and `ResolveCtx` are immutable after compilation. Generated code
// keeps the per-call `AotState` in R13 and passes that pointer into
// `aot_ecall`; a jalr miss lands on the invalid-target stub, which records
// the abort through the same R13. Nothing in the compiled image or the
// resolver tables is written during `run`, so concurrent execution on one
// `AotFunc` is safe. The raw pointers (`map`, `ResolveCtx::code`) are why
// these impls are `unsafe`: they alias the RX mapping owned by `AotFunc`.
unsafe impl Send for AotFunc {}
unsafe impl Sync for AotFunc {}

impl Drop for AotFunc {
    fn drop(&mut self) {
        // `ctx` owns the resolver tables whose address is patched into the
        // RX image; it must stay alive until the mapping is released.
        let _ = self.ctx.code;
        unsafe {
            unmap_code(self.map.0, self.map.1);
        }
    }
}

// ---------------------------------------------------------- executable pages
//
// Every host gets a small W^X allocator: allocate RW, copy the translated
// code, then flip the pages to RX. The AOT module is only compiled for
// x86-64, so the three implementations below cover every supported host:
//
//   * Linux / BSD / other Unix  -> mmap + mprotect
//   * macOS x86-64              -> MAP_JIT first (hardened runtime), then
//                                  plain mmap; both end in mprotect(RX)
//   * Windows x86-64            -> VirtualAlloc + VirtualProtect
//
// A target without either family still compiles (for the interpreter-only
// build) but `aot_compile` returns `None`.

#[cfg(all(unix, not(target_os = "macos")))]
fn map_code(bytes: &[u8]) -> Option<(*mut u8, usize)> {
    let sz = bytes.len().div_ceil(4096) * 4096;
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            sz,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return None;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len());
        if libc::mprotect(p, sz, libc::PROT_READ | libc::PROT_EXEC) != 0 {
            libc::munmap(p, sz);
            return None;
        }
        Some((p as *mut u8, sz))
    }
}

#[cfg(target_os = "macos")]
fn map_code(bytes: &[u8]) -> Option<(*mut u8, usize)> {
    fn try_map(
        bytes: &[u8],
        sz: usize,
        flags: libc::c_int,
        prot: libc::c_int,
    ) -> Option<(*mut u8, usize)> {
        unsafe {
            let p = libc::mmap(std::ptr::null_mut(), sz, prot, flags, -1, 0);
            if p == libc::MAP_FAILED {
                return None;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len());
            if prot & libc::PROT_EXEC == 0 {
                // Ordinary RW mapping: flip to RX before exposing the code.
                if libc::mprotect(p, sz, libc::PROT_READ | libc::PROT_EXEC) != 0 {
                    libc::munmap(p, sz);
                    return None;
                }
            } else {
                // MAP_JIT + RWX fallback: the page is already executable.
                // Try to tighten it to RX, but keep the mapping if the
                // platform refuses (hardened-runtime JIT pages).
                let _ = libc::mprotect(p, sz, libc::PROT_READ | libc::PROT_EXEC);
            }
            Some((p as *mut u8, sz))
        }
    }

    let sz = (bytes.len() + 4095) / 4096 * 4096;
    // Hardened-runtime binaries need MAP_JIT (and the
    // com.apple.security.cs.allow-jit entitlement). Try:
    //   1. MAP_JIT + RW, then mprotect(RX)         (preferred W^X)
    //   2. MAP_JIT + RWX, then best-effort mprotect(RX) (hardened JIT)
    //   3. plain RW, then mprotect(RX)             (non-hardened builds)
    try_map(
        bytes,
        sz,
        libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_JIT,
        libc::PROT_READ | libc::PROT_WRITE,
    )
    .or_else(|| {
        try_map(
            bytes,
            sz,
            libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_JIT,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
        )
    })
    .or_else(|| {
        try_map(
            bytes,
            sz,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            libc::PROT_READ | libc::PROT_WRITE,
        )
    })
}

#[cfg(unix)]
unsafe fn unmap_code(p: *mut u8, sz: usize) {
    unsafe {
        libc::munmap(p.cast(), sz);
    }
}

#[cfg(windows)]
fn map_code(bytes: &[u8]) -> Option<(*mut u8, usize)> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(
            lpAddress: *mut core::ffi::c_void,
            dwSize: usize,
            flAllocationType: u32,
            flProtect: u32,
        ) -> *mut core::ffi::c_void;
        fn VirtualProtect(
            lpAddress: *mut core::ffi::c_void,
            dwSize: usize,
            flNewProtect: u32,
            lpflOldProtect: *mut u32,
        ) -> i32;
        fn VirtualFree(lpAddress: *mut core::ffi::c_void, dwSize: usize, dwFreeType: u32) -> i32;
        fn FlushInstructionCache(
            hProcess: *mut core::ffi::c_void,
            lpBaseAddress: *const core::ffi::c_void,
            dwSize: usize,
        ) -> i32;
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
    }
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_EXECUTE_READ: u32 = 0x20;

    let sz = (bytes.len() + 4095) / 4096 * 4096;
    unsafe {
        let p = VirtualAlloc(
            std::ptr::null_mut(),
            sz,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if p.is_null() {
            return None;
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len());
        let mut old = 0u32;
        if VirtualProtect(p, sz, PAGE_EXECUTE_READ, &mut old) == 0 {
            VirtualFree(p, 0, MEM_RELEASE);
            return None;
        }
        // x86 has coherent I-cache, but the documented JIT contract still
        // asks for a flush; it is cheap and keeps the code correct on any
        // host that emulates the API.
        FlushInstructionCache(GetCurrentProcess(), p, sz);
        Some((p as *mut u8, sz))
    }
}

#[cfg(windows)]
unsafe fn unmap_code(p: *mut u8, _sz: usize) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualFree(lpAddress: *mut core::ffi::c_void, dwSize: usize, dwFreeType: u32) -> i32;
    }
    const MEM_RELEASE: u32 = 0x8000;
    unsafe {
        VirtualFree(p as *mut core::ffi::c_void, 0, MEM_RELEASE);
    }
}

#[cfg(not(any(unix, windows)))]
fn map_code(_bytes: &[u8]) -> Option<(*mut u8, usize)> {
    None
}

#[cfg(not(any(unix, windows)))]
unsafe fn unmap_code(_p: *mut u8, _sz: usize) {}

/// Full stop-state of one AOT execution: output on success, abort class on
/// failure, and the cycle total in both cases (the interpreter reports
/// `cycles_used` on abort paths too, and the differential suite pins that
/// equality).
///
/// `abort` uses the same [`CalcAbortKind`] classification the interpreter is
/// mapped to, so the two engines are directly comparable: a guest nonzero
/// HALT is `Trap` with `exit_code` set, and an invalid jump target is `Trap`
/// (the interpreter's trap message is not consensus data).
pub struct AotOutcome {
    pub output: Option<Vec<u8>>,
    pub abort: Option<CalcAbortKind>,
    pub cycles_used: u64,
    pub exit_code: u64,
}

impl AotFunc {
    /// Execute with interpreter-identical memory/entry setup. The cycle
    /// budget covers instructions only — the interpreter's per-call setup
    /// charge lives in `CalcFnObj::run`, outside this layer. This image does
    /// not poll a host deadline. When the interpreter reports `Deadline`,
    /// `CalcFnObj::run` returns immediately without entering this image.
    pub fn run_with_state(
        &self,
        module: &CalcModule,
        container: &CalcContainer,
        input: &[u8],
        cycle_budget: u64,
    ) -> (AotOutcome, [u64; 32], Vec<u8>) {
        self.run_inner(module, container, input, cycle_budget)
    }

    fn run_inner(
        &self,
        module: &CalcModule,
        container: &CalcContainer,
        input: &[u8],
        cycle_budget: u64,
    ) -> (AotOutcome, [u64; 32], Vec<u8>) {
        let lay = module.layout();
        if input.len() as u64 > lay.input_max {
            return (
                AotOutcome {
                    output: None,
                    abort: Some(CalcAbortKind::Trap),
                    cycles_used: 0,
                    exit_code: 0,
                },
                [0u64; 32],
                Vec::new(),
            );
        }
        let mut mem = vec![0u8; lay.mem_len as usize];
        container.load_into(&mut mem);
        let mut regs = [0u64; 32];
        regs[10] = lay.input_base;
        regs[11] = input.len() as u64;
        regs[12] = lay.output_base;
        regs[13] = lay.output_max;
        regs[2] = lay.stack_top;
        regs[1] = HALT_STUB;
        let input_base = lay.input_base as usize;
        mem[input_base..input_base + input.len()].copy_from_slice(input);
        // `u64::MAX as i64` is -1, and the block prologue's `jl` treats that
        // as "budget already exhausted". Clamp before the signed counter.
        let cycle_budget = cycle_budget.min(i64::MAX as u64);
        let mut state = AotState {
            cycles: cycle_budget as i64,
            out_len: 0,
            aborted: 0,
            _pad: 0,
            exit_code: 0,
        };
        let state_ptr = std::ptr::addr_of_mut!(state);
        let f: extern "sysv64" fn(*mut u8, *mut u64, *mut AotState) = unsafe {
            std::mem::transmute::<*const u8, extern "sysv64" fn(*mut u8, *mut u64, *mut AotState)>(
                self.map.0 as *const u8,
            )
        };
        f(mem.as_mut_ptr(), regs.as_mut_ptr(), state_ptr);
        let cycles_used = (cycle_budget as i64 - state.cycles).max(0) as u64;
        let out = match state.aborted {
            0 => {
                let n = state.out_len as usize;
                AotOutcome {
                    output: Some(
                        mem[lay.output_base as usize..lay.output_base as usize + n].to_vec(),
                    ),
                    abort: None,
                    cycles_used,
                    exit_code: 0,
                }
            }
            2 => AotOutcome {
                output: None,
                abort: Some(CalcAbortKind::OutOfGas),
                cycles_used,
                exit_code: 0,
            },
            // 3 = invalid jump target: a trap, like the interpreter's
            // `inst_at_addr` miss.
            // 4 = guest nonzero HALT: `Trap` carrying the exit code, exactly
            // the public classification.
            _ => AotOutcome {
                output: None,
                abort: Some(CalcAbortKind::Trap),
                cycles_used,
                exit_code: if state.aborted == 4 {
                    state.exit_code
                } else {
                    0
                },
            },
        };
        (out, regs, mem)
    }
}

enum Fixup {
    /// Patch rel32 to the prologue of the block containing this inst idx.
    Block(u32),
    /// Trap stub (aborted = 1).
    Trap,
    /// Out-of-gas stub (aborted = 2).
    Gas,
    /// Fallthrough to the block after `u32` (block index).
    Next(u32),
    /// Ran past the end of the code stream (trap).
    PastEnd,
    /// Normal exit epilogue.
    Exit,
}

/// Translate a verified module. Returns `None` only if the host cannot
/// allocate executable pages (or on a target with no AOT backend).
pub fn aot_compile(module: &CalcModule, container: &CalcContainer) -> Option<AotFunc> {
    let lay = module.layout();
    let mut c = Code::new();
    let mut fixups: Vec<(usize, Fixup)> = Vec::new();
    let mut block_off = vec![0u32; module.blocks().len()];
    // Translated-code offset of every instruction (for mid-block landings).
    let mut inst_off = vec![0u32; module.insts().len()];
    // Landing offsets per instruction: leaders -> block prologue (filled
    // below), non-leaders -> their suffix-charge stub.
    let mut inst_landing = vec![u32::MAX; module.insts().len()];

    // ---- prologue
    for r in [RBX, RBP, R12, R13, R14, R15] {
        if r >= 12 {
            c.rex(false, false, false, true);
        }
        c.op(0x50 | (r & 7)); // push
    }
    // SysV: rsp must be 16-aligned at helper `call` sites. Entry left
    // rsp%16==8; six pushes keep it at 8 — pad to 0.
    c.op(0x48);
    c.op(0x83);
    c.modrm(3, 5, 4); // sub rsp, 8
    c.imm8(8);
    c.rex(true, false, false, false);
    c.op(0x89);
    c.modrm(3, RDI, RBX); // mov rbx, rdi (mem)
    c.rex(true, false, false, true);
    c.op(0x89);
    c.modrm(3, RSI, R12); // mov r12, rsi (regs)
    c.rex(true, false, false, true);
    c.op(0x89);
    c.modrm(3, RDX, R13); // mov r13, rdx (state)
    let fix_ctx = c.movabs(R14, 0);
    let fix_resolve = c.movabs(R15, 0);
    let fix_alu = c.movabs(RBP, 0);
    let fix_entry = c.jmp32();

    // ---- blocks

    for (bi, blk) in module.blocks().iter().enumerate() {
        block_off[bi] = c.len() as u32;
        // Block entry charge with interpreter-identical out-of-gas
        // accounting: compare first, abort WITHOUT keeping the failing
        // charge, only then subtract.
        debug_assert!(blk.cycles <= i32::MAX as u64);
        c.cmp_state_imm32(ST_CYCLES, blk.cycles as i32);
        let at = c.jcc32(0xC); // jl (remaining < cost) -> gas stub
        fixups.push((at, Fixup::Gas));
        debug_assert!(blk.cycles <= i32::MAX as u64);
        c.sub_state_imm32(ST_CYCLES, blk.cycles as i32);

        inst_landing[blk.start as usize] = block_off[bi];
        let end = blk.end as usize;
        let mut idx = blk.start as usize;
        while idx < end {
            inst_off[idx] = c.len() as u32;
            let inst = module.insts()[idx];
            let addr = module.addrs()[idx] as u64;
            let next_link = addr + module.inst_len(idx) as u64;
            match inst {
                Inst::Lui { rd, val } => {
                    if rd != 0 {
                        c.movabs(RAX, val as u64);
                        c.st_reg(rd, RAX);
                    }
                }
                Inst::Auipc { rd, val } => {
                    if rd != 0 {
                        c.movabs(RAX, addr.wrapping_add(val as u64));
                        c.st_reg(rd, RAX);
                    }
                }
                Inst::Jal { rd, target } => {
                    if rd != 0 {
                        c.movabs(RAX, next_link);
                        c.st_reg(rd, RAX);
                    }
                    fixups.push((c.jmp32(), Fixup::Block(target as u32)));
                }
                Inst::Jalr { rd, rs1, imm } => {
                    c.ld_reg(RAX, rs1);
                    c.alu_imm(0 /*add*/, RAX, imm as i32);
                    c.alu_imm(4 /*and*/, RAX, -2); // & !1
                    if rd != 0 {
                        c.movabs(RCX, next_link);
                        c.st_reg(rd, RCX);
                    }
                    c.rex(true, true, false, false);
                    c.op(0x89);
                    c.modrm(3, R14, RDI); // mov rdi, r14 (ctx)
                    c.rex(true, false, false, false);
                    c.op(0x89);
                    c.modrm(3, RAX, RSI); // mov rsi, rax (dest)
                    c.rex(false, false, false, true);
                    c.op(0xFF);
                    c.modrm(3, 2, R15); // call r15
                    c.op(0xFF);
                    c.modrm(3, 4, RAX); // jmp rax
                }
                Inst::Branch {
                    kind,
                    rs1,
                    rs2,
                    target,
                } => {
                    c.ld_reg(RAX, rs1);
                    c.ld_reg(RCX, rs2);
                    c.cmp_rr(RAX, RCX);
                    let cc = match kind {
                        BrKind::Eq => 4u8,   // je
                        BrKind::Ne => 5u8,   // jne
                        BrKind::Lt => 0xCu8, // jl
                        BrKind::Ge => 0xDu8, // jge
                        BrKind::Ltu => 2u8,  // jb
                        BrKind::Geu => 3u8,  // jae
                    };
                    let at = c.jcc32(cc);
                    fixups.push((at, Fixup::Block(target as u32)));
                }
                Inst::Load { op, rd, rs1, imm } => {
                    c.ld_reg(RAX, rs1);
                    c.alu_imm(0, RAX, imm as i32); // addr = base + imm
                    c.mov_rcx_rax(); // rcx = addr
                    c.alu_imm(0, RCX, op.size() as i32); // rcx = end
                    let at = c.jcc32(2); // jc -> trap (addr+size overflow)
                    fixups.push((at, Fixup::Trap));
                    emit_perm_check(&mut c, &mut fixups, false);
                    let form = match op {
                        LoadOp::Ld => MemForm::Ld,
                        LoadOp::Lw => MemForm::LwSext,
                        LoadOp::Lwu => MemForm::LwZero,
                        LoadOp::Lh => MemForm::LhSext,
                        LoadOp::Lhu => MemForm::LhZero,
                        LoadOp::Lb => MemForm::LbSext,
                        LoadOp::Lbu => MemForm::LbZero,
                    };
                    emit_load(&mut c, form);
                    if rd != 0 {
                        c.st_reg(rd, RAX);
                    }
                }
                Inst::Store { op, rs1, rs2, imm } => {
                    c.ld_reg(RAX, rs1);
                    c.alu_imm(0, RAX, imm as i32); // addr
                    c.mov_rcx_rax();
                    c.alu_imm(0, RCX, op.size() as i32);
                    let at = c.jcc32(2); // jc
                    fixups.push((at, Fixup::Trap));
                    emit_perm_check(&mut c, &mut fixups, true);
                    c.ld_reg(RCX, rs2);
                    let form = match op {
                        StoreOp::Sd => MemForm::Sd,
                        StoreOp::Sw => MemForm::Sw,
                        StoreOp::Sh => MemForm::Sh,
                        StoreOp::Sb => MemForm::Sb,
                    };
                    c.rax_to_mem(form);
                }
                Inst::ImmAlu { op, rd, rs1, imm } => {
                    if rd != 0 {
                        match op {
                            ImmAluOp::Addi => {
                                c.ld_reg(RAX, rs1);
                                c.alu_imm(0, RAX, imm as i32);
                                c.st_reg(rd, RAX);
                            }
                            ImmAluOp::Slti => {
                                // cmp qword [r12+8rs1], imm32 ; setl
                                c.rex(true, false, false, true);
                                c.op(0x81);
                                c.modrm(2, 7, 4);
                                c.sib(0, 4, 4);
                                c.imm32((8 * rs1 as i64) as i32);
                                c.imm32(imm as i32);
                                c.setcc_rax(0xC); // l
                                c.st_reg(rd, RAX);
                            }
                            ImmAluOp::Sltiu => {
                                c.movabs(RCX, imm as u64);
                                c.ld_reg(RAX, rs1);
                                c.cmp_rr(RAX, RCX);
                                c.setcc_rax(2); // b
                                c.st_reg(rd, RAX);
                            }
                            ImmAluOp::Xori => {
                                c.ld_reg(RAX, rs1);
                                c.movabs(RCX, imm as u64);
                                c.alu_rr(0x31, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            ImmAluOp::Ori => {
                                c.ld_reg(RAX, rs1);
                                c.movabs(RCX, imm as u64);
                                c.alu_rr(0x09, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            ImmAluOp::Andi => {
                                c.ld_reg(RAX, rs1);
                                c.movabs(RCX, imm as u64);
                                c.alu_rr(0x21, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            ImmAluOp::Addiw => {
                                c.ld_reg(RAX, rs1);
                                c.rex(false, false, false, false);
                                c.op(0x81);
                                c.modrm(3, 0, RAX); // add eax, imm32
                                c.imm32(imm as i32);
                                c.sext_eax();
                                c.st_reg(rd, RAX);
                            }
                        }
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
                        c.ld_reg(RAX, rs1);
                        let ext = match kind {
                            ShiftKind::Sll => 4u8,
                            ShiftKind::Srl => 5u8,
                            ShiftKind::Sra => 7u8,
                            // rori / roriw (x86 ror by imm8)
                            ShiftKind::Ror => 1u8,
                        };
                        if word {
                            c.shift_imm(ext, RAX, shamt & 31, false);
                            c.sext_eax();
                        } else {
                            c.shift_imm(ext, RAX, shamt, true);
                        }
                        c.st_reg(rd, RAX);
                    }
                }
                Inst::RegAlu { op, rd, rs1, rs2 } => {
                    if rd != 0 {
                        match op {
                            RegAluOp::Add => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x01, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Sub => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x29, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::And => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x21, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Or => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x09, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Xor => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x31, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Slt => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.cmp_rr(RAX, RCX);
                                c.setcc_rax(0xC); // l (signed)
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Sltu => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.cmp_rr(RAX, RCX);
                                c.setcc_rax(2); // b (unsigned)
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Sll | RegAluOp::Srl | RegAluOp::Sra => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                let ext = match op {
                                    RegAluOp::Sll => 4u8,
                                    RegAluOp::Srl => 5u8,
                                    _ => 7u8,
                                };
                                c.shift_cl(ext, RAX, true);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Mul => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.rex(true, false, false, false);
                                c.op2(0x0F, 0xAF);
                                c.modrm(3, RAX, RCX); // imul rax, rcx
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Mulh | RegAluOp::Mulhu | RegAluOp::Mulhsu => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.rex(true, false, false, false);
                                c.op(0xF7);
                                let ext = match op {
                                    RegAluOp::Mulh => 5u8,  // imul rcx (signed)
                                    RegAluOp::Mulhu => 4u8, // mul rcx (unsigned)
                                    _ => 5u8,               // mulhsu: imul then fix
                                };
                                c.modrm(3, ext, RCX); // -> rdx:rax
                                if op == RegAluOp::Mulhsu {
                                    // mulhsu(a, b) = mulh(a, b) + a when
                                    // bit 63 of (unsigned) b is set:
                                    // a*b_u = a*b_s + a*2^64, and a*2^64
                                    // adds a to the high word.
                                    c.shift_imm(5, RCX, 63, true); // shr rcx, 63 -> {0,1}
                                    c.rex(true, false, false, false);
                                    c.op(0xF7);
                                    c.modrm(3, 3, RCX); // neg rcx -> {0, ~0}
                                    c.ld_reg(RAX, rs1);
                                    c.alu_rr(0x21, RAX, RCX); // and -> a or 0
                                    c.alu_rr(0x01, RDX, RAX); // add rdx, rax
                                }
                                c.st_reg(rd, RDX);
                            }
                            RegAluOp::Addw | RegAluOp::Subw | RegAluOp::Mulw => {
                                c.ld_reg(RAX, rs1);
                                match op {
                                    RegAluOp::Addw => c.alu32_rm_reg(0x03, RAX, rs2),
                                    RegAluOp::Subw => c.alu32_rm_reg(0x2B, RAX, rs2),
                                    _ => c.imul_rm(RAX, rs2),
                                }
                                c.sext_eax();
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Sllw | RegAluOp::Srlw | RegAluOp::Sraw => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                let ext = match op {
                                    RegAluOp::Sllw => 4u8,
                                    RegAluOp::Srlw => 5u8,
                                    _ => 7u8,
                                };
                                c.shift_cl(ext, RAX, false); // 32-bit masks & 31
                                c.sext_eax();
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Div
                            | RegAluOp::Divu
                            | RegAluOp::Rem
                            | RegAluOp::Remu
                            | RegAluOp::Divw
                            | RegAluOp::Divuw
                            | RegAluOp::Remw
                            | RegAluOp::Remuw => {
                                let opid: u64 = match op {
                                    RegAluOp::Div => 0,
                                    RegAluOp::Divu => 1,
                                    RegAluOp::Rem => 2,
                                    RegAluOp::Remu => 3,
                                    RegAluOp::Divw => 4,
                                    RegAluOp::Divuw => 5,
                                    RegAluOp::Remw => 6,
                                    _ => 7,
                                };
                                c.movabs(RDI, opid);
                                c.ld_reg(RSI, rs1);
                                c.ld_reg(RDX, rs2);
                                c.op(0xFF);
                                c.modrm(3, 2, RBP); // call rbp
                                c.st_reg(rd, RAX);
                            }
                            // ---- Zbb / Zbc (single unified ISA) ----
                            RegAluOp::Adduw => {
                                c.ld_reg32_zext(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x01, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Sh1add | RegAluOp::Sh2add | RegAluOp::Sh3add => {
                                let n = match op {
                                    RegAluOp::Sh1add => 1u8,
                                    RegAluOp::Sh2add => 2,
                                    _ => 3,
                                };
                                c.ld_reg(RAX, rs1);
                                c.shift_imm(4, RAX, n, true);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x01, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Sh1adduw | RegAluOp::Sh2adduw | RegAluOp::Sh3adduw => {
                                let n = match op {
                                    RegAluOp::Sh1adduw => 1u8,
                                    RegAluOp::Sh2adduw => 2,
                                    _ => 3,
                                };
                                c.ld_reg32_zext(RAX, rs1);
                                c.shift_imm(4, RAX, n, true);
                                c.ld_reg(RCX, rs2);
                                c.alu_rr(0x01, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Andn | RegAluOp::Orn | RegAluOp::Xnor => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                match op {
                                    RegAluOp::Andn => {
                                        c.not_r64(RCX);
                                        c.alu_rr(0x21, RAX, RCX);
                                    }
                                    RegAluOp::Orn => {
                                        c.not_r64(RCX);
                                        c.alu_rr(0x09, RAX, RCX);
                                    }
                                    _ => {
                                        c.alu_rr(0x31, RAX, RCX);
                                        c.not_r64(RAX);
                                    }
                                }
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Rol | RegAluOp::Ror | RegAluOp::Rolw | RegAluOp::Rorw => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                match op {
                                    RegAluOp::Rol => c.rot_cl(0, RAX, true),
                                    RegAluOp::Ror => c.rot_cl(1, RAX, true),
                                    RegAluOp::Rolw => {
                                        c.rot_cl(0, RAX, false);
                                        c.sext_eax();
                                    }
                                    _ => {
                                        c.rot_cl(1, RAX, false);
                                        c.sext_eax();
                                    }
                                }
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Min | RegAluOp::Minu | RegAluOp::Max | RegAluOp::Maxu => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                c.cmp_rr(RAX, RCX);
                                let cc = match op {
                                    RegAluOp::Min => 0xF,  // cmovg: a>b -> take b
                                    RegAluOp::Max => 0xC,  // cmovl: a<b -> take b
                                    RegAluOp::Minu => 0x7, // cmova
                                    _ => 0x2,              // cmovb
                                };
                                c.cmov_rr(cc, RAX, RCX);
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Bset | RegAluOp::Bclr | RegAluOp::Binv | RegAluOp::Bext => {
                                c.ld_reg(RAX, rs1);
                                c.ld_reg(RCX, rs2);
                                match op {
                                    RegAluOp::Bset => {
                                        c.bt_group(0xAB, RAX);
                                    }
                                    RegAluOp::Bclr => {
                                        c.bt_group(0xB3, RAX);
                                    }
                                    RegAluOp::Binv => {
                                        c.bt_group(0xBB, RAX);
                                    }
                                    RegAluOp::Bext => {
                                        c.bt_group(0xA3, RAX);
                                        c.setcc_rax(2); // setc (CF = tested bit)
                                    }
                                    _ => unreachable!("bset family"),
                                }
                                c.st_reg(rd, RAX);
                            }
                            RegAluOp::Clmul | RegAluOp::Clmulh | RegAluOp::Clmulr => {
                                let opid: u64 = match op {
                                    RegAluOp::Clmul => 8,
                                    RegAluOp::Clmulh => 9,
                                    _ => 10,
                                };
                                c.movabs(RDI, opid);
                                c.ld_reg(RSI, rs1);
                                c.ld_reg(RDX, rs2);
                                c.op(0xFF);
                                c.modrm(3, 2, RBP); // call rbp
                                c.st_reg(rd, RAX);
                            }
                        }
                    }
                }
                // Zbb unary ops — routed through the shared ALU host helper
                // (opids 16..26; the Rust bodies lower to native bsr/bsf/
                // bswap/popcnt on hosts that have them).
                Inst::UnAlu { op, rd, rs1 } => {
                    if rd != 0 {
                        let opid: u64 = 16
                            + match op {
                                UnAluOp::Clz => 0,
                                UnAluOp::Ctz => 1,
                                UnAluOp::Cpop => 2,
                                UnAluOp::Sextb => 3,
                                UnAluOp::Sexth => 4,
                                UnAluOp::Zexth => 5,
                                UnAluOp::Orcb => 6,
                                UnAluOp::Rev8 => 7,
                                UnAluOp::Clzw => 8,
                                UnAluOp::Ctzw => 9,
                                UnAluOp::Cpopw => 10,
                            };
                        c.movabs(RDI, opid);
                        c.ld_reg(RSI, rs1);
                        c.op(0xFF);
                        c.modrm(3, 2, RBP); // call rbp
                        c.st_reg(rd, RAX);
                    }
                }
                // Zbb single-bit immediate ops.
                Inst::BitImm { op, rd, rs1, shamt } => {
                    if rd != 0 {
                        let sh = shamt & 63;
                        c.ld_reg(RAX, rs1);
                        match op {
                            BitImmOp::Set => {
                                c.movabs(RCX, 1u64 << sh);
                                c.alu_rr(0x09 /*or*/, RAX, RCX);
                            }
                            BitImmOp::Clr => {
                                c.movabs(RCX, !(1u64 << sh));
                                c.alu_rr(0x21 /*and*/, RAX, RCX);
                            }
                            BitImmOp::Inv => {
                                c.movabs(RCX, 1u64 << sh);
                                c.alu_rr(0x31 /*xor*/, RAX, RCX);
                            }
                            BitImmOp::Ext => {
                                c.shift_imm(5 /*shr*/, RAX, sh, true);
                                c.alu_imm(4 /*and*/, RAX, 1);
                            }
                        }
                        c.st_reg(rd, RAX);
                    }
                }
                // slli.uw: zero-extend rs1's low 32 bits, shift left.
                Inst::Slliuw { rd, rs1, shamt } => {
                    if rd != 0 {
                        c.ld_reg32_zext(RAX, rs1);
                        c.shift_imm(4 /*shl*/, RAX, shamt & 63, true);
                        c.st_reg(rd, RAX);
                    }
                }
                // Single-hart pure-compute machine: no-op, matches interp.
                Inst::Fence => {}
                Inst::Trap => {
                    fixups.push((c.jmp32(), Fixup::Trap));
                }
                Inst::Ecall => {
                    // rdi = ctx, rsi = regs, rdx = mem, rcx = state (r13); call aot_ecall.
                    c.rex(true, true, false, false);
                    c.op(0x89);
                    c.modrm(3, R14, RDI); // mov rdi, r14
                    c.rex(true, true, false, false);
                    c.op(0x89);
                    c.modrm(3, R12, RSI); // mov rsi, r12
                    c.rex(true, false, false, false);
                    c.op(0x89);
                    c.modrm(3, RBX, RDX); // mov rdx, rbx
                    c.rex(true, true, false, false);
                    c.op(0x89);
                    c.modrm(3, R13, RCX); // mov rcx, r13
                    c.movabs(
                        RAX,
                        aot_ecall
                            as extern "sysv64" fn(
                                *const ResolveCtx,
                                *mut u64,
                                *mut u8,
                                *mut AotState,
                            ) -> u64 as *const () as u64,
                    );
                    c.op(0xFF);
                    c.modrm(3, 2, RAX); // call rax
                    c.rex(true, false, false, false);
                    c.op(0x85);
                    c.modrm(3, RAX, RAX); // test rax, rax
                    let at = c.jcc32(5); // jnz -> Exit
                    fixups.push((at, Fixup::Exit));
                }
            }
            idx += 1;
        }
        // Fallthrough to next block only when PC is contiguous. A hole
        // between RX segments is an unmapped fetch (same class as PastEnd).
        let last = (blk.end as usize).saturating_sub(1);
        if module.sequential_next(last) != Some(blk.end as usize) {
            fixups.push((c.jmp32(), Fixup::PastEnd));
        } else {
            fixups.push((c.jmp32(), Fixup::Next(bi as u32)));
        }
    }

    // ---- landing stubs for mid-block jalr entries: charge ONLY the
    // remaining static cost (`suffix_cycles[inst]`, same pre-check/abort
    // accounting as a block prologue) and resume at the instruction's own
    // translated code — the skipped prefix never executes, mirroring the
    // interpreter exactly.
    let mut stub_fixups: Vec<(usize, u32)> = Vec::new(); // (jmp rel32 site, inst idx)
    let leader_flags: Vec<bool> = inst_landing.iter().map(|&l| l != u32::MAX).collect();
    for i in 0..inst_landing.len() {
        if leader_flags[i] {
            continue; // block leader: prologue is the landing
        }
        let here = c.len() as u32;
        inst_landing[i] = here;
        let cost = module.suffix_cycles()[i];
        debug_assert!(cost <= i32::MAX as u64);
        c.cmp_state_imm32(ST_CYCLES, cost as i32);
        let at = c.jcc32(0xC); // jl -> gas stub
        fixups.push((at, Fixup::Gas));
        debug_assert!(cost <= i32::MAX as u64);
        c.sub_state_imm32(ST_CYCLES, cost as i32);
        stub_fixups.push((c.jmp32(), i as u32));
    }
    for (at, i) in stub_fixups {
        let target = inst_off[i as usize] as usize;
        let rel = (target as i64 - at as i64 - 4) as i32;
        c.patch32(at, rel);
    }

    // ---- stubs: invalid target, trap, gas, exit
    let invalid_off = c.len() as u32;
    c.rex(false, false, false, true);
    c.op(0xC7); // mov dword [r13+16], 3
    c.modrm(1, 0, 5);
    c.imm8(ST_ABORTED);
    c.imm32(3);
    fixups.push((c.jmp32(), Fixup::Exit));

    let trap_off = c.len() as u32;
    c.rex(false, false, false, true);
    c.op(0xC7); // mov dword [r13+16], 1
    c.modrm(1, 0, 5);
    c.imm8(ST_ABORTED);
    c.imm32(1);
    fixups.push((c.jmp32(), Fixup::Exit));

    let gas_off = c.len() as u32;
    c.rex(false, false, false, true);
    c.op(0xC7); // mov dword [r13+16], 2
    c.modrm(1, 0, 5);
    c.imm8(ST_ABORTED);
    c.imm32(2);
    fixups.push((c.jmp32(), Fixup::Exit));

    let exit_off = c.len() as u32;
    c.op(0x48);
    c.op(0x83);
    c.modrm(3, 0, 4); // add rsp, 8 (undo prologue pad)
    c.imm8(8);
    c.rex(true, false, false, true);
    c.op(0x8B); // mov rax, [r13+8] (out_len)
    c.modrm(1, 0, 5);
    c.imm8(ST_OUT_LEN);
    for r in [R15, R14, R13, R12, RBP, RBX] {
        if r >= 12 {
            c.rex(false, false, false, true);
        }
        c.op(0x58 | (r & 7)); // pop
    }
    c.op(0xC3); // ret

    // ---- patch fixups
    for (at, f) in fixups {
        let target: usize = match f {
            Fixup::Block(ti) => block_off[module.block_of_inst()[ti as usize] as usize] as usize,
            Fixup::Trap => trap_off as usize,
            Fixup::Gas => gas_off as usize,
            Fixup::Next(b) => block_off[b as usize + 1] as usize,
            Fixup::PastEnd => trap_off as usize,
            Fixup::Exit => exit_off as usize,
        };
        let rel = (target as i64 - at as i64 - 4) as i32;
        c.patch32(at, rel);
    }
    let entry_blk = module.block_of_inst()[module.entry() as usize] as usize;
    c.patch32(
        fix_entry,
        block_off[entry_blk] as i32 - (fix_entry as i32 + 4),
    );

    // ---- build the resolver context and patch prologue constants BEFORE the
    // single copy (the mapping turns RX and must never be written again).
    let mut ctx = Box::new(ResolveCtx {
        inst_addrs: module.addrs().to_vec(),
        inst_landing,
        invalid_off,
        has_hash: profile_has_hash(module.profile()),
        segs: container.seg_recs(),
        code: std::ptr::null(),
        layout: *lay,
    });
    c.patch64(fix_ctx, ctx.as_ref() as *const ResolveCtx as u64);
    c.patch64(
        fix_resolve,
        resolve_jalr as extern "sysv64" fn(*const ResolveCtx, u64) -> u64 as *const () as u64,
    );
    c.patch64(
        fix_alu,
        alu_helper as extern "sysv64" fn(u64, u64, u64) -> u64 as *const () as u64,
    );

    // ---- map RW, one copy, then RX
    let map = map_code(&c.b)?;
    ctx.code = map.0 as *const u8;
    Some(AotFunc { map, ctx })
}

/// rax=addr, rcx=end. Traps unless `[addr, end)` has the requested perm.
/// On success rax=addr again, ready for the actual load/store.
///
/// Keep the address on the host stack across the helper call. The frame
/// reserves all callee-saved registers (rbx/rbp/r12-r15), and `aot_mem_ok`
/// may clobber any caller-saved register under the SysV ABI. The 16-byte
/// padded slot keeps the call aligned. Restore rsp before the trap jump
/// because Trap falls into the Exit epilogue (`add rsp, 8` + pops).
fn emit_perm_check(c: &mut Code, fixups: &mut Vec<(usize, Fixup)>, write: bool) {
    // push rax (save addr); sub rsp, 8 keeps rsp 16-aligned at the call
    c.op(0x50);
    c.op(0x48);
    c.op(0x83);
    c.modrm(3, 5, 4); // sub rsp, 8
    c.imm8(8);
    // mov rdi, r14 (ctx)
    c.rex(true, true, false, false);
    c.op(0x89);
    c.modrm(3, R14, RDI);
    // mov rsi, rax (addr)
    c.rex(true, false, false, false);
    c.op(0x89);
    c.modrm(3, RAX, RSI);
    // mov rdx, rcx (end)
    c.rex(true, false, false, false);
    c.op(0x89);
    c.modrm(3, RCX, RDX);
    if write {
        c.op(0xB9);
        c.imm32(1);
    } else {
        c.op(0x31);
        c.modrm(3, RCX, RCX);
    }
    c.movabs(
        RAX,
        aot_mem_ok as extern "sysv64" fn(*const ResolveCtx, u64, u64, u64) -> u64 as *const ()
            as u64,
    );
    c.op(0xFF);
    c.modrm(3, 2, RAX);
    // add rsp, 8; pop rcx (restore addr into rcx, rax holds the verdict)
    c.op(0x48);
    c.op(0x83);
    c.modrm(3, 0, 4); // add rsp, 8
    c.imm8(8);
    c.op(0x59); // pop rcx
    c.rex(true, false, false, false);
    c.op(0x85);
    c.modrm(3, RAX, RAX);
    let at = c.jcc32(5); // jnz trap (rsp already back at prologue level)
    fixups.push((at, Fixup::Trap));
    c.op(0x48);
    c.op(0x89);
    c.modrm(3, RCX, RAX); // mov rax, rcx (addr)
}

/// Emit a load `mov rax, [rbx + rax]` in the right width/sign form.
fn emit_load(c: &mut Code, form: MemForm) {
    match form {
        MemForm::Ld => {
            c.rex(true, false, false, false);
            c.op(0x8B);
            c.modrm(0, RAX, 4);
            c.sib(0, RAX, RBX);
        }
        MemForm::LwSext => {
            c.rex(true, false, false, false);
            c.op(0x63);
            c.modrm(0, RAX, 4);
            c.sib(0, RAX, RBX);
        }
        MemForm::LwZero => {
            c.op(0x8B);
            c.modrm(0, RAX, 4);
            c.sib(0, RAX, RBX);
        }
        MemForm::LhSext => {
            c.rex(true, false, false, false);
            c.op2(0x0F, 0xBF);
            c.modrm(0, RAX, 4);
            c.sib(0, RAX, RBX);
        }
        MemForm::LhZero => {
            c.op2(0x0F, 0xB7);
            c.modrm(0, RAX, 4);
            c.sib(0, RAX, RBX);
        }
        MemForm::LbSext => {
            c.rex(true, false, false, false);
            c.op2(0x0F, 0xBE);
            c.modrm(0, RAX, 4);
            c.sib(0, RAX, RBX);
        }
        MemForm::LbZero => {
            c.op2(0x0F, 0xB6);
            c.modrm(0, RAX, 4);
            c.sib(0, RAX, RBX);
        }
        _ => unreachable!("emit_load only for loads"),
    }
}

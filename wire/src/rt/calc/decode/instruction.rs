//! Decoded instructions and operands shared by verification and execution.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrKind {
    Eq,
    Ne,
    Lt,
    Ge,
    Ltu,
    Geu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOp {
    Lb,
    Lh,
    Lw,
    Ld,
    Lbu,
    Lhu,
    Lwu,
}

impl LoadOp {
    pub fn size(self) -> u64 {
        match self {
            LoadOp::Lb | LoadOp::Lbu => 1,
            LoadOp::Lh | LoadOp::Lhu => 2,
            LoadOp::Lw | LoadOp::Lwu => 4,
            LoadOp::Ld => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreOp {
    Sb,
    Sh,
    Sw,
    Sd,
}

impl StoreOp {
    pub fn size(self) -> u64 {
        match self {
            StoreOp::Sb => 1,
            StoreOp::Sh => 2,
            StoreOp::Sw => 4,
            StoreOp::Sd => 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShiftKind {
    Sll,
    Srl,
    Sra,
    Ror,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImmAluOp {
    Addi,
    Slti,
    Sltiu,
    Xori,
    Ori,
    Andi,
    Addiw,
}

/// Unary Zbb operations (`rd = f(rs1)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnAluOp {
    Clz,
    Ctz,
    Cpop,
    Sextb,
    Sexth,
    Zexth,
    Orcb,
    Rev8,
    Clzw,
    Ctzw,
    Cpopw,
}

/// Single-bit immediate operations from Zbb (`rd = rs1 <op> 1 << shamt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitImmOp {
    Set,
    Clr,
    Inv,
    Ext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegAluOp {
    Add,
    Sub,
    Sll,
    Slt,
    Sltu,
    Xor,
    Srl,
    Sra,
    Or,
    And,
    Mul,
    Mulh,
    Mulhsu,
    Mulhu,
    Div,
    Divu,
    Rem,
    Remu,
    Addw,
    Subw,
    Sllw,
    Srlw,
    Sraw,
    Mulw,
    Divw,
    Divuw,
    Remw,
    Remuw,
    // ---- Zbb / Zba / Zbs / Zbc bitmanip (43 forms) ----
    Adduw,
    Sh1add,
    Sh2add,
    Sh3add,
    Sh1adduw,
    Sh2adduw,
    Sh3adduw,
    Andn,
    Orn,
    Xnor,
    Rol,
    Ror,
    Rolw,
    Rorw,
    Min,
    Minu,
    Max,
    Maxu,
    Bset,
    Bclr,
    Binv,
    Bext,
    Clmul,
    Clmulh,
    Clmulr,
}

/// Pre-decoded instruction. Branch/JAL targets are byte offsets relative to
/// this instruction's own address until the verifier rewrites them to
/// absolute container targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inst {
    /// rd = val (already sign-expanded; LUI imm20 << 12 / C.LUI sext << 12)
    Lui {
        rd: u8,
        val: i64,
    },
    /// rd = pc + val (val likewise pre-shifted)
    Auipc {
        rd: u8,
        val: i64,
    },
    /// rd = pc+4 (rd != 0); target = pc + imm
    Jal {
        rd: u8,
        target: i64,
    },
    /// rd = pc+4; pc = (rs1 + imm) & !1
    Jalr {
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    Branch {
        kind: BrKind,
        rs1: u8,
        rs2: u8,
        target: i64,
    },
    Load {
        op: LoadOp,
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    Store {
        op: StoreOp,
        rs1: u8,
        rs2: u8,
        imm: i64,
    },
    ImmAlu {
        op: ImmAluOp,
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    /// shift by immediate; `word` selects the W (32-bit) form, shamt < 64
    /// (and < 32 when word).
    ShiftImm {
        kind: ShiftKind,
        rd: u8,
        rs1: u8,
        shamt: u8,
        word: bool,
    },
    RegAlu {
        op: RegAluOp,
        rd: u8,
        rs1: u8,
        rs2: u8,
    },
    /// Unary Zbb op (clz/ctz/cpop/sext.b/sext.h/zext.h/orc.b/rev8 + W forms).
    UnAlu {
        op: UnAluOp,
        rd: u8,
        rs1: u8,
    },
    /// Single-bit immediate Zbb op (bseti/bclri/binvi/bexti), shamt < 64.
    BitImm {
        op: BitImmOp,
        rd: u8,
        rs1: u8,
        shamt: u8,
    },
    /// SLLI.UW: zero-extend rs1's low 32 bits, then shift left by shamt (< 64);
    /// the result is a full 64-bit value (no sign truncation).
    Slliuw {
        rd: u8,
        rs1: u8,
        shamt: u8,
    },
    /// FENCE — accepted for toolchain compatibility; single-hart pure-compute
    /// machine, so it executes as a no-op.
    Fence,
    Ecall,
    /// `ebreak` (`0x00100073`), canonical `unimp` (`0xC0001073`), or
    /// C.EBREAK (`0x9002`, RVC profiles only). Costs one ALU cycle, then
    /// traps. Does not fall through.
    Trap,
}

/// True when `inst` is a Zba/Zbb/Zbs/Zbc form (admitted only on B profiles).
pub fn inst_is_bitmanip(inst: &Inst) -> bool {
    match inst {
        Inst::UnAlu { .. } | Inst::BitImm { .. } | Inst::Slliuw { .. } => true,
        Inst::ShiftImm {
            kind: ShiftKind::Ror,
            ..
        } => true,
        Inst::RegAlu { op, .. } => matches!(
            op,
            RegAluOp::Adduw
                | RegAluOp::Sh1add
                | RegAluOp::Sh2add
                | RegAluOp::Sh3add
                | RegAluOp::Sh1adduw
                | RegAluOp::Sh2adduw
                | RegAluOp::Sh3adduw
                | RegAluOp::Andn
                | RegAluOp::Orn
                | RegAluOp::Xnor
                | RegAluOp::Rol
                | RegAluOp::Ror
                | RegAluOp::Rolw
                | RegAluOp::Rorw
                | RegAluOp::Min
                | RegAluOp::Minu
                | RegAluOp::Max
                | RegAluOp::Maxu
                | RegAluOp::Bset
                | RegAluOp::Bclr
                | RegAluOp::Binv
                | RegAluOp::Bext
                | RegAluOp::Clmul
                | RegAluOp::Clmulh
                | RegAluOp::Clmulr
        ),
        _ => false,
    }
}

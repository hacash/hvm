//! Decode 32-bit opcodes, then dispatch the OP and OP-IMM families by width.

use super::{bad, bits, sext};
use super::{BitImmOp, BrKind, ImmAluOp, Inst, LoadOp, RegAluOp, ShiftKind, StoreOp, UnAluOp};
use crate::rt::ItrErr;

pub(super) fn decode_32(w: u32) -> Result<(Inst, u32), ItrErr> {
    let opcode = w & 0x7f;
    let rd = bits(w, 11, 7) as u8;
    let funct3 = bits(w, 14, 12);
    let rs1 = bits(w, 19, 15) as u8;
    let rs2 = bits(w, 24, 20) as u8;
    let funct7 = bits(w, 31, 25);
    let i_imm = sext(bits(w, 31, 20), 11);
    let s_imm = sext((bits(w, 31, 25) << 5) | bits(w, 11, 7), 11);
    let inst = match opcode {
        0b0110111 => Inst::Lui {
            rd,
            val: sext(bits(w, 31, 12), 19) << 12,
        },
        0b0010111 => Inst::Auipc {
            rd,
            val: sext(bits(w, 31, 12), 19) << 12,
        },
        0b1101111 => {
            // JAL: imm[20|10:1|11|19:12]
            let imm = (bits(w, 31, 31) << 20)
                | (bits(w, 30, 21) << 1)
                | (bits(w, 20, 20) << 11)
                | (bits(w, 19, 12) << 12);
            Inst::Jal {
                rd,
                target: sext(imm, 20),
            }
        }
        0b1100111 => {
            if funct3 != 0 {
                return Err(bad("calc decode: jalr funct3"));
            }
            Inst::Jalr {
                rd,
                rs1,
                imm: i_imm,
            }
        }
        0b1100011 => {
            let imm = (bits(w, 31, 31) << 12)
                | (bits(w, 30, 25) << 5)
                | (bits(w, 11, 8) << 1)
                | (bits(w, 7, 7) << 11);
            let kind = match funct3 {
                0 => BrKind::Eq,
                1 => BrKind::Ne,
                4 => BrKind::Lt,
                5 => BrKind::Ge,
                6 => BrKind::Ltu,
                7 => BrKind::Geu,
                _ => return Err(bad("calc decode: branch funct3")),
            };
            Inst::Branch {
                kind,
                rs1,
                rs2,
                target: sext(imm, 12),
            }
        }
        0b0000011 => {
            let op = match funct3 {
                0 => LoadOp::Lb,
                1 => LoadOp::Lh,
                2 => LoadOp::Lw,
                3 => LoadOp::Ld,
                4 => LoadOp::Lbu,
                5 => LoadOp::Lhu,
                6 => LoadOp::Lwu,
                _ => return Err(bad("calc decode: load funct3")),
            };
            Inst::Load {
                op,
                rd,
                rs1,
                imm: i_imm,
            }
        }
        0b0100011 => {
            let op = match funct3 {
                0 => StoreOp::Sb,
                1 => StoreOp::Sh,
                2 => StoreOp::Sw,
                3 => StoreOp::Sd,
                _ => return Err(bad("calc decode: store funct3")),
            };
            Inst::Store {
                op,
                rs1,
                rs2,
                imm: s_imm,
            }
        }
        0b0010011 => decode_op_imm(w, rd, rs1, rs2, funct3, i_imm)?,
        0b0011011 => decode_op_imm_32(w, rd, rs1, rs2, funct3, funct7, i_imm)?,
        0b0110011 => decode_op(rd, rs1, rs2, funct3, funct7)?,
        0b0111011 => decode_op_32(rd, rs1, rs2, funct3, funct7)?,
        0b0001111 => {
            // FENCE (base I): memory/ordering fences are no-ops on this
            // single-hart, in-memory machine; accepting them keeps rustc/LLVM
            // output friction-free. fence.i and other funct3 values stay
            // rejected (Zifencei is not whitelisted).
            if funct3 != 0 {
                return Err(bad("calc decode: fence funct3 not allowed"));
            }
            Inst::Fence
        }
        0b1110011 => match w {
            0x0000_0073 => Inst::Ecall,
            // ebreak, and the canonical unimp (csrrw x0, cycle, x0).
            0x0010_0073 | 0xC000_1073 => Inst::Trap,
            _ => return Err(bad("calc decode: system instruction not allowed")),
        },
        _ => return Err(bad("calc decode: opcode not in RV64IM whitelist")),
    };
    Ok((inst, 4))
}

fn decode_op_imm(
    w: u32,
    rd: u8,
    rs1: u8,
    rs2: u8,
    funct3: u32,
    i_imm: i64,
) -> Result<Inst, ItrErr> {
    Ok(match funct3 {
        0 => Inst::ImmAlu {
            op: ImmAluOp::Addi,
            rd,
            rs1,
            imm: i_imm,
        },
        2 => Inst::ImmAlu {
            op: ImmAluOp::Slti,
            rd,
            rs1,
            imm: i_imm,
        },
        3 => Inst::ImmAlu {
            op: ImmAluOp::Sltiu,
            rd,
            rs1,
            imm: i_imm,
        },
        4 => Inst::ImmAlu {
            op: ImmAluOp::Xori,
            rd,
            rs1,
            imm: i_imm,
        },
        6 => Inst::ImmAlu {
            op: ImmAluOp::Ori,
            rd,
            rs1,
            imm: i_imm,
        },
        7 => Inst::ImmAlu {
            op: ImmAluOp::Andi,
            rd,
            rs1,
            imm: i_imm,
        },
        1 => match bits(w, 31, 26) {
            0b000000 => Inst::ShiftImm {
                kind: ShiftKind::Sll,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
                word: false,
            },
            0b001010 => Inst::BitImm {
                op: BitImmOp::Set,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
            },
            0b010010 => Inst::BitImm {
                op: BitImmOp::Clr,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
            },
            0b011010 => Inst::BitImm {
                op: BitImmOp::Inv,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
            },
            // clz/ctz/cpop/sext.b/sext.h: funct7 == 0110000, selector in
            // the rs2 field.
            0b011000 if bits(w, 25, 25) == 0 => {
                let op = match rs2 {
                    0 => UnAluOp::Clz,
                    1 => UnAluOp::Ctz,
                    2 => UnAluOp::Cpop,
                    4 => UnAluOp::Sextb,
                    5 => UnAluOp::Sexth,
                    _ => return Err(bad("calc decode: zbb unary rs2 selector")),
                };
                Inst::UnAlu { op, rd, rs1 }
            }
            _ => return Err(bad("calc decode: slli/zbb-imm funct6")),
        },
        5 => match bits(w, 31, 26) {
            0b000000 => Inst::ShiftImm {
                kind: ShiftKind::Srl,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
                word: false,
            },
            0b010000 => Inst::ShiftImm {
                kind: ShiftKind::Sra,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
                word: false,
            },
            0b011000 => Inst::ShiftImm {
                kind: ShiftKind::Ror,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
                word: false,
            },
            // bexti: funct6 == 010010, 6-bit shamt
            0b010010 => Inst::BitImm {
                op: BitImmOp::Ext,
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
            },
            // orc.b: funct7 == 0010100, rs2 == 00111
            0b001010 if bits(w, 25, 25) == 0 && rs2 == 0b00111 => Inst::UnAlu {
                op: UnAluOp::Orcb,
                rd,
                rs1,
            },
            // rev8 (RV64): funct7 == 0110101, rs2 == 11000
            0b011010 if bits(w, 25, 25) == 1 && rs2 == 0b11000 => Inst::UnAlu {
                op: UnAluOp::Rev8,
                rd,
                rs1,
            },
            _ => return Err(bad("calc decode: srli/srai/rori funct6")),
        },
        _ => return Err(bad("calc decode: op-imm funct3")),
    })
}

fn decode_op_imm_32(
    w: u32,
    rd: u8,
    rs1: u8,
    rs2: u8,
    funct3: u32,
    funct7: u32,
    i_imm: i64,
) -> Result<Inst, ItrErr> {
    Ok(match funct3 {
        0 => Inst::ImmAlu {
            op: ImmAluOp::Addiw,
            rd,
            rs1,
            imm: i_imm,
        },
        1 => match bits(w, 31, 26) {
            // slliw: shamt is the 5-bit field (24:20); bit 25 belongs
            // to imm[11:5], which the spec requires to be zero —
            // SLLIW with imm[11:5] != 0 is RESERVED on RV64, so the
            // 6-bit-shamt view is rejected when bit 25 is set.
            0b000000 if bits(w, 25, 25) == 0 => Inst::ShiftImm {
                kind: ShiftKind::Sll,
                rd,
                rs1,
                shamt: bits(w, 24, 20) as u8,
                word: true,
            },
            // slli.uw: funct6 == 000010, 6-bit shamt
            0b000010 => Inst::Slliuw {
                rd,
                rs1,
                shamt: bits(w, 25, 20) as u8,
            },
            // clzw/ctzw/cpopw: funct7 == 0110000
            0b011000 if bits(w, 25, 25) == 0 => {
                let op = match rs2 {
                    0 => UnAluOp::Clzw,
                    1 => UnAluOp::Ctzw,
                    2 => UnAluOp::Cpopw,
                    _ => return Err(bad("calc decode: zbb unary-w rs2 selector")),
                };
                Inst::UnAlu { op, rd, rs1 }
            }
            _ => return Err(bad("calc decode: slliw/slliuw funct6")),
        },
        5 => match funct7 {
            0b0000000 => Inst::ShiftImm {
                kind: ShiftKind::Srl,
                rd,
                rs1,
                shamt: bits(w, 24, 20) as u8,
                word: true,
            },
            0b0100000 => Inst::ShiftImm {
                kind: ShiftKind::Sra,
                rd,
                rs1,
                shamt: bits(w, 24, 20) as u8,
                word: true,
            },
            // roriw: 5-bit shamt
            0b0110000 => Inst::ShiftImm {
                kind: ShiftKind::Ror,
                rd,
                rs1,
                shamt: bits(w, 24, 20) as u8,
                word: true,
            },
            _ => return Err(bad("calc decode: srliw/sraiw/roriw funct7")),
        },
        _ => return Err(bad("calc decode: op-imm-32 funct3")),
    })
}

fn decode_op(rd: u8, rs1: u8, rs2: u8, funct3: u32, funct7: u32) -> Result<Inst, ItrErr> {
    let register_pair = |op| Inst::RegAlu { op, rd, rs1, rs2 };
    // Recognize base and M operations first. The profile gate runs in decode_at.
    Ok(
        if let Some(op) = match (funct7, funct3) {
            (0b0000000, 0) => Some(RegAluOp::Add),
            (0b0000000, 1) => Some(RegAluOp::Sll),
            (0b0000000, 2) => Some(RegAluOp::Slt),
            (0b0000000, 3) => Some(RegAluOp::Sltu),
            (0b0000000, 4) => Some(RegAluOp::Xor),
            (0b0000000, 5) => Some(RegAluOp::Srl),
            (0b0000000, 6) => Some(RegAluOp::Or),
            (0b0000000, 7) => Some(RegAluOp::And),
            (0b0100000, 0) => Some(RegAluOp::Sub),
            (0b0100000, 5) => Some(RegAluOp::Sra),
            (0b0000001, 0) => Some(RegAluOp::Mul),
            (0b0000001, 1) => Some(RegAluOp::Mulh),
            (0b0000001, 2) => Some(RegAluOp::Mulhsu),
            (0b0000001, 3) => Some(RegAluOp::Mulhu),
            (0b0000001, 4) => Some(RegAluOp::Div),
            (0b0000001, 5) => Some(RegAluOp::Divu),
            (0b0000001, 6) => Some(RegAluOp::Rem),
            (0b0000001, 7) => Some(RegAluOp::Remu),
            _ => None,
        } {
            register_pair(op)
        } else {
            match (funct7, funct3) {
                (0b0100000, 0b100) => register_pair(RegAluOp::Xnor),
                (0b0100000, 0b110) => register_pair(RegAluOp::Orn),
                (0b0100000, 0b111) => register_pair(RegAluOp::Andn),
                (0b0110000, 0b001) => register_pair(RegAluOp::Rol),
                (0b0110000, 0b101) => register_pair(RegAluOp::Ror),
                (0b0000101, 0b001) => register_pair(RegAluOp::Clmul),
                (0b0000101, 0b010) => register_pair(RegAluOp::Clmulr),
                (0b0000101, 0b011) => register_pair(RegAluOp::Clmulh),
                (0b0000101, 0b100) => register_pair(RegAluOp::Min),
                (0b0000101, 0b101) => register_pair(RegAluOp::Minu),
                (0b0000101, 0b110) => register_pair(RegAluOp::Max),
                (0b0000101, 0b111) => register_pair(RegAluOp::Maxu),
                (0b0010000, 0b010) => register_pair(RegAluOp::Sh1add),
                (0b0010000, 0b100) => register_pair(RegAluOp::Sh2add),
                (0b0010000, 0b110) => register_pair(RegAluOp::Sh3add),
                (0b0100100, 0b001) => register_pair(RegAluOp::Bclr),
                (0b0100100, 0b101) => register_pair(RegAluOp::Bext),
                (0b0010100, 0b001) => register_pair(RegAluOp::Bset),
                (0b0110100, 0b001) => register_pair(RegAluOp::Binv),
                _ => return Err(bad("calc decode: op funct7/funct3")),
            }
        },
    )
}

fn decode_op_32(rd: u8, rs1: u8, rs2: u8, funct3: u32, funct7: u32) -> Result<Inst, ItrErr> {
    let register_pair = |op| Inst::RegAlu { op, rd, rs1, rs2 };
    // W forms of the base/M subset; B-extension W forms are distinct
    // ops and never pass through the W conversion.
    Ok(
        if let Some(op) = match (funct7, funct3) {
            (0b0000000, 0) => Some(RegAluOp::Add),
            (0b0000000, 1) => Some(RegAluOp::Sll),
            (0b0000000, 5) => Some(RegAluOp::Srl),
            (0b0100000, 0) => Some(RegAluOp::Sub),
            (0b0100000, 5) => Some(RegAluOp::Sra),
            (0b0000001, 0) => Some(RegAluOp::Mul),
            (0b0000001, 4) => Some(RegAluOp::Div),
            (0b0000001, 5) => Some(RegAluOp::Divu),
            (0b0000001, 6) => Some(RegAluOp::Rem),
            (0b0000001, 7) => Some(RegAluOp::Remu),
            _ => None,
        } {
            let op = match op {
                RegAluOp::Add => RegAluOp::Addw,
                RegAluOp::Sub => RegAluOp::Subw,
                RegAluOp::Sll => RegAluOp::Sllw,
                RegAluOp::Srl => RegAluOp::Srlw,
                RegAluOp::Sra => RegAluOp::Sraw,
                RegAluOp::Mul => RegAluOp::Mulw,
                RegAluOp::Div => RegAluOp::Divw,
                RegAluOp::Divu => RegAluOp::Divuw,
                RegAluOp::Rem => RegAluOp::Remw,
                RegAluOp::Remu => RegAluOp::Remuw,
                other => other,
            };
            register_pair(op)
        } else {
            match (funct7, funct3) {
                (0b0000100, 0b000) => register_pair(RegAluOp::Adduw),
                // zext.h (RV64): funct7 == 0000100, funct3 == 100, rs2
                // must be 0 (reserved otherwise). On RV64 zext.h lives
                // in OP-32, NOT OP: OP is the RV32I base register slot
                // where every instruction operates on full 64-bit
                // operands; a 16-bit zero-extension cannot be expressed
                // there (OP has no width convention). OP-32 is the
                // "32-bit world" slot — operands read as 32-bit values
                // and results sign-extend from bit 31 — and zext.h's
                // result (bits 15:0, always non-negative as a 32-bit
                // value) is invariant under that sign-extension. The
                // bitmanip spec therefore encodes RV64 zext.h as
                // 0111011 and reserves the RV32 form (0110011, used
                // only on RV32, which has no OP-32 slot) as illegal on
                // RV64. llvm-mc/spike/ckb-vm agree; cross-checked
                // against llvm-mc 18 (`zext.h x28, x5` => 0x0802CE3B).
                (0b0000100, 0b100) if rs2 == 0 => Inst::UnAlu {
                    op: UnAluOp::Zexth,
                    rd,
                    rs1,
                },
                (0b0010000, 0b010) => register_pair(RegAluOp::Sh1adduw),
                (0b0010000, 0b100) => register_pair(RegAluOp::Sh2adduw),
                (0b0010000, 0b110) => register_pair(RegAluOp::Sh3adduw),
                (0b0110000, 0b001) => register_pair(RegAluOp::Rolw),
                (0b0110000, 0b101) => register_pair(RegAluOp::Rorw),
                _ => return Err(bad("calc decode: op-32 funct7/funct3")),
            }
        },
    )
}

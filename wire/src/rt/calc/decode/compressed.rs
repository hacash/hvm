//! Expand each 16-bit RVC quadrant to common instructions.

use super::{bad, bits, sext};
use super::{BrKind, ImmAluOp, Inst, LoadOp, RegAluOp, ShiftKind, StoreOp};
use crate::rt::ItrErr;

pub(super) fn decode_rvc(h: u32) -> Result<(Inst, u32), ItrErr> {
    let op = h & 0b11;
    let funct3 = bits(h, 15, 13);
    let inst = match op {
        0b00 => quadrant_0(h, funct3)?,
        0b01 => quadrant_1(h, funct3)?,
        0b10 => quadrant_2(h, funct3)?,
        _ => unreachable!("compressed quadrants are 00/01/10"),
    };
    Ok((inst, 2))
}

/// Compact register loads, stores and stack-relative address generation.
fn quadrant_0(h: u32, funct3: u32) -> Result<Inst, ItrErr> {
    // CIW/CL/CS format: bits[4:2] select rd'/rs2' (+8), bits[9:7]
    // select the address register rs1' (+8).
    let rd = (bits(h, 4, 2) + 8) as u8;
    let rs1 = (bits(h, 9, 7) + 8) as u8;
    Ok(match funct3 {
        0 => {
            // C.ADDI4SPN
            let imm = (bits(h, 12, 11) << 4)
                | (bits(h, 10, 7) << 6)
                | (bits(h, 6, 6) << 2)
                | (bits(h, 5, 5) << 3);
            if imm == 0 {
                // All-zero halfword is c.unimp / reserved C.ADDI4SPN
                // imm=0. LLVM emits it on dead paths; treat as Trap
                // so an RVC image still verifies.
                Inst::Trap
            } else {
                Inst::ImmAlu {
                    op: ImmAluOp::Addi,
                    rd,
                    rs1: 2,
                    imm: imm as i64,
                }
            }
        }
        2 => {
            // C.LW
            let imm = (bits(h, 12, 10) << 3) | (bits(h, 6, 6) << 2) | (bits(h, 5, 5) << 6);
            Inst::Load {
                op: LoadOp::Lw,
                rd,
                rs1,
                imm: imm as i64,
            }
        }
        3 => {
            // C.LD
            let imm = (bits(h, 12, 10) << 3) | (bits(h, 6, 5) << 6);
            Inst::Load {
                op: LoadOp::Ld,
                rd,
                rs1,
                imm: imm as i64,
            }
        }
        6 => {
            // C.SW: rs2 field
            let rs2 = (bits(h, 4, 2) + 8) as u8;
            let imm = (bits(h, 12, 10) << 3) | (bits(h, 6, 6) << 2) | (bits(h, 5, 5) << 6);
            Inst::Store {
                op: StoreOp::Sw,
                rs1,
                rs2,
                imm: imm as i64,
            }
        }
        7 => {
            // C.SD
            let rs2 = (bits(h, 4, 2) + 8) as u8;
            let imm = (bits(h, 12, 10) << 3) | (bits(h, 6, 5) << 6);
            Inst::Store {
                op: StoreOp::Sd,
                rs1,
                rs2,
                imm: imm as i64,
            }
        }
        _ => return Err(bad("calc decode: quadrant-0 funct3 not allowed")),
    })
}

/// Immediate arithmetic, register arithmetic and relative control flow.
fn quadrant_1(h: u32, funct3: u32) -> Result<Inst, ItrErr> {
    let rd = bits(h, 11, 7) as u8;
    Ok(match funct3 {
        0 => {
            // C.ADDI / C.NOP
            let imm = sext((bits(h, 12, 12) << 5) | bits(h, 6, 2), 5);
            Inst::ImmAlu {
                op: ImmAluOp::Addi,
                rd,
                rs1: rd,
                imm,
            }
        }
        1 => {
            // C.ADDIW (RV64), rd != 0
            if rd == 0 {
                return Err(bad("calc decode: c.addiw rd=0 reserved"));
            }
            let imm = sext((bits(h, 12, 12) << 5) | bits(h, 6, 2), 5);
            Inst::ImmAlu {
                op: ImmAluOp::Addiw,
                rd,
                rs1: rd,
                imm,
            }
        }
        2 => {
            // C.LI
            let imm = sext((bits(h, 12, 12) << 5) | bits(h, 6, 2), 5);
            Inst::ImmAlu {
                op: ImmAluOp::Addi,
                rd,
                rs1: 0,
                imm,
            }
        }
        3 => {
            if rd == 2 {
                // C.ADDI16SP
                let imm = (bits(h, 12, 12) << 9)
                    | (bits(h, 6, 6) << 4)
                    | (bits(h, 5, 5) << 6)
                    | (bits(h, 4, 3) << 7)
                    | (bits(h, 2, 2) << 5);
                if imm == 0 {
                    return Err(bad("calc decode: c.addi16sp reserved imm 0"));
                }
                Inst::ImmAlu {
                    op: ImmAluOp::Addi,
                    rd: 2,
                    rs1: 2,
                    imm: sext(imm, 9),
                }
            } else {
                // C.LUI
                if rd == 0 {
                    return Err(bad("calc decode: c.lui rd=0 reserved"));
                }
                let v = sext((bits(h, 12, 12) << 5) | bits(h, 6, 2), 5) << 12;
                if v == 0 {
                    return Err(bad("calc decode: c.lui reserved imm 0"));
                }
                Inst::Lui { rd, val: v }
            }
        }
        4 => {
            let rd = (bits(h, 9, 7) + 8) as u8;
            match bits(h, 11, 10) {
                0 | 1 => {
                    // C.SRLI / C.SRAI (RV64: 6-bit shamt)
                    let kind = if bits(h, 11, 10) == 1 {
                        ShiftKind::Sra
                    } else {
                        ShiftKind::Srl
                    };
                    let shamt = (bits(h, 12, 12) << 5) | bits(h, 6, 2);
                    Inst::ShiftImm {
                        kind,
                        rd,
                        rs1: rd,
                        shamt: shamt as u8,
                        word: false,
                    }
                }
                2 => {
                    // C.ANDI
                    let imm = sext((bits(h, 12, 12) << 5) | bits(h, 6, 2), 5);
                    Inst::ImmAlu {
                        op: ImmAluOp::Andi,
                        rd,
                        rs1: rd,
                        imm,
                    }
                }
                _ => {
                    let rs2 = (bits(h, 4, 2) + 8) as u8;
                    match (bits(h, 12, 12), bits(h, 6, 5)) {
                        (0, 0) => Inst::RegAlu {
                            op: RegAluOp::Sub,
                            rd,
                            rs1: rd,
                            rs2,
                        },
                        (0, 1) => Inst::RegAlu {
                            op: RegAluOp::Xor,
                            rd,
                            rs1: rd,
                            rs2,
                        },
                        (0, 2) => Inst::RegAlu {
                            op: RegAluOp::Or,
                            rd,
                            rs1: rd,
                            rs2,
                        },
                        (0, 3) => Inst::RegAlu {
                            op: RegAluOp::And,
                            rd,
                            rs1: rd,
                            rs2,
                        },
                        (1, 0) => Inst::RegAlu {
                            op: RegAluOp::Subw,
                            rd,
                            rs1: rd,
                            rs2,
                        },
                        (1, 1) => Inst::RegAlu {
                            op: RegAluOp::Addw,
                            rd,
                            rs1: rd,
                            rs2,
                        },
                        _ => return Err(bad("calc decode: c.arith reserved")),
                    }
                }
            }
        }
        5 => {
            // C.J
            let off = (bits(h, 12, 12) << 11)
                | (bits(h, 11, 11) << 4)
                | (bits(h, 10, 9) << 8)
                | (bits(h, 8, 8) << 10)
                | (bits(h, 7, 7) << 6)
                | (bits(h, 6, 6) << 7)
                | (bits(h, 5, 3) << 1)
                | (bits(h, 2, 2) << 5);
            Inst::Jal {
                rd: 0,
                target: sext(off, 11),
            }
        }
        6 | 7 => {
            // C.BEQZ / C.BNEZ
            let rs1 = (bits(h, 9, 7) + 8) as u8;
            let off = (bits(h, 12, 12) << 8)
                | (bits(h, 11, 10) << 3)
                | (bits(h, 6, 5) << 6)
                | (bits(h, 4, 3) << 1)
                | (bits(h, 2, 2) << 5);
            Inst::Branch {
                kind: if funct3 == 6 { BrKind::Eq } else { BrKind::Ne },
                rs1,
                rs2: 0,
                target: sext(off, 8),
            }
        }
        _ => unreachable!(),
    })
}

/// Stack loads/stores, shifts, register moves, indirect jumps and traps.
fn quadrant_2(h: u32, funct3: u32) -> Result<Inst, ItrErr> {
    let rd = bits(h, 11, 7) as u8;
    Ok(match funct3 {
        0 => {
            // C.SLLI (RV64: 6-bit shamt)
            let shamt = (bits(h, 12, 12) << 5) | bits(h, 6, 2);
            Inst::ShiftImm {
                kind: ShiftKind::Sll,
                rd,
                rs1: rd,
                shamt: shamt as u8,
                word: false,
            }
        }
        2 => {
            // C.LWSP
            if rd == 0 {
                return Err(bad("calc decode: c.lwsp rd=0 reserved"));
            }
            let imm = (bits(h, 12, 12) << 5) | (bits(h, 6, 4) << 2) | (bits(h, 3, 2) << 6);
            Inst::Load {
                op: LoadOp::Lw,
                rd,
                rs1: 2,
                imm: imm as i64,
            }
        }
        3 => {
            // C.LDSP
            if rd == 0 {
                return Err(bad("calc decode: c.ldsp rd=0 reserved"));
            }
            let imm = (bits(h, 12, 12) << 5) | (bits(h, 6, 5) << 3) | (bits(h, 4, 2) << 6);
            Inst::Load {
                op: LoadOp::Ld,
                rd,
                rs1: 2,
                imm: imm as i64,
            }
        }
        4 => {
            let rs2 = bits(h, 6, 2) as u8;
            if bits(h, 12, 12) == 0 {
                if rs2 == 0 {
                    if rd == 0 {
                        // C.JR with rs1=0 is reserved (this is not
                        // C.EBREAK; that has bit 12 set).
                        return Err(bad("calc decode: c.jr rs1=0 reserved"));
                    }
                    // C.JR
                    Inst::Jalr {
                        rd: 0,
                        rs1: rd,
                        imm: 0,
                    }
                } else {
                    // C.MV (rd=0 form is a HINT; executes as add x0)
                    Inst::RegAlu {
                        op: RegAluOp::Add,
                        rd,
                        rs1: 0,
                        rs2,
                    }
                }
            } else if rs2 == 0 {
                if rd == 0 {
                    // C.EBREAK: same 1-cycle trap as 32-bit ebreak.
                    Inst::Trap
                } else {
                    // C.JALR
                    Inst::Jalr {
                        rd: 1,
                        rs1: rd,
                        imm: 0,
                    }
                }
            } else {
                // C.ADD
                Inst::RegAlu {
                    op: RegAluOp::Add,
                    rd,
                    rs1: rd,
                    rs2,
                }
            }
        }
        6 => {
            // C.SWSP
            let rs2 = bits(h, 6, 2) as u8;
            let imm = (bits(h, 12, 9) << 2) | (bits(h, 8, 7) << 6);
            Inst::Store {
                op: StoreOp::Sw,
                rs1: 2,
                rs2,
                imm: imm as i64,
            }
        }
        7 => {
            // C.SDSP
            let rs2 = bits(h, 6, 2) as u8;
            let imm = (bits(h, 12, 10) << 3) | (bits(h, 9, 7) << 6);
            Inst::Store {
                op: StoreOp::Sd,
                rs1: 2,
                rs2,
                imm: imm as i64,
            }
        }
        _ => return Err(bad("calc decode: quadrant-2 funct3 not allowed")),
    })
}

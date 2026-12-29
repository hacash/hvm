//! Consensus cycle costs by instruction class.

use super::{Inst, RegAluOp};

/// Static cycle weights. A single table serves every profile: repricing a
/// profile after activation would change the gas of already-deployed
/// containers, so any future price change may only attach a new table to a
/// NEW profile value, never reprice 0..=3.
#[derive(Debug, Clone, Copy)]
pub struct InstWeights {
    pub alu: u64,
    pub load_store: u64,
    pub mul: u64,
    pub div: u64,
    pub clmul: u64,
    pub ecall_base: u64,
}

/// The static cycle table. ALU, branches, jumps and FENCE cost 1; loads and
/// stores 2; the MUL family 3; DIV/REM 12. clmul is priced at 24 — a
/// 64-iteration carryless loop in software is priced by actual host work,
/// above the DIV/REM weight (CKB-VM charges 1 for it; that is their pricing
/// pitfall, not a rule to copy). Every other whitelisted B instruction is a
/// single ALU pass (1 cycle, matching the CKB-VM table).
pub const WEIGHTS: InstWeights = InstWeights {
    alu: 1,
    load_store: 2,
    mul: 3,
    div: 12,
    clmul: 24,
    ecall_base: 1,
};

/// Static cycle cost; ecall is priced at runtime by hash kind (plus
/// `ecall_base`).
pub fn inst_cycles(inst: &Inst) -> u64 {
    let w = &WEIGHTS;
    match inst {
        Inst::Lui { .. }
        | Inst::Auipc { .. }
        | Inst::Jal { .. }
        | Inst::Jalr { .. }
        | Inst::Branch { .. }
        | Inst::ImmAlu { .. }
        | Inst::ShiftImm { .. }
        | Inst::RegAlu { .. } => match inst {
            Inst::RegAlu { op, .. } => match op {
                RegAluOp::Mul
                | RegAluOp::Mulh
                | RegAluOp::Mulhsu
                | RegAluOp::Mulhu
                | RegAluOp::Mulw => w.mul,
                RegAluOp::Div
                | RegAluOp::Divu
                | RegAluOp::Rem
                | RegAluOp::Remu
                | RegAluOp::Divw
                | RegAluOp::Divuw
                | RegAluOp::Remw
                | RegAluOp::Remuw => w.div,
                RegAluOp::Clmul | RegAluOp::Clmulh | RegAluOp::Clmulr => w.clmul,
                _ => w.alu,
            },
            _ => w.alu,
        },
        Inst::UnAlu { .. }
        | Inst::BitImm { .. }
        | Inst::Slliuw { .. }
        | Inst::Fence
        | Inst::Trap => w.alu,
        Inst::Load { .. } | Inst::Store { .. } => w.load_store,
        Inst::Ecall => w.ecall_base,
    }
}

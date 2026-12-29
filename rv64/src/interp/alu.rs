//! Arithmetic semantics for register-register instructions.

use crate::rt::calc::decode::RegAluOp;

/// Test-visible wrapper over the (private) ALU semantics.
#[doc(hidden)]
pub fn reg_alu_test(op: RegAluOp, a: u64, b: u64) -> u64 {
    reg_alu(op, a, b)
}

#[inline(always)]
pub(super) fn reg_alu(op: RegAluOp, a: u64, b: u64) -> u64 {
    match op {
        RegAluOp::Add => a.wrapping_add(b),
        RegAluOp::Sub => a.wrapping_sub(b),
        RegAluOp::Sll => a << (b & 63),
        RegAluOp::Slt => ((a as i64) < (b as i64)) as u64,
        RegAluOp::Sltu => (a < b) as u64,
        RegAluOp::Xor => a ^ b,
        RegAluOp::Srl => a >> (b & 63),
        RegAluOp::Sra => ((a as i64) >> (b & 63)) as u64,
        RegAluOp::Or => a | b,
        RegAluOp::And => a & b,
        RegAluOp::Mul => a.wrapping_mul(b),
        RegAluOp::Mulh => (((a as i64 as i128) * (b as i64 as i128)) >> 64) as u128 as u64,
        RegAluOp::Mulhsu => {
            // signed(a) * unsigned(b): widen both to i128 (b zero-extends)
            let prod = ((a as i64 as i128) * (b as i128)) >> 64;
            prod as u64
        }
        RegAluOp::Mulhu => (((a as u128) * (b as u128)) >> 64) as u64,
        RegAluOp::Div => {
            if b == 0 {
                u64::MAX
            } else if a == i64::MIN as u64 && b == u64::MAX {
                a
            } else {
                ((a as i64) / (b as i64)) as u64
            }
        }
        RegAluOp::Divu => {
            if b == 0 {
                u64::MAX
            } else {
                a / b
            }
        }
        RegAluOp::Rem => {
            if b == 0 {
                a
            } else if a == i64::MIN as u64 && b == u64::MAX {
                0
            } else {
                ((a as i64) % (b as i64)) as u64
            }
        }
        RegAluOp::Remu => {
            if b == 0 {
                a
            } else {
                a % b
            }
        }
        RegAluOp::Addw => sext32_(a.wrapping_add(b)),
        RegAluOp::Subw => sext32_(a.wrapping_sub(b)),
        RegAluOp::Sllw => sext32_(a << (b & 31)),
        RegAluOp::Srlw => sext32_(((a as u32) >> (b & 31)) as u64),
        RegAluOp::Sraw => sext32_(((a as i32) >> (b & 31)) as u64),
        RegAluOp::Mulw => sext32_(a.wrapping_mul(b)),
        // W-form div by zero yields 32-bit -1 (0xFFFFFFFF), which sign
        // extends to all-ones in the 64-bit register.
        RegAluOp::Divw => {
            if (b as u32) == 0 {
                u64::MAX
            } else {
                // wrapping: MIN32 / -1 overflows i32 division (Rust panics);
                // RISC-V defines the quotient as MIN32.
                sext32_((a as u32 as i32).wrapping_div(b as u32 as i32) as u64)
            }
        }
        RegAluOp::Divuw => {
            if (b as u32) == 0 {
                u64::MAX
            } else {
                sext32_(((a as u32) / (b as u32)) as u64)
            }
        }
        RegAluOp::Remw => {
            if (b as u32) == 0 {
                sext32_(a)
            } else {
                // wrapping: MIN32 % -1 overflows i32 remainder (Rust panics);
                // RISC-V defines the remainder as 0.
                sext32_((a as u32 as i32).wrapping_rem(b as u32 as i32) as u64)
            }
        }
        RegAluOp::Remuw => {
            if (b as u32) == 0 {
                sext32_(a)
            } else {
                sext32_(((a as u32) % (b as u32)) as u64)
            }
        }
        // ---- Zbb / Zbc ----
        RegAluOp::Adduw => (a as u32 as u64).wrapping_add(b),
        RegAluOp::Sh1add => (a << 1).wrapping_add(b),
        RegAluOp::Sh2add => (a << 2).wrapping_add(b),
        RegAluOp::Sh3add => (a << 3).wrapping_add(b),
        RegAluOp::Sh1adduw => ((a as u32 as u64) << 1).wrapping_add(b),
        RegAluOp::Sh2adduw => ((a as u32 as u64) << 2).wrapping_add(b),
        RegAluOp::Sh3adduw => ((a as u32 as u64) << 3).wrapping_add(b),
        RegAluOp::Andn => a & !b,
        RegAluOp::Orn => a | !b,
        RegAluOp::Xnor => !(a ^ b),
        RegAluOp::Rol => a.rotate_left((b & 63) as u32),
        RegAluOp::Ror => a.rotate_right((b & 63) as u32),
        RegAluOp::Rolw => sext32_((a as u32).rotate_left((b & 31) as u32) as u64),
        RegAluOp::Rorw => sext32_((a as u32).rotate_right((b & 31) as u32) as u64),
        RegAluOp::Min => (a as i64).min(b as i64) as u64,
        RegAluOp::Minu => a.min(b),
        RegAluOp::Max => (a as i64).max(b as i64) as u64,
        RegAluOp::Maxu => a.max(b),
        RegAluOp::Bset => a | (1u64 << (b & 63)),
        RegAluOp::Bclr => a & !(1u64 << (b & 63)),
        RegAluOp::Binv => a ^ (1u64 << (b & 63)),
        RegAluOp::Bext => (a >> (b & 63)) & 1,
        RegAluOp::Clmul => clmul128(a, b) as u64,
        RegAluOp::Clmulh => (clmul128(a, b) >> 64) as u64,
        RegAluOp::Clmulr => (clmul128(a, b) >> 63) as u64,
    }
}

/// Carryless multiply: full 127-bit product. clmul/clmulh/clmulr select the
/// low 64 bits, the high 64 bits, and bits [63..127) respectively.
#[inline(always)]
fn clmul128(a: u64, b: u64) -> u128 {
    let mut p: u128 = 0;
    for i in 0..64 {
        if (b >> i) & 1 == 1 {
            p ^= (a as u128) << i;
        }
    }
    p
}

#[inline(always)]
pub(super) fn sext32_(v: u64) -> u64 {
    (v as u32 as i32) as i64 as u64
}

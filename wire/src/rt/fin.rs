//! FIN fixed-point kernel catalog (old `vm/src/rt/fin.rs`): the round
//! policies, the kernel set and the per-family sub-id table. CONSENSUS
//! WIRE: admission verifies the sub id against the EXACT table (the E-T5
//! placeholder accepted any `sub <= 15` per family), and the interpreter
//! charges through the same rows.

use super::bytecode::Bytecode;
use super::error::{itr_err_fmt, ItrErr, ItrErrCode, VmrtErr, VmrtRes};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinRoundPolicy {
    Exact,
    Floor,
    Ceil,
    HalfUp,
    HalfEven,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinKernel {
    Div,
    MulDiv,
    SqrtMul,
    Quantize,
    DevScaled,
    ScaledDiv,
    ScaledAdd,
    ScaledSub,
    MulShr,
    MulDivDenAdd,
    MulDivDenSub,
    MulAddDiv,
    MulSubDiv,
    Mul3Div,
    SatAdd,
    SatSub,
    Wavg2,
    Lerp,
    AbsDiffLte,
    WithinBps,
    CrossLte,
    CrossGte,
    CrossEq,
    RPow,
    U64Mad,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FinSpec {
    pub family: Bytecode,
    pub id: u8,
    pub name: &'static str,
    pub kernel: FinKernel,
    pub round: Option<FinRoundPolicy>,
}

impl FinSpec {
    #[inline(always)]
    pub fn argc(self) -> VmrtRes<u8> {
        fin_family_argc(self.family)
    }

    #[inline(always)]
    pub fn round_or_exact(self) -> FinRoundPolicy {
        self.round.unwrap_or(FinRoundPolicy::Exact)
    }
}

macro_rules! fin_spec {
    ($family:expr, $id:literal, $name:literal, $kernel:expr, $round:expr) => {
        FinSpec {
            family: $family,
            id: $id,
            name: $name,
            kernel: $kernel,
            round: Some($round),
        }
    };
    ($family:expr, $id:literal, $name:literal, $kernel:expr) => {
        FinSpec {
            family: $family,
            id: $id,
            name: $name,
            kernel: $kernel,
            round: None,
        }
    };
}

use FinKernel::*;
use FinRoundPolicy::*;

const FIN_SPECS: &[FinSpec] = &[
    fin_spec!(Bytecode::FIN2, 0, "div_exact", Div, Exact),
    fin_spec!(Bytecode::FIN2, 1, "div_floor", Div, Floor),
    fin_spec!(Bytecode::FIN2, 2, "div_ceil", Div, Ceil),
    fin_spec!(Bytecode::FIN2, 3, "div_half_up", Div, HalfUp),
    fin_spec!(Bytecode::FIN2, 4, "div_half_even", Div, HalfEven),
    fin_spec!(Bytecode::FIN2, 5, "sqrt_mul_floor", SqrtMul, Floor),
    fin_spec!(Bytecode::FIN2, 6, "sqrt_mul_ceil", SqrtMul, Ceil),
    fin_spec!(Bytecode::FIN2, 7, "quantize_floor", Quantize, Floor),
    fin_spec!(Bytecode::FIN2, 8, "quantize_ceil", Quantize, Ceil),
    fin_spec!(Bytecode::FIN2, 9, "sat_add", SatAdd),
    fin_spec!(Bytecode::FIN2, 10, "sat_sub", SatSub),
    fin_spec!(Bytecode::FIN3, 0, "mul_div_exact", MulDiv, Exact),
    fin_spec!(Bytecode::FIN3, 1, "mul_div_floor", MulDiv, Floor),
    fin_spec!(Bytecode::FIN3, 2, "mul_div_ceil", MulDiv, Ceil),
    fin_spec!(Bytecode::FIN3, 3, "mul_div_half_up", MulDiv, HalfUp),
    fin_spec!(Bytecode::FIN3, 4, "mul_div_half_even", MulDiv, HalfEven),
    fin_spec!(Bytecode::FIN3, 5, "dev_scaled_floor", DevScaled, Floor),
    fin_spec!(Bytecode::FIN3, 6, "dev_scaled_ceil", DevScaled, Ceil),
    fin_spec!(
        Bytecode::FIN3,
        7,
        "dev_scaled_half_even",
        DevScaled,
        HalfEven
    ),
    fin_spec!(Bytecode::FIN3, 8, "scaled_div_floor", ScaledDiv, Floor),
    fin_spec!(Bytecode::FIN3, 9, "scaled_div_ceil", ScaledDiv, Ceil),
    fin_spec!(Bytecode::FIN3, 10, "scaled_div_half_up", ScaledDiv, HalfUp),
    fin_spec!(
        Bytecode::FIN3,
        11,
        "scaled_div_half_even",
        ScaledDiv,
        HalfEven
    ),
    fin_spec!(Bytecode::FIN3, 12, "mul_shr_floor", MulShr, Floor),
    fin_spec!(Bytecode::FIN3, 13, "mul_shr_ceil", MulShr, Ceil),
    fin_spec!(Bytecode::FIN3, 14, "scaled_add_floor", ScaledAdd, Floor),
    fin_spec!(Bytecode::FIN3, 15, "scaled_add_ceil", ScaledAdd, Ceil),
    fin_spec!(Bytecode::FIN3, 16, "scaled_sub_floor", ScaledSub, Floor),
    fin_spec!(Bytecode::FIN3, 17, "scaled_sub_ceil", ScaledSub, Ceil),
    // base + index * stride, computed wide. The result width is the base (first
    // argument): pass a u64 base when the sum must occupy a full u64.
    fin_spec!(Bytecode::FIN3, 22, "u64_mad", U64Mad),
    fin_spec!(
        Bytecode::FIN3,
        18,
        "mul_div_den_add_floor",
        MulDivDenAdd,
        Floor
    ),
    fin_spec!(
        Bytecode::FIN3,
        19,
        "mul_div_den_add_ceil",
        MulDivDenAdd,
        Ceil
    ),
    fin_spec!(
        Bytecode::FIN3,
        20,
        "mul_div_den_sub_floor",
        MulDivDenSub,
        Floor
    ),
    fin_spec!(
        Bytecode::FIN3,
        21,
        "mul_div_den_sub_ceil",
        MulDivDenSub,
        Ceil
    ),
    fin_spec!(Bytecode::FIN4, 0, "mul_add_div_exact", MulAddDiv, Exact),
    fin_spec!(Bytecode::FIN4, 1, "mul_add_div_floor", MulAddDiv, Floor),
    fin_spec!(Bytecode::FIN4, 2, "mul_add_div_ceil", MulAddDiv, Ceil),
    fin_spec!(Bytecode::FIN4, 3, "mul_add_div_half_up", MulAddDiv, HalfUp),
    fin_spec!(
        Bytecode::FIN4,
        4,
        "mul_add_div_half_even",
        MulAddDiv,
        HalfEven
    ),
    fin_spec!(Bytecode::FIN4, 5, "mul_sub_div_exact", MulSubDiv, Exact),
    fin_spec!(Bytecode::FIN4, 6, "mul_sub_div_floor", MulSubDiv, Floor),
    fin_spec!(Bytecode::FIN4, 7, "mul_sub_div_ceil", MulSubDiv, Ceil),
    fin_spec!(Bytecode::FIN4, 8, "mul_sub_div_half_up", MulSubDiv, HalfUp),
    fin_spec!(
        Bytecode::FIN4,
        9,
        "mul_sub_div_half_even",
        MulSubDiv,
        HalfEven
    ),
    fin_spec!(Bytecode::FIN4, 10, "mul3_div_exact", Mul3Div, Exact),
    fin_spec!(Bytecode::FIN4, 11, "mul3_div_floor", Mul3Div, Floor),
    fin_spec!(Bytecode::FIN4, 12, "mul3_div_ceil", Mul3Div, Ceil),
    fin_spec!(Bytecode::FIN4, 13, "mul3_div_half_up", Mul3Div, HalfUp),
    fin_spec!(Bytecode::FIN4, 14, "mul3_div_half_even", Mul3Div, HalfEven),
    fin_spec!(Bytecode::FIN4, 15, "wavg2_exact", Wavg2, Exact),
    fin_spec!(Bytecode::FIN4, 16, "wavg2_floor", Wavg2, Floor),
    fin_spec!(Bytecode::FIN4, 17, "wavg2_ceil", Wavg2, Ceil),
    fin_spec!(Bytecode::FIN4, 18, "wavg2_half_up", Wavg2, HalfUp),
    fin_spec!(Bytecode::FIN4, 19, "wavg2_half_even", Wavg2, HalfEven),
    fin_spec!(Bytecode::FIN4, 20, "lerp_exact", Lerp, Exact),
    fin_spec!(Bytecode::FIN4, 21, "lerp_floor", Lerp, Floor),
    fin_spec!(Bytecode::FIN4, 22, "lerp_ceil", Lerp, Ceil),
    fin_spec!(Bytecode::FIN4, 23, "lerp_half_up", Lerp, HalfUp),
    fin_spec!(Bytecode::FIN4, 24, "lerp_half_even", Lerp, HalfEven),
    fin_spec!(Bytecode::FINP3, 0, "abs_diff_lte", AbsDiffLte),
    fin_spec!(Bytecode::FINP4, 0, "within_bps", WithinBps),
    fin_spec!(Bytecode::FINP4, 1, "cross_lte", CrossLte),
    fin_spec!(Bytecode::FINP4, 2, "cross_gte", CrossGte),
    fin_spec!(Bytecode::FINP4, 3, "cross_eq", CrossEq),
    fin_spec!(Bytecode::FINPOW3, 0, "rpow_half_up", RPow, HalfUp),
];

#[inline(always)]
pub fn is_fin_family(family: Bytecode) -> bool {
    matches!(
        family,
        Bytecode::FIN2
            | Bytecode::FIN3
            | Bytecode::FIN4
            | Bytecode::FINP3
            | Bytecode::FINP4
            | Bytecode::FINPOW3
    )
}

pub fn fin_family_argc(family: Bytecode) -> VmrtRes<u8> {
    match family {
        Bytecode::FIN2 => Ok(2),
        Bytecode::FIN3 | Bytecode::FINP3 | Bytecode::FINPOW3 => Ok(3),
        Bytecode::FIN4 | Bytecode::FINP4 => Ok(4),
        _ => itr_err_fmt!(
            ItrErrCode::InstParamsErr,
            "not a fin family opcode: {:?}",
            family
        ),
    }
}

pub fn fin_spec_lookup(family: Bytecode, id: u8) -> VmrtRes<FinSpec> {
    fin_specs()
        .iter()
        .copied()
        .find(|spec| spec.family == family && spec.id == id)
        .ok_or_else(|| {
            ItrErr::new(
                ItrErrCode::InstParamsErr,
                &format!("unknown fin registry entry {:?}/{}", family, id),
            )
        })
}

pub fn fin_specs() -> &'static [FinSpec] {
    FIN_SPECS
}

pub fn verify_fin_runtime_supported(family: Bytecode, id: u8) -> VmrtErr {
    let _ = fin_spec_lookup(family, id)?;
    Ok(())
}

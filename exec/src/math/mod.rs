//! Checked integer arithmetic shared by instructions and financial operations.

pub(crate) use scalar::{
    cast_uint_like_sample, check_tip, check_tip3, check_tip4, require_nonzero_u128,
};
pub use scalar::{
    checked_binary, clamp_checked, dec_checked, inc_checked, sqrt_floor_checked, sqrt_up_checked,
};
pub use wide::{add_mod_u128, mul_mod_u128, mul_xy_addsub_z_fit_u128};
pub use wide::{
    add_u256, add_u256_u128, cmp_u256, div_u256_by_u128_to_u128, div_u256_by_u129_to_u128,
    mul_wide_u128, sub_u256_u128,
};
pub(crate) use wide::{mul_u256_u128_to_u256_checked, shr_u256_to_u128};

pub(crate) mod scalar;
pub(crate) mod wide;

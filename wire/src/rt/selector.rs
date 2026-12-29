//! Fixed-size function selectors shared by wire tools and programs.
use super::error::{itr_err_fmt, ItrErrCode, VmrtRes};
/// Old `FN_SIGN_WIDTH` / `FnSign`.
pub const FN_SIGN_WIDTH: usize = 4;
pub type FnSign = [u8; FN_SIGN_WIDTH];

/// Function name -> selector (old `calc_func_sign`): first 4 bytes of the
/// sha3-256 of the name.
pub fn calc_func_sign(name: &str) -> FnSign {
    let hash = sys::calculate_hash(name.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

/// Validated signature slice (old `checked_func_sign`).
pub fn checked_func_sign(s: &[u8]) -> VmrtRes<FnSign> {
    if s.len() != FN_SIGN_WIDTH {
        return itr_err_fmt!(ItrErrCode::CastParamFail, "fn signature size invalid");
    }
    Ok([s[0], s[1], s[2], s[3]])
}

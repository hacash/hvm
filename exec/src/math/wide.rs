//! Wide intermediates for checked multiplication, division and modular arithmetic.

use vmwire::rt::ItrErr;

pub fn mul_wide_u128(a: u128, b: u128) -> (u128, u128) {
    // 128x128 -> 256: split into 64-bit halves.
    let (a_hi, a_lo) = (a >> 64, a & u64::MAX as u128);
    let (b_hi, b_lo) = (b >> 64, b & u64::MAX as u128);
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let mid = (ll >> 64) + (lh & u64::MAX as u128) + (hl & u64::MAX as u128);
    let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
    let lo = ((mid & u64::MAX as u128) << 64) | (ll & u64::MAX as u128);
    (hi, lo)
}

pub fn add_u256_u128(hi: u128, lo: u128, add: u128) -> Option<(u128, u128)> {
    let (lo, carry) = lo.overflowing_add(add);
    Some((hi.checked_add(carry as u128)?, lo))
}

pub fn sub_u256_u128(hi: u128, lo: u128, sub: u128) -> Option<(u128, u128)> {
    let (lo, borrow) = lo.overflowing_sub(sub);
    Some((hi.checked_sub(borrow as u128)?, lo))
}

#[inline(always)]
fn low_bits_mask(bits: u32) -> u128 {
    match bits {
        0 => 0,
        128.. => u128::MAX,
        _ => (1u128 << bits) - 1,
    }
}

pub fn cmp_u256(ahi: u128, alo: u128, bhi: u128, blo: u128) -> std::cmp::Ordering {
    ahi.cmp(&bhi).then(alo.cmp(&blo))
}

pub(crate) fn shr_u256_to_u128(hi: u128, lo: u128, shift: u32) -> Option<(u128, bool)> {
    match shift {
        0 => {
            if hi == 0 {
                Some((lo, false))
            } else {
                None
            }
        }
        1..=127 => {
            if hi >> shift != 0 {
                return None;
            }
            let out = (hi << (128 - shift)) | (lo >> shift);
            let dropped = lo & low_bits_mask(shift) != 0;
            Some((out, dropped))
        }
        128 => Some((hi, lo != 0)),
        129..=255 => {
            let rhs = shift - 128;
            let out = hi >> rhs;
            let dropped = lo != 0 || hi & low_bits_mask(rhs) != 0;
            Some((out, dropped))
        }
        _ => None,
    }
}

pub(crate) fn mul_u256_u128_to_u256_checked(hi: u128, lo: u128, mul: u128) -> Option<(u128, u128)> {
    let (lo_hi, lo_lo) = mul_wide_u128(lo, mul);
    let (hi_hi, hi_lo) = mul_wide_u128(hi, mul);
    if hi_hi != 0 {
        return None;
    }
    let out_hi = hi_lo.checked_add(lo_hi)?;
    Some((out_hi, lo_lo))
}

pub fn add_u256(ahi: u128, alo: u128, bhi: u128, blo: u128) -> Option<(u128, u128)> {
    let (lo, carry) = alo.overflowing_add(blo);
    let hi = ahi.checked_add(bhi)?.checked_add(carry as u128)?;
    Some((hi, lo))
}

pub(crate) fn sub_u256(ahi: u128, alo: u128, bhi: u128, blo: u128) -> Option<(u128, u128)> {
    let (lo, borrow) = alo.overflowing_sub(blo);
    let hi = ahi.checked_sub(bhi)?.checked_sub(borrow as u128)?;
    Some((hi, lo))
}

pub fn div_u256_by_u128_to_u128(hi: u128, lo: u128, d: u128) -> Option<(u128, u128)> {
    if d == 0 || hi >= d {
        return None;
    }
    let mut rem = hi;
    let mut quo = 0u128;
    for shift in (0..128).rev() {
        let carry = rem >> 127;
        rem = (rem << 1) | ((lo >> shift) & 1);
        if carry != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            quo |= 1u128 << shift;
        }
    }
    Some((quo, rem))
}

pub fn div_u256_by_u129_to_u128(
    n_hi: u128,
    n_lo: u128,
    d_hi: u128,
    d_lo: u128,
) -> Option<(u128, u128, u128)> {
    if d_hi > 1 || (d_hi == 0 && d_lo == 0) {
        return None;
    }
    if d_hi == 0 {
        let (quo, rem) = div_u256_by_u128_to_u128(n_hi, n_lo, d_lo)?;
        return Some((quo, 0, rem));
    }
    let mut quo = 0u128;
    let mut rem_hi = 0u128;
    let mut rem_lo = 0u128;
    for shift in (0..256).rev() {
        let next_bit = if shift >= 128 {
            (n_hi >> (shift - 128)) & 1
        } else {
            (n_lo >> shift) & 1
        };
        let carry = rem_lo >> 127;
        rem_hi = (rem_hi << 1) | carry;
        rem_lo = (rem_lo << 1) | next_bit;
        if cmp_u256(rem_hi, rem_lo, d_hi, d_lo).is_ge() {
            let (new_hi, new_lo) = sub_u256(rem_hi, rem_lo, d_hi, d_lo)?;
            rem_hi = new_hi;
            rem_lo = new_lo;
            if shift >= 128 {
                return None;
            }
            quo |= 1u128 << shift;
        }
    }
    Some((quo, rem_hi, rem_lo))
}

pub fn add_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let lhs = a % m;
    let rhs = b % m;
    let gap = m - rhs;
    if lhs >= gap {
        lhs - gap
    } else {
        lhs + rhs
    }
}

pub fn mul_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let mut lhs = a % m;
    let mut rhs = b % m;
    let mut out = 0u128;
    while rhs != 0 {
        if rhs & 1 == 1 {
            out = add_mod_u128(out, lhs, m);
        }
        rhs >>= 1;
        if rhs != 0 {
            lhs = add_mod_u128(lhs, lhs, m);
        }
    }
    out
}

pub fn mul_xy_addsub_z_fit_u128(
    x: u128,
    y: u128,
    z: u128,
    add_z: bool,
    err: impl Fn() -> ItrErr,
) -> vmwire::rt::VmrtRes<u128> {
    let (hi, lo) = mul_wide_u128(x, y);
    let (hi, lo) = if add_z {
        add_u256_u128(hi, lo, z).ok_or_else(&err)?
    } else {
        sub_u256_u128(hi, lo, z).ok_or_else(&err)?
    };
    if hi != 0 {
        return Err(err());
    }
    Ok(lo)
}

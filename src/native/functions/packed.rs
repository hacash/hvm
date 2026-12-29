//! Dispatch NTFUNC with structured arguments and dynamic gas charges.

use super::arguments::{
    func_address, func_argv, func_bytes, func_u128, func_u64, func_u8, packed_single,
};
use super::ascii::ascii_validate_transform;
use super::assets::{
    asset_meta_fields, asset_meta_require, check_hacd_wire, exact_unit, fee_add_bps_ceil,
    hac_from_parts, pack_asset, pack_fungible_amount, unit_and_amount,
};
use super::crypto::{p256_verify, secp256k1_recover, verify_signature};
use super::decimal::ascii_u128_dec_unit;
use super::flat_kv::ascii_parse_flat_kv;
use super::gas::{finish_ntfunc_with_extra, ntfunc_dynamic_gas};
use super::itr_unpack;
use super::merkle::{merkle_multi_root, merkle_root};
use super::wire::{
    address_ptr, buf_address, buf_read_be, buf_scan_u32, check_addr_set, patches, u64_to_fold64,
};
use field::Encode as _;
use field::UNIT_ZHU;
use hvm_address::VmPolicyExt as _;
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::{TupleItem, Value};
use vmwire::rt::{itr_err_fmt, NativeArgvPack, NativeFnEnv, NativeFunc, VmrtRes};

/// The NTFUNC `Packed` face: the argv slot is structured Values.
pub fn call_ntfunc_packed(env: NativeFnEnv<'_>, idx: u8, argv: Value) -> VmrtRes<(Value, i64)> {
    let cty = NativeFunc::try_from_u8(idx)?;
    if cty.argv_pack_of() != NativeArgvPack::Packed {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "native func {} requires concat argv",
            cty.name()
        );
    }
    let dynamic_gas = ntfunc_dynamic_gas(cty, &argv);
    let r = match cty {
        NativeFunc::verify_signature => verify_signature(env, argv)?,
        NativeFunc::p256_verify => p256_verify(env, argv)?,
        NativeFunc::secp256k1_recover => secp256k1_recover(env, argv)?,
        NativeFunc::merkle_root => merkle_root(env, argv)?,
        NativeFunc::merkle_multi_root => merkle_multi_root(env, argv)?,
        NativeFunc::hac_to_unit => {
            let (unit, hacash) = unit_and_amount(argv, cty)?;
            hacash
                .to_unit_u128(unit)
                .map(Value::U128)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?
        }
        NativeFunc::hac_to_unit_checked => {
            let (unit, hacash) = unit_and_amount(argv, cty)?;
            hacash
                .to_unit_u128_exact(unit)
                .map(Value::U128)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?
        }
        NativeFunc::hac_is_exact_unit => {
            let (unit, hacash) = unit_and_amount(argv, cty)?;
            Value::Bool(exact_unit(&hacash, unit)?)
        }
        NativeFunc::mei_to_hac => {
            let num = func_u64(&packed_single(argv, cty)?, cty, "amount")?;
            Value::Bytes(field::Amount::mei(num).encode())
        }
        NativeFunc::zhu_to_hac => {
            let num = func_u128(&packed_single(argv, cty)?, cty, "amount")?;
            Value::Bytes(field::Amount::coin_u128(num, UNIT_ZHU).encode())
        }
        NativeFunc::unit_to_hac => {
            let args = func_argv(argv, cty)?;
            let unit = func_u8(&args[0], cty, "unit")?;
            let value = func_u128(&args[1], cty, "value")?;
            Value::Bytes(field::Amount::coin_u128(value, unit).encode())
        }
        NativeFunc::hac_from_parts => hac_from_parts(env, argv)?,
        NativeFunc::u64_to_fold64 => u64_to_fold64(env, argv)?,
        NativeFunc::address_ptr => address_ptr(env, argv)?,
        NativeFunc::pack_asset => pack_asset(env, argv)?,
        NativeFunc::pack_fungible_amount => pack_fungible_amount(env, argv)?,
        NativeFunc::asset_meta_fields => asset_meta_fields(env, argv)?,
        NativeFunc::asset_meta_require => asset_meta_require(env, argv)?,
        NativeFunc::check_addr_set => check_addr_set(env, argv)?,
        NativeFunc::check_hacd_wire => check_hacd_wire(env, argv)?,
        NativeFunc::address_version => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address", env.policy)?;
            Value::U8(addr.version())
        }
        NativeFunc::is_privkey_unknown => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address", env.policy)?;
            Value::Bool(env.policy.is_unknown(&addr))
        }
        NativeFunc::is_privkey_not_unknown => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address", env.policy)?;
            Value::Bool(env.policy.is_signer(&addr) && !env.policy.is_unknown(&addr))
        }
        NativeFunc::is_privkey => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address", env.policy)?;
            Value::Bool(env.policy.is_signer(&addr))
        }
        NativeFunc::is_contract => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address", env.policy)?;
            Value::Bool(env.policy.is_contract(&addr))
        }
        NativeFunc::is_scriptmh => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address", env.policy)?;
            Value::Bool(env.policy.is_scriptmh(&addr))
        }
        NativeFunc::buf_u16 => buf_read_be(env, argv, cty, 2)?,
        NativeFunc::buf_u32 => buf_read_be(env, argv, cty, 4)?,
        NativeFunc::buf_u64 => buf_read_be(env, argv, cty, 8)?,
        NativeFunc::buf_address => buf_address(env, argv)?,
        NativeFunc::buf_scan_u32 => buf_scan_u32(env, argv)?,
        NativeFunc::fee_add_bps_ceil => fee_add_bps_ceil(env, argv)?,
        NativeFunc::bitmap_find => bitmap_find(argv)?,
        NativeFunc::patches => patches(env, argv)?,
        NativeFunc::ascii_parse_flat_kv => ascii_parse_flat_kv(env, argv)?,
        NativeFunc::ascii_validate_transform => ascii_validate_transform(env, argv)?,
        NativeFunc::ascii_u128_dec_unit => ascii_u128_dec_unit(env, argv)?,
        _ => {
            return Err(itr_unpack(&format!(
                "native func {} requires packed argv but matched a concat row",
                cty.name()
            )));
        }
    };
    finish_ntfunc_with_extra(cty, r, dynamic_gas)
}

/// Search [start, end) in least-significant-bit order within each byte.
fn bitmap_find(argv: Value) -> VmrtRes<Value> {
    use ItrErrCode::NativeFuncError;
    let cty = NativeFunc::bitmap_find;
    let args = func_argv(argv, cty)?;
    let bitmap = func_bytes(&args[0], cty, "bitmap")?;
    let start = func_u64(&args[1], cty, "start")?;
    let end = func_u64(&args[2], cty, "end")?;
    let target = func_u8(&args[3], cty, "target")?;
    let Value::Bool(reverse) = args[4] else {
        return itr_err_fmt!(NativeFuncError, "bitmap_find reverse must be bool");
    };
    let bit_len = u64::try_from(bitmap.len())
        .ok()
        .and_then(|len| len.checked_mul(8))
        .ok_or_else(|| ItrErr::new(NativeFuncError, "bitmap_find bitmap length overflow"))?;
    if start > end || end > bit_len {
        return itr_err_fmt!(
            NativeFuncError,
            "bitmap_find range must satisfy start <= end <= bitmap bits"
        );
    }
    if target > 1 {
        return itr_err_fmt!(NativeFuncError, "bitmap_find target must be 0 or 1");
    }
    let mut found = None;
    if start < end {
        let first_byte = (start / 8) as usize;
        let last_byte = ((end - 1) / 8) as usize;
        // byte_at is both the bitmap index and the bit-offset base of this
        // byte; numeric role makes an iterator form less faithful.
        #[allow(clippy::needless_range_loop)]
        for byte_at in first_byte..=last_byte {
            let byte_start = (byte_at as u64) * 8;
            let lo = start.saturating_sub(byte_start).min(8) as u8;
            let hi = end.saturating_sub(byte_start).min(8) as u8;
            let range_mask = (u8::MAX << lo) & (u8::MAX >> (8 - hi));
            let candidates = if target == 1 {
                bitmap[byte_at] & range_mask
            } else {
                !bitmap[byte_at] & range_mask
            };
            if candidates != 0 {
                let bit = if reverse {
                    7 - candidates.leading_zeros() as u8
                } else {
                    candidates.trailing_zeros() as u8
                };
                found = Some(byte_start + bit as u64);
                if !reverse {
                    break;
                }
            }
        }
    }
    let (ok, index) = found.map_or((false, 0), |index| (true, index));
    Ok(Value::Tuple(TupleItem::new(vec![
        Value::Bool(ok),
        Value::U64(index),
    ])?))
}

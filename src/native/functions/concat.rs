//! Dispatch NTFUNC with one concatenated byte string.

use super::arguments::decode_exact;
use super::ascii::{ascii_base58_validate_or_echo, ascii_hex_lower};
use super::assets::{exact_unit, hac_zhu_tail};
use super::crypto::{
    blake2b256_digest, blake2s256_digest, keccak256_digest, sha2_digest, sha2_prefix,
};
use super::gas::finish_ntfunc;
use super::itr_unpack;
use super::wire::fold64_to_u64;
use field::UNIT_ZHU;
use ripemd::Ripemd160;
use sha3::Sha3_256;
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::Value;
use vmwire::rt::{itr_err_fmt, NativeArgvPack, NativeFnEnv, NativeFunc, VmrtRes};

/// The NTFUNC `Concat` face: the argv slot is a byte string (extracted by
/// the interpreter with `extract_call_data`).
pub fn call_ntfunc(env: NativeFnEnv<'_>, idx: u8, argv: &[u8]) -> VmrtRes<(Value, i64)> {
    let cty = NativeFunc::try_from_u8(idx)?;
    if cty.argv_pack_of() != NativeArgvPack::Concat {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "native func {} requires packed argv",
            cty.name()
        );
    }
    let _ = &argv;
    let r = match cty {
        NativeFunc::sha2 => Ok(sha2_digest(argv)),
        NativeFunc::sha2_prefix_u32 => Ok(sha2_prefix(argv, 4)),
        NativeFunc::sha2_prefix_u64 => Ok(sha2_prefix(argv, 8)),
        NativeFunc::sha2_prefix_u160 => Ok(sha2_prefix(argv, 20)),
        NativeFunc::ripemd160 => Ok(Value::Bytes(
            <Ripemd160 as ripemd::Digest>::digest(argv).to_vec(),
        )),
        NativeFunc::sha3 => Ok(Value::Bytes(
            <Sha3_256 as sha3::Digest>::digest(argv).to_vec(),
        )),
        NativeFunc::keccak256 => Ok(keccak256_digest(argv)),
        NativeFunc::blake2s256 => Ok(blake2s256_digest(argv)),
        NativeFunc::blake2b256 => Ok(blake2b256_digest(argv)),
        NativeFunc::hac_to_mei => {
            let hacash: field::Amount = decode_exact(argv, "hac_to_mei")?;
            hacash
                .to_mei_u64()
                .map(Value::U64)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))
        }
        NativeFunc::hac_to_mei_checked => {
            let hacash: field::Amount = decode_exact(argv, "hac_to_mei_checked")?;
            hacash
                .to_unit_u64_exact(field::UNIT_MEI)
                .map(Value::U64)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))
        }
        NativeFunc::hac_to_zhu => {
            let hacash: field::Amount = decode_exact(argv, "hac_to_zhu")?;
            hacash
                .to_zhu_u128()
                .map(Value::U128)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))
        }
        NativeFunc::hac_to_zhu_checked => {
            let hacash: field::Amount = decode_exact(argv, "hac_to_zhu_checked")?;
            hacash
                .to_zhu_u128_exact()
                .map(Value::U128)
                .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))
        }
        NativeFunc::hac_is_exact_mei => {
            let hacash: field::Amount = decode_exact(argv, "hac_is_exact_mei")?;
            exact_unit(&hacash, field::UNIT_MEI).map(Value::Bool)
        }
        NativeFunc::hac_is_exact_zhu => {
            let hacash: field::Amount = decode_exact(argv, "hac_is_exact_zhu")?;
            exact_unit(&hacash, UNIT_ZHU).map(Value::Bool)
        }
        NativeFunc::hac_zhu_tail => hac_zhu_tail(env, argv),
        NativeFunc::fold64_to_u64 => fold64_to_u64(env, argv),
        NativeFunc::ascii_hex_lower => ascii_hex_lower(env, argv),
        NativeFunc::ascii_base58_validate_or_echo => ascii_base58_validate_or_echo(env, argv),
        _ => Err(itr_unpack(&format!(
            "native func {} requires concat argv but matched a packed row",
            cty.name()
        ))),
    }?;
    finish_ntfunc(cty, r)
}

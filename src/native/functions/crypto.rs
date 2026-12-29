//! Digest and signature primitives used by native functions.

use super::arguments::{decode_exact, func_address, func_argv, func_bytes, func_u8};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2s256, Digest as BlakeDigest};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::Sha256;
use sys::Account;
use tiny_keccak::{Hasher, Keccak};
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::Value;
use vmwire::rt::{itr_err_fmt, NativeFnEnv, NativeFunc, VmrtRes};

pub(super) fn sha2_digest(buf: &[u8]) -> Value {
    Value::Bytes(Sha256::digest(buf).to_vec())
}

pub(super) fn sha2_prefix(buf: &[u8], width: usize) -> Value {
    let digest = Sha256::digest(buf);
    match width {
        4 => Value::U32(u32::from_be_bytes(digest[..4].try_into().unwrap())),
        8 => Value::U64(u64::from_be_bytes(digest[..8].try_into().unwrap())),
        _ => Value::Bytes(digest[..20].to_vec()),
    }
}

pub(super) fn keccak256_digest(buf: &[u8]) -> Value {
    let mut keccak = Keccak::v256();
    let mut out = [0u8; 32];
    keccak.update(buf);
    keccak.finalize(&mut out);
    Value::Bytes(out.to_vec())
}

pub(super) fn blake2s256_digest(buf: &[u8]) -> Value {
    Value::Bytes(<Blake2s256 as BlakeDigest>::digest(buf).to_vec())
}

pub(super) fn blake2b256_digest(buf: &[u8]) -> Value {
    Value::Bytes(<Blake2b<U32> as BlakeDigest>::digest(buf).to_vec())
}

pub(super) fn p256_verify(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::p256_verify;
    let args = func_argv(argv, cty)?;
    let digest = func_bytes(&args[0], cty, "digest")?;
    let signature = func_bytes(&args[1], cty, "signature")?;
    let public_key = func_bytes(&args[2], cty, "public_key")?;
    if digest.len() != 32 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "p256_verify digest must be 32 bytes"
        );
    }
    if signature.len() != 64 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "p256_verify signature must be 64 bytes"
        );
    }
    if public_key.len() != 64 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "p256_verify public_key must be 64 bytes"
        );
    }
    let mut digest32 = [0u8; 32];
    digest32.copy_from_slice(&digest);
    let Ok(signature) = Signature::from_slice(&signature) else {
        return Ok(Value::Bool(false));
    };
    let mut sec1 = [0u8; 65];
    sec1[0] = 4;
    sec1[1..].copy_from_slice(&public_key);
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&sec1) else {
        return Ok(Value::Bool(false));
    };
    Ok(Value::Bool(
        verifying_key.verify_prehash(&digest32, &signature).is_ok(),
    ))
}

pub(super) fn verify_signature(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::verify_signature;
    let args = func_argv(argv, cty)?;
    let hash_buf = func_bytes(&args[0], cty, "hash")?;
    let addr = func_address(&args[1], cty, "address", env.policy)?;
    let sign_buf = func_bytes(&args[2], cty, "sign")?;
    let hash: field::Hash = decode_exact(&hash_buf, "verify_signature hash")?;
    let sign: field::Sign = decode_exact(&sign_buf, "verify_signature sign")?;
    let ok = env.policy.is_signer(&addr)
        && Account::verify_signature(&hash.0, &sign.publickey, &sign.signature)
        && env
            .policy
            .account_address(Account::get_address_by_public_key(
                sign.publickey.into_array(),
            ))
            == addr;
    Ok(Value::Bool(ok))
}

pub(super) fn secp256k1_recover(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::secp256k1_recover;
    let args = func_argv(argv, cty)?;
    let digest = func_bytes(&args[0], cty, "digest")?;
    let signature = func_bytes(&args[1], cty, "signature")?;
    let recovery_id = func_u8(&args[2], cty, "recovery_id")?;
    let Ok(digest32) = <[u8; 32]>::try_from(digest.as_slice()) else {
        return Err(ItrErr::new(
            ItrErrCode::NativeFuncError,
            "secp256k1_recover digest must be 32 bytes",
        ));
    };
    let Ok(signature) = <[u8; 64]>::try_from(signature.as_slice()) else {
        return Err(ItrErr::new(
            ItrErrCode::NativeFuncError,
            "secp256k1_recover signature must be 64 bytes",
        ));
    };
    let Some(public_key) = Account::recover_public_key(&digest32, &signature, recovery_id) else {
        return Err(ItrErr::new(
            ItrErrCode::NativeFuncError,
            "secp256k1_recover invalid signature or recovery id",
        ));
    };
    Ok(Value::Bytes(public_key.to_vec()))
}

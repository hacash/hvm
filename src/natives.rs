//! NT native execution (E-T5b stage 3), ported from
//! `old/vm/src/native/`. The catalog rows (idx / gas / arity / return type /
//! argv pack) live in `vmwire::rt::native` — CONSENSUS WIRE; this module is
//! the runtime dispatch the interpreter's NTFUNC / NTENV / NTCTL arms call,
//! charging `gas_of()` (+ the frozen dynamic-gas surcharges) per call.
//!
//! NTCTL also implements the old intent/deferred subsystem (`defer`,
//! `defer_current`, every `intent_*` op), ported from
//! `old/vm/src/native/intent.rs`.

use std::collections::{BTreeMap, VecDeque};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2s256, Digest as BlakeDigest};
use field::{Address, AssetAmt, Decode, Encode as _, Fold64, DiamondName, UNIT_ZHU};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::Sha256;
use sha3::Sha3_256;
use sys::Account;
use tiny_keccak::{Hasher, Keccak};
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::{CompoItem, IntentId, TupleItem, Value, ValueTy};
use vmwire::rt::{
    itr_err_code, itr_err_fmt, BoundIntentId, EffectMode, ExecCtx, FrameBindings, NativeArgvPack,
    NativeCtl, NativeEnv, NativeFunc, NativeFnEnv, SpaceCap, VmrtErr, VmrtRes,
};

use crate::deferred::DeferredRegistry;
use crate::exec::VolatileKv;
use crate::intent::{IntentRuntime, IntentScopeState};

use ripemd::Ripemd160;

const FUNC: &str = "func";

// ---------------------------------------------------------------------------
// finish helpers (old native/mod.rs)
// ---------------------------------------------------------------------------

fn finish_ntfunc(cty: NativeFunc, r: Value) -> VmrtRes<(Value, i64)> {
    if cty.rty_of() != r.ty() {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "native func {} return type mismatch: catalog {:?}, got {:?}",
            cty.name(),
            cty.rty_of(),
            r.ty()
        );
    }
    Ok((r, cty.gas_of()))
}

fn finish_ntfunc_with_extra(cty: NativeFunc, r: Value, extra_gas: i64) -> VmrtRes<(Value, i64)> {
    let (r, gas) = finish_ntfunc(cty, r)?;
    Ok((r, gas.saturating_add(extra_gas)))
}

// ---------------------------------------------------------------------------
// argv helpers (old native/argv.rs)
// ---------------------------------------------------------------------------

fn expect_argv(
    argv: Value,
    name: &str,
    expect: usize,
    ec: ItrErrCode,
) -> VmrtRes<Vec<Value>> {
    // classify_call_args_len: 0 = Nil slot, 1 = Raw passthrough, n>=2 = Tuple.
    enum Pack {
        Nil,
        Raw,
        Tuple,
    }
    let pack = match expect {
        0 => Pack::Nil,
        1 => Pack::Raw,
        _ => Pack::Tuple,
    };
    match pack {
        Pack::Nil => {
            if argv.is_nil() {
                Ok(vec![])
            } else {
                Err(argv_arity_error(name, expect, ec))
            }
        }
        Pack::Raw => Ok(vec![argv]),
        Pack::Tuple => {
            let Value::Tuple(args) = argv else {
                return Err(argv_arity_error(name, expect, ec));
            };
            if args.len() != expect {
                return Err(argv_arity_error(name, expect, ec));
            }
            Ok(args.as_slice().to_vec())
        }
    }
}

fn argv_arity_error(name: &str, expect: usize, ec: ItrErrCode) -> ItrErr {
    ItrErr::new(
        ec,
        &format!("native {} '{}' requires {} argument(s)", FUNC, name, expect),
    )
}

fn expect_u8(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u8> {
    value.extract_u8().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u8",
                FUNC, name, label
            ),
        )
    })
}

fn expect_u16(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u16> {
    value.extract_u16().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u16",
                FUNC, name, label
            ),
        )
    })
}

fn expect_u64(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u64> {
    value.extract_u64().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u64",
                FUNC, name, label
            ),
        )
    })
}

fn expect_u128(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<u128> {
    value.extract_u128().map_err(|_| {
        ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} uint convertible to u128",
                FUNC, name, label
            ),
        )
    })
}

fn expect_bytes(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<Vec<u8>> {
    match value {
        Value::Bytes(b) => Ok(b.clone()),
        _ => itr_err_fmt!(
            ec,
            "native {} '{}' requires {} bytes argument",
            FUNC,
            name,
            label
        ),
    }
}

fn expect_address(value: &Value, name: &str, label: &str, ec: ItrErrCode) -> VmrtRes<Address> {
    let addr = match value {
        Value::Address(a) => *a,
        // `bytes21` implicit conversion (the old extract_address face).
        Value::Bytes(b) if b.len() == Address::SIZE => Address::from(
            <[u8; Address::SIZE]>::try_from(b.as_slice()).expect("length checked"),
        ),
        _ => {
            return Err(ItrErr::new(
                ec,
                &format!(
                    "native {} '{}' requires {} address argument",
                    FUNC, name, label
                ),
            ));
        }
    };
    if !addr.is_supported() {
        return Err(ItrErr::new(
            ec,
            &format!(
                "native {} '{}' requires {} address argument",
                FUNC, name, label
            ),
        ));
    }
    Ok(addr)
}

fn func_argv(argv: Value, cty: NativeFunc) -> VmrtRes<Vec<Value>> {
    expect_argv(argv, cty.name(), cty.argv_len_of(), ItrErrCode::NativeFuncError)
}

fn func_u8(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u8> {
    expect_u8(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

fn func_u16(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u16> {
    expect_u16(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

fn func_u64(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u64> {
    expect_u64(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

fn func_u128(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<u128> {
    expect_u128(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

fn func_bytes(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<Vec<u8>> {
    expect_bytes(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

fn func_address(value: &Value, cty: NativeFunc, label: &str) -> VmrtRes<Address> {
    expect_address(value, cty.name(), label, ItrErrCode::NativeFuncError)
}

fn expect_list(argv: Value, name: &str, ec: ItrErrCode) -> VmrtRes<Vec<Value>> {
    let Value::Compo(compo) = argv else {
        return itr_err_fmt!(ec, "native {} '{}' requires list argument", FUNC, name);
    };
    match compo.with_list(|list| Ok(list.iter().cloned().collect())) {
        Ok(list) => Ok(list),
        Err(_) => itr_err_fmt!(ec, "native {} '{}' requires list argument", FUNC, name),
    }
}

/// Packed arity-1 whose single Raw argument is a list (`patches`).
fn func_list(argv: Value, cty: NativeFunc) -> VmrtRes<Vec<Value>> {
    if cty.argv_len_of() != 1 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "native func '{}' list argv requires catalog arity 1",
            cty.name()
        );
    }
    expect_list(argv, cty.name(), ItrErrCode::NativeFuncError)
}

fn packed_single(argv: Value, cty: NativeFunc) -> VmrtRes<Value> {
    let mut args = func_argv(argv, cty)?;
    Ok(args.pop().expect("catalog arity 1 is Raw"))
}

fn decode_exact<T: Decode>(buf: &[u8], label: &str) -> VmrtRes<T> {
    let (value, used) =
        T::decode(buf).map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    if used != buf.len() {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "call {} parse length mismatch: used {}, total {}",
            label,
            used,
            buf.len()
        );
    }
    Ok(value)
}

// ---------------------------------------------------------------------------
// hash natives (old native/mod.rs)
// ---------------------------------------------------------------------------

fn sha2_digest(buf: &[u8]) -> Value {
    Value::Bytes(Sha256::digest(buf).to_vec())
}

fn sha2_prefix(buf: &[u8], width: usize) -> Value {
    let digest = Sha256::digest(buf);
    match width {
        4 => Value::U32(u32::from_be_bytes(digest[..4].try_into().unwrap())),
        8 => Value::U64(u64::from_be_bytes(digest[..8].try_into().unwrap())),
        _ => Value::Bytes(digest[..20].to_vec()),
    }
}


fn hash_kind_gas(hash_kind: u8) -> Option<i64> {
    match hash_kind {
        0 => Some(16),
        1 => Some(20),
        _ => None,
    }
}

fn hash_kind_digest(kind: u8, input: &[u8]) -> [u8; 32] {
    if kind == 0 {
        Sha256::digest(input).into()
    } else {
        let mut keccak = Keccak::v256();
        let mut out = [0u8; 32];
        keccak.update(input);
        keccak.finalize(&mut out);
        out
    }
}

fn hash_pair(kind: u8, a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (left, right) = if a <= b { (a, b) } else { (b, a) };
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(left);
    input[32..].copy_from_slice(right);
    hash_kind_digest(kind, &input)
}

fn merkle_root(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::merkle_root;
    let args = func_argv(argv, cty)?;
    let hash_kind = func_u8(&args[0], cty, "hash_kind")?;
    let pair_mode = func_u8(&args[1], cty, "pair_mode")?;
    let leaf = func_bytes(&args[2], cty, "leaf")?;
    let siblings = func_bytes(&args[3], cty, "siblings")?;
    let path = func_u64(&args[4], cty, "path")?;
    if hash_kind > 1 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "merkle_root invalid hash_kind {}", hash_kind);
    }
    if pair_mode > 1 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "merkle_root invalid pair_mode {}", pair_mode);
    }
    if leaf.len() != 32 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "merkle_root leaf must be 32 bytes");
    }
    if siblings.len() % 32 != 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_root siblings length must be a multiple of 32"
        );
    }
    let depth = siblings.len() / 32;
    if depth > 32 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "merkle_root depth exceeds 32");
    }
    if (pair_mode == 0 && (depth < 64 && path >> depth != 0)) || (pair_mode == 1 && path != 0) {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "merkle_root path has bits outside the proof");
    }

    let mut node: [u8; 32] = leaf.try_into().expect("length checked");
    let mut input = [0u8; 64];
    for (i, sibling) in siblings.chunks_exact(32).enumerate() {
        let mut other = [0u8; 32];
        other.copy_from_slice(sibling);
        let (left, right) = if pair_mode == 1 {
            if node <= other {
                (node, other)
            } else {
                (other, node)
            }
        } else if path & (1u64 << i) == 0 {
            (node, other)
        } else {
            (other, node)
        };
        input[..32].copy_from_slice(&left);
        input[32..].copy_from_slice(&right);
        node = hash_kind_digest(hash_kind, &input);
    }
    Ok(Value::Bytes(node.to_vec()))
}

fn merkle_nodes(bytes: &[u8], label: &str, cty: NativeFunc) -> VmrtRes<Vec<[u8; 32]>> {
    if bytes.len() % 32 != 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "{} {} length must be a multiple of 32",
            cty.name(),
            label
        );
    }
    Ok(bytes
        .chunks_exact(32)
        .map(|chunk| chunk.try_into().expect("chunk length is 32"))
        .collect())
}

fn merkle_multi_root(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::merkle_multi_root;
    let args = func_argv(argv, cty)?;
    let hash_kind = func_u8(&args[0], cty, "hash_kind")?;
    let leaves_bytes = func_bytes(&args[1], cty, "leaves")?;
    let proof_bytes = func_bytes(&args[2], cty, "proof")?;
    let flags = func_bytes(&args[3], cty, "flags")?;
    if hash_kind > 1 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_multi_root invalid hash_kind {}",
            hash_kind
        );
    }
    let leaves = merkle_nodes(&leaves_bytes, "leaves", cty)?;
    let proof = merkle_nodes(&proof_bytes, "proof", cty)?;
    if leaves.is_empty() {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "merkle_multi_root requires at least one leaf");
    }
    let total = leaves.len() + proof.len();
    if total > 32 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_multi_root leaves plus proof exceeds 32 nodes"
        );
    }
    let hashes = total - 1;
    let flags_len = hashes.div_ceil(8);
    if flags.len() != flags_len {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_multi_root flags length must be {}",
            flags_len
        );
    }
    if hashes % 8 != 0 && flags.last().is_some_and(|last| last >> (hashes % 8) != 0) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_multi_root flags has nonzero unused bits"
        );
    }

    let mut queue = std::collections::VecDeque::from(leaves);
    let mut proof_at = 0;
    for op in 0..hashes {
        let Some(a) = queue.pop_front() else {
            return itr_err_fmt!(
                ItrErrCode::NativeFuncError,
                "merkle_multi_root queue exhausted at operation {}",
                op
            );
        };
        let flag = (flags[op / 8] >> (op % 8)) & 1 != 0;
        let b = if flag {
            queue.pop_front().ok_or_else(|| {
                ItrErr::new(
                    ItrErrCode::NativeFuncError,
                    "merkle_multi_root queue exhausted for flagged node",
                )
            })?
        } else {
            let Some(node) = proof.get(proof_at).copied() else {
                return itr_err_fmt!(ItrErrCode::NativeFuncError, "merkle_multi_root proof exhausted");
            };
            proof_at += 1;
            node
        };
        queue.push_back(hash_pair(hash_kind, &a, &b));
    }
    if proof_at != proof.len() {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_multi_root proof nodes were not fully consumed"
        );
    }
    if queue.len() != 1 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_multi_root expected one final node, got {}",
            queue.len()
        );
    }
    Ok(Value::Bytes(queue.pop_front().unwrap().to_vec()))
}

// ---------------------------------------------------------------------------
// crypto natives
// ---------------------------------------------------------------------------

fn keccak256_digest(buf: &[u8]) -> Value {
    let mut keccak = Keccak::v256();
    let mut out = [0u8; 32];
    keccak.update(buf);
    keccak.finalize(&mut out);
    Value::Bytes(out.to_vec())
}

fn blake2s256_digest(buf: &[u8]) -> Value {
    Value::Bytes(<Blake2s256 as BlakeDigest>::digest(buf).to_vec())
}

fn blake2b256_digest(buf: &[u8]) -> Value {
    Value::Bytes(<Blake2b<U32> as BlakeDigest>::digest(buf).to_vec())
}

fn p256_verify(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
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

fn verify_signature(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::verify_signature;
    let args = func_argv(argv, cty)?;
    let hash_buf = func_bytes(&args[0], cty, "hash")?;
    let addr = func_address(&args[1], cty, "address")?;
    let sign_buf = func_bytes(&args[2], cty, "sign")?;
    let hash: field::Hash = decode_exact(&hash_buf, "verify_signature hash")?;
    let sign: field::Sign = decode_exact(&sign_buf, "verify_signature sign")?;
    let ok = Account::verify_signature(&hash.0, &sign.publickey, &sign.signature)
        && Account::get_address_by_public_key(sign.publickey.into_array()) == *addr.as_array();
    Ok(Value::Bool(ok))
}

fn secp256k1_recover(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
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

// ---------------------------------------------------------------------------
// amount natives (old native/amount.rs + mod.rs)
// ---------------------------------------------------------------------------

fn unit_and_amount(argv: Value, cty: NativeFunc) -> VmrtRes<(u8, field::Amount)> {
    let args = func_argv(argv, cty)?;
    let unit = func_u8(&args[0], cty, "unit")?;
    let buf = func_bytes(&args[1], cty, "hacash")?;
    Ok((unit, decode_exact(&buf, cty.name())?))
}

fn exact_unit(hacash: &field::Amount, unit: u8) -> VmrtRes<bool> {
    hacash
        .is_exact_unit(unit)
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))
}

fn hac_zhu_tail(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    let amount: field::Amount = decode_exact(buf, "hac_zhu_tail")?;
    if amount.is_negative() {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "hac_zhu_tail amount cannot be negative");
    }
    let exact = exact_unit(&amount, UNIT_ZHU)?;
    if amount.is_zero() || exact || amount.unit() >= UNIT_ZHU {
        return Ok(Value::Bytes(field::Amount::zero().encode()));
    }
    let bytes = amount.byte();
    if bytes.len() > 16 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "hac_zhu_tail magnitude exceeds u128");
    }
    let mut padded = [0u8; 16];
    padded[16 - bytes.len()..].copy_from_slice(bytes);
    let mag = u128::from_be_bytes(padded);
    let k = (UNIT_ZHU - amount.unit()) as u32;
    let rem = if k >= 39 { mag } else { mag % 10u128.pow(k) };
    Ok(Value::Bytes(field::Amount::coin_u128(rem, amount.unit()).encode()))
}

fn hac_from_parts(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::hac_from_parts;
    let args = func_argv(argv, cty)?;
    let mei = func_u64(&args[0], cty, "mei")?;
    let zhu = func_u64(&args[1], cty, "zhu")?;
    if zhu >= 100_000_000 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "hac_from_parts zhu part must be below 10^8 (one HAC) but got {}",
            zhu
        );
    }
    let total_zhu = mei as u128 * 100_000_000 + zhu as u128;
    Ok(Value::Bytes(field::Amount::coin_u128(total_zhu, UNIT_ZHU).encode()))
}

fn pack_asset(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::pack_asset;
    let args = func_argv(argv, cty)?;
    let serial = func_u64(&args[0], cty, "serial")?;
    let amount = func_u64(&args[1], cty, "amount")?;
    let asset = AssetAmt {
        serial: Fold64::from(serial).map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
        amount: Fold64::from(amount).map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
    }
    .checked()
    .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Bytes(asset.encode()))
}

fn u64_to_fold64(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::u64_to_fold64;
    let num = func_u64(&packed_single(argv, cty)?, cty, "value")?;
    let fold = Fold64::from(num).map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Bytes(fold.encode()))
}

fn fold64_to_u64(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    let fold: Fold64 = decode_exact(buf, "fold64_to_u64")?;
    Ok(Value::U64(fold.uint()))
}

fn address_ptr(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::address_ptr;
    let idx = func_u8(&packed_single(argv, cty)?, cty, "index")?;
    // ADDR_REF_MARKER_BASE (old value.rs constant).
    const DVN: u8 = 251;
    let max = u8::MAX - DVN;
    if idx > max {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "address_ptr param max {} but got {}", max, idx);
    }
    Ok(Value::U8(idx + DVN))
}

// ---------------------------------------------------------------------------
// address natives (old native/addr.rs)
// ---------------------------------------------------------------------------

const ADDR_SET_CAP: u64 = 200;

fn addr_set_ok_bytes(raw: &[u8], min: u64, max: u64) -> bool {
    if min > max || max > ADDR_SET_CAP || raw.len() % Address::SIZE != 0 {
        return false;
    }
    let n = (raw.len() / Address::SIZE) as u64;
    if n < min || n > max {
        return false;
    }
    let mut seen: Vec<Address> = Vec::with_capacity(n as usize);
    for chunk in raw.chunks(Address::SIZE) {
        let mut bytes = [0u8; Address::SIZE];
        bytes.copy_from_slice(chunk);
        let addr = Address::from(bytes);
        if !addr.is_privkey() || addr.is_privkey_unknown() || seen.contains(&addr) {
            return false;
        }
        seen.push(addr);
    }
    true
}

fn check_addr_set(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::check_addr_set;
    let args = func_argv(argv, cty)?;
    let raw = func_bytes(&args[0], cty, "raw")?;
    let min = func_u64(&args[1], cty, "min")?;
    let max = func_u64(&args[2], cty, "max")?;
    Ok(Value::Bool(addr_set_ok_bytes(&raw, min, max)))
}

// ---------------------------------------------------------------------------
// patch natives (old native/patches.rs)
// ---------------------------------------------------------------------------

/// Canonical `patch_set` bytes. Count/overlap are checked here so encode
/// failures (insert too long) still surface as `NativeFuncError`, not storage codes.
fn encode_patches_bytes(records: &[(u16, u16, Vec<u8>)]) -> VmrtRes<Vec<u8>> {
    let recs: Vec<(u16, u16, &[u8])> = records
        .iter()
        .map(|(offset, delete_len, insert)| (*offset, *delete_len, insert.as_slice()))
        .collect();
    crate::state::patch::encode_patch_set(&recs)
        .map_err(|e| ItrErr(ItrErrCode::NativeFuncError, e.1))
}

fn patches_u16(v: &Value, label: &str) -> VmrtRes<u16> {
    func_u16(v, NativeFunc::patches, label)
}

fn patches_insert(v: &Value) -> VmrtRes<Vec<u8>> {
    let Some(bytes) = v.scalar_bytes() else {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches insert cannot serialize {:?}",
            v.ty()
        );
    };
    if bytes.len() > u16::MAX as usize {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches insert exceeds u16::MAX length"
        );
    }
    Ok(bytes)
}

fn patches(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let items = func_list(argv, NativeFunc::patches)?;
    let len = items.len();
    if len % 3 != 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches list length {} is not a multiple of 3",
            len
        );
    }
    let count = len / 3;
    if !(1..=16).contains(&count) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "patches count must be in 1..=16, got {}",
            count
        );
    }

    let mut records = Vec::with_capacity(count);
    let mut prev_offset: Option<u16> = None;
    let mut prev_delete: u16 = 0;
    for i in 0..count {
        let offset = patches_u16(&items[i * 3], "offset")?;
        let delete_len = patches_u16(&items[i * 3 + 1], "delete_len")?;
        let insert = patches_insert(&items[i * 3 + 2])?;
        if let Some(prev) = prev_offset {
            let prev_end = (prev as u32) + (prev_delete as u32);
            if (offset as u32) <= (prev as u32) || (offset as u32) < prev_end {
                return itr_err_fmt!(
                    ItrErrCode::NativeFuncError,
                    "patches offsets must be strictly increasing and non-overlapping"
                );
            }
        }
        prev_offset = Some(offset);
        prev_delete = delete_len;
        records.push((offset, delete_len, insert));
    }
    Ok(Value::Bytes(encode_patches_bytes(&records)?))
}

// ---------------------------------------------------------------------------
// ascii natives (old native/ascii.rs)
// ---------------------------------------------------------------------------

const ASCII_ERR_OK: u16 = 0;
const ASCII_ERR_FORMAT: u16 = 1;
const ASCII_ERR_INVALID_CHAR: u16 = 2;
const ASCII_ERR_EMPTY: u16 = 3;
const ASCII_ERR_DUP_KEY: u16 = 4;
const ASCII_ERR_OVERFLOW: u16 = 5;
const ASCII_ERR_HEX_ODD: u16 = 6;
const ASCII_ERR_SPACE_CAP: u16 = 7;

const ASCII_CLASS_ALNUM: u8 = 1;
const ASCII_CLASS_IDENT: u8 = 2;
const ASCII_CLASS_DEC: u8 = 3;
const ASCII_CLASS_HEX: u8 = 4;
const ASCII_CLASS_BASE58: u8 = 5;
const ASCII_CLASS_LOWER: u8 = 6;
const ASCII_CLASS_UPPER: u8 = 7;

const KV_FLAG_ALLOW_OUTER_WS: u8 = 1 << 0;
const KV_FLAG_ALLOW_INNER_WS: u8 = 1 << 1;
const KV_FLAG_ALLOW_EMPTY_DOC: u8 = 1 << 2;
const KV_FLAG_QUOTED_VALUE: u8 = 1 << 3;
const KV_FLAG_LOWER_KEYS: u8 = 1 << 4;
const KV_FLAG_LOWER_VALUES: u8 = 1 << 5;
const KV_FLAG_ALL: u8 = KV_FLAG_ALLOW_OUTER_WS
    | KV_FLAG_ALLOW_INNER_WS
    | KV_FLAG_ALLOW_EMPTY_DOC
    | KV_FLAG_QUOTED_VALUE
    | KV_FLAG_LOWER_KEYS
    | KV_FLAG_LOWER_VALUES;

const TXT_FLAG_TRIM_ASCII_WS: u8 = 1 << 0;
const TXT_FLAG_ALLOW_EMPTY: u8 = 1 << 1;
const TXT_FLAG_ALLOW_DASH_AS_EMPTY: u8 = 1 << 2;
const TXT_FLAG_TO_LOWER: u8 = 1 << 3;
const TXT_FLAG_TO_UPPER: u8 = 1 << 4;
const TXT_FLAG_ALL: u8 = TXT_FLAG_TRIM_ASCII_WS
    | TXT_FLAG_ALLOW_EMPTY
    | TXT_FLAG_ALLOW_DASH_AS_EMPTY
    | TXT_FLAG_TO_LOWER
    | TXT_FLAG_TO_UPPER;

const DEC_FLAG_TRIM_ASCII_WS: u8 = 1 << 0;
const DEC_FLAG_ALLOW_EMPTY_AS_ZERO: u8 = 1 << 1;
const DEC_FLAG_ALLOW_DASH_AS_ZERO: u8 = 1 << 2;
const DEC_FLAG_SUFFIX_CASE_INSENSITIVE: u8 = 1 << 3;
const DEC_FLAG_ALL: u8 = DEC_FLAG_TRIM_ASCII_WS
    | DEC_FLAG_ALLOW_EMPTY_AS_ZERO
    | DEC_FLAG_ALLOW_DASH_AS_ZERO
    | DEC_FLAG_SUFFIX_CASE_INSENSITIVE;

const DEC_UNIT_H100: u8 = 1 << 0;
const DEC_UNIT_K1E3: u8 = 1 << 1;
const DEC_UNIT_M1E6: u8 = 1 << 2;
const DEC_UNIT_B1E9: u8 = 1 << 3;
const DEC_UNIT_T1E12: u8 = 1 << 4;
const DEC_UNIT_ALL: u8 =
    DEC_UNIT_H100 | DEC_UNIT_K1E3 | DEC_UNIT_M1E6 | DEC_UNIT_B1E9 | DEC_UNIT_T1E12;

fn ascii_ws(ch: u8) -> bool {
    matches!(ch, b' ' | b'\t' | b'\n' | b'\r')
}

fn ascii_to_lower(ch: u8) -> u8 {
    if ch.is_ascii_uppercase() { ch + 32 } else { ch }
}

fn ascii_to_upper(ch: u8) -> u8 {
    if ch.is_ascii_lowercase() { ch - 32 } else { ch }
}

fn ascii_is_base58(ch: u8) -> bool {
    matches!(ch, b'1'..=b'9')
        || matches!(ch, b'A'..=b'H')
        || matches!(ch, b'J'..=b'N')
        || matches!(ch, b'P'..=b'Z')
        || matches!(ch, b'a'..=b'k')
        || matches!(ch, b'm'..=b'z')
}

fn class_byte_predicate(class_id: u8) -> VmrtRes<fn(u8) -> bool> {
    Ok(match class_id {
        ASCII_CLASS_ALNUM => |ch| ch.is_ascii_alphanumeric(),
        ASCII_CLASS_IDENT => |ch| ch.is_ascii_alphanumeric() || ch == b'_',
        ASCII_CLASS_DEC => |ch| ch.is_ascii_digit(),
        ASCII_CLASS_HEX => |ch| ch.is_ascii_hexdigit(),
        ASCII_CLASS_BASE58 => ascii_is_base58,
        ASCII_CLASS_LOWER => |ch| ch.is_ascii_lowercase(),
        ASCII_CLASS_UPPER => |ch| ch.is_ascii_uppercase(),
        _ => return itr_err_fmt!(ItrErrCode::NativeFuncError, "unsupported ascii class {}", class_id),
    })
}

fn reject_unknown_bits(bits: u8, allowed: u8, what: &str) -> VmrtErr {
    // Policy errors (unknown flag/class/delimiter) are NativeFuncError.
    // Content errors return (U16 errno, payload).
    if bits & !allowed != 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii {} has unknown bits 0x{:02x}",
            what,
            bits
        );
    }
    Ok(())
}

fn ascii_trim_range(buf: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = buf.len();
    while start < end && ascii_ws(buf[start]) {
        start += 1;
    }
    while end > start && ascii_ws(buf[end - 1]) {
        end -= 1;
    }
    &buf[start..end]
}

fn make_tuple(items: Vec<Value>) -> VmrtRes<Value> {
    Ok(Value::Tuple(TupleItem::new(items)?))
}

fn tuple_errno_bytes(errno: u16, out: Vec<u8>) -> VmrtRes<Value> {
    make_tuple(vec![Value::U16(errno), Value::Bytes(out)])
}

fn tuple_errno_u128(errno: u16, out: u128) -> VmrtRes<Value> {
    make_tuple(vec![Value::U16(errno), Value::U128(out)])
}

fn tuple_errno_map(errno: u16, map: BTreeMap<Vec<u8>, Value>) -> VmrtRes<Value> {
    let compo = CompoItem::new_map();
    compo.with_map_mut(|dst| {
        for (k, v) in map {
            dst.insert(k, v);
        }
        Ok(())
    })?;
    make_tuple(vec![Value::U16(errno), Value::Compo(compo)])
}

fn checked_value_output_len(cap: &SpaceCap, len: usize) -> VmrtRes<usize> {
    if !cap.field_scalar_len_ok(len) {
        return itr_err_code!(ItrErrCode::OutOfValueSize);
    }
    Ok(len)
}

fn max_kv_map_payload_bytes(cap: &SpaceCap) -> Option<usize> {
    cap.compo_length.checked_mul(2)?.checked_mul(cap.value_size)
}

fn validate_kv_map_against_space_cap(
    cap: &SpaceCap,
    map: &BTreeMap<Vec<u8>, Value>,
) -> Option<u16> {
    if map.len() > cap.compo_length {
        return Some(ASCII_ERR_SPACE_CAP);
    }
    let max_total = max_kv_map_payload_bytes(cap);
    let mut total = 0usize;
    for (k, v) in map {
        let Value::Bytes(b) = v else {
            return Some(ASCII_ERR_SPACE_CAP);
        };
        if checked_value_output_len(cap, k.len()).is_err()
            || checked_value_output_len(cap, b.len()).is_err()
        {
            return Some(ASCII_ERR_SPACE_CAP);
        }
        let add = match k.len().checked_add(b.len()) {
            Some(x) => x,
            None => return Some(ASCII_ERR_SPACE_CAP),
        };
        total = match total.checked_add(add) {
            Some(x) => x,
            None => return Some(ASCII_ERR_SPACE_CAP),
        };
        if let Some(m) = max_total {
            if total > m {
                return Some(ASCII_ERR_SPACE_CAP);
            }
        }
    }
    None
}

fn tuple_errno_map_ok_kv(cap: &SpaceCap, map: BTreeMap<Vec<u8>, Value>) -> VmrtRes<Value> {
    if let Some(errno) = validate_kv_map_against_space_cap(cap, &map) {
        return tuple_errno_map(errno, BTreeMap::new());
    }
    let v = tuple_errno_map(ASCII_ERR_OK, map)?;
    v.check_container_cap(cap)?;
    Ok(v)
}

fn lowercase_ascii_vec_in_place(buf: &mut [u8]) {
    for ch in buf {
        *ch = ascii_to_lower(*ch);
    }
}

fn parse_quoted_ascii_value(raw: &[u8], start: usize) -> Result<(Vec<u8>, usize), u16> {
    if raw.get(start) != Some(&b'"') {
        return Err(ASCII_ERR_FORMAT);
    }
    let mut i = start + 1;
    let mut out = Vec::new();
    while i < raw.len() {
        match raw[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                if i + 1 >= raw.len() {
                    return Err(ASCII_ERR_FORMAT);
                }
                match raw[i + 1] {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    _ => return Err(ASCII_ERR_FORMAT),
                }
                i += 2;
            }
            b => {
                if !b.is_ascii() {
                    return Err(ASCII_ERR_INVALID_CHAR);
                }
                out.push(b);
                i += 1;
            }
        }
    }
    Err(ASCII_ERR_FORMAT)
}

fn ascii_validate_transform(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::ascii_validate_transform;
    let args = func_argv(argv, cty)?;
    let class_id = func_u8(&args[0], cty, "class")?;
    let flags = func_u8(&args[1], cty, "flags")?;
    let raw = func_bytes(&args[2], cty, "data")?;
    reject_unknown_bits(flags, TXT_FLAG_ALL, "validate flags")?;
    let class_ok = class_byte_predicate(class_id)?;

    let trim = flags & TXT_FLAG_TRIM_ASCII_WS != 0;
    let allow_empty = flags & TXT_FLAG_ALLOW_EMPTY != 0;
    let allow_dash = flags & TXT_FLAG_ALLOW_DASH_AS_EMPTY != 0;
    let to_lower = flags & TXT_FLAG_TO_LOWER != 0;
    let to_upper = flags & TXT_FLAG_TO_UPPER != 0;
    if to_lower && to_upper {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_validate_transform lower and upper cannot both be enabled"
        );
    }

    let data = if trim {
        ascii_trim_range(&raw)
    } else {
        raw.as_slice()
    };
    if data.is_empty() {
        return tuple_errno_bytes(
            if allow_empty {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_EMPTY
            },
            vec![],
        );
    }
    if data == b"-" {
        return tuple_errno_bytes(
            if allow_dash {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_INVALID_CHAR
            },
            vec![],
        );
    }

    let mut out = Vec::with_capacity(data.len());
    for &ch in data {
        if !class_ok(ch) {
            return tuple_errno_bytes(ASCII_ERR_INVALID_CHAR, vec![]);
        }
        out.push(match (to_lower, to_upper) {
            (true, false) => ascii_to_lower(ch),
            (false, true) => ascii_to_upper(ch),
            _ => ch,
        });
    }
    tuple_errno_bytes(ASCII_ERR_OK, out)
}

fn ascii_u128_dec_unit(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::ascii_u128_dec_unit;
    let args = func_argv(argv, cty)?;
    let unit_mask = func_u8(&args[0], cty, "unit_mask")?;
    let flags = func_u8(&args[1], cty, "flags")?;
    let raw = func_bytes(&args[2], cty, "data")?;
    reject_unknown_bits(unit_mask, DEC_UNIT_ALL, "dec unit mask")?;
    reject_unknown_bits(flags, DEC_FLAG_ALL, "dec flags")?;

    let trim = flags & DEC_FLAG_TRIM_ASCII_WS != 0;
    let allow_empty = flags & DEC_FLAG_ALLOW_EMPTY_AS_ZERO != 0;
    let allow_dash = flags & DEC_FLAG_ALLOW_DASH_AS_ZERO != 0;
    let case_fold = flags & DEC_FLAG_SUFFIX_CASE_INSENSITIVE != 0;
    let data = if trim {
        ascii_trim_range(&raw)
    } else {
        raw.as_slice()
    };

    if data.is_empty() {
        return tuple_errno_u128(
            if allow_empty {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_EMPTY
            },
            0,
        );
    }
    if data == b"-" {
        return tuple_errno_u128(
            if allow_dash {
                ASCII_ERR_OK
            } else {
                ASCII_ERR_INVALID_CHAR
            },
            0,
        );
    }

    let mut num = 0u128;
    let mut mul = 1u128;
    let mut seen_digit = false;
    let mut in_suffix = false;
    for &raw_ch in data {
        let ch = if case_fold {
            ascii_to_lower(raw_ch)
        } else {
            raw_ch
        };
        if ch.is_ascii_digit() {
            if in_suffix {
                return tuple_errno_u128(ASCII_ERR_FORMAT, 0);
            }
            seen_digit = true;
            let digit = (ch - b'0') as u128;
            num = match num.checked_mul(10).and_then(|v| v.checked_add(digit)) {
                Some(v) => v,
                None => return tuple_errno_u128(ASCII_ERR_OVERFLOW, 0),
            };
            continue;
        }
        in_suffix = true;
        let factor = match ch {
            b'h' if unit_mask & DEC_UNIT_H100 != 0 => 100u128,
            b'k' if unit_mask & DEC_UNIT_K1E3 != 0 => 1_000u128,
            b'm' if unit_mask & DEC_UNIT_M1E6 != 0 => 1_000_000u128,
            b'b' if unit_mask & DEC_UNIT_B1E9 != 0 => 1_000_000_000u128,
            b't' if unit_mask & DEC_UNIT_T1E12 != 0 => 1_000_000_000_000u128,
            _ => return tuple_errno_u128(ASCII_ERR_FORMAT, 0),
        };
        mul = match mul.checked_mul(factor) {
            Some(v) => v,
            None => return tuple_errno_u128(ASCII_ERR_OVERFLOW, 0),
        };
    }
    if !seen_digit {
        return tuple_errno_u128(ASCII_ERR_FORMAT, 0);
    }
    let out = match num.checked_mul(mul) {
        Some(v) => v,
        None => return tuple_errno_u128(ASCII_ERR_OVERFLOW, 0),
    };
    tuple_errno_u128(ASCII_ERR_OK, out)
}

fn ascii_hex_lower(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    if buf.len() % 2 != 0 {
        return tuple_errno_bytes(ASCII_ERR_HEX_ODD, vec![]);
    }
    let mut out = Vec::with_capacity(buf.len());
    for &ch in buf {
        let lowered = ascii_to_lower(ch);
        if !lowered.is_ascii_hexdigit() {
            return tuple_errno_bytes(ASCII_ERR_INVALID_CHAR, vec![]);
        }
        out.push(lowered);
    }
    tuple_errno_bytes(ASCII_ERR_OK, out)
}

fn ascii_base58_validate_or_echo(env: NativeFnEnv<'_>, buf: &[u8]) -> VmrtRes<Value> {
    let _ = env;
    for &ch in buf {
        if !ascii_is_base58(ch) {
            return tuple_errno_bytes(ASCII_ERR_INVALID_CHAR, vec![]);
        }
    }
    tuple_errno_bytes(ASCII_ERR_OK, buf.to_vec())
}

fn ascii_parse_flat_kv(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let cty = NativeFunc::ascii_parse_flat_kv;
    let args = func_argv(argv, cty)?;
    let open = func_u8(&args[0], cty, "open")?;
    let kv_sep = func_u8(&args[1], cty, "kv_sep")?;
    let pair_sep = func_u8(&args[2], cty, "pair_sep")?;
    let close = func_u8(&args[3], cty, "close")?;
    let key_class = func_u8(&args[4], cty, "key_class")?;
    let value_class = func_u8(&args[5], cty, "value_class")?;
    let flags = func_u8(&args[6], cty, "flags")?;
    let raw = func_bytes(&args[7], cty, "doc")?;
    parse_flat_kv_impl(
        env.cap,
        open,
        kv_sep,
        pair_sep,
        close,
        key_class,
        value_class,
        flags,
        &raw,
    )
}

fn parse_flat_kv_impl(
    cap: &SpaceCap,
    open: u8,
    kv_sep: u8,
    pair_sep: u8,
    close: u8,
    key_class: u8,
    value_class: u8,
    flags: u8,
    raw: &[u8],
) -> VmrtRes<Value> {
    reject_unknown_bits(flags, KV_FLAG_ALL, "kv flags")?;
    let key_ok = class_byte_predicate(key_class)?;
    let value_ok = class_byte_predicate(value_class)?;
    if open == 0 || kv_sep == 0 || pair_sep == 0 || close == 0 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv delimiters must be non-zero bytes"
        );
    }
    if open == kv_sep
        || open == pair_sep
        || open == close
        || kv_sep == pair_sep
        || kv_sep == close
        || pair_sep == close
    {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv delimiters must be distinct"
        );
    }
    let seps = [open, kv_sep, pair_sep, close];
    if seps.iter().any(|&s| key_ok(s) || value_ok(s)) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv delimiters must not match key or value class"
        );
    }

    let allow_outer_ws = flags & KV_FLAG_ALLOW_OUTER_WS != 0;
    let allow_inner_ws = flags & KV_FLAG_ALLOW_INNER_WS != 0;
    let allow_empty_doc = flags & KV_FLAG_ALLOW_EMPTY_DOC != 0;
    let quoted_value = flags & KV_FLAG_QUOTED_VALUE != 0;
    let lower_keys = flags & KV_FLAG_LOWER_KEYS != 0;
    let lower_values = flags & KV_FLAG_LOWER_VALUES != 0;
    if allow_inner_ws && seps.iter().any(|&s| ascii_ws(s)) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "ascii_parse_flat_kv inner-ws cannot use whitespace delimiters"
        );
    }

    let mut i = 0usize;
    if allow_outer_ws {
        while i < raw.len() && ascii_ws(raw[i]) {
            i += 1;
        }
    }
    if i >= raw.len() || raw[i] != open {
        return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
    }
    i += 1;

    let mut map = BTreeMap::<Vec<u8>, Value>::new();
    loop {
        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }
        if i >= raw.len() {
            return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
        }
        if raw[i] == close {
            i += 1;
            if allow_outer_ws {
                while i < raw.len() && ascii_ws(raw[i]) {
                    i += 1;
                }
            }
            if i != raw.len() {
                return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
            }
            if map.is_empty() && !allow_empty_doc {
                return tuple_errno_map(ASCII_ERR_EMPTY, BTreeMap::new());
            }
            return tuple_errno_map_ok_kv(cap, map);
        }

        let key_start = i;
        while i < raw.len() && key_ok(raw[i]) {
            i += 1;
        }
        if i == key_start {
            return tuple_errno_map(ASCII_ERR_INVALID_CHAR, BTreeMap::new());
        }
        let mut key = raw[key_start..i].to_vec();
        if lower_keys {
            lowercase_ascii_vec_in_place(&mut key);
        }

        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }
        if i >= raw.len() || raw[i] != kv_sep {
            return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
        }
        i += 1;

        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }

        let mut value = if quoted_value && i < raw.len() && raw[i] == b'"' {
            // Quoted payload may include delimiter bytes (the point of quoting)
            // but must still be ASCII. value_class applies only to unquoted tokens.
            match parse_quoted_ascii_value(raw, i) {
                Ok((v, next_i)) => {
                    i = next_i;
                    v
                }
                Err(errno) => return tuple_errno_map(errno, BTreeMap::new()),
            }
        } else {
            let value_start = i;
            while i < raw.len() && value_ok(raw[i]) {
                i += 1;
            }
            if i == value_start {
                return tuple_errno_map(ASCII_ERR_INVALID_CHAR, BTreeMap::new());
            }
            raw[value_start..i].to_vec()
        };
        if lower_values {
            lowercase_ascii_vec_in_place(&mut value);
        }

        if checked_value_output_len(cap, key.len()).is_err()
            || checked_value_output_len(cap, value.len()).is_err()
        {
            return tuple_errno_map(ASCII_ERR_SPACE_CAP, BTreeMap::new());
        }
        if map.contains_key(&key) {
            return tuple_errno_map(ASCII_ERR_DUP_KEY, BTreeMap::new());
        }
        if map.len() >= cap.compo_length {
            return tuple_errno_map(ASCII_ERR_SPACE_CAP, BTreeMap::new());
        }
        map.insert(key, Value::Bytes(value));

        if allow_inner_ws {
            while i < raw.len() && ascii_ws(raw[i]) {
                i += 1;
            }
        }
        if i >= raw.len() {
            return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
        }
        if raw[i] == pair_sep {
            i += 1;
            continue;
        }
        if raw[i] == close {
            i += 1;
            if allow_outer_ws {
                while i < raw.len() && ascii_ws(raw[i]) {
                    i += 1;
                }
            }
            if i != raw.len() {
                return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
            }
            return tuple_errno_map_ok_kv(cap, map);
        }
        return tuple_errno_map(ASCII_ERR_FORMAT, BTreeMap::new());
    }
}

// ---------------------------------------------------------------------------
// wire extension natives (old native/extensions.rs + hacd.rs)
// ---------------------------------------------------------------------------

const SCAN_COUNT_MAX: u64 = 64;

fn ext_read<'a>(buf: &'a [u8], offset: u64, width: usize, name: &str) -> VmrtRes<&'a [u8]> {
    let Ok(start) = usize::try_from(offset) else {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "{} offset out of range", name);
    };
    let Some(end) = start.checked_add(width) else {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "{} range overflow", name);
    };
    buf.get(start..end)
        .ok_or_else(|| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{} range out of bounds", name)))
}

fn buf_read_be(env: NativeFnEnv<'_>, argv: Value, cty: NativeFunc, width: usize) -> VmrtRes<Value> {
    let _ = env;
    let a = func_argv(argv, cty)?;
    let b = func_bytes(&a[0], cty, "buf")?;
    let off = func_u64(&a[1], cty, "offset")?;
    let raw = ext_read(&b, off, width, cty.name())?;
    Ok(match width {
        2 => Value::U16(u16::from_be_bytes(raw.try_into().expect("width checked"))),
        4 => Value::U32(u32::from_be_bytes(raw.try_into().expect("width checked"))),
        _ => Value::U64(u64::from_be_bytes(raw.try_into().expect("width checked"))),
    })
}

fn buf_address(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::buf_address;
    let a = func_argv(argv, cty)?;
    let b = func_bytes(&a[0], cty, "buf")?;
    let off = func_u64(&a[1], cty, "offset")?;
    let raw: [u8; Address::SIZE] = ext_read(&b, off, Address::SIZE, cty.name())?
        .try_into()
        .unwrap();
    let (address, _) = Address::decode(&raw)
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Address(address))
}

fn buf_scan_u32(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::buf_scan_u32;
    let a = func_argv(argv, cty)?;
    let buf = func_bytes(&a[0], cty, "buf")?;
    let start = func_u64(&a[1], cty, "start")?;
    let count = func_u64(&a[2], cty, "count")?;
    let stride = func_u64(&a[3], cty, "stride")?;
    let key = func_u64(&a[4], cty, "key")?;
    if key > u32::MAX as u64 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 key does not fit u32");
    }
    if stride < 4 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 stride {} is below 4", stride);
    }
    if count > SCAN_COUNT_MAX {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "buf_scan_u32 count {} exceeds {}",
            count,
            SCAN_COUNT_MAX
        );
    }
    let found = if count == 0 {
        None
    } else {
        let Ok(start_usz) = usize::try_from(start) else {
            return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 start out of range");
        };
        let Ok(stride_usz) = usize::try_from(stride) else {
            return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 stride out of range");
        };
        let Some(span) = (count as usize).checked_mul(stride_usz) else {
            return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 window overflow");
        };
        let Some(end) = start_usz.checked_add(span) else {
            return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 window overflow");
        };
        if end > buf.len() {
            return itr_err_fmt!(ItrErrCode::NativeFuncError, "buf_scan_u32 window exceeds buffer");
        }
        let needle = (key as u32).to_be_bytes();
        let mut hit = None;
        for i in 0..count as usize {
            let at = start_usz + i * stride_usz;
            if buf[at..at + 4] == needle {
                hit = Some(start + i as u64 * stride);
                break;
            }
        }
        hit
    };
    let (offset, ok) = match found {
        Some(at) => (at, true),
        None => (0, false),
    };
    Ok(Value::Tuple(TupleItem::new(vec![
        Value::U64(offset),
        Value::Bool(ok),
    ])?))
}

fn fee_add_bps_ceil(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::fee_add_bps_ceil;
    let a = func_argv(argv, cty)?;
    let amount = func_u64(&a[0], cty, "amount")?;
    let bps = func_u64(&a[1], cty, "bps")?;
    let product = amount as u128 * bps as u128;
    let fee = (product / 10_000) + u128::from(product % 10_000 != 0);
    let Some(repay) = (amount as u128)
        .checked_add(fee)
        .and_then(|n| u64::try_from(n).ok())
    else {
        return Err(ItrErr::new(ItrErrCode::NativeFuncError, "repayment exceeds u64"));
    };
    Ok(Value::U64(repay))
}

fn pack_fungible_amount(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::pack_fungible_amount;
    let a = func_argv(argv, cty)?;
    let serial = func_u64(&a[0], cty, "serial")?;
    let amount = func_u64(&a[1], cty, "amount")?;
    if serial == 0 || (4..=10).contains(&serial) {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "fungible serial {} is not hac, sat, hacd, or an asset above 10",
            serial
        );
    }
    let packed = match serial {
        1 => field::Amount::coin_u128(amount as u128, UNIT_ZHU).encode(),
        2 | 3 => amount.to_be_bytes().to_vec(),
        _ => AssetAmt {
            serial: Fold64::from(serial).map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
            amount: Fold64::from(amount).map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?,
        }
        .checked()
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?
        .encode(),
    };
    Ok(Value::Bytes(packed))
}

fn asset_meta_fields(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::asset_meta_fields;
    let a = func_argv(argv, cty)?;
    let raw = func_bytes(&a[0], cty, "metadata")?;
    if raw.len() != 30 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "asset metadata length {} is not 30", raw.len());
    }
    let (issuer, _) = Address::decode(&raw[9..30])
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Tuple(TupleItem::new(vec![
        Value::U8(raw[0]),
        Value::U64(u64::from_be_bytes(raw[1..9].try_into().unwrap())),
        Value::Address(issuer),
    ])?))
}

fn asset_meta_require(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::asset_meta_require;
    let a = func_argv(argv, cty)?;
    let raw = func_bytes(&a[0], cty, "metadata")?;
    let Ok(decimal) = a[1].extract_u8() else {
        return Err(ItrErr::new(ItrErrCode::NativeFuncError, "decimal must fit u8"));
    };
    let supply = func_u64(&a[2], cty, "supply")?;
    let Ok(issuer) = expect_address(&a[3], cty.name(), "issuer", ItrErrCode::NativeFuncError) else {
        return Err(ItrErr::new(ItrErrCode::NativeFuncError, "issuer must be address"));
    };
    if raw.len() != 30 {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "asset metadata length {} is not 30", raw.len());
    }
    let (actual_issuer, _) = Address::decode(&raw[9..30])
        .map_err(|e| ItrErr::new(ItrErrCode::NativeFuncError, &format!("{}", e.msg)))?;
    Ok(Value::Bool(
        raw[0] == decimal
            && u64::from_be_bytes(raw[1..9].try_into().unwrap()) == supply
            && actual_issuer == issuer,
    ))
}

fn check_hacd_wire(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::check_hacd_wire;
    let a = func_argv(argv, cty)?;
    let count = func_u64(&a[0], cty, "count")?;
    let names = func_bytes(&a[1], cty, "names")?;
    Ok(Value::Bool(hacd_wire_ok(count, &names)))
}

fn hacd_wire_ok(count: u64, names: &[u8]) -> bool {
    const NAME_LEN: usize = 6;
    const MAX_NAMES: u64 = 200;
    if count > MAX_NAMES {
        return false;
    }
    let need = (count as usize).saturating_mul(NAME_LEN);
    if names.len() != need {
        return false;
    }
    let mut seen: Vec<&[u8]> = Vec::with_capacity(count as usize);
    for name in names.chunks(NAME_LEN) {
        if !DiamondName::is_valid(name) || seen.contains(&name) {
            return false;
        }
        seen.push(name);
    }
    true
}

// ---------------------------------------------------------------------------
// the dynamic-gas surcharges (old ntfunc_dynamic_gas, frozen)
// ---------------------------------------------------------------------------

fn ntfunc_dynamic_gas(cty: NativeFunc, argv: &Value) -> i64 {
    fn merkle_root_gas(argv: &Value) -> Option<i64> {
        let args = argv_tuple(argv, 5)?;
        let hash_kind = args.first()?.extract_u8().ok()?;
        let Value::Bytes(siblings) = args.get(3)? else {
            return None;
        };
        if siblings.len() > 32 * 32 || siblings.len() % 32 != 0 {
            return None;
        }
        let hash_gas = hash_kind_gas(hash_kind)?;
        Some((siblings.len() as i64 / 32).saturating_mul(hash_gas))
    }

    fn merkle_multi_root_gas(argv: &Value) -> Option<i64> {
        let args = argv_tuple(argv, 4)?;
        let hash_kind = args.first()?.extract_u8().ok()?;
        let Value::Bytes(leaves) = args.get(1)? else {
            return None;
        };
        let Value::Bytes(proof) = args.get(2)? else {
            return None;
        };
        if leaves.is_empty()
            || leaves.len() % 32 != 0
            || proof.len() % 32 != 0
            || leaves.len() / 32 + proof.len() / 32 > 32
        {
            return None;
        }
        let hash_gas = hash_kind_gas(hash_kind)?;
        Some(((leaves.len() + proof.len()) as i64 / 32 - 1).saturating_mul(hash_gas))
    }

    fn bitmap_find_gas(argv: &Value) -> Option<i64> {
        let args = argv_tuple(argv, 5)?;
        let Value::Bytes(bitmap) = args.first()? else {
            return None;
        };
        let start = args.get(1)?.extract_u64().ok()?;
        let end = args.get(2)?.extract_u64().ok()?;
        let bit_len = u64::try_from(bitmap.len()).ok()?.checked_mul(8)?;
        if start >= end || end > bit_len {
            return None;
        }
        let bytes = ((end - 1) / 8 - start / 8 + 1) as i64;
        Some(bytes.saturating_mul(2))
    }

    match cty {
        NativeFunc::merkle_root => merkle_root_gas(argv).unwrap_or(0),
        NativeFunc::merkle_multi_root => merkle_multi_root_gas(argv).unwrap_or(0),
        NativeFunc::bitmap_find => bitmap_find_gas(argv).unwrap_or(0),
        _ => 0,
    }
}

/// The packed argv as a positional slice for the dynamic-gas readers: a
/// Tuple of the declared arity, or the single raw value at arity 1.
fn argv_tuple(argv: &Value, arity: usize) -> Option<Vec<Value>> {
    match argv {
        Value::Tuple(t) if t.len() == arity => Some(t.as_slice().to_vec()),
        _ if arity == 1 => Some(vec![argv.clone()]),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// dispatch (old NativeFunc::call / call_packed rows)
// ---------------------------------------------------------------------------

/// The NTFUNC `Concat` face: the argv slot is a byte string (extracted by
/// the interpreter with `extract_call_data`).
pub fn call_ntfunc(env: NativeFnEnv<'_>, idx: u8, argv: &[u8]) -> VmrtRes<(Value, i64)> {
    let cty = NativeFunc::try_from_u8(idx)?;
    if cty.argv_pack_of() != NativeArgvPack::Concat {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "native func {} requires packed argv", cty.name());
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
        NativeFunc::ascii_base58_validate_or_echo => {
            ascii_base58_validate_or_echo(env, argv)
        }
        _ => Err(itr_unpack(&format!(
            "native func {} requires concat argv but matched a packed row",
            cty.name()
        ))),
    }?;
    finish_ntfunc(cty, r)
}

fn itr_unpack(msg: &str) -> ItrErr {
    ItrErr(ItrErrCode::NativeFuncError, msg.to_owned())
}

/// The NTFUNC `Packed` face: the argv slot is structured Values.
pub fn call_ntfunc_packed(env: NativeFnEnv<'_>, idx: u8, argv: Value) -> VmrtRes<(Value, i64)> {
    let cty = NativeFunc::try_from_u8(idx)?;
    if cty.argv_pack_of() != NativeArgvPack::Packed {
        return itr_err_fmt!(ItrErrCode::NativeFuncError, "native func {} requires concat argv", cty.name());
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
            let addr = func_address(&packed_single(argv, cty)?, cty, "address")?;
            Value::U8(addr.version())
        }
        NativeFunc::is_privkey_unknown => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address")?;
            Value::Bool(addr.is_privkey_unknown())
        }
        NativeFunc::is_privkey_not_unknown => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address")?;
            Value::Bool(addr.is_privkey() && !addr.is_privkey_unknown())
        }
        NativeFunc::is_privkey => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address")?;
            Value::Bool(addr.is_privkey())
        }
        NativeFunc::is_contract => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address")?;
            Value::Bool(addr.is_contract())
        }
        NativeFunc::is_scriptmh => {
            let addr = func_address(&packed_single(argv, cty)?, cty, "address")?;
            Value::Bool(addr.is_scriptmh())
        }
        NativeFunc::buf_u16 => buf_read_be(env, argv, cty, 2)?,
        NativeFunc::buf_u32 => buf_read_be(env, argv, cty, 4)?,
        NativeFunc::buf_u64 => buf_read_be(env, argv, cty, 8)?,
        NativeFunc::buf_address => buf_address(env, argv)?,
        NativeFunc::buf_scan_u32 => buf_scan_u32(env, argv)?,
        NativeFunc::fee_add_bps_ceil => fee_add_bps_ceil(env, argv)?,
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

/// Old `call_ntenv`: the context-address read (Edit/View only; `Pure`
/// raises `InstDisabled`).
pub fn call_ntenv(exec: vmwire::rt::ExecCtx, context_addr: &Address, idx: u8) -> VmrtRes<(Value, i64)> {
    if exec.effect == vmwire::rt::EffectMode::Pure {
        return itr_err_code!(ItrErrCode::InstDisabled);
    }
    let env = NativeEnv::try_from_u8(idx)?;
    let r = match env {
        NativeEnv::context_address => Value::Address(*context_addr),
        NativeEnv::Null => unreachable!(),
    };
    Ok((r, env.gas_of()))
}

fn ctl_expect_no_arg(argv: Value, name: &str) -> VmrtErr {
    if argv.is_nil() {
        return Ok(());
    }
    itr_err_fmt!(
        ItrErrCode::IntentError,
        "native ctl '{}' expects no arguments",
        name
    )
}

fn ctl_require_edit(exec: ExecCtx, name: &str) -> VmrtErr {
    if exec.effect != EffectMode::Edit {
        return itr_err_fmt!(
            ItrErrCode::IntentError,
            "native ctl '{}' not allowed in non-edit mode",
            name
        );
    }
    Ok(())
}

fn ctl_require_non_pure(exec: ExecCtx, name: &str) -> VmrtErr {
    if exec.effect == EffectMode::Pure {
        return itr_err_fmt!(
            ItrErrCode::IntentError,
            "native ctl '{}' not allowed in pure mode",
            name
        );
    }
    Ok(())
}

fn ctl_contract_owner(bindings: &FrameBindings, name: &str) -> VmrtRes<ContractAddr> {
    bindings.this_contract.ok_or_else(|| {
        ItrErr::new(
            ItrErrCode::IntentError,
            &format!("intent '{}' only allowed in contract context", name),
        )
    })
}

type ContractAddr = vmwire::rt::ContractAddress;

fn bound_intent_id(intent_state: &IntentScopeState, name: &str) -> VmrtRes<usize> {
    intent_state.current_bound_intent_id().ok_or_else(|| {
        ItrErr::new(
            ItrErrCode::IntentError,
            &format!("intent '{}' requires bound intent", name),
        )
    })
}

fn extract_intent_handle_id(argv: &Value, name: &str) -> VmrtRes<usize> {
    let err_msg = format!("native ctl '{}' requires intent handle", name);
    extract_intent_handle_id_with_error(argv, ItrErrCode::IntentError, &err_msg)
}

pub(super) fn extract_intent_handle_id_with_error(
    argv: &Value,
    err_code: ItrErrCode,
    err_msg: &str,
) -> VmrtRes<usize> {
    let Some(handle) = argv.match_handle() else {
        return itr_err_fmt!(err_code, "{}", err_msg);
    };
    let Some(intent_id) = handle.downcast_ref::<IntentId>() else {
        return itr_err_fmt!(err_code, "{}", err_msg);
    };
    Ok(intent_id.0)
}

fn optional_intent_binding(
    argv: &Value,
    intents: &IntentRuntime,
    name: &str,
) -> VmrtRes<BoundIntentId> {
    if argv.is_nil() {
        return Ok(None);
    }
    let id = extract_intent_handle_id(argv, name)?;
    if !intents.exists(id) {
        return itr_err_fmt!(ItrErrCode::IntentError, "intent {} not found", id);
    }
    Ok(Some(id))
}

fn owned_bound_intent(
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &IntentRuntime,
    name: &str,
) -> VmrtRes<(ContractAddr, usize)> {
    let owner = ctl_contract_owner(bindings, name)?;
    let id = bound_intent_id(intent_state, name)?;
    intents.ensure_owner(&owner, id)?;
    Ok((owner, id))
}

fn tuple_argv_error(name: &str, expect: usize) -> ItrErr {
    ItrErr::new(
        ItrErrCode::IntentError,
        &format!("native ctl '{}' requires {} arguments", name, expect),
    )
}

fn ctl_expect_tuple(argv: Value, name: &str, expect: usize) -> VmrtRes<Vec<Value>> {
    let Value::Tuple(args) = argv else {
        return Err(tuple_argv_error(name, expect));
    };
    if args.len() != expect {
        return Err(tuple_argv_error(name, expect));
    }
    Ok(args.to_vec())
}

fn list_argv_error(name: &str) -> ItrErr {
    ItrErr::new(
        ItrErrCode::IntentError,
        &format!("native ctl '{}' requires list argument", name),
    )
}

fn ctl_expect_list(argv: Value, name: &str) -> VmrtRes<VecDeque<Value>> {
    let Value::Compo(compo) = argv else {
        return Err(list_argv_error(name));
    };
    if !compo.is_list() {
        return Err(list_argv_error(name));
    }
    compo
        .with_list(|list| Ok(list.clone()))
        .map_err(|_| list_argv_error(name))
}

fn ctl_expect_pair(argv: Value, name: &str) -> VmrtRes<(Value, Value)> {
    let mut items = ctl_expect_tuple(argv, name, 2)?.into_iter();
    Ok((items.next().unwrap(), items.next().unwrap()))
}

fn ctl_expect_kv_list(argv: Value, name: &str) -> VmrtRes<Vec<(Value, Value)>> {
    let items = ctl_expect_list(argv, name)?;
    if items.len() % 2 != 0 {
        return itr_err_fmt!(
            ItrErrCode::IntentError,
            "native ctl '{}' requires list(key,value,...)",
            name
        );
    }
    let mut pairs = Vec::with_capacity(items.len() / 2);
    let mut iter = items.into_iter();
    while let Some(key) = iter.next() {
        let val = iter.next().unwrap();
        pairs.push((key, val));
    }
    Ok(pairs)
}

fn ctl_expect_bytes(value: &Value, name: &str, label: &str) -> VmrtRes<Vec<u8>> {
    value.extract_bytes().map_err(|_| {
        ItrErr::new(
            ItrErrCode::IntentError,
            &format!("native ctl '{}' requires {} bytes argument", name, label),
        )
    })
}

fn ctl_expect_u32(value: &Value, name: &str, label: &str) -> VmrtRes<u32> {
    value.extract_u32().map_err(|_| {
        ItrErr::new(
            ItrErrCode::IntentError,
            &format!(
                "native ctl '{}' requires {} uint-family argument convertible to u32",
                name, label
            ),
        )
    })
}

fn ctl_expect_optional_bytes<'a>(
    value: &'a Value,
    name: &str,
    label: &str,
) -> VmrtRes<Option<&'a Value>> {
    if value.is_nil() {
        return Ok(None);
    }
    if matches!(value, Value::Bytes(_)) {
        return Ok(Some(value));
    }
    itr_err_fmt!(
        ItrErrCode::IntentError,
        "native ctl '{}' requires {} bytes argument",
        name,
        label
    )
}

fn ctl_put_kv_list(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
    name: &str,
) -> VmrtErr {
    ctl_require_edit(exec, name)?;
    let pairs = ctl_expect_kv_list(argv, name)?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, name)?;
    intents.put_many(&owner, id, pairs)
}

pub fn call_defer(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intents: &mut IntentRuntime,
    deferred_registry: &mut DeferredRegistry,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    if exec.effect != EffectMode::Edit {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "defer not allowed in non-edit mode"
        );
    }
    let Some(caddr) = bindings.this_contract else {
        return itr_err_fmt!(ItrErrCode::DeferredError, "defer requires contract context");
    };
    let intent_scope = if argv.is_nil() {
        Some(None)
    } else {
        let id = extract_intent_handle_id_with_error(
            &argv,
            ItrErrCode::DeferredError,
            "defer requires intent handle",
        )?;
        intents
            .ensure_owner(&caddr, id)
            .map_err(|e| ItrErr::new(ItrErrCode::DeferredError, &e.1))?;
        Some(Some(id))
    };
    deferred_registry.register_current(&caddr, intent_scope)?;
    Ok((Value::Nil, NativeCtl::defer.gas_of()))
}

pub fn call_defer_current(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    deferred_registry: &mut DeferredRegistry,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "defer_current")
        .map_err(|e| ItrErr::new(ItrErrCode::DeferredError, &e.1))?;
    if !argv.is_nil() {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "native ctl 'defer_current' expects no arguments"
        );
    }
    let Some(caddr) = bindings.this_contract else {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "defer_current requires contract context"
        );
    };
    let Some(id) = intent_state.current_bound_intent_id() else {
        return itr_err_fmt!(
            ItrErrCode::DeferredError,
            "defer_current requires bound intent"
        );
    };
    intents
        .ensure_owner(&caddr, id)
        .map_err(|e| ItrErr::new(ItrErrCode::DeferredError, &e.1))?;
    deferred_registry.register_current(&caddr, Some(Some(id)))?;
    Ok((Value::Nil, NativeCtl::defer_current.gas_of()))
}

pub fn call_intent_new(
    exec: ExecCtx,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_new")?;
    let owner = ctl_contract_owner(bindings, "intent_new")?;
    let id = intents.create(owner, ctl_expect_bytes(&argv, "intent_new", "kind")?)?;
    Ok((Value::handle(IntentId(id)), NativeCtl::intent_new.gas_of()))
}

pub fn call_intent_new_flat_kv(
    exec: ExecCtx,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_new_flat_kv")?;
    let mut args = ctl_expect_tuple(argv, "intent_new_flat_kv", 2)?.into_iter();
    let kind = ctl_expect_bytes(&args.next().unwrap(), "intent_new_flat_kv", "kind")?;
    let pairs = ctl_expect_kv_list(args.next().unwrap(), "intent_new_flat_kv")?;
    let owner = ctl_contract_owner(bindings, "intent_new_flat_kv")?;
    let id = intents.create(owner, kind)?;
    intents.put_many(&owner, id, pairs)?;
    Ok((
        Value::handle(IntentId(id)),
        NativeCtl::intent_new_flat_kv.gas_of(),
    ))
}

pub fn call_intent_use(
    exec: ExecCtx,
    cap: &SpaceCap,
    _bindings: &FrameBindings,
    intent_state: &mut IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_use")?;
    if intent_state.len() >= cap.intent_bind_depth {
        return itr_err_fmt!(
            ItrErrCode::IntentError,
            "intent bind depth exceeded max {}",
            cap.intent_bind_depth
        );
    }
    let binding = optional_intent_binding(&argv, intents, "intent_use")?;
    intent_state.push(binding);
    Ok((Value::Nil, NativeCtl::intent_use.gas_of()))
}

pub fn call_intent_use_kind(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &mut IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_use_kind")?;
    let owner = ctl_contract_owner(bindings, "intent_use_kind")?;
    if intent_state.len() >= cap.intent_bind_depth {
        return itr_err_fmt!(
            ItrErrCode::IntentError,
            "intent bind depth exceeded max {}",
            cap.intent_bind_depth
        );
    }
    let kind = ctl_expect_bytes(&argv, "intent_use_kind", "kind")?;
    let ids = intents.open_ids_by_kind(&owner, &kind)?;
    let id = match ids.len() {
        0 => {
            return itr_err_fmt!(
                ItrErrCode::IntentError,
                "intent_use_kind found no open intent of this kind"
            );
        }
        1 => ids[0],
        n => {
            return itr_err_fmt!(
                ItrErrCode::IntentError,
                "intent_use_kind kind addresses {} open intents, expected exactly 1",
                n
            );
        }
    };
    intent_state.push(Some(id));
    Ok((Value::Nil, NativeCtl::intent_use_kind.gas_of()))
}

pub fn call_intent_bound(
    exec: ExecCtx,
    _bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    _intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_bound")?;
    ctl_expect_no_arg(argv, "intent_bound")?;
    Ok((
        Value::Bool(intent_state.current_bound_intent_id().is_some()),
        NativeCtl::intent_bound.gas_of(),
    ))
}

pub fn call_intent_pop(
    exec: ExecCtx,
    _bindings: &FrameBindings,
    intent_state: &mut IntentScopeState,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_pop")?;
    ctl_expect_no_arg(argv, "intent_pop")?;
    if intent_state.pop().is_none() {
        return itr_err_fmt!(ItrErrCode::IntentError, "intent stack is empty");
    }
    Ok((Value::Nil, NativeCtl::intent_pop.gas_of()))
}

pub fn call_intent_put(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_put")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_put")?;
    let (key, val) = ctl_expect_pair(argv, "intent_put")?;
    intents.put(&owner, id, key, val)?;
    Ok((Value::Nil, NativeCtl::intent_put.gas_of()))
}

pub fn call_intent_get(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_get")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_get")?;
    Ok((
        intents.get(&owner, id, &argv)?,
        NativeCtl::intent_get.gas_of(),
    ))
}

pub fn call_intent_take(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take")?;
    Ok((
        intents.take(&owner, id, &argv)?,
        NativeCtl::intent_take.gas_of(),
    ))
}

pub fn call_intent_del(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_del")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_del")?;
    intents.del(&owner, id, &argv)?;
    Ok((Value::Nil, NativeCtl::intent_del.gas_of()))
}

pub fn call_intent_has(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_has")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_has")?;
    Ok((
        Value::Bool(intents.has(&owner, id, &argv)?),
        NativeCtl::intent_has.gas_of(),
    ))
}

pub fn call_intent_kind(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_kind")?;
    ctl_expect_no_arg(argv, "intent_kind")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_kind")?;
    Ok((intents.kind(&owner, id)?, NativeCtl::intent_kind.gas_of()))
}

pub fn call_intent_kind_is(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_kind_is")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_kind_is")?;
    let kind = ctl_expect_bytes(&argv, "intent_kind_is", "kind")?;
    Ok((
        Value::Bool(intents.kind_is(&owner, id, &kind)?),
        NativeCtl::intent_kind_is.gas_of(),
    ))
}

pub fn call_intent_clear(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_clear")?;
    ctl_expect_no_arg(argv, "intent_clear")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_clear")?;
    intents.clear_data(&owner, id)?;
    Ok((Value::Nil, NativeCtl::intent_clear.gas_of()))
}

pub fn call_intent_len(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_len")?;
    ctl_expect_no_arg(argv, "intent_len")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_len")?;
    Ok((
        Value::U64(intents.len(&owner, id)? as u64),
        NativeCtl::intent_len.gas_of(),
    ))
}

pub fn call_intent_keys(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_keys")?;
    ctl_expect_no_arg(argv, "intent_keys")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_keys")?;
    let keys = intents
        .keys_sorted(&owner, id)?
        .into_iter()
        .map(Value::Bytes)
        .collect::<Vec<_>>();
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(keys, cap.compo_length)?),
        NativeCtl::intent_keys.gas_of(),
    ))
}

pub fn call_intent_get_or(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_get_or")?;
    let (key, def) = ctl_expect_pair(argv, "intent_get_or")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_get_or")?;
    Ok((
        intents.get_or(&owner, id, &key, def)?,
        NativeCtl::intent_get_or.gas_of(),
    ))
}

pub fn call_intent_require(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_require")?;
    Ok((
        intents.require(&owner, id, &argv)?,
        NativeCtl::intent_require.gas_of(),
    ))
}

pub fn call_intent_require_eq(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_eq")?;
    let (key, expected) = ctl_expect_pair(argv, "intent_require_eq")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_require_eq")?;
    Ok((
        intents.require_eq(&owner, id, &key, &expected)?,
        NativeCtl::intent_require_eq.gas_of(),
    ))
}

pub fn call_intent_take_or(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_or")?;
    let (key, def) = ctl_expect_pair(argv, "intent_take_or")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_or")?;
    let val = if intents.has(&owner, id, &key)? {
        intents.take(&owner, id, &key)?
    } else {
        def
    };
    Ok((val, NativeCtl::intent_take_or.gas_of()))
}

pub fn call_intent_replace(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_replace")?;
    let (key, val) = ctl_expect_pair(argv, "intent_replace")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_replace")?;
    Ok((
        intents.replace(&owner, id, key, val)?,
        NativeCtl::intent_replace.gas_of(),
    ))
}

pub fn call_intent_destroy(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_destroy")?;
    ctl_expect_no_arg(argv, "intent_destroy")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_destroy")?;
    intents.destroy(&owner, id)?;
    Ok((Value::Nil, NativeCtl::intent_destroy.gas_of()))
}

pub fn call_intent_put_if_absent(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_put_if_absent")?;
    let (key, val) = ctl_expect_pair(argv, "intent_put_if_absent")?;
    let (owner, id) =
        owned_bound_intent(bindings, intent_state, intents, "intent_put_if_absent")?;
    Ok((
        Value::Bool(intents.put_if_absent(&owner, id, key, val)?),
        NativeCtl::intent_put_if_absent.gas_of(),
    ))
}

pub fn call_intent_replace_if(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_replace_if")?;
    let items = ctl_expect_tuple(argv, "intent_replace_if", 3)?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_replace_if")?;
    Ok((
        Value::Bool(intents.replace_if(
            &owner,
            id,
            items[0].clone(),
            items[1].clone(),
            items[2].clone(),
        )?),
        NativeCtl::intent_replace_if.gas_of(),
    ))
}

pub fn call_intent_append(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_append")?;
    let (key, val) = ctl_expect_pair(argv, "intent_append")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_append")?;
    Ok((
        Value::U64(intents.append(&owner, id, key, &val)? as u64),
        NativeCtl::intent_append.gas_of(),
    ))
}

pub fn call_intent_inc(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_inc")?;
    let (key, delta) = ctl_expect_pair(argv, "intent_inc")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_inc")?;
    Ok((
        intents.inc(&owner, id, key, delta)?,
        NativeCtl::intent_inc.gas_of(),
    ))
}

pub fn call_intent_del_if(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_del_if")?;
    let (key, expected) = ctl_expect_pair(argv, "intent_del_if")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_del_if")?;
    Ok((
        Value::Bool(intents.del_if(&owner, id, key, expected)?),
        NativeCtl::intent_del_if.gas_of(),
    ))
}

pub fn call_intent_take_if(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_if")?;
    let (key, expected) = ctl_expect_pair(argv, "intent_take_if")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_if")?;
    let (hit, val) = intents.take_if(&owner, id, key, expected)?;
    Ok((
        Value::Tuple(TupleItem::new(vec![Value::Bool(hit), val])?),
        NativeCtl::intent_take_if.gas_of(),
    ))
}

pub fn call_intent_is_own_handle(
    exec: ExecCtx,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_is_own_handle")?;
    let owner = ctl_contract_owner(bindings, "intent_is_own_handle")?;
    let id = extract_intent_handle_id(&argv, "intent_is_own_handle")?;
    if !intents.exists(id) {
        return Ok((Value::Bool(false), NativeCtl::intent_is_own_handle.gas_of()));
    }
    Ok((
        Value::Bool(intents.is_owner(&owner, id)?),
        NativeCtl::intent_is_own_handle.gas_of(),
    ))
}

pub fn call_intent_destroy_if_empty(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_destroy_if_empty")?;
    ctl_expect_no_arg(argv, "intent_destroy_if_empty")?;
    let (owner, id) =
        owned_bound_intent(bindings, intent_state, intents, "intent_destroy_if_empty")?;
    Ok((
        Value::Bool(intents.destroy_if_empty(&owner, id)?),
        NativeCtl::intent_destroy_if_empty.gas_of(),
    ))
}

pub fn call_intent_keys_page(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_keys_page")?;
    let (cursor_arg, limit_arg) = ctl_expect_pair(argv, "intent_keys_page")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_keys_page")?;
    let cursor = ctl_expect_u32(&cursor_arg, "intent_keys_page", "cursor")? as usize;
    let limit = ctl_expect_u32(&limit_arg, "intent_keys_page", "limit")? as usize;
    let (next, keys) = intents.keys_page(&owner, id, cursor, limit)?;
    let list = Value::Compo(CompoItem::from_list_with_limit(
        keys.into_iter().map(Value::Bytes).collect::<Vec<_>>(),
        cap.compo_length,
    )?);
    let next_cursor = next.map(|v| Value::U32(v as u32)).unwrap_or(Value::Nil);
    Ok((
        Value::Tuple(TupleItem::new(vec![next_cursor, list])?),
        NativeCtl::intent_keys_page.gas_of(),
    ))
}

pub fn call_intent_keys_after(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_keys_after")?;
    let (after_key, limit_arg) = ctl_expect_pair(argv, "intent_keys_after")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_keys_after")?;
    let limit = ctl_expect_u32(&limit_arg, "intent_keys_after", "limit")? as usize;
    let start = ctl_expect_optional_bytes(&after_key, "intent_keys_after", "after_key")?;
    let (next, keys) = intents.keys_after(&owner, id, start, limit)?;
    let list = Value::Compo(CompoItem::from_list_with_limit(
        keys.into_iter().map(Value::Bytes).collect::<Vec<_>>(),
        cap.compo_length,
    )?);
    let next_key = next.map(Value::Bytes).unwrap_or(Value::Nil);
    Ok((
        Value::Tuple(TupleItem::new(vec![next_key, list])?),
        NativeCtl::intent_keys_after.gas_of(),
    ))
}

pub fn call_intent_open_page(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    _intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_open_page")?;
    let owner = ctl_contract_owner(bindings, "intent_open_page")?;
    let (cursor_arg, limit_arg) = ctl_expect_pair(argv, "intent_open_page")?;
    let limit = (ctl_expect_u32(&limit_arg, "intent_open_page", "limit")? as usize)
        .min(cap.compo_length);
    let after = if cursor_arg.is_nil() {
        None
    } else {
        Some(ctl_expect_u32(&cursor_arg, "intent_open_page", "cursor")? as usize)
    };
    let (next, kinds) = intents.open_kind_page(&owner, after, limit)?;
    let list = Value::Compo(CompoItem::from_list_with_limit(
        kinds.into_iter().map(Value::Bytes).collect::<Vec<_>>(),
        cap.compo_length,
    )?);
    let next_cursor = next.map(|v| Value::U32(v as u32)).unwrap_or(Value::Nil);
    let out = Value::Tuple(TupleItem::new(vec![next_cursor, list])?);
    out.check_container_cap(cap)?;
    Ok((out, NativeCtl::intent_open_page.gas_of()))
}

pub fn call_intent_require_absent(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_absent")?;
    let (owner, id) =
        owned_bound_intent(bindings, intent_state, intents, "intent_require_absent")?;
    intents.require_absent(&owner, id, &argv)?;
    Ok((Value::Nil, NativeCtl::intent_require_absent.gas_of()))
}

pub fn call_intent_require_many(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_require_many")?
        .into_iter()
        .collect();
    let (owner, id) =
        owned_bound_intent(bindings, intent_state, intents, "intent_require_many")?;
    let vals = intents.require_many(&owner, id, &keys)?;
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(vals, cap.compo_length)?),
        NativeCtl::intent_require_many.gas_of(),
    ))
}

pub fn call_intent_require_map(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_require_map")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_require_map")?
        .into_iter()
        .collect();
    let (owner, id) =
        owned_bound_intent(bindings, intent_state, intents, "intent_require_map")?;
    Ok((
        Value::Compo(CompoItem::from_map_with_limit(
            intents.require_map(&owner, id, &keys)?,
            cap.compo_length,
        )?),
        NativeCtl::intent_require_map.gas_of(),
    ))
}

pub fn call_intent_put_flat_kv(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_put_kv_list(
        exec,
        bindings,
        intent_state,
        intents,
        argv,
        "intent_put_flat_kv",
    )?;
    Ok((Value::Nil, NativeCtl::intent_put_flat_kv.gas_of()))
}

pub fn call_intent_rename(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_rename")?;
    let (from_key, to_key) = ctl_expect_pair(argv, "intent_rename")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_rename")?;
    intents.move_key(&owner, id, from_key, to_key)?;
    Ok((Value::Nil, NativeCtl::intent_rename.gas_of()))
}

pub fn call_intent_add(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_add")?;
    let (key, delta) = ctl_expect_pair(argv, "intent_add")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_add")?;
    Ok((
        intents.add(&owner, id, key, delta)?,
        NativeCtl::intent_add.gas_of(),
    ))
}

pub fn call_intent_sub(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_sub")?;
    let (key, delta) = ctl_expect_pair(argv, "intent_sub")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_sub")?;
    Ok((
        intents.sub(&owner, id, key, delta)?,
        NativeCtl::intent_sub.gas_of(),
    ))
}

pub fn call_intent_take_many(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_take_many")?
        .into_iter()
        .collect();
    if keys.len() > cap.compo_length {
        return itr_err_code!(ItrErrCode::OutOfCompoLen);
    }
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_many")?;
    let vals = intents.take_many(&owner, id, &keys)?;
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(vals, cap.compo_length)?),
        NativeCtl::intent_take_many.gas_of(),
    ))
}

pub fn call_intent_take_map(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_take_map")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_take_map")?
        .into_iter()
        .collect();
    if keys.len() > cap.compo_length {
        return itr_err_code!(ItrErrCode::OutOfCompoLen);
    }
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_take_map")?;
    Ok((
        Value::Compo(CompoItem::from_map_with_limit(
            intents.take_map(&owner, id, &keys)?,
            cap.compo_length,
        )?),
        NativeCtl::intent_take_map.gas_of(),
    ))
}

pub fn call_intent_del_many(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_del_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_del_many")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_del_many")?;
    Ok((
        Value::U64(intents.del_many(&owner, id, &keys)? as u64),
        NativeCtl::intent_del_many.gas_of(),
    ))
}

pub fn call_intent_has_all(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_has_all")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_has_all")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_has_all")?;
    Ok((
        Value::Bool(intents.has_all(&owner, id, &keys)?),
        NativeCtl::intent_has_all.gas_of(),
    ))
}

pub fn call_intent_has_any(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_non_pure(exec, "intent_has_any")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_has_any")?
        .into_iter()
        .collect();
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_has_any")?;
    Ok((
        Value::Bool(intents.has_any(&owner, id, &keys)?),
        NativeCtl::intent_has_any.gas_of(),
    ))
}

pub fn call_intent_consume(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_consume")?;
    let (owner, id) = owned_bound_intent(bindings, intent_state, intents, "intent_consume")?;
    Ok((
        intents.consume(&owner, id, &argv)?,
        NativeCtl::intent_consume.gas_of(),
    ))
}

pub fn call_intent_consume_many(
    exec: ExecCtx,
    cap: &SpaceCap,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_consume_many")?;
    let keys: Vec<Value> = ctl_expect_list(argv, "intent_consume_many")?
        .into_iter()
        .collect();
    if keys.len() > cap.compo_length {
        return itr_err_code!(ItrErrCode::OutOfCompoLen);
    }
    let (owner, id) =
        owned_bound_intent(bindings, intent_state, intents, "intent_consume_many")?;
    let vals = intents.consume_many(&owner, id, &keys)?;
    Ok((
        Value::Compo(CompoItem::from_list_with_limit(vals, cap.compo_length)?),
        NativeCtl::intent_consume_many.gas_of(),
    ))
}

pub fn call_intent_put_if_absent_or_match(
    exec: ExecCtx,
    bindings: &FrameBindings,
    intent_state: &IntentScopeState,
    intents: &mut IntentRuntime,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    ctl_require_edit(exec, "intent_put_if_absent_or_match")?;
    let (key, val) = ctl_expect_pair(argv, "intent_put_if_absent_or_match")?;
    let (owner, id) = owned_bound_intent(
        bindings,
        intent_state,
        intents,
        "intent_put_if_absent_or_match",
    )?;
    Ok((
        Value::Bool(intents.put_if_absent_or_match(&owner, id, key, val)?),
        NativeCtl::intent_put_if_absent_or_match.gas_of(),
    ))
}

/// Old `call_ntctl`: dispatches every NativeCtl row to its handler. The
/// handlers return the catalog `gas_of()` (plus runtime surcharges where
/// the old handlers did, e.g. `memory_init`); the interpreter adds the
/// return-value byte surcharge (`finish_ntcall`).
pub fn call_ntctl(
    exec: ExecCtx,
    cap: &SpaceCap,
    gst: &crate::gasextra::GasExtra,
    bindings: &mut FrameBindings,
    intent_state: &mut IntentScopeState,
    volatile: &mut VolatileKv,
    idx: u8,
    argv: Value,
) -> VmrtRes<(Value, i64)> {
    let VolatileKv {
        memory,
        intents,
        deferred_registry,
        ..
    } = volatile;
    match NativeCtl::try_from_u8(idx)? {
        NativeCtl::defer => call_defer(exec, bindings, intents, deferred_registry, argv),
        NativeCtl::defer_current => call_defer_current(
            exec,
            bindings,
            intent_state,
            intents,
            deferred_registry,
            argv,
        ),
        NativeCtl::intent_new => call_intent_new(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_new_flat_kv => {
            call_intent_new_flat_kv(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_use => {
            call_intent_use(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_pop => call_intent_pop(exec, bindings, intent_state, argv),
        NativeCtl::intent_is_own_handle => {
            call_intent_is_own_handle(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_kind => call_intent_kind(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_kind_is => {
            call_intent_kind_is(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_destroy => {
            call_intent_destroy(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_destroy_if_empty => {
            call_intent_destroy_if_empty(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_clear => call_intent_clear(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_len => call_intent_len(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_has => call_intent_has(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_keys => call_intent_keys(exec, cap, bindings, intent_state, intents, argv),
        NativeCtl::intent_keys_page => {
            call_intent_keys_page(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_keys_after => {
            call_intent_keys_after(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_get => call_intent_get(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_get_or => call_intent_get_or(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_require => {
            call_intent_require(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_require_eq => {
            call_intent_require_eq(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_require_absent => {
            call_intent_require_absent(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_require_many => {
            call_intent_require_many(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_require_map => {
            call_intent_require_map(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_has_all => {
            call_intent_has_all(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_has_any => {
            call_intent_has_any(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_put => call_intent_put(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_put_if_absent => {
            call_intent_put_if_absent(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_put_if_absent_or_match => {
            call_intent_put_if_absent_or_match(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_put_flat_kv => {
            call_intent_put_flat_kv(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_replace => {
            call_intent_replace(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_replace_if => {
            call_intent_replace_if(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_rename => call_intent_rename(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_take => call_intent_take(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_take_or => {
            call_intent_take_or(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_take_if => {
            call_intent_take_if(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_take_many => {
            call_intent_take_many(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_take_map => {
            call_intent_take_map(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_consume => {
            call_intent_consume(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_consume_many => {
            call_intent_consume_many(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_del => call_intent_del(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_del_if => call_intent_del_if(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_del_many => {
            call_intent_del_many(exec, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_append => call_intent_append(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_inc => call_intent_inc(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_add => call_intent_add(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_sub => call_intent_sub(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_use_kind => {
            call_intent_use_kind(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::intent_bound => call_intent_bound(exec, bindings, intent_state, intents, argv),
        NativeCtl::intent_open_page => {
            call_intent_open_page(exec, cap, bindings, intent_state, intents, argv)
        }
        NativeCtl::memory_init => {
            let ctx_addr = bindings.context_addr;
            memory_init(exec, cap, gst, &ctx_addr, memory, argv)
        }
        NativeCtl::Null => unreachable!(),
    }
}

/// Old `memory_init` (Edit only): absent key stores `true` and returns
/// `true`; a present key is left unchanged and returns `false`. The memory
/// map is the machine-level volatile memory namespace (see the module note
/// in exec.rs for the per-context scoping deviation).
fn memory_init(
    exec: vmwire::rt::ExecCtx,
    cap: &SpaceCap,
    gst: &crate::gasextra::GasExtra,
    context_addr: &Address,
    memory: &mut crate::exec::CtcMemoryMap,
    key: Value,
) -> VmrtRes<(Value, i64)> {
    if exec.effect != vmwire::rt::EffectMode::Edit {
        return itr_err_code!(ItrErrCode::InstDisabled);
    }
    let stored = Value::Bool(true);
    crate::exec::volatile_check_put(&key, &stored, cap, false, ItrErrCode::MemoryError)?;
    let key_bytes = key
        .extract_key_bytes_with_error_code(ItrErrCode::MemoryError)
        .map_err(|e| ItrErr::new(ItrErrCode::MemoryError, &e.1))?;
    let mut gas = NativeCtl::memory_init
        .gas_of()
        .saturating_add(gst.stack_write(key_bytes.len()));
    if memory.contains(context_addr, &key_bytes)? {
        return Ok((Value::Bool(false), gas));
    }
    gas = gas
        .saturating_add(gst.stack_write(stored.val_size()))
        .saturating_add(gst.memory_key_cost);
    memory.put_checked(context_addr, key_bytes, stored, cap)?;
    Ok((Value::Bool(true), gas))
}

// keep the unused-value lints honest on the value-ty face
#[allow(unused_imports)]
use ValueTy as _ValueTyReexport;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deferred::DeferredRegistry;
    use crate::intent::{IntentRuntime, IntentRuntimeLimits, IntentScopeState};
    use std::sync::Arc;

    fn packed(args: Vec<Value>) -> Value {
        Value::Tuple(TupleItem::new(args).unwrap())
    }

    fn contract_addr(seed: u8) -> ContractAddr {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1] = seed;
        ContractAddr::from_addr(Address::from(raw)).unwrap()
    }

    fn intent_bindings(owner: ContractAddr) -> FrameBindings {
        FrameBindings::contract(owner, owner, Arc::from(Vec::<Address>::new()))
    }

    fn intent_runtimes() -> (IntentRuntime, SpaceCap) {
        let cap = SpaceCap::new(0);
        (
            IntentRuntime::new(IntentRuntimeLimits::from_space_cap(&cap)),
            cap,
        )
    }

    fn intent_bytes(v: &[u8]) -> Value {
        Value::Bytes(v.to_vec())
    }

    fn intent_handle(id: usize) -> Value {
        Value::handle(IntentId(id))
    }

    fn page_args(cursor: Value, limit: u32) -> Value {
        Value::Tuple(TupleItem::new(vec![cursor, Value::U32(limit)]).unwrap())
    }

    fn page_items(v: &Value) -> (Value, Vec<Vec<u8>>) {
        let Value::Tuple(tuple) = v else {
            panic!("page must return a tuple, got {v:?}");
        };
        let (next, list) = (tuple.as_slice()[0].clone(), &tuple.as_slice()[1]);
        let Value::Compo(compo) = list else {
            panic!("page list must be compo, got {list:?}");
        };
        let mut kinds = Vec::new();
        compo
            .with_list(|items| {
                for item in items.iter() {
                    kinds.push(item.extract_bytes().unwrap());
                }
                Ok(())
            })
            .unwrap();
        (next, kinds)
    }

    #[test]
    fn intent_put_get_roundtrip_and_width_rules() {
        let owner = contract_addr(1);
        let bindings = intent_bindings(owner);
        let (mut intents, cap) = intent_runtimes();
        let mut state = IntentScopeState::default();
        let mut registry = DeferredRegistry::new();

        // intent_new returns a Handle carrying IntentId(1) (old ids start
        // at 1) and charges its row.
        let (handle, gas) = call_intent_new(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            intent_bytes(b"flash"),
        )
        .unwrap();
        assert_eq!(gas, NativeCtl::intent_new.gas_of());
        let id = handle
            .match_handle()
            .and_then(|h| h.downcast_ref::<IntentId>())
            .map(|id| id.0)
            .expect("intent_new returns IntentId handle");
        assert_eq!(id, 1);

        call_intent_use(
            ExecCtx::abst(),
            &cap,
            &bindings,
            &mut state,
            &mut intents,
            handle.clone(),
        )
        .unwrap();
        assert_eq!(state.current_bound_intent_id(), Some(id));
        call_intent_put(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            packed(vec![intent_bytes(b"k"), Value::U64(7)]),
        )
        .unwrap();
        let (got, _) = call_intent_get(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            intent_bytes(b"k"),
        )
        .unwrap();
        assert_eq!(got, Value::U64(7));
        let (kind, _) = call_intent_kind(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            Value::Nil,
        )
        .unwrap();
        assert_eq!(kind, intent_bytes(b"flash"));

        // First inc on an absent key keeps the delta's uint width.
        let (inc, _) = call_intent_inc(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            packed(vec![intent_bytes(b"c"), Value::U8(200)]),
        )
        .unwrap();
        assert_eq!(inc, Value::U8(200));
        let overflow = call_intent_inc(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            packed(vec![intent_bytes(b"c"), Value::U8(100)]),
        )
        .unwrap_err();
        assert_eq!(overflow.0, ItrErrCode::IntentError);
        assert!(overflow.1.contains("overflow"), "{}", overflow.1);

        // pop unbinds; defer_current registers the bound intent and dedups
        // against the handle form.
        call_intent_use(
            ExecCtx::abst(),
            &cap,
            &bindings,
            &mut state,
            &mut intents,
            handle.clone(),
        )
        .unwrap();
        registry.replace_defer_auth(Some(owner));
        let (nil, gas) = call_defer_current(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            &mut registry,
            Value::Nil,
        )
        .unwrap();
        assert!(nil.is_nil());
        assert_eq!(gas, NativeCtl::defer_current.gas_of());
        let dup = call_defer(
            ExecCtx::abst(),
            &bindings,
            &mut intents,
            &mut registry,
            handle,
        )
        .unwrap_err();
        assert_eq!(dup.0, ItrErrCode::DeferredError);
        assert!(dup.1.contains("duplicate"), "{}", dup.1);
        let drained = registry.drain_lifo();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].addr, owner);
        assert_eq!(drained[0].intent_scope, Some(Some(id)));

        call_intent_pop(ExecCtx::abst(), &bindings, &mut state, Value::Nil).unwrap();
        assert_eq!(state.current_bound_intent_id(), Some(id));
        call_intent_pop(ExecCtx::abst(), &bindings, &mut state, Value::Nil).unwrap();
        assert_eq!(state.current_bound_intent_id(), None);
    }

    #[test]
    fn intent_open_page_accepts_configured_composite_size() {
        let owner = contract_addr(1);
        let bindings = intent_bindings(owner);
        let state = IntentScopeState::default();
        let cap = SpaceCap {
            compo_length: 160,
            intent_new: 161,
            ..SpaceCap::new(0)
        };
        let mut intents = IntentRuntime::new(IntentRuntimeLimits::from_space_cap(&cap));
        for kind in 0..161u16 {
            intents.create(owner, kind.to_be_bytes().to_vec()).unwrap();
        }
        let (result, _) = call_intent_open_page(
            ExecCtx::abst(),
            &cap,
            &bindings,
            &state,
            &mut intents,
            page_args(Value::Nil, 161),
        )
        .unwrap();
        let (next, kinds) = page_items(&result);
        assert_eq!(next, Value::U32(160));
        assert_eq!(kinds.len(), 160);
    }

    #[test]
    fn intent_kind_uniqueness_and_open_page_clamp() {
        let owner = contract_addr(1);
        let mine = intent_bindings(owner);
        let (mut intents, _cap) = intent_runtimes();
        let first = intents.create(owner, b"flash".to_vec()).unwrap();
        let err = intents.create(owner, b"flash".to_vec()).unwrap_err();
        assert_eq!(err.0, ItrErrCode::IntentError);
        assert!(err.1.contains("already open"), "{}", err.1);
        assert_eq!(intents.open_ids_by_kind(&owner, b"flash").unwrap(), vec![first]);
        intents.destroy(&owner, first).unwrap();
        let again = intents.create(owner, b"flash".to_vec()).unwrap();
        assert_ne!(again, first);

        intents.create(owner, b"k1".to_vec()).unwrap();
        intents.create(owner, b"k2".to_vec()).unwrap();
        intents.create(owner, b"k3".to_vec()).unwrap();
        let mut state = IntentScopeState::default();
        let mut cap = SpaceCap::new(0);
        cap.compo_length = 2;
        let (r, _) = call_intent_open_page(
            ExecCtx::abst(),
            &cap,
            &mine,
            &state,
            &mut intents,
            page_args(Value::Nil, 8),
        )
        .unwrap();
        let (next, kinds) = page_items(&r);
        assert_eq!(kinds, vec![b"flash".to_vec(), b"k1".to_vec()]);
        assert_eq!(next, Value::U32(3));

        let (r, _) = call_intent_open_page(
            ExecCtx::abst(),
            &cap,
            &mine,
            &state,
            &mut intents,
            page_args(next, 3),
        )
        .unwrap();
        let (next, kinds) = page_items(&r);
        assert_eq!(kinds, vec![b"k2".to_vec(), b"k3".to_vec()]);
        assert!(next.is_nil());

        // A duplicated kind is fail-closed in intent_use_kind.
        let dup_owner = contract_addr(2);
        let b2 = intent_bindings(dup_owner);
        intents
            .create_ignoring_kind_uniqueness(dup_owner, b"dup".to_vec())
            .unwrap();
        intents
            .create_ignoring_kind_uniqueness(dup_owner, b"dup".to_vec())
            .unwrap();
        let err = call_intent_use_kind(
            ExecCtx::abst(),
            &SpaceCap::new(0),
            &b2,
            &mut state,
            &mut intents,
            intent_bytes(b"dup"),
        )
        .unwrap_err();
        assert_eq!(err.0, ItrErrCode::IntentError);
        assert!(err.1.contains("addresses 2 open intents"), "{}", err.1);
        let _ = &mut state;
    }

    #[test]
    fn intent_use_kind_and_defer_current_require_owner_and_edit() {
        let owner = contract_addr(1);
        let theirs = contract_addr(2);
        let bindings = intent_bindings(owner);
        let (mut intents, cap) = intent_runtimes();
        let my_id = intents.create(owner, b"flash".to_vec()).unwrap();
        intents.create(theirs, b"flash".to_vec()).unwrap();
        let mut state = IntentScopeState::default();
        let mut registry = DeferredRegistry::new();
        registry.replace_defer_auth(Some(owner));

        let (nil, _) = call_intent_use_kind(
            ExecCtx::abst(),
            &cap,
            &bindings,
            &mut state,
            &mut intents,
            intent_bytes(b"flash"),
        )
        .unwrap();
        assert!(nil.is_nil());
        assert_eq!(state.current_bound_intent_id(), Some(my_id));

        // A foreign intent bound through intent_use is rejected by
        // defer_current's owner check.
        let foreign = intents.create(theirs, b"other".to_vec()).unwrap();
        call_intent_use(
            ExecCtx::abst(),
            &cap,
            &bindings,
            &mut state,
            &mut intents,
            intent_handle(foreign),
        )
        .unwrap();
        assert_eq!(state.current_bound_intent_id(), Some(foreign));
        let err = call_defer_current(
            ExecCtx::abst(),
            &bindings,
            &state,
            &mut intents,
            &mut registry,
            Value::Nil,
        )
        .unwrap_err();
        assert_eq!(err.0, ItrErrCode::DeferredError);
        assert!(err.1.contains("not owned by contract"), "{}", err.1);
        assert!(registry.drain_lifo().is_empty());

        // View mode is rejected for edit-only ops.
        let view_exec = ExecCtx::new(vmwire::rt::EntryKind::Abst, EffectMode::View, 1);
        let err = call_intent_use_kind(
            view_exec,
            &cap,
            &bindings,
            &mut state,
            &mut intents,
            intent_bytes(b"flash"),
        )
        .unwrap_err();
        assert_eq!(err.0, ItrErrCode::IntentError);
    }

    #[test]
    fn intent_bound_reports_frame_binding_and_pure_is_rejected() {
        let owner = contract_addr(1);
        let bindings = intent_bindings(owner);
        let (mut intents, _cap) = intent_runtimes();
        let mut state = IntentScopeState::default();
        let (r, _) =
            call_intent_bound(ExecCtx::abst(), &bindings, &state, &mut intents, Value::Nil)
                .unwrap();
        assert_eq!(r, Value::Bool(false));
        state.push(None);
        let (r, _) =
            call_intent_bound(ExecCtx::abst(), &bindings, &state, &mut intents, Value::Nil)
                .unwrap();
        assert_eq!(r, Value::Bool(false));
        state.push(Some(7));
        let (r, _) =
            call_intent_bound(ExecCtx::abst(), &bindings, &state, &mut intents, Value::Nil)
                .unwrap();
        assert_eq!(r, Value::Bool(true));
        let pure_exec = ExecCtx::new(vmwire::rt::EntryKind::Abst, EffectMode::Pure, 1);
        let err =
            call_intent_bound(pure_exec, &bindings, &state, &mut intents, Value::Nil)
                .unwrap_err();
        assert_eq!(err.0, ItrErrCode::IntentError);
    }

    fn call_concat(cty: NativeFunc, buf: &[u8]) -> VmrtRes<(Value, i64)> {
        let cap = SpaceCap::new(0);
        call_ntfunc(NativeFnEnv::new(&cap), cty as u8, buf)
    }

    fn call_packed(cty: NativeFunc, argv: Value) -> VmrtRes<(Value, i64)> {
        let cap = SpaceCap::new(0);
        call_ntfunc_packed(NativeFnEnv::new(&cap), cty as u8, argv)
    }

    fn call_packed_args(cty: NativeFunc, args: Vec<Value>) -> VmrtRes<(Value, i64)> {
        call_packed(cty, packed(args))
    }

    fn list(items: Vec<Value>) -> Value {
        Value::Compo(CompoItem::from_list(items).unwrap())
    }

    fn hex(bytes: &[u8]) -> String {
        sys::ToHex::to_hex(bytes)
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn keccak_and_blake2_digest_vectors() {
        let (keccak, gas) = call_concat(NativeFunc::keccak256, b"abc").unwrap();
        assert_eq!(
            hex(&keccak.extract_bytes().unwrap()),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
        assert_eq!(gas, NativeFunc::keccak256.gas_of());

        let (b2s, _) = call_concat(NativeFunc::blake2s256, b"abc").unwrap();
        assert_eq!(
            hex(&b2s.extract_bytes().unwrap()),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );

        let (b2b, _) = call_concat(NativeFunc::blake2b256, b"abc").unwrap();
        assert_eq!(
            hex(&b2b.extract_bytes().unwrap()),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn merkle_multi_root_keccak_reference_vectors() {
        let leaves: [[u8; 32]; 3] =
            std::array::from_fn(|n| std::array::from_fn(|i| (i * 3 + n * 11 + 1) as u8));
        let proof: [[u8; 32]; 2] =
            std::array::from_fn(|n| std::array::from_fn(|i| (i * 5 + n * 19 + 7) as u8));
        let mut leaves_flat = Vec::new();
        for node in &leaves {
            leaves_flat.extend_from_slice(node);
        }
        let mut proof_flat = Vec::new();
        for node in &proof {
            proof_flat.extend_from_slice(node);
        }
        let (got, gas) = call_packed_args(
            NativeFunc::merkle_multi_root,
            vec![
                Value::U8(1),
                Value::Bytes(leaves_flat),
                Value::Bytes(proof_flat),
                Value::Bytes(vec![0b0000_1001]),
            ],
        )
        .unwrap();
        assert_eq!(
            hex(&got.extract_bytes().unwrap()),
            "d2a8325bf33e3750974057d4a555498bcc4e18907659224f4f0d26844a5abc7f"
        );
        assert_eq!(gas, 16 + 4 * 20);
    }

    #[test]
    fn merkle_root_keccak_orders_pairs_by_path() {
        let leaf = [0u8; 32];
        let sibling = [1u8; 32];
        let (left_first, _) = call_packed_args(
            NativeFunc::merkle_root,
            vec![
                Value::U8(1),
                Value::U8(0),
                Value::Bytes(leaf.to_vec()),
                Value::Bytes(sibling.to_vec()),
                Value::U64(0),
            ],
        )
        .unwrap();
        let (right_first, gas) = call_packed_args(
            NativeFunc::merkle_root,
            vec![
                Value::U8(1),
                Value::U8(0),
                Value::Bytes(leaf.to_vec()),
                Value::Bytes(sibling.to_vec()),
                Value::U64(1),
            ],
        )
        .unwrap();
        let mut ordered = Vec::new();
        ordered.extend_from_slice(&leaf);
        ordered.extend_from_slice(&sibling);
        assert_eq!(
            left_first,
            Value::Bytes(keccak256_digest(&ordered).extract_bytes().unwrap())
        );
        assert_ne!(left_first, right_first);
        assert_eq!(gas, 16 + 20);
    }

    #[test]
    fn p256_verify_accepts_high_s_vector_and_rejects_bad_lengths() {
        let input = unhex(concat!(
            "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023",
            "2ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18",
            "4cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd7",
            "62927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c73283",
            "8c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e"
        ));
        let args = vec![
            Value::Bytes(input[..32].to_vec()),
            Value::Bytes(input[32..96].to_vec()),
            Value::Bytes(input[96..].to_vec()),
        ];
        let (ok, gas) = call_packed_args(NativeFunc::p256_verify, args.clone()).unwrap();
        assert_eq!(ok, Value::Bool(true));
        assert_eq!(gas, 40);
        let bad = call_packed_args(
            NativeFunc::p256_verify,
            vec![
                Value::Bytes(vec![0; 31]),
                args[1].clone(),
                args[2].clone(),
            ],
        )
        .unwrap_err();
        assert_eq!(bad.0, ItrErrCode::NativeFuncError);
        assert!(bad.1.contains("p256_verify digest must be 32 bytes"));
    }

    #[test]
    fn patches_encodes_pause_insert_and_rejects_bad_shapes() {
        let (got, gas) = call_packed(
            NativeFunc::patches,
            list(vec![Value::U8(0), Value::U8(1), Value::U8(1)]),
        )
        .unwrap();
        assert_eq!(gas, 16);
        let mut expect = vec![1u8];
        expect.extend_from_slice(&0u16.to_be_bytes());
        expect.extend_from_slice(&1u16.to_be_bytes());
        expect.extend_from_slice(&1u16.to_be_bytes());
        expect.push(1);
        assert_eq!(got, Value::Bytes(expect));

        let (got, _) = call_packed(
            NativeFunc::patches,
            list(vec![
                Value::U8(0),
                Value::U8(0),
                Value::U64(0x0102_0304_0506_0708),
            ]),
        )
        .unwrap();
        let Value::Bytes(buf) = got else {
            panic!("expected bytes");
        };
        assert_eq!(&buf[7..], &[1, 2, 3, 4, 5, 6, 7, 8]);

        for bad in [
            list(vec![]),
            list(vec![Value::U8(0), Value::U8(0), Value::Bytes(vec![]), Value::U8(0)]),
            list(vec![
                Value::U8(0),
                Value::U8(0),
                Value::Bytes(vec![]),
                Value::U8(0),
                Value::U8(0),
                Value::Bytes(vec![]),
            ]),
            Value::U8(1),
        ] {
            assert!(call_packed(NativeFunc::patches, bad).is_err());
        }
    }

    fn tuple_items(v: Value) -> Vec<Value> {
        let Value::Tuple(tp) = v else {
            panic!("must be tuple");
        };
        tp.to_vec()
    }

    #[test]
    fn ascii_validate_transform_u128_hex_and_base58() {
        let (v, gas) = call_packed_args(
            NativeFunc::ascii_validate_transform,
            vec![
                Value::U8(ASCII_CLASS_IDENT),
                Value::U8(TXT_FLAG_TRIM_ASCII_WS | TXT_FLAG_TO_LOWER),
                Value::Bytes(b"  AbC_9  ".to_vec()),
            ],
        )
        .unwrap();
        assert_eq!(gas, 24);
        let res = tuple_items(v);
        assert_eq!(res[0], Value::U16(ASCII_ERR_OK));
        assert_eq!(res[1], Value::Bytes(b"abc_9".to_vec()));

        let (v, _) = call_packed_args(
            NativeFunc::ascii_u128_dec_unit,
            vec![
                Value::U8(DEC_UNIT_K1E3 | DEC_UNIT_M1E6),
                Value::U8(DEC_FLAG_SUFFIX_CASE_INSENSITIVE),
                Value::Bytes(b"21K".to_vec()),
            ],
        )
        .unwrap();
        let res = tuple_items(v);
        assert_eq!(res[0], Value::U16(ASCII_ERR_OK));
        assert_eq!(res[1], Value::U128(21_000));

        let (v, _) = call_concat(NativeFunc::ascii_hex_lower, b"AB12ef").unwrap();
        let res = tuple_items(v);
        assert_eq!(res[0], Value::U16(ASCII_ERR_OK));
        assert_eq!(res[1], Value::Bytes(b"ab12ef".to_vec()));
        let (v, _) = call_concat(NativeFunc::ascii_hex_lower, b"ABC").unwrap();
        assert_eq!(tuple_items(v)[0], Value::U16(ASCII_ERR_HEX_ODD));

        let (v, _) = call_concat(NativeFunc::ascii_base58_validate_or_echo, b"123ABCxyz").unwrap();
        let res = tuple_items(v);
        assert_eq!(res[0], Value::U16(ASCII_ERR_OK));
        assert_eq!(res[1], Value::Bytes(b"123ABCxyz".to_vec()));
        let (v, _) = call_concat(NativeFunc::ascii_base58_validate_or_echo, b"10OIl").unwrap();
        assert_eq!(tuple_items(v)[0], Value::U16(ASCII_ERR_INVALID_CHAR));
    }

    #[test]
    fn ascii_parse_flat_kv_builds_map_and_quotes_values() {
        let flags = KV_FLAG_ALLOW_OUTER_WS | KV_FLAG_ALLOW_INNER_WS | KV_FLAG_QUOTED_VALUE;
        let (v, gas) = call_packed_args(
            NativeFunc::ascii_parse_flat_kv,
            vec![
                Value::U8(b'{'),
                Value::U8(b';'),
                Value::U8(b','),
                Value::U8(b'}'),
                Value::U8(ASCII_CLASS_ALNUM),
                Value::U8(ASCII_CLASS_ALNUM),
                Value::U8(flags),
                Value::Bytes(br#"{x;"a,b",y;z}"#.to_vec()),
            ],
        )
        .unwrap();
        assert_eq!(gas, 40);
        let res = tuple_items(v);
        assert_eq!(res[0], Value::U16(ASCII_ERR_OK));
        let Value::Compo(map) = &res[1] else {
            panic!("must be map");
        };
        map.with_map(|m| {
            assert_eq!(m.get(b"x".as_slice()), Some(&Value::Bytes(b"a,b".to_vec())));
            assert_eq!(m.get(b"y".as_slice()), Some(&Value::Bytes(b"z".to_vec())));
            Ok(())
        })
        .unwrap();

        let bad = call_packed_args(
            NativeFunc::ascii_parse_flat_kv,
            vec![
                Value::U8(b'{'),
                Value::U8(b'_'),
                Value::U8(b','),
                Value::U8(b'}'),
                Value::U8(ASCII_CLASS_IDENT),
                Value::U8(ASCII_CLASS_IDENT),
                Value::U8(0),
                Value::Bytes(b"{a_b}".to_vec()),
            ],
        )
        .unwrap_err();
        assert_eq!(bad.0, ItrErrCode::NativeFuncError);

        let mut cap = SpaceCap::new(1);
        cap.value_size = 2;
        let (err, _) = call_ntfunc_packed(
            NativeFnEnv::new(&cap),
            NativeFunc::ascii_parse_flat_kv as u8,
            packed(vec![
                Value::U8(b'{'),
                Value::U8(b';'),
                Value::U8(b','),
                Value::U8(b'}'),
                Value::U8(ASCII_CLASS_ALNUM),
                Value::U8(ASCII_CLASS_ALNUM),
                Value::U8(KV_FLAG_ALLOW_OUTER_WS | KV_FLAG_ALLOW_INNER_WS),
                Value::Bytes(b"{abc;d}".to_vec()),
            ]),
        )
        .unwrap();
        assert_eq!(tuple_items(err)[0], Value::U16(ASCII_ERR_SPACE_CAP));
    }
}

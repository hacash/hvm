//! Compute roots from native Merkle proof arguments.

use super::arguments::{func_argv, func_bytes, func_u64, func_u8};
use sha2::Digest as _;
use sha2::Sha256;
use tiny_keccak::{Hasher, Keccak};
use vmwire::rt::error::{ItrErr, ItrErrCode};
use vmwire::rt::value::Value;
use vmwire::rt::{itr_err_fmt, NativeFnEnv, NativeFunc, VmrtRes};

pub(super) fn hash_kind_gas(hash_kind: u8) -> Option<i64> {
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

pub(super) fn merkle_root(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
    let _ = env;
    let cty = NativeFunc::merkle_root;
    let args = func_argv(argv, cty)?;
    let hash_kind = func_u8(&args[0], cty, "hash_kind")?;
    let pair_mode = func_u8(&args[1], cty, "pair_mode")?;
    let leaf = func_bytes(&args[2], cty, "leaf")?;
    let siblings = func_bytes(&args[3], cty, "siblings")?;
    let path = func_u64(&args[4], cty, "path")?;
    if hash_kind > 1 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_root invalid hash_kind {}",
            hash_kind
        );
    }
    if pair_mode > 1 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_root invalid pair_mode {}",
            pair_mode
        );
    }
    if leaf.len() != 32 {
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_root leaf must be 32 bytes"
        );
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
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_root path has bits outside the proof"
        );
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

pub(super) fn merkle_multi_root(env: NativeFnEnv<'_>, argv: Value) -> VmrtRes<Value> {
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
        return itr_err_fmt!(
            ItrErrCode::NativeFuncError,
            "merkle_multi_root requires at least one leaf"
        );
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
                return itr_err_fmt!(
                    ItrErrCode::NativeFuncError,
                    "merkle_multi_root proof exhausted"
                );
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

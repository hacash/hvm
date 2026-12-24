//! SPATCH / MPATCH patch-set codec and checked application, ported from
//! `old/vm/src/state/patch.rs`. The patch wire (count byte + 6-byte headers
//! + inserts) and the compare-then-apply law are consensus behavior; the
//! digest is sha2-256 of the patched bytes.

use crate::gasextra::GasExtra;
use crate::rt::{itr_err_code, ItrErr, ItrErrCode, VmrtRes};
use crate::rt::{SpaceCap, Value};

const PATCH_COUNT_MIN: u8 = 1;
const PATCH_COUNT_MAX: u8 = 16;
const PATCH_HEADER_LEN: usize = 6;

/// Encode `[(offset, delete_len, insert)]` as a canonical patch_set (old
/// `encode_patch_set`).
pub fn encode_patch_set(patches: &[(u16, u16, &[u8])]) -> VmrtRes<Vec<u8>> {
    let n = patches.len();
    if n < PATCH_COUNT_MIN as usize || n > PATCH_COUNT_MAX as usize {
        return itr_err_code!(ItrErrCode::StoragePatchInvalid);
    }
    let mut out = Vec::new();
    out.push(n as u8);
    for (offset, delete_len, insert) in patches {
        let insert_len = u16::try_from(insert.len())
            .map_err(|_| ItrErr::new(ItrErrCode::StoragePatchInvalid, "insert too long"))?;
        out.extend_from_slice(&offset.to_be_bytes());
        out.extend_from_slice(&delete_len.to_be_bytes());
        out.extend_from_slice(&insert_len.to_be_bytes());
        out.extend_from_slice(insert);
    }
    Ok(out)
}

/// Decode a canonical patch_set (old `decode_patch_set`): strictly ordered
/// non-overlapping offsets, whole-buffer canonical.
pub fn decode_patch_set(bytes: &[u8]) -> VmrtRes<Vec<(u16, u16, Vec<u8>)>> {
    if bytes.is_empty() {
        return itr_err_code!(ItrErrCode::StoragePatchInvalid);
    }
    let count = bytes[0];
    if !(PATCH_COUNT_MIN..=PATCH_COUNT_MAX).contains(&count) {
        return itr_err_code!(ItrErrCode::StoragePatchInvalid);
    }
    let mut i = 1usize;
    let mut patches = Vec::with_capacity(count as usize);
    let mut prev_offset: Option<u16> = None;
    let mut prev_end: u32 = 0;
    for _ in 0..count {
        let header_end = match i.checked_add(PATCH_HEADER_LEN) {
            Some(v) => v,
            None => return itr_err_code!(ItrErrCode::StoragePatchInvalid),
        };
        if header_end > bytes.len() {
            return itr_err_code!(ItrErrCode::StoragePatchInvalid);
        }
        let offset = u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        let delete_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]);
        let insert_len = u16::from_be_bytes([bytes[i + 4], bytes[i + 5]]);
        i = header_end;
        let insert_end = match i.checked_add(insert_len as usize) {
            Some(v) => v,
            None => return itr_err_code!(ItrErrCode::StoragePatchInvalid),
        };
        if insert_end > bytes.len() {
            return itr_err_code!(ItrErrCode::StoragePatchInvalid);
        }
        let insert = bytes[i..insert_end].to_vec();
        i = insert_end;
        if let Some(prev) = prev_offset {
            if (offset as u32) <= prev as u32 || (offset as u32) < prev_end {
                return itr_err_code!(ItrErrCode::StoragePatchInvalid);
            }
        }
        prev_offset = Some(offset);
        prev_end = (offset as u32) + (delete_len as u32);
        patches.push((offset, delete_len, insert));
    }
    if i != bytes.len() {
        return itr_err_code!(ItrErrCode::StoragePatchInvalid);
    }
    Ok(patches)
}

/// Apply a decoded patch set to `original` using original coordinates (old
/// `decode_and_apply` minus the decode step).
pub fn decode_and_apply(original: &[u8], patch_set: &[u8], cap: &SpaceCap) -> VmrtRes<Vec<u8>> {
    let patches = decode_patch_set(patch_set)?;
    let orig_len = original.len() as u32;
    for (offset, delete_len, _) in &patches {
        let end = (*offset as u32) + (*delete_len as u32);
        if end > orig_len {
            return itr_err_code!(ItrErrCode::StoragePatchInvalid);
        }
    }
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for (offset, delete_len, insert) in &patches {
        let off = *offset as usize;
        out.extend_from_slice(&original[cursor..off]);
        out.extend_from_slice(insert);
        cursor = off + (*delete_len as usize);
    }
    out.extend_from_slice(&original[cursor..]);
    if out.len() > cap.value_size {
        return itr_err_code!(ItrErrCode::StoragePatchInvalid);
    }
    Ok(out)
}

/// Compare-current, then decode + apply (old `apply_patch_checked`): the
/// whole patch semantics minus the store. `expected` must equal `original`
/// byte for byte. Returns `(patched bytes, sha256(patched))`; the gas for
/// the patch work is `GasExtra::patch_bytes` over the inspected bytes.
pub fn apply_patch_checked(
    original: &[u8],
    expected: &Value,
    patch_set: &Value,
    cap: &SpaceCap,
    _gst: &GasExtra,
) -> VmrtRes<(Vec<u8>, Vec<u8>)> {
    let (Value::Bytes(expected), Value::Bytes(patch_set)) = (expected, patch_set) else {
        return itr_err_code!(ItrErrCode::StoragePatchInvalid);
    };
    if original != expected.as_slice() {
        return itr_err_code!(ItrErrCode::StoragePatchExpected);
    }
    let final_bytes = decode_and_apply(original, patch_set, cap)?;
    let digest = sys::sha2_256(final_bytes.as_slice()).to_vec();
    Ok((final_bytes, digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Patch wire layout and round-trip.
    #[test]
    fn patch_set_wire() {
        let set = encode_patch_set(&[(0, 1, b"H")]).unwrap();
        assert_eq!(set, vec![1, 0, 0, 0, 1, 0, 1, b'H']);
        let patches = decode_patch_set(&set).unwrap();
        assert_eq!(patches, vec![(0u16, 1u16, b"H".to_vec())]);

        let set = encode_patch_set(&[(0, 1, b"H"), (2, 1, b"LL"), (4, 0, b"!")]).unwrap();
        let patches = decode_patch_set(&set).unwrap();
        assert_eq!(patches.len(), 3);
    }

    /// Apply semantics: splice inserts, keep the tail, cap the result.
    #[test]
    fn apply_semantics() {
        let cap = SpaceCap::new(0);
        let patch = encode_patch_set(&[(0, 1, b"H")]).unwrap();
        let out = decode_and_apply(b"hello", &patch, &cap).unwrap();
        assert_eq!(out, b"Hello");

        let patch = encode_patch_set(&[(5, 0, b" world")]).unwrap();
        let out = decode_and_apply(b"hello", &patch, &cap).unwrap();
        assert_eq!(out, b"hello world");

        // Out-of-bounds delete rejects.
        let patch = encode_patch_set(&[(4, 2, b"")]).unwrap();
        assert!(decode_and_apply(b"hello", &patch, &cap).is_err());
    }

    /// Compare-current gate and the sha2 digest.
    #[test]
    fn expected_gate_and_digest() {
        let cap = SpaceCap::new(0);
        let gst = GasExtra::default();
        let patch = Value::Bytes(encode_patch_set(&[(0, 1, b"H")]).unwrap());
        let e = apply_patch_checked(b"hello", &Value::Bytes(b"HELLO".to_vec()), &patch, &cap, &gst)
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::StoragePatchExpected);
        let (final_bytes, digest) =
            apply_patch_checked(b"hello", &Value::Bytes(b"hello".to_vec()), &patch, &cap, &gst)
                .unwrap();
        assert_eq!(final_bytes, b"Hello");
        assert_eq!(digest, sys::sha2_256(b"Hello").to_vec());
        // Non-bytes patch_set is invalid.
        let e = apply_patch_checked(b"hello", &Value::Bytes(b"hello".to_vec()), &Value::U64(1), &cap, &gst)
            .unwrap_err();
        assert_eq!(e.0, ItrErrCode::StoragePatchInvalid);
    }
}

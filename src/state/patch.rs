//! SPATCH and MPATCH share a patch format. Check the expected bytes before applying
//! the edits and return the digest of the resulting bytes.

use crate::gas::GasExtra;
use crate::rt::{itr_err_code, ItrErr, ItrErrCode, SpaceCap, Value, VmrtRes};

const PATCH_COUNT_MIN: u8 = 1;
const PATCH_COUNT_MAX: u8 = 16;
const PATCH_HEADER_LEN: usize = 6;

/// Encode (offset, delete length, insert bytes) edits as a canonical patch set.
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

/// Decode a canonical patch_set: strictly ordered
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

/// Decode the patch set and apply offsets in the original value.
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

/// Compare-current, then decode + apply: the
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

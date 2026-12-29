//! Namespace prefixes and key encoding shared by ledger readers and writers.

use field::Encode;

/// Contract state uses numeric namespaces. Prefix 0x5f is reserved for textual keys.
pub const KEY_CONTRACT: u8 = 0xc9;
pub const KEY_CONTRACT_EDITION: u8 = 0xca;
pub const KEY_CONTRACT_KV: u8 = 0xcd;
pub const KEY_CONTRACT_STATUS: u8 = 0xce;

/// Whether a raw state key names the contract object or its edition — the
/// two namespaces a contract CALL must read before executing anything
///.
pub fn is_contract_state_key(key: &[u8]) -> bool {
    matches!(
        key.first(),
        Some(&KEY_CONTRACT) | Some(&KEY_CONTRACT_EDITION)
    )
}

/// `prefix ++ key-encoding`.
pub fn state_key<K: Encode>(idx: u8, key: &K) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + Encode::size(key));
    out.push(idx);
    key.encode_to(&mut out);
    out
}

/// Disk tag for `addr||key` stored verbatim (`concat.len() <= 32`).
pub(super) const SKEY_TAG_PLAIN: u8 = 0x00;
/// Disk tag for `sha3(addr||key)` (`concat.len() > 32`).
pub(super) const SKEY_TAG_HASHED: u8 = 0x01;

/// The 0xCD inner slot key derivation.
pub fn encode_ctrt_kv_slot(cadr: &[u8], key: &[u8]) -> Vec<u8> {
    let concat_len = cadr.len().saturating_add(key.len());
    if concat_len > sys::HASH_SIZE {
        let mut stuff = Vec::with_capacity(concat_len);
        stuff.extend_from_slice(cadr);
        stuff.extend_from_slice(key);
        let mut out = Vec::with_capacity(1 + sys::HASH_SIZE);
        out.push(SKEY_TAG_HASHED);
        out.extend_from_slice(&sys::calculate_hash(stuff));
        out
    } else {
        let mut out = Vec::with_capacity(1 + concat_len);
        out.push(SKEY_TAG_PLAIN);
        out.extend_from_slice(cadr);
        out.extend_from_slice(key);
        out
    }
}

/// Read the address and key from a plaintext slot. A hashed slot cannot be split.
pub fn split_ctrt_kv_slot(slot: &[u8]) -> Option<(field::Address, &[u8])> {
    let (&tag, data) = slot.split_first()?;
    if tag != SKEY_TAG_PLAIN || data.len() > sys::HASH_SIZE {
        return None;
    }
    let (addr, key) = data.split_at_checked(field::Address::SIZE)?;
    let raw: [u8; field::Address::SIZE] = addr.try_into().ok()?;
    Some((field::Address::from(raw), key))
}

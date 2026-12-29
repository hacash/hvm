//! P2SH lock-script hashing + merkle proof wire, ported from
//! `old/vm/src/action/p2sh.rs`. The proof path IS consensus wire (the
//! `P2SHScriptProve` payload) and the scriptmh address derivation is
//! consensus math: leaf `sha3("p2sh_leaf_" || libs || codeconf || lockbox)`,
//! branch `sha3("p2sh_branch_" || left || right)` (`posi == 0` puts the
//! sibling on the LEFT), address = `script role(ripemd160(root))`.

use field::{Address, Encode, Hash, ListW1, Reader, Uint1};
use hvm_address::VmPolicyExt as _;
use ripemd::{Digest, Ripemd160};
use sys::Ret;

use super::code::CodeConf;
use super::contract::ContractAddrListW1;

/// One Merkle proof step: sibling hash + left/right position (old
/// `PosiHash`). `posi == 0` -> sibling on the LEFT, `posi == 1` -> sibling
/// on the RIGHT.
#[derive(Debug, Clone, PartialEq, Eq, field::FieldCodec)]
pub struct PosiHash {
    pub posi: Uint1,
    pub hash: Hash,
}

/// Merkle proof path (old `MerkelStuffs`).
pub type MerkelStuffs = ListW1<PosiHash>;

/// Result of `scriptmh` derivation (old `ScriptmhCalc`).
#[derive(Debug, Clone)]
pub struct ScriptmhCalc {
    /// Final `SCRIPTMH` address.
    pub address: Address,
    /// `ripemd160(root_sha3)` that becomes the address payload (20 bytes).
    pub payload20: [u8; 20],
    /// SHA3-256 chain: `[0]` is the leaf hash, `.last()` is the root hash.
    pub sha3_path: Vec<Hash>,
}

pub(crate) fn p2sh_sha3(data: impl AsRef<[u8]>) -> [u8; 32] {
    sys::calculate_hash(data.as_ref())
}

pub fn p2sh_ripemd160(data: impl AsRef<[u8]>) -> [u8; 20] {
    let mut hasher = Ripemd160::new();
    hasher.update(data.as_ref());
    hasher.finalize().into()
}

/// Construct a scriptmh-version address carrying the given 20-byte payload
/// (old `create_scriptmh_addr`).
pub fn create_scriptmh_addr(
    payload20: [u8; 20],
    policy: &chain_policy::ChainPolicy,
) -> Ret<Address> {
    policy.derive_script(payload20)
}

/// Hash a raw leaf. Builders and proof verification use this same commitment.
pub fn p2sh_leaf_hash(adrlibs: &ContractAddrListW1, codeconf: CodeConf, lockbox: &[u8]) -> Hash {
    let mut buf = b"p2sh_leaf_".to_vec();
    buf.extend(adrlibs.encode());
    buf.push(codeconf.raw());
    buf.extend_from_slice(lockbox);
    Hash::from(p2sh_sha3(buf))
}

/// Hash one ordered pair of sibling nodes.
pub fn p2sh_branch_hash(left: &Hash, right: &Hash) -> Hash {
    let mut buf = b"p2sh_branch_".to_vec();
    buf.extend_from_slice(left.as_bytes());
    buf.extend_from_slice(right.as_bytes());
    Hash::from(p2sh_sha3(buf))
}

/// Compute the `SCRIPTMH` address from the lib list, `codeconf`, lockbox
/// and Merkle proof (old `P2SHScriptProve::calc_scriptmh_from_lockbox`);
/// all hashed raw (`codeconf` one byte, lockbox/siblings without length
/// prefixes).
pub fn calc_scriptmh_from_lockbox(
    adrlibs: &ContractAddrListW1,
    codeconf: CodeConf,
    lockbox: &[u8],
    merkels: &MerkelStuffs,
    policy: &chain_policy::ChainPolicy,
) -> Ret<ScriptmhCalc> {
    field::Decode::validate(adrlibs, policy.context())?;
    let mut h = p2sh_leaf_hash(adrlibs, codeconf, lockbox);
    let mut path = vec![h];
    for step in merkels.as_list().iter() {
        let posi = step.posi.uint();
        if posi > 1 {
            return Err(sys::errf!(
                "p2sh Merkle position {} invalid, must be 0 or 1",
                posi
            ));
        }
        let ch = h;
        if step.hash == ch {
            return Err(sys::errf!("p2sh Merkle self pair is not allowed"));
        }
        // left or right: posi==0 means sibling on the left, posi==1 means
        // sibling on the right.
        let pair: [Hash; 2] = if posi == 0 {
            [step.hash, ch]
        } else {
            [ch, step.hash]
        };
        h = p2sh_branch_hash(&pair[0], &pair[1]);
        path.push(h);
    }
    let payload20 = p2sh_ripemd160(h.as_bytes());
    Ok(ScriptmhCalc {
        address: create_scriptmh_addr(payload20, policy)?,
        payload20,
        sha3_path: path,
    })
}

/// Parse the raw `state_addr || libs || lockbox` stuff (old
/// `P2shEntryPayload::parse` / `machine::transfer::parse_p2sh_code_stuff`).
pub fn parse_p2sh_entry_payload(
    payload: &[u8],
    ctx: chain_policy::DecodeContext,
) -> Ret<(Address, Vec<Address>, Vec<u8>)> {
    let mut r = Reader::new(payload, ctx);
    let state_addr: Address = r.read()?;
    if !ctx.address_policy.is_scriptmh(&state_addr) {
        return Err(sys::errf!(
            "address {} is not scriptmh type",
            state_addr.to_readable()
        ));
    }
    let libs: ContractAddrListW1 = r.read()?;
    let codes = payload[r.used()..].to_vec();
    Ok((
        state_addr,
        libs.as_list().iter().map(|a| a.to_addr()).collect(),
        codes,
    ))
}

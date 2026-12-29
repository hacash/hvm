//! Contract deployment, updates, main calls and P2SH proofs.

use field::{Address, BytesW2, Fixed2, Fixed3, Fixed4, Uint1, Uint4};

use crate::rt::{ContractAddrListW1, ContractEdit, ContractSto, MerkelStuffs};

/// Live `ContractDeploy` (kind 40): installs the contract object at
/// `ContractAddress::calculate(tx_main, nonce)` and runs its Construct hook
/// with `construct_argv` (old `action/contract.rs` wire, field order
/// pinned).
#[action_derive::action(
    kind = 40,
    tx_min = 3,
    scope = TOP,
    name = "ContractDeploy",
)]
pub struct ContractDeploy {
    /// The storage protocol fee the tx pays (the two-tier storage-fee
    /// boundary validates it against the priced minimum).
    pub protocol_cost: field::Amount,
    /// Contract nonce (the address derivation input).
    pub nonce: Uint4,
    /// Construct hook argv (checked against `SpaceCap::value_size`).
    pub construct_argv: BytesW2,
    /// Reserved marks (must stay zero; strict replay only — old fast-sync
    /// skips the check).
    pub marks: Fixed4,
    /// The whole contract object (header + functions + libraries).
    pub contract: ContractSto,
}

/// Live `ContractUpdate` (kind 41): applies `edit` to the contract at
/// `address` behind the CURRENT contract's Change/Append hook (old wire,
/// field order pinned).
#[action_derive::action(
    kind = 41,
    tx_min = 3,
    scope = TOP_ONLY_CAN_WITH_GUARD,
    name = "ContractUpdate",
)]
pub struct ContractUpdate {
    /// The storage protocol fee the tx pays.
    pub protocol_cost: field::Amount,
    /// The CONTRACT address (must exist).
    pub address: Address,
    /// Reserved marks (must stay zero; strict replay only).
    pub marks: Fixed2,
    /// The update payload (revision, slot replacements, function edits).
    pub edit: ContractEdit,
}

/// Live `ContractMainCall` (kind 44): runs arbitrary VM bytecode at tx
/// scope under the MAIN entry with the old zero-return policy (old
/// `action/maincall.rs` wire, field order pinned).
#[action_derive::action(
    kind = 44,
    tx_min = 3,
    scope = AST,
    name = "ContractMainCall",
)]
pub struct ContractMainCall {
    /// Reserved marks (must stay zero; checked on every replay mode).
    pub marks: Fixed3,
    /// Low bits: `CodeType` (0 = bytecode); the rest is reserved.
    pub codeconf: Uint1,
    /// The raw code body (verified against the runtime caps before entry).
    pub codes: BytesW2,
}

/// Live `P2SHScriptProve` (kind 46): derives the SCRIPTMH address from the
/// lib list + codeconf + lockbox + merkle proof and registers the
/// tx-scoped unlock record (old `action/p2sh.rs` wire, field order
/// pinned).
#[action_derive::action(
    kind = 46,
    tx_min = 3,
    scope = TOP,
    name = "P2SHScriptProve",
)]
pub struct P2SHScriptProve {
    /// Unlock witness bytes (not executed; the authorize hook receives
    /// them).
    pub argvkey: BytesW2,
    /// Lib address list for pure and codecall sites.
    pub adrlibs: ContractAddrListW1,
    /// Low bits: `CodeType`; the rest is reserved.
    pub codeconf: Uint1,
    /// The lockbox body (verified as bytecode).
    pub lockbox: BytesW2,
    /// The merkle proof path (`PosiHash` steps).
    pub merkels: MerkelStuffs,
    /// Reserved marks (must stay zero; checked on every replay mode).
    pub marks: Fixed2,
}

//! Wire declarations for environment and read-only host queries. The sibling files
//! implement the queries by source.

use field::{
    Address, AddressW1, AssetAmtW1, DiamondName, DiamondNameListMax200, DiamondNumber, Fold64,
    ListW1, Uint1, Uint2,
};
// ===== ACTENV (0x07xx) ======================================================

/// Syscall: query current block height (kind 0x0701).
#[action_derive::action(kind = 0x0701, tx_min = 3, scope = CALL_ONLY, name = "EnvHeight")]
pub struct EnvHeight {}

/// Syscall: query transaction main address (kind 0x0702).
#[action_derive::action(kind = 0x0702, tx_min = 3, scope = CALL_ONLY, name = "TxMainAddr")]
pub struct TxMainAddr {}

/// Syscall: query current block author address (kind 0x0703).
#[action_derive::action(kind = 0x0703, tx_min = 3, scope = CALL_ONLY, name = "BlockAuthorAddr")]
pub struct BlockAuthorAddr {}

/// Syscall: query transaction message count (kind 0x0704).
#[action_derive::action(kind = 0x0704, tx_min = 3, scope = CALL_ONLY, name = "TxMessageNum")]
pub struct TxMessageNum {}

/// Syscall: query transaction blob count (kind 0x0705).
#[action_derive::action(kind = 0x0705, tx_min = 3, scope = CALL_ONLY, name = "TxBlobNum")]
pub struct TxBlobNum {}

// ===== ACTVIEW (0x06xx) =====================================================

/// Syscall: query native balance (HACD count, SAT, HAC) of `addr`
/// (kind 0x0601).
#[action_derive::action(kind = 0x0601, tx_min = 3, scope = CALL_ONLY, name = "BalanceCoin")]
pub struct BalanceCoin {
    /// The queried account.
    pub addr: Address,
}

/// Syscall: query Asset #serial balance in atoms for `addr` (kind 0x0602).
#[action_derive::action(kind = 0x0602, tx_min = 3, scope = CALL_ONLY, name = "BalanceAsset")]
pub struct BalanceAsset {
    /// The queried account.
    pub addr: Address,
    /// Asset serial.
    pub serial: Fold64,
}

/// Syscall: fungible serial balance for `addr` (1 = HAC in zhu, 2 = SAT,
/// 3 = HACD count, above 10 = asset atoms; kind 0x0603).
#[action_derive::action(kind = 0x0603, tx_min = 3, scope = CALL_ONLY, name = "BalanceFungible")]
pub struct BalanceFungible {
    /// The queried account.
    pub addr: Address,
    /// Fungible serial.
    pub serial: Fold64,
}

/// Syscall: query Asset #serial metadata (decimals, supply, issuer;
/// kind 0x0604).
#[action_derive::action(kind = 0x0604, tx_min = 3, scope = CALL_ONLY, name = "AssetMeta")]
pub struct AssetMeta {
    /// Asset serial.
    pub serial: Fold64,
}

/// Syscall: check fungible balances of `addr` equal the expected table;
/// returns 1 only if every entry matches (kind 0x0605).
#[action_derive::action(kind = 0x0605, tx_min = 3, scope = CALL_ONLY, name = "BalanceTableCheck")]
pub struct BalanceTableCheck {
    /// The queried account.
    pub addr: Address,
    /// (serial, expected) pairs.
    pub table: AssetAmtW1,
}

/// Syscall: ordered, bounded fungible balance snapshot (kind 0x0606).
#[action_derive::action(kind = 0x0606, tx_min = 3, scope = CALL_ONLY, name = "BalanceFungibleBatch")]
pub struct BalanceFungibleBatch {
    /// The queried account.
    pub addr: Address,
    /// Serials in order.
    pub serials: ListW1<Fold64>,
}

/// Syscall: check whether `addr` signed this transaction; returns 0 or 1
/// (kind 0x0609).
#[action_derive::action(kind = 0x0609, tx_min = 3, scope = CALL_ONLY, name = "CheckSignature")]
pub struct CheckSignature {
    /// The queried signer.
    pub addr: Address,
}

/// Syscall: count signatures present among `keys` (kind 0x060A).
#[action_derive::action(kind = 0x060A, tx_min = 3, scope = CALL_ONLY, name = "SigsetCount")]
pub struct SigsetCount {
    /// The key set.
    pub keys: AddressW1,
}

/// Syscall: check at least `threshold` of `keys` signed (kind 0x060B).
#[action_derive::action(kind = 0x060B, tx_min = 3, scope = CALL_ONLY, name = "SigsetAtLeast")]
pub struct SigsetAtLeast {
    /// The key set.
    pub keys: AddressW1,
    /// Required count.
    pub threshold: Uint1,
}

/// Syscall: query inscription count of HACD (kind 0x0611).
#[action_derive::action(kind = 0x0611, tx_min = 3, scope = CALL_ONLY, name = "HacdInscNum")]
pub struct HacdInscNum {
    /// The diamond.
    pub diamond: DiamondName,
}

/// Syscall: query inscription at index `inscidx` of HACD (kind 0x0612).
#[action_derive::action(kind = 0x0612, tx_min = 3, scope = CALL_ONLY, name = "HacdInscGet")]
pub struct HacdInscGet {
    /// The diamond.
    pub diamond: DiamondName,
    /// 0-based inscription index.
    pub inscidx: Uint1,
}

/// Syscall: query HACD names owned by `addr`, page/limit (kind 0x0613).
#[action_derive::action(kind = 0x0613, tx_min = 3, scope = CALL_ONLY, name = "HacdNameList")]
pub struct HacdNameList {
    /// The queried account.
    pub addr: Address,
    /// Page index.
    pub page: DiamondNumber,
    /// Page size (≤ 200).
    pub limit: DiamondNumber,
}

/// Syscall: query owner addresses of HACD (kind 0x0614).
#[action_derive::action(kind = 0x0614, tx_min = 3, scope = CALL_ONLY, name = "HacdOwnerAddrs")]
pub struct HacdOwnerAddrs {
    /// Up to 50 diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query smelt of HACD — per entry number u64 BE, visual gene 10,
/// life gene 32 (kind 0x0615).
#[action_derive::action(kind = 0x0615, tx_min = 3, scope = CALL_ONLY, name = "HacdSmelt")]
pub struct HacdSmelt {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query diamond numbers of HACD as u64 big-endian (kind 0x0616).
#[action_derive::action(kind = 0x0616, tx_min = 3, scope = CALL_ONLY, name = "HacdNumberBatch")]
pub struct HacdNumberBatch {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query visual genes of HACD, 10 bytes each (kind 0x0617).
#[action_derive::action(kind = 0x0617, tx_min = 3, scope = CALL_ONLY, name = "HacdVisualGeneBatch")]
pub struct HacdVisualGeneBatch {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query life genes of HACD, 32 bytes each (kind 0x0618).
#[action_derive::action(kind = 0x0618, tx_min = 3, scope = CALL_ONLY, name = "HacdLifeGeneBatch")]
pub struct HacdLifeGeneBatch {
    /// The diamond names.
    pub diamonds: DiamondNameListMax200,
}

/// Syscall: query transaction message at index `idx` (kind 0x0621).
#[action_derive::action(kind = 0x0621, tx_min = 3, scope = CALL_ONLY, name = "TxMessage")]
pub struct TxMessage {
    /// 0-based message index.
    pub idx: Uint1,
}

/// Syscall: query the only transaction message (kind 0x0622).
#[action_derive::action(kind = 0x0622, tx_min = 3, scope = CALL_ONLY, name = "TxMessageSingle")]
pub struct TxMessageSingle {}

/// Syscall: query transaction blob byte range `start..end` (kind 0x0623).
#[action_derive::action(kind = 0x0623, tx_min = 3, scope = CALL_ONLY, name = "TxBlob")]
pub struct TxBlob {
    /// 0-based blob index.
    pub idx: Uint1,
    /// Inclusive start.
    pub start: Uint2,
    /// Exclusive end.
    pub end: Uint2,
}

/// Syscall: query transaction blob size in bytes (kind 0x0624).
#[action_derive::action(kind = 0x0624, tx_min = 3, scope = CALL_ONLY, name = "TxBlobSize")]
pub struct TxBlobSize {
    /// 0-based blob index.
    pub idx: Uint1,
}

//! Standard Ext-A declarations shared by protocol assembly and source tooling.
//! Runtime lookups always use the catalog sealed by the active chain.

use super::HostRowDesc;
use crate::rt::{Bytecode, ValueTy};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBinding {
    pub source_name: &'static str,
    pub row: HostRowDesc,
    /// Number of arguments before packing the raw action body.
    /// This says nothing about the body's length or field encodings.
    pub source_arity: usize,
}

macro_rules! hosts {
    ($( $family:ident { $( $key:ident => ($name:literal, $source:literal, $id:literal, $ret:ident, $argc:literal) ),+ $(,)? } )+) => {
        $($(
            pub const $key: HostBinding = HostBinding {
                row: HostRowDesc::raw(
                    u16::from_be_bytes([Bytecode::$family as u8, $id]),
                    $name,
                    ValueTy::$ret,
                ),
                source_name: $source,
                source_arity: $argc,
            };
        )+)+

        pub const HOSTS: &[HostBinding] = &[$($($key,)+)+];

        // Duplicate ABI kinds are a compile error. Use the same declarations
        // for source tooling and for the interpreter's constant-time lookup.
        mod kinds {
            $($(pub(super) const $key: u16 = super::$key.row.kind();)+)+
        }
        #[deny(unreachable_patterns)]
        pub const fn binding(kind: u16) -> Option<&'static HostBinding> {
            match kind {
                $($(kinds::$key => Some(&$key),)+)+
                _ => None,
            }
        }
    };
}

hosts! {
    ACTION {
        TRANSFER_HAC_TO => ("TransferHacTo", "transfer_hac_to", 0x01, Nil, 2),
        TRANSFER_HAC_FROM => ("TransferHacFrom", "transfer_hac_from", 0x0d, Nil, 2),
        TRANSFER_HAC_FROM_TO => ("TransferHacFromTo", "transfer_hac_from_to", 0x0e, Nil, 3),
        TRANSFER_SAT_TO => ("TransferSatTo", "transfer_sat_to", 0x0a, Nil, 2),
        TRANSFER_SAT_FROM => ("TransferSatFrom", "transfer_sat_from", 0x0b, Nil, 2),
        TRANSFER_SAT_FROM_TO => ("TransferSatFromTo", "transfer_sat_from_to", 0x0c, Nil, 3),
        TRANSFER_ASSET_TO => ("TransferAssetTo", "transfer_asset_to", 0x11, Nil, 2),
        TRANSFER_ASSET_FROM => ("TransferAssetFrom", "transfer_asset_from", 0x12, Nil, 2),
        TRANSFER_ASSET_FROM_TO => ("TransferAssetFromTo", "transfer_asset_from_to", 0x13, Nil, 3),
        TRANSFER_HACD_SINGLE_TO => ("TransferHacdSingleTo", "transfer_hacd_single_to", 0x05, Nil, 2),
        TRANSFER_HACD_FROM_TO => ("TransferHacdFromTo", "transfer_hacd_from_to", 0x06, Nil, 3),
        TRANSFER_HACD_TO => ("TransferHacdTo", "transfer_hacd_to", 0x07, Nil, 2),
        TRANSFER_HACD_FROM => ("TransferHacdFrom", "transfer_hacd_from", 0x08, Nil, 2),
        HACD_INSC_EDIT => ("hacd_insc_edit", "hacd_insc_edit", 0x22, Nil, 5),
    }
    ACTENV {
        ENV_HEIGHT => ("EnvHeight", "block_height", 0x01, U64, 0),
        TX_MAIN_ADDR => ("TxMainAddr", "tx_main_addr", 0x02, Address, 0),
        BLOCK_AUTHOR_ADDR => ("BlockAuthorAddr", "block_author_addr", 0x03, Address, 0),
        TX_MESSAGE_NUM => ("TxMessageNum", "tx_message_num", 0x04, U8, 0),
        TX_BLOB_NUM => ("TxBlobNum", "tx_blob_num", 0x05, U8, 0),
    }
    ACTVIEW {
        BALANCE_COIN => ("BalanceCoin", "balance_coin", 0x01, Bytes, 1),
        BALANCE_ASSET => ("BalanceAsset", "balance_asset", 0x02, U64, 2),
        BALANCE_FUNGIBLE => ("BalanceFungible", "balance_fungible", 0x03, U64, 2),
        ASSET_META => ("AssetMeta", "asset_meta", 0x04, Bytes, 1),
        BALANCE_TABLE_CHECK => ("BalanceTableCheck", "balance_table_check", 0x05, Bool, 2),
        BALANCE_FUNGIBLE_BATCH => ("BalanceFungibleBatch", "balance_fungible_batch", 0x06, Bytes, 2),
        CHECK_SIGNATURE => ("CheckSignature", "check_signature", 0x09, Bool, 1),
        SIGSET_COUNT => ("SigsetCount", "sigset_count", 0x0a, U8, 1),
        SIGSET_AT_LEAST => ("SigsetAtLeast", "sigset_at_least", 0x0b, Bool, 2),
        HACD_INSC_NUM => ("HacdInscNum", "hacd_insc_num", 0x11, U8, 1),
        HACD_INSC_GET => ("HacdInscGet", "hacd_insc_get", 0x12, Bytes, 2),
        HACD_NAME_LIST => ("HacdNameList", "hacd_name_list", 0x13, Bytes, 3),
        HACD_OWNER_ADDRS => ("HacdOwnerAddrs", "hacd_owner_addrs", 0x14, Bytes, 1),
        HACD_SMELT => ("HacdSmelt", "hacd_smelt", 0x15, Bytes, 1),
        HACD_NUMBER_BATCH => ("HacdNumberBatch", "hacd_number_batch", 0x16, Bytes, 1),
        HACD_VISUAL_GENE_BATCH => ("HacdVisualGeneBatch", "hacd_visual_gene_batch", 0x17, Bytes, 1),
        HACD_LIFE_GENE_BATCH => ("HacdLifeGeneBatch", "hacd_life_gene_batch", 0x18, Bytes, 1),
        TX_MESSAGE => ("TxMessage", "tx_message", 0x21, Bytes, 1),
        TX_MESSAGE_SINGLE => ("TxMessageSingle", "tx_message_single", 0x22, Bytes, 0),
        TX_BLOB => ("TxBlob", "tx_blob", 0x23, Bytes, 3),
        TX_BLOB_SIZE => ("TxBlobSize", "tx_blob_size", 0x24, U16, 1),
    }
}

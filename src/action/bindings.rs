/// Attach the standard handlers to the chain's EnvFuncs and Contracts groups.
/// Action order, codecs and scopes come exclusively from the wire declarations.
/// A chain supplying its own handlers can bind the same groups with exec and
/// extended instead. Missing and duplicate handlers are compile-time errors.
#[macro_export]
macro_rules! bind_actions {
    ($resume:path, [$($settings:tt)*], $tail:tt, $items:tt) => {
        $resume! { [
            exec: {
                EnvHeight = $crate::envfunc::env_height,
                TxMainAddr = $crate::envfunc::tx_main_addr,
                BlockAuthorAddr = $crate::envfunc::block_author_addr,
                TxMessageNum = $crate::envfunc::tx_message_num,
                TxBlobNum = $crate::envfunc::tx_blob_num,
                BalanceCoin = $crate::envfunc::balance_coin,
                BalanceAsset = $crate::envfunc::balance_asset,
                BalanceFungible = $crate::envfunc::balance_fungible,
                AssetMeta = $crate::envfunc::asset_meta,
                BalanceTableCheck = $crate::envfunc::balance_table_check,
                BalanceFungibleBatch = $crate::envfunc::balance_fungible_batch,
                CheckSignature = $crate::envfunc::check_signature,
                SigsetCount = $crate::envfunc::sigset_count,
                SigsetAtLeast = $crate::envfunc::sigset_at_least,
                HacdInscNum = $crate::envfunc::hacd_insc_num,
                HacdInscGet = $crate::envfunc::hacd_insc_get,
                HacdNameList = $crate::envfunc::hacd_name_list,
                HacdOwnerAddrs = $crate::envfunc::hacd_owner_addrs,
                HacdSmelt = $crate::envfunc::hacd_smelt,
                HacdNumberBatch = $crate::envfunc::hacd_number_batch,
                HacdVisualGeneBatch = $crate::envfunc::hacd_visual_gene_batch,
                HacdLifeGeneBatch = $crate::envfunc::hacd_life_gene_batch,
                TxMessage = $crate::envfunc::tx_message,
                TxMessageSingle = $crate::envfunc::tx_message_single,
                TxBlob = $crate::envfunc::tx_blob,
                TxBlobSize = $crate::envfunc::tx_blob_size,
            },
            extended: {
                ContractDeploy = $crate::deploy,
                ContractUpdate = $crate::update,
                ContractMainCall = $crate::main_call,
                P2SHScriptProve = $crate::prove,
            },
            $($settings)*
        ] $tail $items }
    };
}

/// VM environment actions callable only from contracts.
#[macro_export]
macro_rules! __env_funcs_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action EnvHeight = $crate::envfunc::EnvHeight scope = CALL_ONLY,
            action TxMainAddr = $crate::envfunc::TxMainAddr scope = CALL_ONLY,
            action BlockAuthorAddr = $crate::envfunc::BlockAuthorAddr scope = CALL_ONLY,
            action TxMessageNum = $crate::envfunc::TxMessageNum scope = CALL_ONLY,
            action TxBlobNum = $crate::envfunc::TxBlobNum scope = CALL_ONLY,
            action BalanceCoin = $crate::envfunc::BalanceCoin scope = CALL_ONLY,
            action BalanceAsset = $crate::envfunc::BalanceAsset scope = CALL_ONLY,
            action BalanceFungible = $crate::envfunc::BalanceFungible scope = CALL_ONLY,
            action AssetMeta = $crate::envfunc::AssetMeta scope = CALL_ONLY,
            action BalanceTableCheck = $crate::envfunc::BalanceTableCheck scope = CALL_ONLY,
            action BalanceFungibleBatch = $crate::envfunc::BalanceFungibleBatch scope = CALL_ONLY,
            action CheckSignature = $crate::envfunc::CheckSignature scope = CALL_ONLY,
            action SigsetCount = $crate::envfunc::SigsetCount scope = CALL_ONLY,
            action SigsetAtLeast = $crate::envfunc::SigsetAtLeast scope = CALL_ONLY,
            action HacdInscNum = $crate::envfunc::HacdInscNum scope = CALL_ONLY,
            action HacdInscGet = $crate::envfunc::HacdInscGet scope = CALL_ONLY,
            action HacdNameList = $crate::envfunc::HacdNameList scope = CALL_ONLY,
            action HacdOwnerAddrs = $crate::envfunc::HacdOwnerAddrs scope = CALL_ONLY,
            action HacdSmelt = $crate::envfunc::HacdSmelt scope = CALL_ONLY,
            action HacdNumberBatch = $crate::envfunc::HacdNumberBatch scope = CALL_ONLY,
            action HacdVisualGeneBatch = $crate::envfunc::HacdVisualGeneBatch scope = CALL_ONLY,
            action HacdLifeGeneBatch = $crate::envfunc::HacdLifeGeneBatch scope = CALL_ONLY,
            action TxMessage = $crate::envfunc::TxMessage scope = CALL_ONLY,
            action TxMessageSingle = $crate::envfunc::TxMessageSingle scope = CALL_ONLY,
            action TxBlob = $crate::envfunc::TxBlob scope = CALL_ONLY,
            action TxBlobSize = $crate::envfunc::TxBlobSize scope = CALL_ONLY,
        } }
    };
}

/// Contract and P2SH entry actions.
#[macro_export]
macro_rules! __contracts_action_group {
    ($resume:path, $settings:tt, $tail:tt, {$($items:tt)*}) => {
        $resume! { $settings $tail {
            $($items)*
            action ContractDeploy = $crate::contract::ContractDeploy scope = TOP,
            action ContractUpdate = $crate::contract::ContractUpdate scope = TOP_ONLY_CAN_WITH_GUARD,
            action ContractMainCall = $crate::contract::ContractMainCall scope = AST,
            action P2SHScriptProve = $crate::contract::P2SHScriptProve scope = TOP,
        } }
    };
}

pub use crate::{__contracts_action_group as Contracts, __env_funcs_action_group as EnvFuncs};

//! Contract records shared by transaction payloads and persistent state.
//! Admission, updates and executable caches live in hvm-codegen.

mod record;

pub use record::{
    code_conf_bytecode, fn_conf_is_external, AbstCall, ContractAbstCall, ContractAbstCallList,
    ContractAddrListW1, ContractAddrReplaceAt, ContractAddrReplaceAtList, ContractCalcFunc,
    ContractCalcFuncList, ContractEdit, ContractEdition, ContractMeta, ContractSto,
    ContractUserFunc, ContractUserFuncList, FN_CONF_EXTERNAL,
};

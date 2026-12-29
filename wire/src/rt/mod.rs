//! Consensus wire types used by contract tools and the execution engine.
//!
//! Start with [`ContractSto`] and [`ContractEdit`] for persisted records.
//! [`CodeType`] selects the code path
//!
//! - [`bytecode`] defines opcodes and [`verify`] validates the instruction stream.
//! - [`ir`] encodes structured programs for the shared HVM code generator.
//! - [`calc`] packages and verifies RV64IM kernels.
//!
//! [`value`] distinguishes stored values from runtime handles. [`callsite`]
//! and [`func_argv`] describe which address, method and arguments a call uses.
//! HVM integrates these definitions with ledger state and host actions.

#[cfg(feature = "program")]
pub mod bytecode;
#[cfg(feature = "program")]
pub mod calc;
#[cfg(feature = "program")]
pub mod callsite;
pub mod cap;
pub mod code;
pub mod contract;
pub mod error;
#[cfg(feature = "program")]
pub mod fin;
pub mod func_argv;
#[cfg(feature = "program")]
pub mod gas;
#[cfg(feature = "program")]
pub mod ir;
#[cfg(feature = "program")]
pub mod native;
pub mod p2sh;
pub mod packed_argv;
mod selector;
pub mod uint;
pub mod value;
#[cfg(feature = "program")]
pub mod verify;
#[cfg(feature = "program")]
pub mod xop;

pub use crate::{itr_err_code, itr_err_fmt};
#[cfg(feature = "program")]
pub use bytecode::{Bytecode, BytecodeMetadata};
#[cfg(feature = "program")]
pub use callsite::{decode_user_call_site, CallSpec, CallTarget, EffectMode};
pub use cap::{NativeFnEnv, SpaceCap, CALL_DATA_MAX};
pub use code::{ByteView, CodeConf, CodePkg, CodeStuff, CodeType};
pub use contract::{
    code_conf_bytecode, fn_conf_is_external, AbstCall, ContractAbstCall, ContractAbstCallList,
    ContractAddrListW1, ContractAddrReplaceAt, ContractAddrReplaceAtList, ContractCalcFunc,
    ContractCalcFuncList, ContractEdit, ContractEdition, ContractMeta, ContractSto,
    ContractUserFunc, ContractUserFuncList, FN_CONF_EXTERNAL,
};
pub use error::{from_itr, to_itr_code, ItrErr, ItrErrCode, VmrtErr, VmrtRes, VM_OTHER};
#[cfg(feature = "program")]
pub use fin::{
    fin_family_argc, fin_spec_lookup, fin_specs, is_fin_family, verify_fin_runtime_supported,
    FinKernel, FinRoundPolicy, FinSpec,
};
pub use func_argv::{FuncArgvTypes, MAX_FUNC_PARAM_LEN};
#[cfg(feature = "program")]
pub use gas::GasTable;
#[cfg(feature = "program")]
pub use ir::verify_ir_runtime_safe_bytecodes;
#[cfg(feature = "program")]
pub use native::{NativeArgvPack, NativeCtl, NativeEnv, NativeFunc};
pub use p2sh::{
    calc_scriptmh_from_lockbox, create_scriptmh_addr, parse_p2sh_entry_payload, MerkelStuffs,
    PosiHash, ScriptmhCalc,
};
pub use packed_argv::{packed_item_count, packed_payload_bytes};
pub use selector::{calc_func_sign, checked_func_sign, FnSign, FN_SIGN_WIDTH};
pub use value::{
    bytes_try_to_readable_string, decode_canonical_bool_byte, encode_canonical_bool_byte,
    fit_be_bytes, parse_cto_target_ty_param, parse_value_ty_param, trim_leading_zero_bytes,
    uint_key_bytes, value_content_eq, CompoInner, CompoItem, ContractAddress, HandleItem, IntentId,
    TupleItem, Value, ValueKey, ValueTy,
};
#[cfg(feature = "program")]
pub use xop::{decode_local_logic_mark, decode_local_operand_mark, LxLg, LxOp};

/// Old `REF_DUP_SIZE`: accounting size of a reference-typed value.
pub const REF_DUP_SIZE: usize = 8;

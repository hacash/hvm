//! Contract admission, checked updates, and executable function caches.
//! The protocol owns the persisted records. This layer prepares them for
//! execution with chain limits and a caller-supplied host catalog.

mod admission;
mod edit;
mod load;

pub use admission::{
    check_content, check_content_with_actions, convert_and_check, convert_and_check_with_actions,
    executable_bytes, verify_user_func_code,
};
pub use edit::{apply_edit, apply_edit_with_actions};
pub use load::{
    check_contract_self_reference, load_contract, load_contract_from, load_contract_with,
    lookup_abst, lookup_user, ContractObj, FnObj,
};
pub use vmwire::rt::contract::*;

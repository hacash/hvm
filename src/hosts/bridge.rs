//! Resolve chain actions and translate bridge errors into VM error codes.

use crate::hosts::{ExtSpec, HostTable};
use vmwire::rt::{Bytecode, ItrErr, ItrErrCode};

/// Keep reverts, storage failures and other action failures distinct.
pub(crate) fn map_bridge_itr_err(e: &sys::Error) -> ItrErr {
    let code = if e.is_revert() {
        ItrErrCode::ActCallRevert
    } else if e.is_fatal() && e.code == sys::storage_code::STATE_DECODE_FAILED {
        ItrErrCode::StateDecodeFailed
    } else if e.is_fatal() {
        ItrErrCode::StateReadFailed
    } else {
        ItrErrCode::ActCallError
    };
    ItrErr::new(code, &e.msg)
}

pub(crate) fn action_spec(
    bridge: &HostTable,
    inst: Bytecode,
    id: u8,
) -> vmwire::rt::VmrtRes<Option<ExtSpec>> {
    let kind = u16::from_be_bytes([inst as u8, id]);
    bridge.ext_spec(kind).map_err(|error| {
        if error.is(sys::codes::MISSING_REGISTRY_ENTRY) {
            missing_action(inst, id)
        } else {
            map_bridge_itr_err(&error)
        }
    })
}

pub(crate) fn missing_action(inst: Bytecode, id: u8) -> ItrErr {
    ItrErr(
        ItrErrCode::InstParamsErr,
        format!("{inst:?} id {id} not found"),
    )
}

pub(crate) fn verify_action(bridge: &HostTable, inst: Bytecode, id: u8) -> vmwire::rt::VmrtRes<()> {
    action_spec(bridge, inst, id)?
        .map(|_| ())
        .ok_or_else(|| missing_action(inst, id))
}

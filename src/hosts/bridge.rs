//! Resolve chain actions and translate bridge errors into VM error codes.

use crate::hosts::{ExtSpec, HostTable};
use vmwire::rt::{Bytecode, ItrErr, ItrErrCode};

/// Only a protocol ACTION or its synchronous transfer hook can pass
/// an existing business rejection through the interpreter.
pub(crate) fn map_action_error(e: &sys::Error) -> ItrErr {
    ItrErr::new(vmwire::rt::to_itr_code(e), &e.msg)
}

/// Lookups, reads and sandbox services cannot reject a chain action.
pub(crate) fn map_host_fault(e: &sys::Error) -> ItrErr {
    if e.is_revert() {
        ItrErr::new(ItrErrCode::ActCallError, &e.msg)
    } else {
        map_action_error(e)
    }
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
            map_host_fault(&error)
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

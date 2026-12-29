//! Host instructions execute only after the local executor yields.
mod access;
mod log;
mod native_calls;
mod status;
mod storage;
mod volatile;
use crate::backend::CheckedCall;
use crate::frame::Frame;
use crate::gas::{GasExtra, StepGas};
use crate::machine::VmEntry;

use access::{check_read, check_write};
use vmwire::rt::{Bytecode, SpaceCap, VmrtRes};

pub(crate) fn execute(
    kind: hvm_exec::HostKind,
    inst: Bytecode,
    host: &mut VmEntry<'_>,
    frame: &mut Frame,
    cap: &SpaceCap,
    gst: &GasExtra,
    step_gas: &mut StepGas,
) -> VmrtRes<Option<CheckedCall>> {
    use hvm_exec::HostKind::*;
    match kind {
        Action => super::host_actions::execute(inst, host, frame, cap, gst, step_gas),
        UserCall => return super::contract_calls::execute(inst, frame).map(Some),
        Native => native_calls::execute(inst, host, frame, cap, gst, step_gas),
        Volatile => volatile::execute(inst, host, frame, cap, gst, step_gas),
        Log => log::execute(inst, host, frame, cap, gst, step_gas),
        Status => status::execute(inst, host, frame, cap, gst, step_gas),
        Storage => storage::execute(inst, host, frame, cap, gst, step_gas),
    }?;
    Ok(None)
}

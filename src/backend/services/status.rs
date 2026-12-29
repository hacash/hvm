//! SGET and SPUT access the contract status map.

use super::{check_read, check_write};
use crate::frame::Frame;
use crate::gas::{GasExtra, StepGas};
use crate::machine::VmEntry;
use crate::state::status::StatusWrite;
use crate::state::{status_get_gas, VMState};
use vmwire::rt::{itr_err_code, Bytecode, ItrErrCode, SpaceCap};

pub(super) fn execute(
    inst: Bytecode,
    host: &mut VmEntry<'_>,
    frame: &mut Frame,
    cap: &SpaceCap,
    gst: &GasExtra,
    step_gas: &mut StepGas,
) -> vmwire::rt::VmrtErr {
    use Bytecode::*;
    match inst {
        SPUT => {
            check_write(frame.exec.effect)?;
            let v = frame.work.pop()?;
            let k = frame.work.pop()?;
            let addr = frame.bindings.context_addr;
            let write = StatusWrite::prepare(cap, &k, v)?;
            step_gas.storage(write.gas(gst));
            let mut vs = VMState::wrap(host.ledger().layer());
            write.apply(&mut vs, cap, &addr)?;
        }
        SGET => {
            check_read(frame.exec.effect)?;
            let addr = frame.bindings.context_addr;
            let k = frame.work.peek()?;
            let vs = VMState::wrap(host.ledger().layer());
            let v = vs.sget(cap, &addr, k)?;
            let v = v.into_valid_with_cap(cap)?;
            step_gas.storage(status_get_gas(gst, &v));
            *k = v;
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

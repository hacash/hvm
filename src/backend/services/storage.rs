//! Load, edit, renew or delete rented slots through VMState.

use super::{check_read, check_write};
use crate::frame::Frame;
use crate::gas::{GasExtra, StepGas};
use crate::machine::VmEntry;
use crate::state::VMState;
use vmwire::rt::{itr_err_code, Bytecode, ItrErr, ItrErrCode, SpaceCap, Value};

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
        SSTAT | SLOAD => {
            check_read(frame.exec.effect)?;
            let addr = frame.bindings.context_addr;
            let k = frame.work.peek()?;
            let hei = host.height();
            let mut vs = VMState::wrap(host.ledger().layer());
            let v = if inst == SSTAT {
                vs.sstat(gst, cap, hei, &addr, k)?
            } else {
                vs.sload(gst, cap, hei, &addr, k)?
            }
            .into_valid_with_cap(cap)?;
            if inst == SLOAD && !matches!(v, Value::Nil) {
                let vlen = v.val_size();
                step_gas.storage(gst.storage_read(vlen));
            }
            *k = v;
        }
        SPATCH => {
            check_write(frame.exec.effect)?;
            let patch_set = frame.work.pop()?.into_valid_with_cap(cap)?;
            let expected = frame.work.pop()?.into_valid_with_cap(cap)?;
            let patch_len = match &patch_set {
                Value::Bytes(b) => b.len(),
                _ => return itr_err_code!(ItrErrCode::StoragePatchInvalid),
            };
            let expected_len = match &expected {
                Value::Bytes(b) => b.len(),
                _ => return itr_err_code!(ItrErrCode::StoragePatchInvalid),
            };
            let k = frame.work.pop()?;
            let addr = frame.bindings.context_addr;
            let hei = host.height();
            let mut vs = VMState::wrap(host.ledger().layer());
            let (digest, fee, rebate, final_len) =
                vs.spatch(gst, cap, hei, &addr, k, expected, patch_set)?;
            let work_len = expected_len
                .checked_add(patch_len)
                .and_then(|len| len.checked_add(final_len))
                .ok_or_else(|| {
                    ItrErr::new(ItrErrCode::GasError, "storage patch work length overflow")
                })?;
            step_gas.resource(25 + gst.patch_bytes(work_len));
            step_gas.storage(fee);
            step_gas.rebate_add(rebate)?;
            frame.work.push(digest)?;
        }
        SEDIT => {
            check_write(frame.exec.effect)?;
            let v = frame.work.pop()?.into_valid_with_cap(cap)?;
            let k = frame.work.pop()?;
            let addr = frame.bindings.context_addr;
            let hei = host.height();
            let mut vs = VMState::wrap(host.ledger().layer());
            let (fee, rebate) = vs.sedit(gst, cap, hei, &addr, k, v)?;
            step_gas.storage(fee);
            step_gas.rebate_add(rebate)?;
        }
        SDEL => {
            check_write(frame.exec.effect)?;
            let k = frame.work.pop()?;
            let addr = frame.bindings.context_addr;
            let hei = host.height();
            let mut vs = VMState::wrap(host.ledger().layer());
            let refund = vs.sdel(gst, cap, hei, &addr, k)?;
            step_gas.rebate_add(refund)?;
        }
        SNEW => {
            check_write(frame.exec.effect)?;
            let p = frame.work.pop()?;
            let v = frame.work.pop()?.into_valid_with_cap(cap)?;
            let k = frame.work.pop()?;
            let addr = frame.bindings.context_addr;
            let hei = host.height();
            let mut vs = VMState::wrap(host.ledger().layer());
            let gas = vs.snew(gst, cap, hei, &addr, k, v, p)?;
            step_gas.storage(gas);
        }
        SRECV => {
            check_write(frame.exec.effect)?;
            let p = frame.work.pop()?;
            let k = frame.work.pop()?;
            let addr = frame.bindings.context_addr;
            let hei = host.height();
            let mut vs = VMState::wrap(host.ledger().layer());
            let gas = vs.srecv(gst, cap, hei, &addr, k, p)?;
            step_gas.storage(gas);
        }
        SRENT => {
            check_write(frame.exec.effect)?;
            let p = frame.work.pop()?;
            let k = frame.work.pop()?;
            let addr = frame.bindings.context_addr;
            let hei = host.height();
            let mut vs = VMState::wrap(host.ledger().layer());
            let gas = vs.srent(gst, cap, hei, &addr, k, p)?;
            step_gas.storage(gas);
        }

        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

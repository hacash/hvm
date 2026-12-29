//! Encode log topics and data. Enforce the transaction byte budget before committing.

use super::check_write;
use crate::frame::Frame;
use crate::gas::{GasExtra, StepGas};
use crate::machine::VmEntry;
use field::Encode;
use vmwire::receipt::{VmLog, LOG, LOG_TOPIC};
use vmwire::rt::{itr_err_code, itr_err_fmt, Bytecode, ItrErr, ItrErrCode, SpaceCap, Value};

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
        LOG1 | LOG2 | LOG3 | LOG4 => {
            check_write(frame.exec.effect)?;
            let n = (inst as u8 - LOG1 as u8 + 2) as usize;
            if n > frame.work.operands().len() {
                return itr_err_fmt!(ItrErrCode::StackError, "pop empty stack");
            }
            let len = frame.work.operands().len();
            let items: Vec<Value> = frame.work.take_tail(len - n);
            let mut log_bytes = 0usize;
            for v in &items {
                log_bytes = log_bytes.saturating_add(v.val_size());
            }
            if cap.log_size == 0 {
                return itr_err_fmt!(ItrErrCode::OutOfLogSize, "logging disabled");
            }
            let current_total = host.warm().log_bytes_total;
            let next_total = current_total
                .checked_add(log_bytes)
                .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfLogSize, "log bytes overflow"))?;
            if next_total > cap.log_size {
                return itr_err_fmt!(
                    ItrErrCode::OutOfLogSize,
                    "log bytes limit exceeded: {} > {}",
                    next_total,
                    cap.log_size
                );
            }
            host.warm().log_bytes_total = next_total;
            step_gas.storage(gst.log_bytes(log_bytes));
            let address = &frame.bindings.context_addr;
            if host.debug_logs() {
                if let Some(entry) = crate::tools::debug_text_entry(address, &items) {
                    if let Some(callbacks) = host.sandbox_host() {
                        callbacks.emit_log(&entry.topic, &entry.data);
                    } else {
                        host.ledger().emit_diagnostic_log(&entry.topic, &entry.data);
                    }
                    return Ok(());
                }
            }
            let encoded = VmLog::new(*address, items)?.encode();
            if let Some(callbacks) = host.sandbox_host() {
                callbacks.emit_log(LOG_TOPIC, &encoded);
            } else {
                host.ledger().emit_typed_log(LOG, LOG_TOPIC, &encoded);
            }
        }
        _ => return itr_err_code!(ItrErrCode::InstInvalid),
    }
    Ok(())
}

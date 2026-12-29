//! Local opcodes. No ledger or contract state is visible here.
mod arithmetic;
mod bytes;
mod container;
mod control;
mod heap;
mod locals;
mod logic;
mod stack;
mod values;

use crate::{LocalCost, Trap, Work};
use vmwire::rt::{itr_err_code, Bytecode, ItrErrCode, Value, VmrtRes};

#[inline(always)]
fn execute_local(
    inst: Bytecode,
    frame: &mut Work,
    code: &[u8],
    rules: Rules<'_>,
    step_gas: &mut LocalCost,
    diag: Option<&mut Option<Trap>>,
) -> VmrtRes<Option<Value>> {
    let Rules {
        cap,
        prices: gst,
        fitsh,
        ..
    } = rules;
    match inst as u8 {
        0x20..=0x3f => values::execute(inst, code, frame, cap, gst, step_gas, rules.policy),
        0x40..=0x47 | 0x51 => stack::execute(inst, code, frame, gst, step_gas),
        0x48..=0x50 | 0x52 => bytes::execute(inst, code, fitsh, frame, cap, gst, step_gas),
        0x53..=0x5b | 0x68 | 0x6a..=0x6b => {
            container::create::execute(inst, frame, cap, gst, step_gas)
        }
        0x60..=0x64 | 0x69 => container::read::execute(inst, frame, cap, gst, step_gas),
        0x5c..=0x5f | 0x65..=0x67 | 0x6c..=0x6f => {
            container::edit::execute(inst, fitsh, frame, cap, gst, step_gas)
        }
        0x79..=0x88 => locals::execute(inst, code, frame, cap, gst, step_gas),
        0x89..=0x8f => heap::execute(inst, code, frame, cap, gst, step_gas),
        0xa0..=0xaf => logic::execute(inst, frame, gst, step_gas),
        0xb0..=0xcf => arithmetic::execute(inst, code, frame, gst, step_gas),
        0xe0..=0xff => return control::execute(inst, code, frame, diag, cap, gst, step_gas),
        _ => itr_err_code!(ItrErrCode::InstInvalid),
    }?;
    Ok(None)
}

use crate::{Executor, Rules, Run, Stop};
use vmwire::rt::VmrtErr;

pub struct Builtin;

impl Executor for Builtin {
    type Image = ();
    fn prepare(&self, _: &[u8], _: &Rules<'_>) {}
    fn resume(
        &self,
        _: &(),
        work: &mut Work,
        run: &mut Run<'_, impl FnMut(LocalCost) -> VmrtErr>,
    ) -> VmrtRes<Stop> {
        let code = run.code();
        let rules = run.rules();
        loop {
            run.poll()?;
            let Some(&byte) = code.get(work.pc) else {
                return Ok(Stop::Return(Value::Nil));
            };
            let op = Bytecode::try_from_u8(byte)?;
            if crate::is_host(op) {
                return Ok(Stop::Host);
            }
            let result = run.local(op, |cost, trap| {
                work.pc += 1;
                execute_local(op, work, code, rules, cost, trap)
            })?;
            if let Some(value) = result {
                return Ok(Stop::Return(value));
            }
        }
    }
}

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
use vmwire::rt::bytecode::ExecClass;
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
    match inst.exec_class() {
        ExecClass::Values => values::execute(inst, code, frame, cap, gst, step_gas, rules.policy),
        ExecClass::Stack => stack::execute(inst, code, frame, gst, step_gas),
        ExecClass::Bytes => bytes::execute(inst, code, fitsh, frame, cap, gst, step_gas),
        ExecClass::ContainerCreate => container::create::execute(inst, frame, cap, gst, step_gas),
        ExecClass::ContainerRead => container::read::execute(inst, frame, cap, gst, step_gas),
        ExecClass::ContainerEdit => {
            container::edit::execute(inst, fitsh, frame, cap, gst, step_gas)
        }
        ExecClass::Locals => locals::execute(inst, code, frame, cap, gst, step_gas),
        ExecClass::Heap => heap::execute(inst, code, frame, cap, gst, step_gas),
        ExecClass::Logic => logic::execute(inst, frame, gst, step_gas),
        ExecClass::Arithmetic => arithmetic::execute(inst, code, frame, gst, step_gas),
        ExecClass::Control => return control::execute(inst, code, frame, diag, cap, gst, step_gas),
        ExecClass::IrOnly | ExecClass::Host(_) | ExecClass::Reserved => {
            itr_err_code!(ItrErrCode::InstInvalid)
        }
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

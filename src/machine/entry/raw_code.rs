//! Execute raw bytecode, IR or a P2SH script without a named contract function.

use super::VmEntry;
use crate::contract::FnObj;
use crate::frame::boundary;

use std::sync::Arc;
use vmwire::rt::callsite::EffectMode;
use vmwire::rt::{verify, CodeType, Value};

impl VmEntry<'_> {
    /// Run bytecode using the root context and bindings of this entry.
    pub fn run_raw(
        &mut self,
        codes: Arc<Vec<u8>>,
        param: Option<Value>,
        effect: EffectMode,
    ) -> vmwire::rt::VmrtRes<Value> {
        verify::verify_bytecodes(&codes)?;
        self.run_typed(CodeType::Bytecode, codes, param, effect)
    }

    /// Prepare the selected code format. IR compilation is charged when its frame
    /// starts.
    pub fn run_typed(
        &mut self,
        code_type: CodeType,
        codes: Arc<Vec<u8>>,
        param: Option<Value>,
        effect: EffectMode,
    ) -> vmwire::rt::VmrtRes<Value> {
        self.run_body(FnObj::plain(code_type, codes, 0, None), param, effect)
    }

    fn run_body(
        &mut self,
        fnobj: FnObj,
        param: Option<Value>,
        effect: EffectMode,
    ) -> vmwire::rt::VmrtRes<Value> {
        self.with_entry(self.kind, None, |vm| {
            let (exec, bindings) = vm.root_shapes(effect);
            vm.run_program(exec, bindings, &fnobj, None, param)
        })
        .map(|(_, value)| value)
    }

    /// Run main bytecode and check the result at the VM boundary.
    pub fn main_call_raw(&mut self, codes: Arc<Vec<u8>>) -> vmwire::rt::VmrtRes<Value> {
        let rv = self.run_raw(codes, None, EffectMode::Edit)?;
        boundary::check_vm_boundary_retv(&rv)?;
        Ok(rv)
    }

    /// Run a main call with an explicit bytecode or IR format.
    pub fn main_call_raw_typed(
        &mut self,
        code_type: CodeType,
        codes: Arc<Vec<u8>>,
    ) -> vmwire::rt::VmrtRes<Value> {
        let rv = self.run_typed(code_type, codes, None, EffectMode::Edit)?;
        boundary::check_vm_boundary_retv(&rv)?;
        Ok(rv)
    }
    /// Execute the script with its proof data. The caller interprets the result.
    pub fn p2sh_script(
        &mut self,
        code_stuff: &crate::rt::CodeStuff,
        prove: Option<Value>,
    ) -> vmwire::rt::VmrtRes<Value> {
        let code = FnObj::prepare_with_entry(
            0,
            code_stuff.try_into()?,
            None,
            self.cap,
            if prove.is_some() {
                verify::VerifyEntryStack::Argv
            } else {
                verify::VerifyEntryStack::Empty
            },
            &mut |_, _| Ok(()),
        )?;
        self.run_body(code, prove, EffectMode::Edit)
    }
}

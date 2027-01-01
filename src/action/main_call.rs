//! Validate a main call, execute it and optionally record its return value.

use crate::contract::FnObj;
use crate::contract_vm::ContractMainCallLeg;
use crate::hosts::verify_action;
use crate::machine::{EntryRequest, Machine};
use base::ledger::Ledger;
use field::{BytesW2, Uint1};
use sys::{codes, errc, Error, Ret};
use vmwire::rt::{CodeConf, CodeStuff};

impl Machine {
    pub(crate) fn prepare_main(&self, req: ContractMainCallLeg) -> Ret<FnObj> {
        CodeConf::parse(req.codeconf).map_err(Error::from)?;
        let stuff = CodeStuff {
            conf: Uint1::from(req.codeconf),
            data: BytesW2::from(req.codes).map_err(|e| errc(codes::INVALID_FORMAT, e.msg))?,
        };
        FnObj::prepare_with_entry(
            0,
            stuff.try_into()?,
            None,
            &self.config.cap,
            vmwire::rt::verify::VerifyEntryStack::Empty,
            &mut |op, id| verify_action(&self.config.bridge, op, id),
        )
        .map_err(Error::from)
    }

    /// Validate once before entry. The frame retains the raw IR for gas.
    pub(crate) fn execute_main_call(
        &mut self,
        ctx: &mut dyn Ledger,
        gas: base::Gas<'_>,
        req: ContractMainCallLeg,
    ) -> Ret<()> {
        let code = self.prepare_main(req)?;
        let (_, value) = self.entry(ctx, gas).enter(EntryRequest::Main(code))?;
        if ctx
            .receipt_features()
            .contains(vmwire::receipt::MAIN_CALL_RETURN.selector())
        {
            // Main already checked the boundary, output limit and zero return.
            // A future unsupported diagnostic value must never reject the tx.
            if let Ok(record) = vmwire::receipt::return_record(&value) {
                ctx.record_event(record);
            }
        }
        Ok(())
    }
}

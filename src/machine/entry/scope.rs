//! Bracket each entry with origin restoration, depth tracking and base-gas settlement.

use super::{entry_error, merge_entry_errors, VmEntry};
use crate::gas::{current_buckets, settle_compute_gas, GasBuckets};
use crate::rt::{itr_err_fmt, EntryKind, ItrErr, ItrErrCode, Value};
use base::action::ExecFrom;

impl VmEntry<'_> {
    /// Add the call base to the body's gas delta and require a positive total.
    /// `with_entry` merges any settlement error with the original body error.
    fn settle_entry_base(
        &mut self,
        kind: EntryKind,
        base: GasBuckets,
    ) -> vmwire::rt::VmrtRes<GasBuckets> {
        let current = current_buckets(self);
        let mut cost = current.checked_sub(base).ok_or_else(|| {
            ItrErr(
                ItrErrCode::GasError,
                format!("gas cost underflow: total={current:?}, base={base:?}"),
            )
        })?;
        let call_base = self.gst.entry_base(kind);
        if call_base > 0 {
            settle_compute_gas(self, call_base)?;
            cost.compute = cost.compute.saturating_add(call_base);
        }
        if cost.total() <= 0 {
            return itr_err_fmt!(
                ItrErrCode::GasError,
                "{kind:?} gas cost invalid: {}",
                cost.total()
            );
        }
        Ok(cost)
    }

    pub(in crate::machine) fn with_entry(
        &mut self,
        kind: EntryKind,
        target: Option<field::Address>,
        run: impl FnOnce(&mut Self) -> vmwire::rt::VmrtRes<Value>,
    ) -> vmwire::rt::VmrtRes<(GasBuckets, Value)> {
        let depth = self.runtime.depth;
        if let Some(diag) = self.runtime.diag.as_deref_mut() {
            if depth == 0 {
                *diag = Default::default();
            }
            diag.depth = depth as u32;
        }
        if depth > self.cap.reentry_level as usize {
            if let Some(diag) = self.runtime.diag.as_deref_mut() {
                diag.fail(
                    kind,
                    target,
                    crate::diag::ExitKind::Fault,
                    ItrErrCode::OutOfCallDepth.sys_code(),
                    None,
                    None,
                );
            }
            return Err(ItrErr::new(
                ItrErrCode::OutOfCallDepth,
                &format!(
                    "vm re-entry depth {depth} exceeded limit {}",
                    self.cap.reentry_level
                ),
            ));
        }
        self.runtime.depth += 1;
        let gas_before = current_buckets(self);
        let origin = self.ledger.exec_from();
        self.ledger.set_exec_from(ExecFrom::Call);
        let result = run(self);
        self.ledger.set_exec_from(origin);
        self.runtime.depth -= 1;

        let settled = self.settle_entry_base(kind, gas_before);
        let body_code = result.as_ref().err().map(|e| e.0);
        let cost = settled.as_ref().ok().copied();
        let outcome = match (result, settled) {
            (Ok(value), Ok(cost)) => Ok((cost, value)),
            (Ok(_), Err(settle)) => Err(settle),
            (Err(body), Ok(_)) => Err(body),
            (Err(body), Err(settle)) => {
                let body_code = body.0;
                let settle_code = settle.0;
                let error = merge_entry_errors(entry_error(body), entry_error(settle));
                let code = if error.code == body_code.sys_code() {
                    body_code
                } else {
                    settle_code
                };
                Err(ItrErr(code, error.msg))
            }
        };
        if let Some(diag) = self.runtime.diag.as_deref_mut() {
            diag.depth = depth as u32;
            if let Err(error) = &outcome {
                // The merge can promote a settlement fault over a body revert.
                // Report the same primary failure as the production entry.
                if body_code != Some(error.0) {
                    diag.discard_cause();
                }
                let classification = sys::Error::from(ItrErr(error.0, String::new()));
                diag.fail(
                    kind,
                    target,
                    crate::diag::ExitKind::of(&classification),
                    error.0.sys_code(),
                    cost,
                    None,
                );
            }
        }
        outcome
    }
}

//! Check bucket limits and ledger charges before publishing the new cumulative totals.

use super::{GasBuckets, GasExtra, StepGas};
use crate::machine::VmEntry;

use vmwire::rt::{ItrErr, ItrErrCode};

pub(crate) fn current_buckets(host: &mut VmEntry<'_>) -> GasBuckets {
    host.warm().gas
}

fn charge_gas(host: &mut VmEntry<'_>, amount: i64) -> vmwire::rt::VmrtRes<()> {
    host.gas().charge(amount).map_err(|error| {
        // The sandbox uses a running meter as an instruction guard. Report
        // depletion at its source so a user-supplied error is never rewritten.
        if host.sandbox_host().is_some() && error.is(sys::codes::OUT_OF_GAS) {
            let meter = host.gas();
            if amount > meter.remaining() {
                let guard = meter.used().saturating_add(meter.remaining());
                return ItrErr(
                    ItrErrCode::OutOfGas,
                    format!("sandbox budget exhausted (guard: {guard})"),
                );
            }
        }
        ItrErr(ItrErrCode::OutOfGas, error.msg)
    })
}

/// A step applies its rebate even when it is zero. Direct charges (entry,
/// contract load, IR and RV64) never call the rebate meter. If a rebate
/// fails, the charge stands and the cumulative buckets remain unchanged.
fn commit_charge(
    host: &mut VmEntry<'_>,
    total: i64,
    next: GasBuckets,
    rebate: Option<i64>,
) -> vmwire::rt::VmrtRes<()> {
    charge_gas(host, total)?;
    if let Some(rebate) = rebate {
        host.gas()
            .rebate(rebate)
            .map_err(|e| ItrErr::new(ItrErrCode::GasError, &e.msg))?;
    }
    host.warm().gas = next;
    Ok(())
}

fn check_limit(name: &str, used: i64, limit: i64) -> vmwire::rt::VmrtRes<()> {
    if limit > 0 && used > limit {
        return Err(ItrErr::new(
            ItrErrCode::OutOfGas,
            &format!("{name} gas limit exceeded: used {used} > limit {limit}"),
        ));
    }
    Ok(())
}

fn preview_bucket_add(name: &str, cur: i64, add: i64, limit: i64) -> vmwire::rt::VmrtRes<i64> {
    if add < 0 {
        return Err(ItrErr::new(
            ItrErrCode::GasError,
            &format!("gas cost invalid: {}", add),
        ));
    }
    let next = cur
        .checked_add(add)
        .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, &format!("{name} gas overflow")))?;
    check_limit(name, next, limit)?;
    Ok(next)
}

/// Direct charges validate each bucket in order before adding up the cost.
/// In particular a compute limit error takes precedence over resource overflow.
pub(crate) fn charge_and_commit_buckets(
    host: &mut VmEntry<'_>,
    compute: i64,
    resource: i64,
    storage: i64,
) -> vmwire::rt::VmrtRes<()> {
    let gst = host.gst();
    let cur = current_buckets(host);
    let next = GasBuckets {
        compute: preview_bucket_add("compute", cur.compute, compute, gst.compute_limit)?,
        resource: preview_bucket_add("resource", cur.resource, resource, gst.resource_limit)?,
        storage: preview_bucket_add("storage", cur.storage, storage, gst.storage_limit)?,
    };
    let total = GasBuckets {
        compute,
        resource,
        storage,
    }
    .checked_total()
    .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, "gas cost overflow"))?;
    commit_charge(host, total, next, None)
}

pub(crate) fn settle_resource_gas(host: &mut VmEntry<'_>, gas: i64) -> vmwire::rt::VmrtRes<()> {
    charge_and_commit_buckets(host, 0, gas, 0)
}

pub(crate) fn settle_compute_gas(host: &mut VmEntry<'_>, gas: i64) -> vmwire::rt::VmrtRes<()> {
    charge_and_commit_buckets(host, gas, 0, 0)
}

/// Steps check the total and all cumulative additions before any limit.
/// Keep this error order separate from the direct-charge path.
pub(crate) fn settle_step(
    host: &mut VmEntry<'_>,
    step: &StepGas,
    gst: &GasExtra,
) -> vmwire::rt::VmrtRes<()> {
    let b = step.buckets;
    if b.compute < 0 || b.resource < 0 || b.storage < 0 {
        return Err(ItrErr::new(
            ItrErrCode::GasError,
            &format!(
                "gas cost invalid: compute={}, resource={}, storage={}",
                b.compute, b.resource, b.storage
            ),
        ));
    }
    let step_total = b
        .checked_total()
        .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, "gas overflow"))?;
    let current = current_buckets(host);
    let next = current
        .checked_add(&b)
        .ok_or_else(|| ItrErr::new(ItrErrCode::OutOfGas, "gas use overflow"))?;
    check_limit("compute", next.compute, gst.compute_limit)?;
    check_limit("resource", next.resource, gst.resource_limit)?;
    check_limit("storage", next.storage, gst.storage_limit)?;
    commit_charge(host, step_total, next, Some(step.rebate))
}

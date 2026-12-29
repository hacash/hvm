//! Execute a verified RV64IM kernel and settle its resource use.

use crate::contract::FnObj;
use crate::frame::boundary;
use crate::gas::{charge_and_commit_buckets, current_buckets, settle_resource_gas, GasExtra};
use crate::machine::VmEntry;

use rv64 as calc;
use vmwire::rt::{itr_err_fmt, ItrErrCode, SpaceCap, Value, VmrtRes};

pub(crate) type Kernel = calc::CalcFnObj;

pub(crate) fn prepare(kernel: calc::verify::VerifiedKernel) -> VmrtRes<Kernel> {
    Kernel::prepare(kernel, calc::CalcHostConfig::new())
}

pub(super) fn run_calc(
    host: &mut VmEntry<'_>,
    calcfn: &Kernel,
    function: &FnObj,
    mut param: Value,
    cap: &SpaceCap,
    gst: &GasExtra,
    deadline: Option<std::time::Instant>,
    policy: &chain_policy::ChainPolicy,
) -> VmrtRes<Value> {
    let item_count = match &param {
        Value::Compo(c) if c.is_list() => Some(c.len().unwrap_or(0)),
        _ => None,
    };
    if let Some(n) = item_count {
        settle_resource_gas(host, gst.compo_items_read(n))?;
    }
    if !matches!(param, Value::Compo(_)) {
        if let Some(vtys) = function.agvty.as_ref() {
            boundary::check_params(vtys, &mut param, policy)?;
        }
    }
    let input_bytes = param.extract_call_data(cap)?;
    let cur = current_buckets(host);
    let host_rem = host.gas().remaining().max(0);
    let in_res = calc::ceil_div(input_bytes.len() as u64, 16) as i64;
    let mem_res = calcfn.mem_kib() as i64 * calc::CALC_MEM_RESOURCE_PER_KIB;
    let out_res_max = calc::ceil_div(calcfn.output_max() as u64, 16) as i64;
    let max_res = in_res.saturating_add(mem_res).saturating_add(out_res_max);
    let host_compute = host_rem.saturating_sub(max_res).max(0) as u64;
    let limit_compute = if gst.compute_limit > 0 {
        (gst.compute_limit - cur.compute).max(0) as u64
    } else {
        u64::MAX
    };
    let cycles = host_compute
        .min(limit_compute)
        .saturating_mul(calc::CYCLES_PER_COMPUTE);
    let limit_resource = if gst.resource_limit > 0 {
        (gst.resource_limit - cur.resource).max(0)
    } else {
        i64::MAX
    };
    let resource = limit_resource.min(host_rem);
    let limits = calc::CalcRunLimits {
        cycles,
        resource,
        deadline,
    };
    let exec = calcfn.run(&input_bytes, limits);
    // Disagreeing engines: reject before any calc gas
    // is settled. There is no agreed charge to keep.
    if matches!(exec.result, Err(calc::CalcAbortKind::EngineMismatch)) {
        return itr_err_fmt!(
            ItrErrCode::CalcEngineMismatch,
            "calc AOT/interpreter mismatch"
        );
    }
    let compute_gas = calc::ceil_div(exec.cycles_used, calc::CYCLES_PER_COMPUTE) as i64;
    charge_and_commit_buckets(host, compute_gas, exec.resource, 0)?;
    match exec.result {
        Ok(out) => Value::Bytes(out).into_valid_with_cap(cap),
        Err(calc::CalcAbortKind::Trap) => {
            return itr_err_fmt!(ItrErrCode::CalcTrap, "calc kernel trap");
        }
        Err(calc::CalcAbortKind::OutOfGas) => {
            return itr_err_fmt!(ItrErrCode::OutOfGas, "calc cycle budget exhausted");
        }
        Err(calc::CalcAbortKind::OutOfResource) => {
            return itr_err_fmt!(ItrErrCode::OutOfGas, "calc resource budget exhausted");
        }
        Err(calc::CalcAbortKind::Deadline) => {
            return itr_err_fmt!(
                ItrErrCode::ExecutionDeadline,
                "calc execution deadline exceeded"
            );
        }
        Err(calc::CalcAbortKind::EngineMismatch) => {
            return itr_err_fmt!(
                ItrErrCode::CalcEngineMismatch,
                "calc AOT/interpreter mismatch"
            );
        }
    }
}

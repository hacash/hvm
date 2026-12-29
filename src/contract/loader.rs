//! Load contracts by edition and charge cache misses.

use super::cache::CachedContract;
use super::load_contract_from;
use crate::gas::settle_resource_gas;
use crate::machine::VmEntry;

use std::sync::Arc;
use vmwire::rt::{itr_err_fmt, ContractAddress, ItrErrCode};

/// Edition check, cache hit, cap, load
/// + edition match + load gas.
pub(super) fn resolve_contract(
    host: &mut VmEntry<'_>,
    addr: &ContractAddress,
) -> vmwire::rt::VmrtRes<Arc<CachedContract>> {
    let cap = host.cap();
    // Update evicts the previous entry after its authorization hook. A ledger
    // rollback can also change the edition without restoring the warm cache.
    // Check the full record (revision, size and hash) before every cache hit.
    let state_ed = {
        let vs = crate::state::VMStateRead::wrap(host.ledger().layer());
        vs.contract_edition(addr)?
    };
    let Some(state_ed) = state_ed else {
        return itr_err_fmt!(
            ItrErrCode::NotFindContract,
            "cannot find contract edition {}",
            addr.to_readable()
        );
    };
    if let Some(cached) = host
        .warm()
        .contracts
        .lookup(addr, &state_ed, cap.loaded_contract)?
    {
        return Ok(cached);
    }
    let csto = {
        let vs = crate::state::VMStateRead::wrap(host.ledger().layer());
        vs.contract(addr)?
    };
    let Some(csto) = csto else {
        return itr_err_fmt!(
            ItrErrCode::NotFindContract,
            "cannot find contract {}",
            addr.to_readable()
        );
    };
    let obj = load_contract_from(std::borrow::Cow::Owned(csto), cap)?;
    let edition = obj.sto.calc_edition();
    if edition != state_ed {
        return itr_err_fmt!(
            ItrErrCode::ContractError,
            "contract edition mismatch {}",
            addr.to_readable()
        );
    }
    // Charge the fixed load cost and the encoded contract bytes on a cache miss.
    let gas = host
        .gst()
        .new_contract_load
        .saturating_add(host.gst().contract_bytes(state_ed.raw_size.uint() as usize));
    settle_resource_gas(host, gas)?;
    Ok(host.warm().contracts.insert_charged(*addr, edition, obj))
}

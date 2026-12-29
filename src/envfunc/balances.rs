//! Resolve coin, fungible and issued-asset balances and metadata.

use super::{
    out, AssetMeta, BalanceAsset, BalanceCoin, BalanceFungible, BalanceFungibleBatch,
    BalanceTableCheck,
};
use base::corestate::CoreState;
use base::{ActOut, Ledger};
use field::{Address, Encode};
use sys::Ret;

/// Fungible serial semantics shared by `balance_fungible` and
/// `balance_table_check` (old `fungible_balance_of`): 0 and 4..=10 are hard
/// errors, 1 = HAC in exact zhu, 2 = satoshi, 3 = diamond count, above 10
/// is an asset lookup. Reads the composite balance record of the OLD
/// mainnet layout.
fn fungible_balance_of(addr: &Address, serial: u64, ctx: &mut dyn Ledger) -> Ret<u64> {
    let balances = {
        let state = CoreState::wrap(ctx.layer());
        state.balance(addr)?.unwrap_or_default()
    };
    match serial {
        0 | 4..=10 => Err(sys::errf!(
            "fungible serial {} is not hac, sat, hacd, or an asset above 10",
            serial
        )),
        // 1 = HAC as exact zhu. Sub-zhu residue or a value above u64 aborts. Zero is 0.
        1 => Ok(balances.hacash.to_zhu_u64_exact()?),
        2 => Ok(balances.satoshi.uint()),
        // 3 = HACD count. The same number is not an asset through this ABI.
        3 => Ok(balances.diamond.uint()),
        _ => Ok(balances
            .assets
            .as_list()
            .iter()
            .find(|a| a.serial.uint() == serial)
            .map(|a| a.amount.uint())
            .unwrap_or(0)),
    }
}

pub fn balance_coin(a: &BalanceCoin, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    // Old fixed ABI: [diamond u32 BE][satoshi u64 BE][hac amount bytes],
    // read from the composite balance record (old `BalanceCoin` body).
    let balance = {
        let state = CoreState::wrap(ctx.layer());
        state.balance(&a.addr)?.unwrap_or_default()
    };
    let dia = balance.diamond.uint();
    if dia > u32::MAX as u64 {
        return Err(sys::errf!(
            "address {} diamond count {} exceeds u32::MAX",
            a.addr.to_readable(),
            dia
        ));
    }
    let hac = balance.hacash;
    let mut res = Vec::with_capacity(12 + hac.size());
    res.extend_from_slice(&(dia as u32).to_be_bytes());
    res.extend_from_slice(&balance.satoshi.uint().to_be_bytes());
    res.extend_from_slice(&hac.encode());
    out(a, res)
}

pub fn balance_asset(a: &BalanceAsset, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let serial = a.serial.uint();
    if serial == 0 {
        return Err(sys::errf!("asset serial cannot be zero"));
    }
    // Old body: look the serial up in the composite asset segment only
    // (a reserved fungible serial 4..=10 reads 0 here, unlike
    // balance_fungible which hard-errors).
    let amt = {
        let state = CoreState::wrap(ctx.layer());
        state.balance(&a.addr)?.unwrap_or_default()
    }
    .assets
    .as_list()
    .iter()
    .find(|a| a.serial.uint() == serial)
    .map(|a| a.amount.uint())
    .unwrap_or(0);
    out(a, amt.to_be_bytes().to_vec())
}

pub fn balance_fungible(a: &BalanceFungible, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let serial = a.serial.uint();
    if serial == 0 || (4..=10).contains(&serial) {
        return Err(sys::errf!(
            "fungible serial {} is not hac, sat, hacd, or an asset above 10",
            serial
        ));
    }
    let value = fungible_balance_of(&a.addr, serial, ctx)?;
    out(a, value.to_be_bytes().to_vec())
}

pub fn balance_fungible_batch(a: &BalanceFungibleBatch, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    const MAX_BATCH: usize = 32;
    let serials = a.serials.as_list();
    if serials.len() > MAX_BATCH {
        return Err(sys::errf!(
            "fungible balance batch cannot exceed {} entries",
            MAX_BATCH
        ));
    }
    // Keep the single-value syscall's hard-error semantics for every
    // serial, even when a later item is invalid.
    for serial in serials {
        if matches!(serial.uint(), 0 | 4..=10) {
            return Err(sys::errf!(
                "fungible serial {} is not hac, sat, hacd, or an asset above 10",
                serial.uint()
            ));
        }
    }
    let mut buf = Vec::with_capacity(1 + serials.len() * 8);
    buf.push(serials.len() as u8);
    for serial in serials {
        buf.extend_from_slice(&fungible_balance_of(&a.addr, serial.uint(), ctx)?.to_be_bytes());
    }
    out(a, buf)
}

pub fn balance_table_check(a: &BalanceTableCheck, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    // Verdict is deferred: the loop never short-circuits, so every
    // entry's serial passes validation even when an earlier entry
    // already mismatches (old `BalanceTableCheck` body).
    let mut mismatch = false;
    for entry in a.table.as_list() {
        let serial = entry.serial.uint();
        let expected = entry.amount.uint();
        if fungible_balance_of(&a.addr, serial, ctx)? != expected {
            mismatch = true;
        }
    }
    out(a, vec![if mismatch { 0 } else { 1 }])
}

pub fn asset_meta(a: &AssetMeta, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let serial = a.serial.uint();
    if serial == 0 {
        return Err(sys::errf!("asset serial cannot be zero"));
    }
    // Canonical fixed layout (30 bytes): `[decimal u8][supply u64 BE]
    // [issuer raw21]`. Frozen consensus ABI: fields are never
    // reordered/widened/removed.
    let meta = {
        let state = CoreState::wrap(ctx.layer());
        match state.asset(&a.serial)? {
            Some(m) => m,
            None => return Err(sys::errf!("asset serial {} not found", serial)),
        }
    };
    let mut res = Vec::with_capacity(30);
    res.push(meta.decimal.uint() as u8);
    res.extend_from_slice(&meta.supply.uint().to_be_bytes());
    res.extend_from_slice(meta.issuer.as_ref());
    out(a, res)
}

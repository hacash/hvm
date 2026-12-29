//! Read ownership, inscriptions and smelt data for HACD queries.

use super::{
    out, HacdInscGet, HacdInscNum, HacdLifeGeneBatch, HacdNameList, HacdNumberBatch,
    HacdOwnerAddrs, HacdSmelt, HacdVisualGeneBatch,
};
use base::corestate::CoreState;
use base::{ActOut, Ledger};
use field::{Address, DiamondName, DiamondNameListMax200};
use sys::Ret;

pub fn hacd_insc_num(a: &HacdInscNum, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let diaobj = {
        let state = CoreState::wrap(ctx.layer());
        match state.diamond(&a.diamond)? {
            Some(d) => d,
            None => return Err(sys::errf!("diamond {} not found", a.diamond.to_readable())),
        }
    };
    let num = diaobj.inscripts.length();
    if num > u8::MAX as usize {
        return Err(sys::errf!(
            "diamond {} inscripts number invalid",
            a.diamond.to_readable()
        ));
    }
    out(a, vec![num as u8])
}

pub fn hacd_insc_get(a: &HacdInscGet, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let diaobj = {
        let state = CoreState::wrap(ctx.layer());
        match state.diamond(&a.diamond)? {
            Some(d) => d,
            None => return Err(sys::errf!("diamond {} not found", a.diamond.to_readable())),
        }
    };
    let num = diaobj.inscripts.length();
    let idx = a.inscidx.uint() as usize;
    if idx >= num {
        return Err(sys::errf!(
            "diamond {} inscripts number overflow",
            a.diamond.to_readable()
        ));
    }
    out(a, diaobj.inscripts.as_list()[idx].content.to_vec())
}

pub fn hacd_name_list(a: &HacdNameList, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    const DNM_SZ: usize = DiamondName::SIZE;
    let owned = {
        let state = CoreState::wrap(ctx.layer());
        state.diamond_owned(&a.addr)?.unwrap_or_default()
    };
    let names = owned.names.as_ref();
    if names.len() % DNM_SZ != 0 {
        return Err(sys::errf!(
            "address {} diamond names length {} invalid",
            a.addr.to_readable(),
            names.len()
        ));
    }
    let limit = a.limit.uint() as usize;
    if limit > 200 {
        return Err(sys::errf!("limit {} cannot exceed 200", limit));
    }
    if limit == 0 {
        return out(a, vec![]);
    }
    let page = a.page.uint() as usize;
    let unit = limit * DNM_SZ;
    let start = page.saturating_mul(unit);
    if start >= names.len() {
        return out(a, vec![]);
    }
    let end = start.saturating_add(unit).min(names.len());
    out(a, names[start..end].to_vec())
}

pub fn hacd_owner_addrs(a: &HacdOwnerAddrs, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let num = a.diamonds.check()?;
    if num > 50 {
        return Err(sys::errf!("diamond list length {} cannot exceed 50", num));
    }
    let mut res = Vec::with_capacity(num * Address::SIZE);
    for dian in a.diamonds.as_list() {
        let diaobj = {
            let state = CoreState::wrap(ctx.layer());
            match state.diamond(dian)? {
                Some(d) => d,
                None => return Err(sys::errf!("diamond {} not found", dian.to_readable())),
            }
        };
        res.extend_from_slice(diaobj.address.as_ref());
    }
    out(a, res)
}

/// One diamond's appraisal fields. `number` is the `DiamondNumber`
/// zero-extended to u64 (old `HacdSmeltFields`).
struct HacdSmeltFields {
    number: u64,
    visual: [u8; 10],
    life: [u8; 32],
}

fn load_hacd_smelt_fields(state: &CoreState<'_>, name: &DiamondName) -> Ret<HacdSmeltFields> {
    let Some(smelt) = state.diamond_smelt(name)? else {
        return Err(sys::errf!("diamond {} smelt not found", name.to_readable()));
    };
    let visual = field::diamond_visual_gene(name, &smelt.life_gene);
    let mut life = [0u8; 32];
    life.copy_from_slice(smelt.life_gene.as_ref());
    let mut visual_bytes = [0u8; 10];
    visual_bytes.copy_from_slice(visual.as_ref());
    Ok(HacdSmeltFields {
        number: u64::from(smelt.number.uint()),
        visual: visual_bytes,
        life,
    })
}

fn each_smelt(
    state: &CoreState<'_>,
    diamonds: &DiamondNameListMax200,
) -> Ret<Vec<HacdSmeltFields>> {
    let _n = diamonds.check()?;
    let mut out = Vec::with_capacity(diamonds.length());
    for name in diamonds.as_list() {
        out.push(load_hacd_smelt_fields(state, name)?);
    }
    Ok(out)
}

pub fn hacd_smelt(a: &HacdSmelt, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let state = CoreState::wrap(ctx.layer());
    let rows = each_smelt(&state, &a.diamonds)?;
    let mut res = Vec::with_capacity(rows.len() * (8 + 10 + 32));
    for row in rows {
        res.extend_from_slice(&row.number.to_be_bytes());
        res.extend_from_slice(&row.visual);
        res.extend_from_slice(&row.life);
    }
    out(a, res)
}

pub fn hacd_number_batch(a: &HacdNumberBatch, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let state = CoreState::wrap(ctx.layer());
    let rows = each_smelt(&state, &a.diamonds)?;
    let mut res = Vec::with_capacity(rows.len() * 8);
    for row in rows {
        res.extend_from_slice(&row.number.to_be_bytes());
    }
    out(a, res)
}

pub fn hacd_visual_gene_batch(a: &HacdVisualGeneBatch, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let state = CoreState::wrap(ctx.layer());
    let rows = each_smelt(&state, &a.diamonds)?;
    let mut res = Vec::with_capacity(rows.len() * 10);
    for row in rows {
        res.extend_from_slice(&row.visual);
    }
    out(a, res)
}

pub fn hacd_life_gene_batch(a: &HacdLifeGeneBatch, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let state = CoreState::wrap(ctx.layer());
    let rows = each_smelt(&state, &a.diamonds)?;
    let mut res = Vec::with_capacity(rows.len() * 32);
    for row in rows {
        res.extend_from_slice(&row.life);
    }
    out(a, res)
}

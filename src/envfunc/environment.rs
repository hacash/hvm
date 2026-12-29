//! Transaction and block facts, including signature set queries.

use super::{
    out, BlockAuthorAddr, CheckSignature, EnvHeight, SigsetAtLeast, SigsetCount, TxMainAddr,
};
use base::{ActOut, Ledger};
use field::{Address, AddressW1};
use sys::codes;
use sys::Ret;

/// Validate a sigset (old `sigset_validate_keys`): 1..=200 keys, each
/// privkey, not the zero address, not unknown-system, not duplicated.
fn sigset_validate_keys(keys: &AddressW1, policy: &chain_policy::ChainPolicy) -> Ret<u8> {
    const SIGSET_MAX: usize = 200;
    let n = keys.length();
    if n == 0 || n > SIGSET_MAX {
        return Err(sys::errf!(
            "sigset key count {} not in 1..={}",
            n,
            SIGSET_MAX
        ));
    }
    let list = keys.as_list();
    for (i, addr) in list.iter().enumerate() {
        policy.must_signer(&addr)?;
        if addr.as_ref() == &[0u8; Address::SIZE] {
            return Err(sys::errf!("sigset address cannot be the zero address"));
        }
        if policy.is_unknown(&addr) {
            return Err(sys::errf!(
                "sigset address {} is a system address with unknown private key",
                addr.to_readable()
            ));
        }
        if list[..i].contains(addr) {
            return Err(sys::errf!(
                "sigset address {} is duplicated",
                addr.to_readable()
            ));
        }
    }
    Ok(n as u8)
}

pub fn env_height(a: &EnvHeight, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    out(a, ctx.env().height.to_be_bytes().to_vec())
}

pub fn tx_main_addr(a: &TxMainAddr, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    out(a, ctx.env().tx.main.as_bytes().to_vec())
}

// D10 (orchestrator): `base::tx_view::Env` carries `block_author`, so the
// old `ctx.env().block.author` downcast point (exec/action/envfunc.rs:147)
// runs for real: the 21 author bytes; an absent author (no block context /
// authorless chain) errors.

pub fn block_author_addr(a: &BlockAuthorAddr, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    match ctx.env().block_author {
        Some(author) => out(a, author.as_bytes().to_vec()),
        None => Err(sys::errc(
            codes::UNSUPPORTED,
            "block author address needs the block environment of the execution engine",
        )),
    }
}

pub fn check_signature(a: &CheckSignature, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    // Consensus-visible: resolves through check_sign_data (mode
    // independent, spec §8.1), never the admission check.
    let ok = match ctx.check_sign_data(&a.addr) {
        Ok(()) => 1u8,
        Err(_) => 0u8,
    };
    out(a, vec![ok])
}

pub fn sigset_count(a: &SigsetCount, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let n = sigset_validate_keys(&a.keys, &ctx.env().address_policy)?;
    let _ = n;
    let mut count = 0u8;
    for addr in a.keys.as_list() {
        if ctx.check_sign_data(addr).is_ok() {
            count += 1;
        }
    }
    out(a, vec![count])
}

pub fn sigset_at_least(a: &SigsetAtLeast, ctx: &mut dyn Ledger) -> Ret<ActOut> {
    let n = sigset_validate_keys(&a.keys, &ctx.env().address_policy)?;
    let threshold = a.threshold.uint();
    if threshold == 0 || threshold as usize > n as usize {
        return Err(sys::errf!(
            "sigset threshold {} not in 1..={}",
            threshold,
            n
        ));
    }
    let mut count = 0u8;
    for addr in a.keys.as_list() {
        if ctx.check_sign_data(addr).is_ok() {
            count += 1;
        }
    }
    out(a, vec![u8::from(count >= threshold)])
}

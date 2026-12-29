//! Validate the unlock script and register its transaction-scoped witness.

use crate::hosts::verify_action;
use crate::machine::Machine;
use crate::machine::P2shUnlock;
use field::Encode as _;
use hvm_address::VmPolicyExt as _;
use hvm_codegen::contract::convert_and_check_with_actions;
use std::collections::HashSet;
use sys::{codes, errc, errf, Error, Ret};
use vmwire::contract::P2SHScriptProve;
use vmwire::rt::{CodeConf, CodeStuff, SpaceCap};

impl Machine {
    /// Derive the script address and validate all inputs before storing the
    /// witness.
    pub(crate) fn p2sh_script_prove(&mut self, req: &P2SHScriptProve) -> Ret<()> {
        if self.runtime.witnesses.len() >= self.config.cap.p2sh_set {
            return Err(errf!("p2sh_set overflow (>={})", self.config.cap.p2sh_set));
        }
        if req.merkels.as_list().len() > self.config.cap.p2sh_merkle_depth_max {
            return Err(errf!(
                "p2sh merkle depth overflow (>={})",
                self.config.cap.p2sh_merkle_depth_max
            ));
        }
        let codeconf = CodeConf::parse(req.codeconf.uint()).map_err(Error::from)?;
        let calc = vmwire::rt::calc_scriptmh_from_lockbox(
            &req.adrlibs,
            codeconf,
            &req.lockbox,
            &req.merkels,
            &self.config.policy,
        )
        .map_err(Error::from)?;
        // Check libraries, lockbox length, code validity and witness size in that
        // order.
        verify_adrlibs(&self.config.cap, &req.adrlibs, &self.config.policy)?;
        if req.lockbox.len() > self.config.cap.p2sh_lockbox_size_max {
            return Err(errf!(
                "p2sh lockbox bytes too long (>={})",
                self.config.cap.p2sh_lockbox_size_max
            ));
        }
        let lockbox_stuff = CodeStuff {
            conf: req.codeconf,
            data: req.lockbox.clone(),
        };
        convert_and_check_with_actions(&self.config.cap, &lockbox_stuff, &mut |op, id| {
            verify_action(&self.config.bridge, op, id)
        })
        .map_err(Error::from)?;
        if req.argvkey.len() > self.config.cap.value_size {
            return Err(errf!("p2sh witness bytes too long"));
        }
        let mut stuff = calc.address.as_bytes().to_vec();
        stuff.extend(req.adrlibs.encode());
        stuff.extend_from_slice(&req.lockbox);
        if self.runtime.witnesses.contains_key(&calc.address) {
            return Err(errc(
                codes::ALREADY_REGISTERED,
                format!(
                    "p2sh unlock already registered for {}",
                    calc.address.to_readable()
                ),
            ));
        }
        self.runtime.witnesses.insert(
            calc.address,
            P2shUnlock {
                codeconf: codeconf.raw(),
                stuff,
                witness: req.argvkey.to_vec(),
            },
        );
        Ok(())
    }
}

/// Validate the library address list supplied by the proof.
fn verify_adrlibs(
    cap: &SpaceCap,
    adrlibs: &vmwire::rt::ContractAddrListW1,
    policy: &chain_policy::ChainPolicy,
) -> Ret<()> {
    let libs = adrlibs.as_list();
    if libs.len() > cap.library {
        return Err(errf!("p2sh libs overflow (>={})", cap.library));
    }
    if !libs.iter().all(|a| policy.is_contract(a)) {
        return Err(errf!("contract libs invalid"));
    }
    let mut libset = HashSet::with_capacity(libs.len());
    for a in libs.iter() {
        if !libset.insert(*a) {
            return Err(errf!("duplicate p2sh lib address '{}'", a.to_readable()));
        }
    }
    Ok(())
}

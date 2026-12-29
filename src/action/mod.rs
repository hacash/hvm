//! Statically bound HVM actions. Preserve each action's pre-entry checks.

mod bindings;
mod deploy;
mod fees;
mod main_call;
mod p2sh;
mod update;

use crate::contract_vm::ContractMainCallLeg;
use crate::HvmTx;
use base::{ActOut, ExecFrom, ExecMode, Gas, Ledger};
use sys::{errf, Ret};
use vmwire::contract::{ContractDeploy, ContractMainCall, ContractUpdate, P2SHScriptProve};

fn out(a: &impl field::Encode) -> ActOut {
    ActOut {
        gas: field::Encode::size(a) as u32,
        ret: Vec::new(),
        op: None,
    }
}

pub fn deploy(
    a: &ContractDeploy,
    ledger: &mut dyn Ledger,
    gas: Gas<'_>,
    ext: &mut HvmTx,
) -> Ret<ActOut> {
    if ledger.env().mode != ExecMode::Sync && !a.marks.is_zero() {
        return Err(errf!("marks bytes invalid"));
    }
    let address = vmwire::rt::ContractAddress::calculate(
        &ledger.env().tx.main,
        &a.nonce,
        &ledger.env().address_policy,
    )?;
    ext.invoke(ledger, gas, |vm, ledger, gas| {
        vm.contract_deploy(ledger, gas, a, address)
    })?;
    Ok(out(a))
}

pub fn update(
    a: &ContractUpdate,
    ledger: &mut dyn Ledger,
    gas: Gas<'_>,
    ext: &mut HvmTx,
) -> Ret<ActOut> {
    if ledger.env().mode != ExecMode::Sync && !a.marks.is_zero() {
        return Err(errf!("marks bytes invalid"));
    }
    ext.invoke(ledger, gas, |vm, ledger, gas| {
        vm.contract_update(ledger, gas, a)
    })?;
    Ok(out(a))
}

pub fn main_call(
    a: &ContractMainCall,
    ledger: &mut dyn Ledger,
    gas: Gas<'_>,
    ext: &mut HvmTx,
) -> Ret<ActOut> {
    if !a.marks.is_zero() {
        return Err(errf!("marks bytes format invalid"));
    }
    ext.invoke(ledger, gas, |vm, ledger, gas| {
        vm.execute_main_call(
            ledger,
            gas,
            ContractMainCallLeg {
                codeconf: a.codeconf.uint(),
                codes: a.codes.to_vec(),
            },
        )
    })?;
    Ok(out(a))
}

pub fn prove(
    a: &P2SHScriptProve,
    ledger: &mut dyn Ledger,
    gas: Gas<'_>,
    ext: &mut HvmTx,
) -> Ret<ActOut> {
    let from = ledger.exec_from();
    if from != ExecFrom::Top {
        return Err(errf!(
            "P2SHScriptProve can only run in TOP context, got {}",
            from
        ));
    }
    if !a.marks.is_zero() {
        return Err(errf!("marks bytes format invalid"));
    }
    ext.invoke(ledger, gas, |vm, _, _| vm.p2sh_script_prove(a))?;
    Ok(out(a))
}

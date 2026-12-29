//! Shared configuration, block hooks, isolated contract queries and simulations.
use super::{HvmTx, Machine, Runtime};
use crate::backend::{bind_driver, Drive};
use crate::budget::{self, ContractStorageFeeConfig};
use crate::contract_vm::{ContractMainCallLeg, ContractStorageFreeBytes};
use crate::gas::GasExtra;
use crate::hosts::HostTable;
use hvm_address::VmPolicyExt as _;
use hvm_exec::Executor;

use crate::state::VMStateRead;
use base::params::ParamTable;
use base::state::{StateLayer, StateRead};
use base::{Gas, Ledger};
use std::sync::Arc;
use sys::{Rerr, Ret};
use vmwire::rt::{GasTable, SpaceCap, Value};

pub fn validate_params(params: &ParamTable) -> Rerr {
    budget::storage_fee_config(params)?;
    ContractStorageFreeBytes::read(params)?;
    Ok(())
}

pub struct HvmConfig {
    pub(crate) policy: chain_policy::ChainPolicy,
    pub(crate) cap: SpaceCap,
    pub(crate) gst: GasExtra,
    pub(crate) table: GasTable,
    pub(crate) bridge: HostTable,
    pub(crate) drive: Box<Drive>,
    storage: Option<ContractStorageFeeConfig>,
}

impl HvmConfig {
    pub fn address_policy(&self) -> chain_policy::ChainPolicy {
        self.policy.clone()
    }
    pub(super) fn check_policy(&self, policy: &chain_policy::ChainPolicy) -> Rerr {
        if &self.policy != policy {
            return Err(sys::err("HVM address policy mismatch"));
        }
        Ok(())
    }
    /// Select one frame engine for every entry on this chain.
    pub fn bind(
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        bridge: HostTable,
        executor: impl Executor,
        params: &ParamTable,
        policy: chain_policy::ChainPolicy,
    ) -> Ret<Arc<Self>> {
        policy.vm()?;
        Ok(Arc::new(Self {
            policy: policy.clone(),
            cap,
            gst,
            table,
            bridge,
            drive: bind_driver(executor, policy),
            storage: budget::storage_fee_config(params)?,
        }))
    }

    pub fn host_catalog(&self) -> vmwire::HostCatalog {
        self.bridge.catalog()
    }

    pub fn sandbox(
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        name: &'static str,
        executor: impl Executor,
        params: &ParamTable,
        policy: chain_policy::ChainPolicy,
    ) -> Ret<Arc<Self>> {
        Self::bind(
            cap,
            gst,
            table,
            HostTable::sandbox(name),
            executor,
            params,
            policy,
        )
    }

    pub fn standalone(
        cap: SpaceCap,
        gst: GasExtra,
        table: GasTable,
        executor: impl Executor,
        policy: chain_policy::ChainPolicy,
    ) -> Ret<Arc<Self>> {
        policy.vm()?;
        let bridge = HostTable::disabled();
        Ok(Arc::new(Self {
            policy: policy.clone(),
            cap,
            gst,
            table,
            bridge,
            drive: bind_driver(executor, policy),
            storage: None,
        }))
    }

    pub fn create_vm(self: &Arc<Self>) -> Machine {
        Machine {
            config: self.clone(),
            runtime: Runtime::new(&self.cap, self.policy.clone()),
        }
    }

    pub fn begin_block(&self, layer: &mut dyn StateLayer, height: u64) -> Rerr {
        self.check_policy(layer.decode_context().address_policy)?;
        if let Some(cfg) = &self.storage {
            budget::init_block_contract_storage_budget(layer, cfg, height)?;
        }
        Ok(())
    }

    pub fn end_block(&self, layer: &mut dyn StateLayer, height: u64, _fast: bool) -> Rerr {
        self.check_policy(layer.decode_context().address_policy)?;
        if let Some(cfg) = &self.storage {
            budget::settle_block_contract_storage_budget(layer, cfg, height)?;
            budget::verify_block_contract_storage_state(layer, cfg, height)?;
        }
        Ok(())
    }
}

/// Result of a disposable main entry, before protocol gas and fee settlement.
pub struct VmSimulation {
    pub value: vmwire::rt::Value,
    pub compute: i64,
    pub resource: i64,
    pub storage: i64,
}

/// Selects a contract's persistent storage or status map.
pub enum ContractStateKind {
    Storage,
    Status,
}

pub struct ContractStateQuery<'a> {
    pub addr: &'a vmwire::rt::ContractAddress,
    pub kind: ContractStateKind,
    pub key: &'a vmwire::rt::Value,
}

pub enum ContractStateValue {
    Storage {
        value: vmwire::rt::Value,
        active: bool,
        recoverable: bool,
        live_rest: u64,
        recover_rest: u64,
    },
    Status(vmwire::rt::Value),
}

pub fn simulate_main(
    call: ContractMainCallLeg,
    ledger: &mut dyn Ledger,
    gas: Gas<'_>,
    ext: &mut HvmTx,
) -> Ret<VmSimulation> {
    let vm = ext.machine();
    vm.config.check_policy(&ledger.env().address_policy)?;
    let code = vm.prepare_main(call)?;
    let (gas, value) = vm.entry(ledger, gas).run_main_body(code)?;
    Ok(VmSimulation {
        value,
        compute: gas.compute,
        resource: gas.resource,
        storage: gas.storage,
    })
}

pub fn query(
    shared: &HvmConfig,
    state: &dyn StateRead,
    height: u64,
    query: ContractStateQuery<'_>,
) -> Ret<ContractStateValue> {
    let ContractStateQuery { addr, kind, key } = query;
    shared.check_policy(state.decode_context().address_policy)?;
    addr.check(&shared.policy)?;
    let state = VMStateRead::wrap(state);
    let cap = &shared.cap;
    let gas = &shared.gst;
    match kind {
        ContractStateKind::Status => Ok(ContractStateValue::Status(
            state.status_get(cap, addr, key)?,
        )),
        ContractStateKind::Storage => {
            let Some(slot) = state.storage_get(cap, gas, height, addr, key)? else {
                return Ok(ContractStateValue::Storage {
                    value: Value::Nil,
                    active: false,
                    recoverable: false,
                    live_rest: 0,
                    recover_rest: 0,
                });
            };
            Ok(ContractStateValue::Storage {
                active: slot.is_active(),
                recoverable: slot.is_recoverable(),
                live_rest: slot.live_rest_blocks(gas)?,
                recover_rest: slot.recover_rest_blocks(gas)?,
                value: slot.data,
            })
        }
    }
}

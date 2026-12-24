//! Mainnet transaction VM and the typed Deploy, Update, Main and P2SH Prove
//! action bodies.

use std::collections::HashSet;
use std::sync::Arc;

use base::action::ExecFrom;
use base::contract_vm::{
    consume_block_contract_storage_discount, contract_protocol_cost_min, discount_periods,
    read_block_contract_storage_snapshot, ContractDeployLeg, ContractMainCallLeg,
    ContractStorageFeeEnv, ContractStorageFreeBytes, ContractStorageOperation, ContractUpdateLeg,
    P2shProveLeg, CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES,
};
use base::corestate::{hac_add, hac_sub, total_add_amount_238, total_add_u12, total_add_u8, CoreState};
use base::ledger::Ledger;
use base::port::{
    ContractStateKind, ContractStateQuery, ContractStateValue, EntryOutcome, P2shUnlock, Vm,
    VmFactory, VmHost, VmRequest, VmRet, VmSnapshot,
};
use base::state::StateRead;
use base::tx_view::{ExecMode, TxView};
use field::{Address, Amount, BytesW2, Encode as _, Uint1};
use sys::{codes, errc, errf, Error, Ret, Rerr};
use sys::ToHex as _;
use vmwire::rt::contract::{
    check_contract_self_reference, convert_and_check_with_actions, AbstCall, ContractSto,
};
use vmwire::rt::{
    decode_user_call_site, Bytecode, CallSpec, CodeConf, CodePkg, CodeStuff, CodeType,
    ContractAddress, EffectMode, FnSign, GasTable, SpaceCap, Value, FN_CONF_EXTERNAL,
};

use crate::exec::{verify_action, EntryRuntime, MainnetEntry, VmEntry, VolatileKv};
use crate::gasextra::GasExtra;
use crate::hostbridge::HostBridge;
use crate::state::{VMState, VMStateRead};

/// The chain's shared HVM configuration.
pub struct HvmFactory {
    config: Arc<HvmConfig>,
}

struct HvmConfig {
    cap: SpaceCap,
    gst: GasExtra,
    table: GasTable,
    bridge: Arc<dyn HostBridge>,
}

impl HvmFactory {
    pub fn new(cap: SpaceCap, gst: GasExtra, table: GasTable, bridge: Arc<dyn HostBridge>) -> Self {
        Self {
            config: Arc::new(HvmConfig { cap, gst, table, bridge }),
        }
    }

    pub fn create_vm(&self) -> HvmVm {
        HvmVm {
            config: self.config.clone(),
            runtime: EntryRuntime::new(&self.config.cap),
        }
    }
}

impl VmFactory for HvmFactory {
    fn simulate_main(&self, ledger: &mut dyn Ledger, call: ContractMainCallLeg) -> Ret<base::port::VmSimulation> {
        let mut vm = self.create_vm();
        let code_type = vm.check_main(&call)?;
        let (gas, value) = vm.entry(ledger).run_main_body(code_type, Arc::new(call.codes))?;
        Ok(base::port::VmSimulation {
            value,
            compute: gas.compute,
            resource: gas.resource,
            storage: gas.storage,
        })
    }

    fn read_contract_state(
        &self,
        state: &dyn StateRead,
        height: u64,
        query: ContractStateQuery<'_>,
    ) -> Ret<ContractStateValue> {
        let ContractStateQuery { addr, kind, key } = query;
        let state = VMStateRead::wrap(state);
        let cap = &self.config.cap;
        let gas = &self.config.gst;
        match kind {
            ContractStateKind::Status => {
                Ok(ContractStateValue::Status(state.status_get(cap, addr, key)?))
            }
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

    fn create(&self, _view: &dyn TxView) -> Ret<Box<dyn Vm>> {
        Ok(Box::new(self.create_vm()))
    }
}

pub struct HvmVm {
    config: Arc<HvmConfig>,
    runtime: EntryRuntime,
}

impl HvmVm {
    /// Registers test callbacks on this VM instance.
    #[cfg(test)]
    fn set_test_externals(&mut self, bindings: crate::TestExternals<Value>) {
        self.runtime.test_externals = bindings;
    }

    fn check_main(&self, req: &ContractMainCallLeg) -> Ret<CodeType> {
        let codeconf = CodeConf::parse(req.codeconf).map_err(Error::from)?;
        let code_type = codeconf.code_type();
        let data =
            BytesW2::from(req.codes.clone()).map_err(|e| errc(codes::INVALID_FORMAT, e.msg))?;
        let stuff = CodeStuff {
            conf: Uint1::from(req.codeconf),
            data,
        };
        convert_and_check_with_actions(&self.config.cap, &stuff, &mut |op, id| {
            verify_action(self.config.bridge.as_ref(), op, id)
        }).map_err(Error::from)?;
        Ok(code_type)
    }

    fn entry<'a>(&'a mut self, ctx: &'a mut dyn Ledger) -> VmEntry<'a, &'a mut EntryRuntime> {
        VmEntry::transaction(
            ctx,
            self.config.bridge.as_ref(),
            self.config.cap.clone(),
            self.config.gst,
            self.config.table.clone(),
            &mut self.runtime,
        )
    }

    /// Old `enforce_contract_storage_fee` (§8.B1, unified two-phase
    /// boundary). Both prices use the checked transaction purity with the
    /// scheduled floor. Fast sync still needs the full price for quota accounting.
    fn enforce_fee(
        &self,
        ctx: &mut dyn Ledger,
        operation: ContractStorageOperation,
        raw_bytes: usize,
        protocol_cost: &Amount,
    ) -> Ret<usize> {
        let fast_sync = ctx.env().mode == ExecMode::Sync;
        if !fast_sync && protocol_cost.is_negative() {
            return Err(errf!("protocol fee cannot be negative"));
        }
        let (fee, rate) = ContractStorageFeeEnv::from_view(ctx)?;
        let charge_bytes = ContractStorageFreeBytes::read(ctx.params())?
            .billed_bytes(operation, raw_bytes);
        let purity = if charge_bytes == 0 {
            0
        } else {
            ctx.fee_purity_checked()?.max(fee.fee_purity_floor)
        };
        let min_full = contract_protocol_cost_min(purity, charge_bytes, fee.perm_periods_max)?;
        let Some(discount) = &fee.discount else {
            // Legacy fixed-period full-price check (`>=` semantics, A07).
            if !fast_sync && protocol_cost < &min_full {
                return Err(errf!(
                    "protocol fee must be at least {} (bytes={}, periods={}) but got {}",
                    min_full,
                    charge_bytes,
                    fee.perm_periods_max,
                    protocol_cost
                ));
            }
            return Ok(charge_bytes);
        };
        let Some(snapshot) =
            read_block_contract_storage_snapshot(ctx.layer(), &fee, discount, rate)?
        else {
            return Err(errc(
                codes::STATE_DECODE_FAILED,
                "contract storage budget snapshot missing at active height",
            ));
        };
        if protocol_cost >= &min_full {
            // Full price: burns normally and never touches the quota (§4.4).
            return Ok(charge_bytes);
        }
        if !fast_sync {
            // Strict-only floor: below the discount price the tx is invalid.
            let periods = discount_periods(
                discount,
                snapshot.remaining_start,
                snapshot.capacity,
                fee.perm_periods_max,
            )?;
            let min_discount = contract_protocol_cost_min(purity, charge_bytes, periods)?;
            if protocol_cost < &min_discount {
                return Err(errf!(
                    "protocol fee {} is below the storage fee minimum: at least {} at the current {}-period discount, or {} at full price (bytes={})",
                    protocol_cost,
                    min_discount,
                    periods,
                    min_full,
                    charge_bytes
                ));
            }
        }
        // Discount classification: all-or-nothing quota consumption (§4.3);
        // the write lands on the tx layer, so a failed tx rolls it back.
        consume_block_contract_storage_discount(ctx.layer(), &snapshot, charge_bytes)?;
        Ok(charge_bytes)
    }

    /// The old totals composition: deploy books burn + charge bytes + count
    /// when the protocol cost is positive; a zero cost books the count
    /// alone (old `contract_deploy_execute` tail).
    fn book_deploy_totals(
        &self,
        ctx: &mut dyn Ledger,
        protocol_cost: &Amount,
        charge_bytes: usize,
    ) -> Ret<()> {
        let mut state = CoreState::wrap(ctx.layer());
        let mut total = state.get_base_total()?;
        if protocol_cost.is_positive() {
            total_add_amount_238(
                &mut total.contract_protocol_cost_burn_238,
                protocol_cost,
                "contract_protocol_cost_burn_238",
            )?;
        }
        total_add_u8(&mut total.contract_deploy_count, 1, "contract_deploy_count")?;
        if protocol_cost.is_positive() {
            total_add_u12(
                &mut total.contract_charge_bytes_total,
                charge_bytes as u128,
                "contract_charge_bytes_total",
            )?;
        }
        state.set_base_total(&total);
        Ok(())
    }

    /// The update totals: count + edit bytes always; the burn only when the
    /// protocol cost is positive (old `contract_update_execute` tail).
    fn book_update_totals(
        &self,
        ctx: &mut dyn Ledger,
        protocol_cost: &Amount,
        edit_bytes: usize,
    ) -> Ret<()> {
        let mut state = CoreState::wrap(ctx.layer());
        let mut total = state.get_base_total()?;
        total_add_u8(&mut total.contract_update_count, 1, "contract_update_count")?;
        total_add_u12(
            &mut total.contract_charge_bytes_total,
            edit_bytes as u128,
            "contract_charge_bytes_total",
        )?;
        if protocol_cost.is_positive() {
            total_add_amount_238(
                &mut total.contract_protocol_cost_burn_238,
                protocol_cost,
                "contract_protocol_cost_burn_238",
            )?;
        }
        state.set_base_total(&total);
        Ok(())
    }

    // ---------------- static store analysis (old analyze_contract_store) --

    fn load_for_check(
        &self,
        vs: &mut VMState,
        root_addr: &ContractAddress,
        root_contract: &ContractSto,
        addr: &ContractAddress,
        role: &str,
    ) -> Ret<ContractSto> {
        if addr == root_addr {
            return Ok(root_contract.clone());
        }
        match vs.contract(addr)? {
            Some(c) => Ok(c),
            None => Err(errf!("{} contract {} does not exist", role, addr.to_readable())),
        }
    }

    /// Old `detect_effective_abst_presence`.
    fn has_abst_effective(
        &self,
        vs: &mut VMState,
        root_addr: &ContractAddress,
        root_contract: &ContractSto,
        abst: AbstCall,
    ) -> Ret<bool> {
        if root_contract.have_abst_call(abst) {
            return Ok(true);
        }
        for parent in root_contract.inherit.as_list() {
            let sto = self.load_for_check(vs, root_addr, root_contract, parent, "inherit")?;
            if sto.have_abst_call(abst) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Old `check_link_contracts_exist` + `check_static_inherit_parents`
    /// (incl. the linked-parent composition rule).
    fn check_links_and_parents(
        &self,
        vs: &mut VMState,
        root_addr: &ContractAddress,
        root_contract: &ContractSto,
    ) -> Ret<()> {
        for a in root_contract.library.as_list() {
            let _ = self.load_for_check(vs, root_addr, root_contract, a, "library")?;
        }
        let mut parent_libraries = Vec::with_capacity(root_contract.inherit.length());
        let mut parent_hooks = Vec::with_capacity(root_contract.inherit.length());
        for p in root_contract.inherit.as_list() {
            let sto = self.load_for_check(vs, root_addr, root_contract, p, "inherit")?;
            if sto.inherit.length() > 0 {
                return Err(errf!(
                    "inherit parent {} cannot have parent inherit",
                    p.to_readable()
                ));
            }
            if sto.have_abst_call(AbstCall::Change) || sto.have_abst_call(AbstCall::Append) {
                return Err(errf!("inherit parent {} must be update-locked", p.to_readable()));
            }
            parent_libraries.push(sto.library.as_list().to_vec());
            parent_hooks
                .push(sto.abstcalls.as_list().iter().map(|h| h.sign[0]).collect::<Vec<u8>>());
        }
        if let Some(reason) = linked_parent_composition_error(
            root_contract.inherit.as_list(),
            &parent_libraries,
            &parent_hooks,
        ) {
            return Err(errf!("invalid linked inherit composition: {}", reason));
        }
        Ok(())
    }

    /// Old `check_static_call_targets`: every user-call site of every
    /// function resolves statically against `this` bound to the contract
    /// being stored (both anchor slots are `root`, old
    /// `resolve_lookup_anchor_for_check`). RV64IM user functions are
    /// skipped; IRNode bodies are compiled through the old IR compiler
    /// (`runtime_irs_to_exec_bytecodes`) and the generated runtime bytecode
    /// is scanned, exactly like old `action/contract_exec.rs`.
    fn check_static_call_targets(
        &self,
        vs: &mut VMState,
        root_addr: &ContractAddress,
        root_contract: &ContractSto,
    ) -> Ret<()> {
        for f in root_contract.userfuncs.as_list() {
            let pkg = CodePkg::try_from(&f.code_stuff)?;
            let bytecodes = match pkg.code_type()? {
                CodeType::Bytecode => pkg.data,
                CodeType::IRNode => {
                    vmwire::rt::ir::runtime_irs_to_exec_bytecodes(&pkg.data)
                        .map_err(Error::from)?
                }
                CodeType::RV64IM => continue,
            };
            let tag = format!("userfn 0x{}", f.sign.to_hex());
            self.check_one_body(vs, root_addr, root_contract, &tag, &bytecodes)?;
        }
        for f in root_contract.abstcalls.as_list() {
            let pkg = CodePkg::try_from(&f.code_stuff)?;
            let bytecodes = match pkg.code_type()? {
                CodeType::Bytecode => pkg.data,
                CodeType::IRNode => {
                    vmwire::rt::ir::runtime_irs_to_exec_bytecodes(&pkg.data)
                        .map_err(Error::from)?
                }
                CodeType::RV64IM => {
                    return Err(errf!("calc code type is only valid on contract user functions"));
                }
            };
            let tag = format!("abstcall {}", f.sign[0]);
            self.check_one_body(vs, root_addr, root_contract, &tag, &bytecodes)?;
        }
        Ok(())
    }

    fn check_one_body(
        &self,
        vs: &mut VMState,
        root_addr: &ContractAddress,
        root_contract: &ContractSto,
        tag: &str,
        codes: &[u8],
    ) -> Ret<()> {
        scan_call_sites(codes, |inst, params| {
            let call = decode_user_call_site(inst, params).map_err(Error::from)?;
            self.check_call_target(vs, root_addr, root_contract, tag, &call)
        })
    }

    /// Old `resolve_userfn_meta_by_lookup_for_check` + the visibility /
    /// pure-call gates on the resolved target.
    fn check_call_target(
        &self,
        vs: &mut VMState,
        root_addr: &ContractAddress,
        root_contract: &ContractSto,
        tag: &str,
        call: &CallSpec,
    ) -> Ret<()> {
        let sign = call.selector();
        let lib_addrs: Vec<Address> = root_contract
            .library
            .as_list()
            .iter()
            .map(|a| a.to_addr())
            .collect();
        let anchor = call
            .resolve_anchor_from(Some(root_addr), Some(root_addr), &lib_addrs)
            .map_err(|e| Error::fault(format!("{}: {:?}", tag, e)))?;
        if call.lib_index().is_some() {
            let _ = self.load_for_check(vs, root_addr, root_contract, &anchor, "lookup")?;
        }
        let parents = if call.needs_inherit_chain() {
            self.load_for_check(vs, root_addr, root_contract, &anchor, "inherit")?
                .inherit
                .as_list()
                .to_vec()
        } else {
            vec![]
        };
        let mut found: Option<(ContractAddress, UserfnMeta)> = None;
        for owner in call.resolve_candidates(&anchor, &parents) {
            let sto = self.load_for_check(vs, root_addr, root_contract, &owner, "lookup")?;
            if let Some(meta) = contract_userfn_meta(&sto, &sign) {
                found = Some((owner, meta));
                break;
            }
        }
        let Some((owner, meta)) = found else {
            return Err(errf!(
                "{}: call target function 0x{} not found",
                tag,
                sign.to_hex()
            ));
        };
        if call.requires_external_visibility() && !meta.is_external {
            return Err(errf!(
                "{}: target function 0x{} resolved in {} is not external",
                tag,
                sign.to_hex(),
                owner.to_readable()
            ));
        }
        if meta.is_rv64im && !matches!(call, CallSpec::Invoke { effect: EffectMode::Pure, .. }) {
            return Err(errf!(
                "{}: rv64im function 0x{} resolved in {} requires pure call",
                tag,
                sign.to_hex(),
                owner.to_readable()
            ));
        }
        Ok(())
    }

    /// Old `analyze_contract_store` (self-reference, links, parents,
    /// Construct presence, static call targets). Returns has_construct.
    fn analyze_contract_store(
        &self,
        ctx: &mut dyn Ledger,
        root_addr: &ContractAddress,
        root_contract: &ContractSto,
    ) -> Ret<bool> {
        check_contract_self_reference(root_addr, root_contract).map_err(Error::from)?;
        let mut vs = VMState::wrap(ctx.layer());
        self.check_links_and_parents(&mut vs, root_addr, root_contract)?;
        let has_construct =
            self.has_abst_effective(&mut vs, root_addr, root_contract, AbstCall::Construct)?;
        self.check_static_call_targets(&mut vs, root_addr, root_contract)?;
        Ok(has_construct)
    }
}

/// Old `UserfnMeta` + `contract_userfn_meta`: external is the conf bit and
/// never set on RV64IM bodies.
#[derive(Clone, Copy)]
struct UserfnMeta {
    is_external: bool,
    is_rv64im: bool,
}

fn contract_userfn_meta(contract: &ContractSto, sign: &FnSign) -> Option<UserfnMeta> {
    let f = contract
        .userfuncs
        .as_list()
        .iter()
        .find(|f| f.sign.into_array() == *sign)?;
    let is_rv64im = f
        .code_stuff
        .parse_conf()
        .is_ok_and(|c| c.code_type() == CodeType::RV64IM);
    Some(UserfnMeta {
        is_external: !is_rv64im && (f.fncnf[0] & FN_CONF_EXTERNAL == FN_CONF_EXTERNAL),
        is_rv64im,
    })
}

/// Old `linked_parent_composition_error`: parent libraries must be instance
/// inherit members and (only then) hooks must be parent-unique.
fn linked_parent_composition_error(
    members: &[ContractAddress],
    parent_libraries: &[Vec<ContractAddress>],
    parent_hooks: &[Vec<u8>],
) -> Option<String> {
    let has_parent_library = parent_libraries.iter().any(|libs| !libs.is_empty());
    for (parent_index, libs) in parent_libraries.iter().enumerate() {
        for lib in libs {
            if !members.contains(lib) {
                return Some(format!(
                    "inherit parent at index {} links library {}, which is not an instance inherit member",
                    parent_index,
                    lib.to_readable()
                ));
            }
        }
    }
    if !has_parent_library {
        return None;
    }
    let mut hook_owner = std::collections::HashMap::new();
    for (parent_index, hooks) in parent_hooks.iter().enumerate() {
        for hook in hooks {
            let clash = hook_owner.insert(*hook, parent_index);
            if let Some(previous) = clash {
                if previous != parent_index {
                    return Some(format!(
                        "hook {} is declared by inherit parents at indexes {} and {}",
                        hook, previous, parent_index
                    ));
                }
            }
        }
    }
    None
}

/// Old `scan_call_sites`: walk verified bytecode, call `check` on every
/// user-call site, and step over PBUF/PBUFL payload bytes. The `at {}`
/// indexes are the opcode offsets (old messages verbatim).
fn scan_call_sites(codes: &[u8], mut check: impl FnMut(Bytecode, &[u8]) -> Ret<()>) -> Ret<()> {
    let mut i = 0usize;
    while i < codes.len() {
        let inst = Bytecode::try_from_u8(codes[i]).map_err(Error::from)?;
        let meta = inst.metadata();
        if !meta.valid {
            return Err(errf!("invalid bytecode {}", codes[i]));
        }
        i += 1;
        let pms = meta.param as usize;
        if i + pms > codes.len() {
            return Err(errf!("instruction param overflow at {}", i - 1));
        }
        let params = &codes[i..i + pms];
        if inst.is_user_call_inst() {
            check(inst, params)?;
        }
        match inst {
            Bytecode::PBUF => {
                let l = params[0] as usize;
                if i + pms + l > codes.len() {
                    return Err(errf!("PBUF overflow at {}", i - 1));
                }
                i += l;
            }
            Bytecode::PBUFL => {
                let l = u16::from_be_bytes([params[0], params[1]]) as usize;
                if i + pms + l > codes.len() {
                    return Err(errf!("PBUFL overflow at {}", i - 1));
                }
                i += l;
            }
            _ => {}
        }
        i += pms;
    }
    Ok(())
}

impl HvmVm {
    /// Old `contract_deploy_execute`.
    fn contract_deploy(&mut self, ctx: &mut dyn Ledger, req: ContractDeployLeg) -> Ret<()> {
        let fast_sync = ctx.env().mode == ExecMode::Sync;
        let hei = ctx.env().height;
        let maddr = ctx.env().tx.main;
        let caddr = ContractAddress::from_addr(req.address).map_err(Error::from)?;
        if !fast_sync && VMState::wrap(ctx.layer()).contract(&caddr)?.is_some() {
            return Err(errf!("contract {} already exists", caddr.to_readable()));
        }
        if !fast_sync {
            req.contract.check_content_with_actions(hei, &self.config.cap, &mut |op, id| {
                verify_action(self.config.bridge.as_ref(), op, id)
            }).map_err(Error::from)?;
            if req.contract.metas.revision.uint() != 0 {
                return Err(errf!("contract revision must be 0 on deploy"));
            }
        }
        let has_construct = self.analyze_contract_store(ctx, &caddr, &req.contract)?;
        let cargv = req.construct_argv.clone();
        if !fast_sync && cargv.len() > self.config.cap.value_size {
            return Err(errf!("construct argv size overflow"));
        }
        if !fast_sync && !has_construct && !cargv.is_empty() {
            return Err(errf!("construct argv provided but Construct hook not found"));
        }
        if !fast_sync && req.contract.size() == 0 {
            return Err(errf!("contract content cannot be empty"));
        }
        let charge_bytes = req.contract.size() + CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES;
        // Spend the protocol fee through the unified storage fee boundary;
        // fast-sync skips the checks but books quota identically (state
        // convergence, old §4.3 comment).
        let billed_bytes = self.enforce_fee(
            ctx,
            ContractStorageOperation::Deploy,
            charge_bytes,
            &req.protocol_cost,
        )?;
        if (!fast_sync && billed_bytes > 0) || req.protocol_cost.is_positive() {
            // strict deducts after the fee check; fast-sync replay still
            // deducts the paid protocol cost so the burn total below
            // balances with the on-chain deduction (dev parity).
            hac_sub(ctx.layer(), &maddr, &req.protocol_cost)?;
        }
        self.book_deploy_totals(ctx, &req.protocol_cost, charge_bytes)?;
        if req.protocol_cost.is_positive() && ctx.receipt_features() & base::receipt::BURN != 0 {
            ctx.record_event(base::receipt::EventData::Burn {
                owner: maddr, asset: base::TransferAsset::Hac(req.protocol_cost.clone()), kind: 40,
            });
        }
        // Save the contract first; tx-level rollback owns final unwind if
        // Construct fails.
        VMState::wrap(ctx.layer()).contract_set_sync_edition(&caddr, &req.contract);
        if has_construct {
            self.entry(ctx).enter(MainnetEntry::Abst {
                contract: caddr,
                selector: AbstCall::Construct,
                scope: None,
                param: Value::Bytes(cargv),
            })?;
        }
        Ok(())
    }

    /// Old `contract_update_execute`.
    fn contract_update(&mut self, ctx: &mut dyn Ledger, req: ContractUpdateLeg) -> Ret<()> {
        let hei = ctx.env().height;
        let caddr = ContractAddress::from_addr(req.address).map_err(Error::from)?;
        let contract = {
            let vs = VMState::wrap(ctx.layer());
            vs.contract(&caddr)?
        };
        let Some(contract) = contract else {
            return Err(errf!("contract {} does not exist", caddr.to_readable()));
        };
        // Apply the edit in memory (revision / structural rules live there).
        let mut new_contract = contract.clone();
        let did_structural_change = new_contract
            .apply_edit_with_actions(&req.edit, hei, &self.config.cap, &mut |op, id| {
                verify_action(self.config.bridge.as_ref(), op, id)
            })
            .map_err(Error::from)?;
        let _ = self.analyze_contract_store(ctx, &caddr, &new_contract)?;
        if new_contract.size() == 0 {
            return Err(errf!("contract content cannot be empty"));
        }
        let did_effective_lookup_change = effective_userfn_lookup_changed(
            &mut VMState::wrap(ctx.layer()),
            &caddr,
            &contract,
            &new_contract,
        )?;
        // Structural replacements or selector-owner changes are Change;
        // purely additive edits stay Append.
        let is_change = did_structural_change || did_effective_lookup_change;
        // Modification tax: charge the edit payload through the same unified
        // storage fee boundary as deploy, at edit size (A05/A06). Discount
        // consumption is never refunded for shrink/repair edits (§4.3).
        let edit_bytes = field::Encode::size(&req.edit);
        self.enforce_fee(
            ctx,
            ContractStorageOperation::Update,
            edit_bytes,
            &req.protocol_cost,
        )?;
        if !req.protocol_cost.is_zero() {
            let maddr = ctx.env().tx.main;
            hac_sub(ctx.layer(), &maddr, &req.protocol_cost)?;
        }
        self.book_update_totals(ctx, &req.protocol_cost, edit_bytes)?;
        if req.protocol_cost.is_positive() && ctx.receipt_features() & base::receipt::BURN != 0 {
            let owner = ctx.env().tx.main;
            ctx.record_event(base::receipt::EventData::Burn {
                owner, asset: base::TransferAsset::Hac(req.protocol_cost.clone()), kind: 41,
            });
        }
        // Authorization rides the CURRENT contract's Change/Append hook; the
        // new object saves only after the hook passed.
        let sys_hook = if is_change {
            AbstCall::Change
        } else {
            AbstCall::Append
        };
        self.entry(ctx).enter(MainnetEntry::Abst {
            contract: caddr,
            selector: sys_hook,
            scope: None,
            param: Value::Nil,
        })?;
        VMState::wrap(ctx.layer()).contract_set_sync_edition(&caddr, &new_contract);
        self.runtime.invalidate_contract(&caddr);
        Ok(())
    }

    /// Old `contract_main_call_execute`: verify the raw body (IRNode
    /// compiles through the old compiler inside `convert_and_check`), run it
    /// under the MAIN entry with the raw payload so the frame compiles
    /// lazily and charges IR-format gas at frame entry, then apply the old
    /// `check_vm_boundary_retv` zero-return policy with the "main call"
    /// label.
    fn contract_main_call(&mut self, ctx: &mut dyn Ledger, req: ContractMainCallLeg) -> Ret<()> {
        let code_type = self.check_main(&req)?;
        let (_, value) = self.entry(ctx).enter(MainnetEntry::Main {
            code_type,
            codes: Arc::new(req.codes),
        })?;
        if ctx.receipt_features() & base::receipt::MAINCALL_RETURN != 0 {
            // A successful Main entry admits only scalar zero returns.
            // The VM already checked the scalar field length and output cap.
            ctx.record_event(base::receipt::EventData::MainCallReturn { value: value.encode() });
        }
        Ok(())
    }

    /// Old `p2sh_script_prove_execute` + `get_stuff_with_merkel`: derive the
    /// SCRIPTMH address, re-validate every stored unlock input, register the
    /// tx-scoped witness record.
    fn p2sh_script_prove(&mut self, ctx: &mut dyn Ledger, req: P2shProveLeg) -> Ret<()> {
        if ctx.exec_from() != ExecFrom::Top {
            return Err(errf!(
                "P2SHScriptProve can only run in TOP context, got {:?}",
                ctx.exec_from()
            ));
        }
        if ctx.p2sh_count() >= self.config.cap.p2sh_set {
            return Err(errf!("p2sh_set overflow (>={})", self.config.cap.p2sh_set));
        }
        if req.merkels.as_list().len() > self.config.cap.p2sh_merkle_depth_max {
            return Err(errf!(
                "p2sh merkle depth overflow (>={})",
                self.config.cap.p2sh_merkle_depth_max
            ));
        }
        let codeconf = CodeConf::parse(req.codeconf).map_err(Error::from)?;
        let calc = vmwire::rt::calc_scriptmh_from_lockbox(
            &req.adrlibs,
            codeconf,
            &req.lockbox,
            &req.merkels,
        )
        .map_err(Error::from)?;
        // Old `verify_unlock_inputs` order: adrlibs -> lockbox bytes ->
        // convert_and_check(lockbox) -> witness bytes.
        verify_adrlibs(&self.config.cap, &req.adrlibs)?;
        if req.lockbox.len() > self.config.cap.p2sh_lockbox_size_max {
            return Err(errf!(
                "p2sh lockbox bytes too long (>={})",
                self.config.cap.p2sh_lockbox_size_max
            ));
        }
        let lockbox_stuff = CodeStuff {
            conf: Uint1::from(req.codeconf),
            data: BytesW2::from(req.lockbox.clone())
                .map_err(|e| errc(codes::INVALID_FORMAT, e.msg))?,
        };
        convert_and_check_with_actions(&self.config.cap, &lockbox_stuff, &mut |op, id| {
            verify_action(self.config.bridge.as_ref(), op, id)
        }).map_err(Error::from)?;
        if req.argvkey.len() > self.config.cap.value_size {
            return Err(errf!("p2sh witness bytes too long"));
        }
        let mut stuff = calc.address.as_bytes().to_vec();
        stuff.extend(req.adrlibs.encode());
        stuff.extend_from_slice(&req.lockbox);
        ctx.set_p2sh_unlock(calc.address, P2shUnlock {
            codeconf: codeconf.raw(),
            stuff,
            witness: req.argvkey.to_vec(),
        })?;
        Ok(())
    }
}

/// Old `P2SHScriptProve::verify_adrlibs`.
fn verify_adrlibs(cap: &SpaceCap, adrlibs: &vmwire::rt::ContractAddrListW1) -> Ret<()> {
    let libs = adrlibs.as_list();
    if libs.len() > cap.library {
        return Err(errf!("p2sh libs overflow (>={})", cap.library));
    }
    if !libs.iter().all(|a| a.is_contract()) {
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

/// Old `effective_userfn_lookup_changed`: the effective owner table (self
/// first, then inherit parents in order, first owner wins) must not move a
/// selector. A Vec keeps the walk deterministic (the old HashMap result was
/// order-independent anyway).
fn effective_userfn_lookup_changed(
    vs: &mut VMState,
    root_addr: &ContractAddress,
    old_contract: &ContractSto,
    new_contract: &ContractSto,
) -> Ret<bool> {
    fn collect(
        vs: &mut VMState,
        root_addr: &ContractAddress,
        sto: &ContractSto,
        owners: &mut Vec<(FnSign, ContractAddress)>,
    ) -> Ret<()> {
        for f in sto.userfuncs.as_list() {
            let sign = f.sign.into_array();
            if !owners.iter().any(|(s, _)| s == &sign) {
                owners.push((sign, *root_addr));
            }
        }
        for parent in sto.inherit.as_list() {
            let p = if parent == root_addr {
                sto.clone()
            } else {
                vs.contract(parent)?
                    .ok_or_else(|| errc(codes::NOT_FOUND, "parent missing"))?
            };
            for f in p.userfuncs.as_list() {
                let sign = f.sign.into_array();
                if !owners.iter().any(|(s, _)| s == &sign) {
                    owners.push((sign, *parent));
                }
            }
        }
        Ok(())
    }
    let mut old_table = Vec::new();
    collect(vs, root_addr, old_contract, &mut old_table)?;
    let mut new_table = Vec::new();
    collect(vs, root_addr, new_contract, &mut new_table)?;
    for (sign, old_owner) in &old_table {
        match new_table.iter().find(|(s, _)| s == sign) {
            Some((_, new_owner)) if new_owner == old_owner => {}
            _ => return Ok(true),
        }
    }
    Ok(false)
}

impl HvmVm {
    fn execute_on(&mut self, ctx: &mut dyn Ledger, request: VmRequest) -> Ret<EntryOutcome> {
        let before = ctx.gas().used();
        match request {
            VmRequest::Deploy(req) => self.contract_deploy(ctx, req)?,
            VmRequest::Update(req) => self.contract_update(ctx, req)?,
            VmRequest::Main(req) => self.contract_main_call(ctx, req)?,
            VmRequest::Prove(req) => self.p2sh_script_prove(ctx, req)?,
            VmRequest::Hook { transfer, side } => {
                self.entry(ctx).run_transfer_hook(&transfer, side, None)?;
            }
        }
        Ok(EntryOutcome {
            ret: VmRet::Ack,
            gas_used: ctx.gas().used().saturating_sub(before).max(0) as u64,
        })
    }

    fn drain_callbacks(&mut self, ctx: &mut dyn Ledger) -> Rerr {
        let callbacks = self.runtime.volatile.deferred_registry.drain_lifo();
        for item in callbacks {
            self.entry(ctx).enter(MainnetEntry::Abst {
                contract: item.addr,
                selector: AbstCall::Deferred,
                scope: item.intent_scope,
                param: Value::Nil,
            })?;
        }
        Ok(())
    }
}

impl Vm for HvmVm {
    fn execute(&mut self, host: &mut VmHost<'_>, request: VmRequest) -> Ret<EntryOutcome> {
        self.execute_on(host.ledger_mut(), request)
    }

    fn snapshot(&mut self) -> Ret<VmSnapshot> {
        Ok(VmSnapshot::new(self.runtime.volatile.clone()))
    }

    fn restore(&mut self, snap: VmSnapshot) -> Rerr {
        self.runtime.volatile = snap.downcast::<VolatileKv>()?;
        Ok(())
    }

    fn rollback_cold(&mut self) -> Rerr {
        self.runtime.volatile = VolatileKv::with_cap(&self.config.cap);
        Ok(())
    }

    fn drain_deferred(&mut self, host: &mut VmHost<'_>) -> Rerr {
        self.drain_callbacks(host.ledger_mut())
    }
}

#[allow(unused_imports)]
use hac_add as _hac_add_prefund_helper; // used by the legs tests below

#[cfg(test)]
mod tests {
    use super::*;
    use base::context::TestContext;
    use base::corestate::CoreState;
    use field::{Fixed1, Fixed2, Fixed3, Fixed4, Uint2, Uint4, UNIT_238};
    use vmwire::rt::{ContractAddrListW1, MerkelStuffs, PosiHash, ValueTy};

    fn main_addr() -> Address {
        let mut bytes = [0u8; Address::SIZE];
        bytes[20] = 1;
        Address::from(bytes)
    }

    fn caddr_bytes(n: u8) -> Address {
        let mut raw = [0u8; Address::SIZE];
        raw[0] = Address::VERSION_CONTRACT;
        raw[1] = n;
        Address::from(raw)
    }

    fn func(
        sign: [u8; 4],
        params: Vec<ValueTy>,
        out: Option<ValueTy>,
        body: &[u8],
    ) -> vmwire::rt::ContractUserFunc {
        vmwire::rt::ContractUserFunc {
            sign: Fixed4::from(sign),
            mark: Fixed3::default(),
            fncnf: Fixed1::from([0u8]),
            pmdf: vmwire::rt::FuncArgvTypes::from_types(out, params).unwrap(),
            code_stuff: CodeStuff {
                conf: Uint1::from(0u8),
                data: BytesW2::from(body.to_vec()).unwrap(),
            },
        }
    }

    fn abstfunc(sel: u8, body: &[u8]) -> vmwire::rt::ContractAbstCall {
        vmwire::rt::ContractAbstCall {
            sign: Fixed1::from([sel]),
            mark: Fixed2::default(),
            fncnf: Fixed1::from([0u8]),
            code_stuff: CodeStuff {
                conf: Uint1::from(0u8),
                data: BytesW2::from(body.to_vec()).unwrap(),
            },
        }
    }

    fn priced_ctx() -> TestContext<'static> {
        use base::contract_vm::VmFeePurityParams;
        let mut ctx = TestContext::new();
        ctx.env.tx.main = main_addr();
        ctx.env.height = 100;
        ctx.params.put(VmFeePurityParams {
            initial_floor: 50_000_000_000,
            reductions: Vec::new(),
        }).unwrap();
        ctx.params.put(base::contract_vm::ContractStorageFeeParams::disabled()).unwrap();
        ctx
    }

    fn sync_ctx() -> TestContext<'static> {
        let mut ctx = priced_ctx();
        ctx.env.mode = ExecMode::Sync;
        ctx
    }

    fn factory() -> HvmFactory {
        factory_with_cap(SpaceCap::new(0))
    }

    fn factory_with_cap(cap: SpaceCap) -> HvmFactory {
        HvmFactory::new(
            cap,
            GasExtra::default(),
            vmwire::rt::GasTable::new(0),
            Arc::new(crate::testutil::FakeBridge::new(vec![])),
        )
    }

    fn legs() -> HvmVm {
        factory().create_vm()
    }

    #[test]
    fn contract_query_uses_configured_key_cap_and_rent() {
        use crate::state::ValueSto;

        let cap = SpaceCap { kv_key_size: 2, ..SpaceCap::new(0) };
        let mut gas = GasExtra::default();
        gas.storege_value_base_size = 100;
        let factory = HvmFactory::new(
            cap.clone(),
            gas,
            GasTable::new(0),
            Arc::new(crate::testutil::FakeBridge::new(vec![])),
        );
        let addr = ContractAddress::from_addr(caddr_bytes(7)).unwrap();
        let key = Value::Bytes(b"kv".to_vec());
        let data = Value::U8(7);
        let unit = ValueSto::unit_for(&gas, &data).unwrap();
        let slot = ValueSto::new(100, data.clone(), 2 * unit, 5 * unit).unwrap();
        let encoded_key = VMState::skey(&addr.to_addr(), &key, cap.kv_key_size).unwrap();
        let mut ctx = sync_ctx();
        let mut state = VMState::wrap(ctx.layer());
        state.ctrtkvdb_set(&encoded_key, &slot);
        state.sput(&cap, &addr.to_addr(), key.clone(), data.clone()).unwrap();

        let read = |state: &dyn StateRead, kind, key: &Value| {
            factory.read_contract_state(state, 103, ContractStateQuery { addr: &addr, kind, key })
        };
        let actual = read(ctx.layer(), ContractStateKind::Storage, &key).unwrap();
        assert!(matches!(
            actual,
            ContractStateValue::Storage {
                value: Value::U8(7), active: false, recoverable: true, live_rest: 0, recover_rest: 4,
            }
        ));
        let actual = read(ctx.layer(), ContractStateKind::Status, &key).unwrap();
        assert!(matches!(actual, ContractStateValue::Status(Value::U8(7))));
        let actual = read(ctx.layer(), ContractStateKind::Storage, &Value::Bytes(b"na".to_vec())).unwrap();
        assert!(matches!(
            actual,
            ContractStateValue::Storage {
                value: Value::Nil, active: false, recoverable: false, live_rest: 0, recover_rest: 0,
            }
        ));
        let long_key = Value::Bytes(b"key".to_vec());
        for kind in [ContractStateKind::Storage, ContractStateKind::Status] {
            let result = read(ctx.layer(), kind, &long_key);
            assert!(matches!(result, Err(e) if e.msg.contains("StorageKeyInvalid")));
        }
        let original = VMState::wrap(ctx.layer()).ctrtkvdb(&encoded_key).unwrap().unwrap();
        assert_eq!(original.charge.uint(), 100);
        assert_eq!(original.live_credit.uint() as u64, 2 * unit);
    }

    #[test]
    fn configured_function_cap_applies_to_deploy_execution_and_simulation() {
        let cap = SpaceCap { function_size: 1, ..SpaceCap::new(0) };
        let factory = factory_with_cap(cap);
        let mut vm = factory.create_vm();
        let mut ctx = priced_ctx();
        let body = vec![Bytecode::P0 as u8, Bytecode::RET as u8];
        let call = ContractMainCallLeg { codeconf: 0, codes: body.clone() };
        let mut contract = ContractSto::default();
        contract.userfuncs.push(func([1, 1, 1, 1], vec![], None, &body)).unwrap();

        let err = vm.contract_deploy(
            &mut ctx,
            deploy_req(&main_addr(), 3, contract, Amount::zero(), vec![]),
        ).unwrap_err();
        assert!(err.msg.contains("CodeTooLong"), "{err:?}");
        let err = vm.execute_on(&mut ctx, VmRequest::Main(call.clone())).unwrap_err();
        assert!(err.msg.contains("CodeTooLong"), "{err:?}");
        let result = factory.simulate_main(&mut ctx, call);
        assert!(matches!(result, Err(e) if e.msg.contains("CodeTooLong")));
    }

    #[test]
    fn interleaved_transactions_and_volatile_rollback() {
        let factory = factory();
        let mut first = factory.create_vm();
        let mut second = factory.create_vm();
        let mut first_ctx = sync_ctx();
        let mut second_ctx = sync_ctx();
        let main = |codes: &[u8]| {
            VmRequest::Main(ContractMainCallLeg { codeconf: 0, codes: codes.to_vec() })
        };
        // PBUF "g"; PU8 42; GPUT; END.
        first.execute_on(&mut first_ctx, main(&[0x22, 1, b'g', 0x20, 42, 0x70, 0xef])).unwrap();
        let snapshot = first.snapshot().unwrap();
        let read = || main(&[0x22, 1, b'g', 0x71, 0xee]); // PBUF "g"; GGET; RET
        second.execute_on(&mut second_ctx, read()).unwrap();
        let err = first.execute_on(&mut first_ctx, read()).unwrap_err();
        assert!(err.is_revert() && err.msg.contains("code 42"), "{err:?}");

        first.rollback_cold().unwrap();
        first.execute_on(&mut first_ctx, read()).unwrap();
        first.restore(snapshot).unwrap();
        let err = first.execute_on(&mut first_ctx, read()).unwrap_err();
        assert!(err.is_revert() && err.msg.contains("code 42"), "{err:?}");
        assert!(first_ctx.gas().used() > second_ctx.gas().used());
    }

    #[test]
    fn mainnet_test_external_preserves_packed_arguments_and_falls_back() {
        let mut ctx = sync_ctx();
        let library = ContractAddress::from_addr(caddr_bytes(7)).unwrap();
        ctx.env.tx.addrs = vec![library.to_addr()];
        let selector = [1, 2, 3, 4];
        let mut contract = ContractSto::default();
        contract.userfuncs.push(func(
            selector,
            vec![ValueTy::U8, ValueTy::U8],
            None,
            &[0x20, 11, 0xee], // PU8 11; RET
        )).unwrap();
        VMState::wrap(ctx.layer()).contract_set_sync_edition(&library, &contract);
        // Pack two U8 arguments then CALLUSEPURE library index 0.
        let mut tail = vec![0x20, 1, 0x20, 2, 0x20, 2, 0x6a, 0x17, 0];
        tail.extend_from_slice(&selector);
        let mut non_tail = tail.clone();
        non_tail.push(0xee); // RET
        let main = |codes: Vec<u8>| VmRequest::Main(ContractMainCallLeg { codeconf: 0, codes });

        let factory = factory();
        let before = ctx.gas().used();
        let disabled = factory.create_vm().execute_on(&mut ctx, main(non_tail.clone())).unwrap_err();
        let on_chain_cost = ctx.gas().used() - before;
        assert!(disabled.is_revert() && disabled.msg.contains("code 11"), "{disabled:?}");

        let mut unclaimed = factory.create_vm();
        unclaimed.set_test_externals(crate::TestExternals::none().with_lib(
            254,
            Arc::new(|_, _, _, _| panic!("unclaimed slot must not run")),
        ));
        let before = ctx.gas().used();
        let missed = unclaimed.execute_on(&mut ctx, main(non_tail.clone())).unwrap_err();
        assert_eq!(ctx.gas().used() - before, on_chain_cost);
        assert_eq!(missed, disabled);

        let mut claimed = factory.create_vm();
        claimed.set_test_externals(crate::TestExternals::none().with_ledger_lib(
            0,
            Arc::new(move |host, sign, effect, args, height| {
                assert_eq!(*sign, selector);
                assert_eq!((effect, height), (2, 100));
                let [Value::Tuple(tuple)] = args else { panic!("expected packed argv") };
                assert_eq!(tuple.as_slice(), &[Value::U8(1), Value::U8(2)]);
                let ledger = host.ledger_mut();
                assert_eq!(ledger.exec_from(), ExecFrom::Call);
                ledger.emit_log("test-lib", &[1]);
                Ok(Value::Nil)
            }),
        ));
        let out = claimed.execute_on(&mut ctx, main(non_tail)).unwrap();
        assert!((out.gas_used as i64) < on_chain_cost);
        let tail_out = claimed.execute_on(&mut ctx, main(tail)).unwrap();
        assert!(tail_out.gas_used < out.gas_used, "tail call has no RET charge");
        assert_eq!(ctx.exec_from(), ExecFrom::Top);
        assert_eq!(ctx.logs().len(), 2);
        assert!(ctx.logs().iter().all(|log| log.topic == "test-lib" && log.data == [1]));
    }

    fn deploy_req(
        main: &Address,
        nonce: u32,
        sto: vmwire::rt::ContractSto,
        cost: Amount,
        argv: Vec<u8>,
    ) -> ContractDeployLeg {
        ContractDeployLeg {
            address: vmwire::rt::ContractAddress::calculate(main, &Uint4::from(nonce)).to_addr(),
            protocol_cost: cost,
            nonce: Uint4::from(nonce),
            construct_argv: argv,
            contract: sto,
        }
    }

    /// End-to-end deploy leg (fast-sync face): the Construct hook runs under
    /// the CONTRACT context (its SPUT lands in the contract's storage
    /// namespace), the edition writes, the totals book, and the on-chain
    /// record is readable afterwards.
    #[test]
    fn deploy_leg_runs_construct_and_books_state() {
        let mut ctx = sync_ctx();
        // Construct (selector 0): SPUT "g" = 42, END.
        let construct_body = [0x22u8, 0x01, b'g', 0x20, 0x2a, 0x96, 0xef];
        let mut sto = vmwire::rt::ContractSto::default();
        sto.abstcalls.push(abstfunc(AbstCall::Construct.as_u8(), &construct_body)).unwrap();
        sto.userfuncs.push(func([1, 1, 1, 1], vec![], None, &[0xef])).unwrap();

        let req = deploy_req(&main_addr(), 7, sto.clone(), Amount::zero(), vec![]);
        let caddr = vmwire::rt::ContractAddress::calculate(&main_addr(), &Uint4::from(7));
        legs().contract_deploy(&mut ctx, req).unwrap();

        // The contract record + edition are on chain.
        let vs = VMState::wrap(ctx.layer());
        let stored = vs.contract(&caddr).unwrap().expect("contract stored");
        assert_eq!(stored, sto);
        let cap = SpaceCap::new(0);
        assert_eq!(
            vs.sget(&cap, &caddr.to_addr(), &Value::Bytes(b"g".to_vec())).unwrap(),
            Value::U8(42),
            "the Construct hook wrote under the contract context"
        );
        // Totals: deploy count 1, zero cost books no burn.
        let total = CoreState::wrap(ctx.layer()).get_base_total().unwrap();
        assert_eq!(total.contract_deploy_count.uint(), 1);
        assert_eq!(total.contract_protocol_cost_burn_238.uint(), 0);
        // Zero cost books the count alone (old totals composition): no
        // burn, no charge bytes.
        assert_eq!(total.contract_charge_bytes_total.uint(), 0);
    }

    /// The main-call leg: a returning body passes the zero-return boundary,
    /// a zero body reverts with the old "main call return error code 0"
    /// label (old `check_vm_boundary_retv` face).
    #[test]
    fn main_call_leg_zero_return_faces() {
        let mut ctx = sync_ctx();
        let mut sto = vmwire::rt::ContractSto::default();
        sto.userfuncs.push(func([1, 1, 1, 1], vec![], None, &[0xef])).unwrap();
        let req = deploy_req(&main_addr(), 1, sto, Amount::zero(), vec![]);
        legs().contract_deploy(&mut ctx, req).unwrap();

        // The zero return is the accept face (old run_main_entry policy).
        legs()
            .contract_main_call(
                &mut ctx,
                ContractMainCallLeg { codeconf: 0, codes: vec![0x20, 0x00, 0xee] },
            )
            .unwrap();
        // Non-zero return: rejected with the old label.
        let e = legs()
            .contract_main_call(
                &mut ctx,
                ContractMainCallLeg { codeconf: 0, codes: vec![0x20, 0x01, 0xee] },
            )
            .unwrap_err();
        assert!(e.msg.contains("main call return error code 1"), "got {}", e.msg);
        assert!(e.is_revert(), "expected a revert-class error, got {:?}", e);
    }

    /// IRNode ContractMainCall: `codeconf=1` compiles/verifies at admission
    /// and runs the compiled body; the frame charges the old IR-format fee
    /// computed from the raw IR length (`ceil(len/20)`), on top of the same
    /// opcode/entry gas as the equivalent bytecode body.
    #[test]
    fn main_call_leg_irnode_compiles_and_charges_format_gas() {
        // Raw IR: PU8(0), END -> compiled [PU8 0, POP, END] (block discards
        // the statement value) -> main call returns Nil (accept).
        let raw_ir = vec![0x20u8, 0x00, 0xef];
        let compiled = vec![0x20u8, 0x00, 0x42, 0xef];

        let mut ctx = sync_ctx();
        let before = ctx.gas().used();
        legs()
            .contract_main_call(
                &mut ctx,
                ContractMainCallLeg { codeconf: 1, codes: raw_ir.clone() },
            )
            .unwrap();
        let ir_gas = ctx.gas().used() - before;

        let mut ctx_bc = sync_ctx();
        let before_bc = ctx_bc.gas().used();
        legs()
            .contract_main_call(
                &mut ctx_bc,
                ContractMainCallLeg { codeconf: 0, codes: compiled },
            )
            .unwrap();
        let bc_gas = ctx_bc.gas().used() - before_bc;

        let fee = GasExtra::default().ir_format_bytes(raw_ir.len());
        assert!(fee > 0);
        assert_eq!(
            ir_gas - bc_gas,
            fee,
            "IR entry must charge exactly the raw-IR format fee"
        );

        // Malformed IR rejects at convert_and_check with the old code.
        let mut bad_ctx = sync_ctx();
        let e = legs()
            .contract_main_call(
                &mut bad_ctx,
                ContractMainCallLeg { codeconf: 1, codes: vec![0x01] },
            )
            .unwrap_err();
        assert!(
            e.msg.contains("InstInvalid") && e.msg.contains("bytecode 0x01 is invalid"),
            "got {}",
            e.msg
        );
    }

    /// Deploy/static-analysis path with IRNode function bodies: the static
    /// call-target scan compiles IR bodies through the old compiler, a
    /// Construct hook stored as IRNode executes, and a loaded IR user
    /// function executes through the frame's lazy compiled-bytecode path
    /// (IR-format gas charged at frame entry).
    #[test]
    fn deploy_leg_with_irnode_bodies_compiles_and_runs() {
        let mut ctx = sync_ctx();
        let mut sto = vmwire::rt::ContractSto::default();
        let mut construct = abstfunc(AbstCall::Construct.as_u8(), &[0xef]);
        construct.code_stuff.conf = Uint1::from(1u8);
        sto.abstcalls.push(construct).unwrap();
        // User function raw IR: RET(PU8 42) (prefix-tree order) ->
        // compiled [PU8 42, RET], returns U8(42).
        let mut uf = func([0x21, 0x22, 0x23, 0x24], vec![], None, &[0xee, 0x20, 0x2a]);
        uf.code_stuff.conf = Uint1::from(1u8);
        sto.userfuncs.push(uf).unwrap();

        let req = deploy_req(&main_addr(), 3, sto, Amount::zero(), vec![]);
        let caddr = vmwire::rt::ContractAddress::calculate(&main_addr(), &Uint4::from(3));
        legs().contract_deploy(&mut ctx, req).unwrap();

        let bridge = crate::testutil::FakeBridge::new(vec![]);
        let mut entry = VmEntry::abst_entry(
            &mut ctx,
            &bridge,
            SpaceCap::new(0),
            GasExtra::default(),
            vmwire::rt::GasTable::new(0),
            100,
        );
        let rv = entry
            .contract_user_call(caddr, [0x21, 0x22, 0x23, 0x24], None)
            .unwrap();
        assert_eq!(rv, Value::U8(42), "IRNode user function executes");
    }

    /// The update leg: an additive edit runs the CURRENT contract's Append
    /// hook, then saves with revision+1 (old Change/Append selection).
    #[test]
    fn update_leg_runs_append_hook_and_saves() {
        let mut ctx = sync_ctx();
        let mut cap = SpaceCap::new(0);
        cap.loaded_contract = 1;
        let mut vm = factory_with_cap(cap).create_vm();
        // Deploy one user function and an Append hook that returns Nil.
        let mut sto = vmwire::rt::ContractSto::default();
        sto.userfuncs.push(func([1, 1, 1, 1], vec![], None, &[0xef])).unwrap();
        let append_body = [0xefu8]; // END: the Nil return is the accept face
        sto.abstcalls.push(abstfunc(AbstCall::Append.as_u8(), &append_body)).unwrap();
        let addr = caddr_bytes(9);
        let req = ContractDeployLeg {
            address: addr,
            protocol_cost: Amount::zero(),
            nonce: Uint4::from(0),
            construct_argv: vec![],
            contract: sto.clone(),
        };
        vm.contract_deploy(&mut ctx, req).unwrap();

        // Additive edit: a NEW-sign userfunc (no lookup change -> Append).
        let mut edit = vmwire::rt::ContractEdit {
            new_revision: Uint2::from(1u16),
            inherit_add: ContractAddrListW1::from(vec![]).unwrap(),
            inherit_replace_at: vmwire::rt::ContractAddrReplaceAtList::from(vec![]).unwrap(),
            library_add: ContractAddrListW1::from(vec![]).unwrap(),
            library_replace_at: vmwire::rt::ContractAddrReplaceAtList::from(vec![]).unwrap(),
            abstcalls: vmwire::rt::ContractAbstCallList::from(vec![]).unwrap(),
            userfuncs: vmwire::rt::ContractUserFuncList::from(vec![func(
                [0xAB, 0xAB, 0xAB, 0xAB],
                vec![],
                None,
                &[0xef],
            )])
            .unwrap(),
            calcfuncs: vmwire::rt::ContractCalcFuncList::from(vec![]).unwrap(),
        };
        edit.userfuncs
            .as_mut()
            .push(func([0xCD, 0xCD, 0xCD, 0xCD], vec![], None, &[0xef]));
        let edit_bytes = edit.size();
        ctx.env.mode = ExecMode::Replay;
        ctx.params.put(ContractStorageFreeBytes {
            deploy: u64::MAX,
            update: edit_bytes as u64 - 1,
        }).unwrap();
        let error = vm.contract_update(
            &mut ctx,
            ContractUpdateLeg {
                protocol_cost: Amount::zero(),
                address: addr,
                edit: edit.clone(),
            },
        ).unwrap_err();
        assert!(error.msg.contains("bytes=1, periods=10000"), "{}", error.msg);
        ctx.params.put_replace(ContractStorageFreeBytes {
            deploy: 0,
            update: edit_bytes as u64,
        });
        vm
            .contract_update(
                &mut ctx,
                ContractUpdateLeg {
                    protocol_cost: Amount::zero(),
                    address: addr,
                    edit,
                },
            )
            .unwrap();

        let total = CoreState::wrap(ctx.layer()).get_base_total().unwrap();
        assert_eq!(total.contract_charge_bytes_total.uint(), edit_bytes as u128);
        let caddr = vmwire::rt::ContractAddress::from_addr(addr).unwrap();
        let vs = VMState::wrap(ctx.layer());
        let updated = vs.contract(&caddr).unwrap().expect("still stored");
        assert_eq!(updated.metas.revision.uint(), 1);
        assert_eq!(updated.userfuncs.len(), 3, "the additive edit saved");
        let total = CoreState::wrap(ctx.layer()).get_base_total().unwrap();
        assert_eq!(total.contract_update_count.uint(), 1);

        // Append warmed the previous edition. Saving the update frees that
        // cache slot so a different contract can load in the same transaction.
        let other = ContractAddress::from_addr(caddr_bytes(10)).unwrap();
        let mut receiver = ContractSto::default();
        receiver.abstcalls.push(abstfunc(AbstCall::PayableHAC.as_u8(), &[0xef])).unwrap();
        VMState::wrap(ctx.layer()).contract_set_sync_edition(&other, &receiver);
        vm.execute_on(&mut ctx, VmRequest::Hook {
            transfer: base::action::ResolvedTransfer {
                from: main_addr(),
                to: other.to_addr(),
                asset: base::action::TransferAsset::Hac(Amount::zhu(1)),
                action_kind: 1,
            },
            side: base::port::HookSide::Receive,
        }).unwrap();
    }

    /// The static store analysis (runs in fast-sync too, exactly like old):
    /// a CALLSELF to a missing target rejects the deploy.
    #[test]
    fn deploy_leg_static_call_target_rejected() {
        let mut ctx = sync_ctx();
        let mut sto = vmwire::rt::ContractSto::default();
        let missing = [0xDE, 0xAD, 0xBE, 0xEF];
        let body = [0x19u8, missing[0], missing[1], missing[2], missing[3], 0xee];
        sto.userfuncs.push(func([1, 1, 1, 1], vec![], None, &body)).unwrap();
        let req = deploy_req(&main_addr(), 2, sto, Amount::zero(), vec![]);
        let e = legs().contract_deploy(&mut ctx, req).unwrap_err();
        assert!(
            e.msg.contains("call target function 0xdeadbeef not found"),
            "got {}",
            e.msg
        );
        // Nothing was stored.
        let caddr = vmwire::rt::ContractAddress::calculate(&main_addr(), &Uint4::from(2));
        let vs = VMState::wrap(ctx.layer());
        assert!(vs.contract(&caddr).unwrap().is_none());
    }

    /// The strict (replay-mode) fee boundary: an under-funded minimum
    /// rejects with the old message, the exact minimum deploys and books
    /// the burn.
    #[test]
    fn deploy_leg_strict_fee_boundary() {
        let mut ctx = priced_ctx();
        ctx.tx_fee_purity = 200_000_000_000;
        let mut sto = vmwire::rt::ContractSto::default();
        sto.userfuncs.push(func([1, 1, 1, 1], vec![], None, &[0xef])).unwrap();
        let charge_bytes = sto.size() + CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES;
        let min = contract_protocol_cost_min(ctx.tx_fee_purity, charge_bytes, 10_000).unwrap();
        let below = Amount::coin_u128(
            min.to_238_u128().unwrap().saturating_sub(1),
            UNIT_238,
        );
        // Below the legacy minimum rejects; nothing stored.
        let req = deploy_req(&main_addr(), 3, sto.clone(), below, vec![]);
        let e = legs().contract_deploy(&mut ctx, req).unwrap_err();
        assert!(
            e.msg.contains("protocol fee must be at least"),
            "got {}",
            e.msg
        );
        let caddr = vmwire::rt::ContractAddress::calculate(&main_addr(), &Uint4::from(3));
        {
            let vs = VMState::wrap(ctx.layer());
            assert!(vs.contract(&caddr).unwrap().is_none());
        }

        // Prefund and pay exactly the minimum: deploys and books the burn.
        hac_add(
            ctx.layer(),
            &main_addr(),
            &Amount::coin_u128(1_000_000_000_000_000, UNIT_238),
        )
        .unwrap();
        let req = deploy_req(&main_addr(), 3, sto.clone(), min.clone(), vec![]);
        legs().contract_deploy(&mut ctx, req).unwrap();
        let total = CoreState::wrap(ctx.layer()).get_base_total().unwrap();
        assert_eq!(total.contract_protocol_cost_burn_238.uint(), min.to_238_u128().unwrap());
        let vs = VMState::wrap(ctx.layer());
        assert!(vs.contract(&caddr).unwrap().is_some());
    }

    #[test]
    fn deploy_allowance_applies_before_pricing() {
        let mut ctx = priced_ctx();
        let mut sto = vmwire::rt::ContractSto::default();
        sto.userfuncs.push(func([1, 1, 1, 1], vec![], None, &[0xef])).unwrap();
        let raw_bytes = sto.size() + CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES;
        ctx.params.put(ContractStorageFreeBytes {
            deploy: raw_bytes as u64 - 1,
            update: 0,
        }).unwrap();
        let req = deploy_req(&main_addr(), 4, sto.clone(), Amount::zero(), vec![]);
        let error = legs().contract_deploy(&mut ctx, req).unwrap_err();
        assert!(error.msg.contains("bytes=1, periods=10000"), "{}", error.msg);

        ctx.params.put_replace(ContractStorageFreeBytes {
            deploy: raw_bytes as u64 + 1,
            update: 0,
        });
        let req = deploy_req(&main_addr(), 4, sto, Amount::zero(), vec![]);
        legs().contract_deploy(&mut ctx, req).unwrap();
        let total = CoreState::wrap(ctx.layer()).get_base_total().unwrap();
        assert_eq!(total.contract_deploy_count.uint(), 1);
        assert_eq!(total.contract_protocol_cost_burn_238.uint(), 0);
    }

    #[test]
    fn deploy_allowance_limits_discount_quota_usage() {
        use base::contract_vm::{
            ContractStorageFeeParams, BLOCK_BUDGET_START_KEY, BLOCK_BUDGET_USED_KEY,
        };
        use field::Uint12;

        for mode in [ExecMode::Replay, ExecMode::Sync] {
            let mut ctx = priced_ctx();
            ctx.env.mode = mode;
            let cfg = ContractStorageFeeParams {
                target_capacity_blocks: 1000,
                curve_steps: 1000,
                period_floor: 10,
                max_block_discount_bytes: 1,
                supplement_schedule: vec![(0, 10)],
                ..ContractStorageFeeParams::disabled()
            };
            ctx.params.put_replace(cfg.clone());
            ctx.layer().set(BLOCK_BUDGET_START_KEY, Uint12::from(10_000u128).encode());
            ctx.layer().set(BLOCK_BUDGET_USED_KEY, Uint12::default().encode());

            let mut sto = vmwire::rt::ContractSto::default();
            sto.userfuncs.push(func([1, 1, 1, 1], vec![], None, &[0xef])).unwrap();
            let raw_bytes = sto.size() + CONTRACT_DEPLOY_CHARGE_OVERHEAD_BYTES;
            ctx.params.put(ContractStorageFreeBytes {
                deploy: raw_bytes as u64 - 1,
                update: 0,
            }).unwrap();
            let price = contract_protocol_cost_min(50_000_000_000, 1, 10).unwrap();
            hac_add(ctx.layer(), &main_addr(), &price).unwrap();
            let req = deploy_req(&main_addr(), 4, sto.clone(), price, vec![]);
            legs().contract_deploy(&mut ctx, req).unwrap();

            ctx.params.put_replace(ContractStorageFreeBytes { deploy: u64::MAX, update: 0 });
            let req = deploy_req(&main_addr(), 5, sto, Amount::zero(), vec![]);
            legs().contract_deploy(&mut ctx, req).unwrap();

            let fee = cfg.to_env(ctx.env.height);
            let snapshot = read_block_contract_storage_snapshot(
                ctx.layer(), &fee, fee.discount.as_ref().unwrap(), 10,
            ).unwrap().unwrap();
            assert_eq!(snapshot.used_discount, 1);
            let total = CoreState::wrap(ctx.layer()).get_base_total().unwrap();
            assert_eq!(total.contract_charge_bytes_total.uint(), raw_bytes as u128);
            assert_eq!(total.contract_deploy_count.uint(), 2);
        }
    }

    /// The P2SH prove leg: the scriptmh address derives from the wire proof,
    /// every unlock input re-validates, and the tx-scoped record stores the
    /// E-T5b envelope (`[codeconf][u16be argvkey_len][argvkey][stuff]`).
    #[test]
    fn p2sh_prove_leg_registers_unlock_record() {
        let mut ctx = sync_ctx();
        let libs = ContractAddrListW1::from(vec![
            vmwire::rt::ContractAddress::from_addr(caddr_bytes(4)).unwrap(),
        ])
        .unwrap();
        let merkels = MerkelStuffs::from(vec![
            PosiHash {
                posi: Uint1::from(1u8),
                hash: field::Hash::from(sys::calculate_hash(b"sib")),
            },
        ])
        .unwrap();
        // The HAC authorize ABI still supplies five parameters. LENGTH;
        // PU8 5; NEQ; RET accepts exactly that tuple length.
        let lockbox = vec![0x60, 0x20, 5, 0xa3, 0xee];
        let argvkey = b"sig".to_vec();
        let req = P2shProveLeg {
            argvkey: argvkey.clone(),
            adrlibs: libs.clone(),
            codeconf: 0,
            lockbox: lockbox.clone(),
            merkels: merkels.clone(),
        };
        let mut vm = legs();
        vm.execute_on(&mut ctx, VmRequest::Prove(req)).unwrap();

        let codeconf = CodeConf::parse(0).unwrap();
        let calc = vmwire::rt::calc_scriptmh_from_lockbox(&libs, codeconf, &lockbox, &merkels)
            .unwrap();
        let unlock = ctx
            .p2sh_unlock(&calc.address)
            .unwrap()
            .expect("unlock registered");
        assert_eq!(unlock.codeconf, 0);
        assert_eq!(unlock.witness, argvkey);
        let stuff = unlock.stuff.as_slice();
        let mut expect_stuff = calc.address.as_bytes().to_vec();
        expect_stuff.extend(libs.encode());
        expect_stuff.extend_from_slice(&lockbox);
        assert_eq!(stuff, expect_stuff.as_slice());
        assert_eq!(ctx.p2sh_count(), 1);

        ctx.set_exec_from(ExecFrom::Ast);
        let out = vm.execute_on(&mut ctx, VmRequest::Hook {
            transfer: base::action::ResolvedTransfer {
                from: calc.address,
                to: main_addr(),
                asset: base::action::TransferAsset::Hac(Amount::zhu(1)),
                action_kind: 1,
            },
            side: base::port::HookSide::Authorize,
        }).unwrap();
        assert!(out.gas_used > vm.config.gst.p2sh_call_base as u64);
        assert_eq!(ctx.exec_from(), ExecFrom::Ast);

        // A non-TOP origin rejects (old ExecFrom guard).
        ctx.set_exec_from(ExecFrom::Call);
        let e = legs()
            .p2sh_script_prove(
                &mut ctx,
                P2shProveLeg {
                    argvkey: argvkey.clone(),
                    adrlibs: libs.clone(),
                    codeconf: 0,
                    lockbox: lockbox.clone(),
                    merkels: merkels.clone(),
                },
            )
            .unwrap_err();
        assert!(e.msg.contains("TOP context"), "got {}", e.msg);
    }

    /// Deferred callback lifecycle through the per-tx port: a PermitHAC hook
    /// creates an intent and registers `defer(handle)`; the callback survives
    /// in the shared transaction volatile state and the deferred phase runs
    /// the contract's `AbstCall::Deferred` hook with the saved intent scope
    /// (`intent_bound` reports true and is stored).
    #[test]
    fn deferred_permit_hook_runs_after_phase_with_intent_scope() {
        let mut ctx = sync_ctx();
        let mut sto = vmwire::rt::ContractSto::default();
        // PermitHAC: PBUF "k" -> NTCTL intent_new -> NTCTL defer -> RET.
        let permit_body = [
            0x22u8, 0x01, b'k', // PBUF "k"
            0x09, 0x15, // NTCTL intent_new
            0x09, 0x01, // NTCTL defer
            0xee, // RET
        ];
        sto.abstcalls
            .push(abstfunc(AbstCall::PermitHAC.as_u8(), &permit_body))
            .unwrap();
        // Deferred: PBUF "b" -> PNIL -> NTCTL intent_bound -> SPUT -> PNIL -> RET.
        let deferred_body = [
            0x22u8, 0x01, b'b', // PBUF "b"
            0x28, // PNIL
            0x09, 0x1a, // NTCTL intent_bound (idx 26)
            0x96, // SPUT
            0x28, // PNIL
            0xee, // RET
        ];
        sto.abstcalls
            .push(abstfunc(AbstCall::Deferred.as_u8(), &deferred_body))
            .unwrap();
        let req = deploy_req(&main_addr(), 9, sto, Amount::zero(), vec![]);
        let caddr =
            vmwire::rt::ContractAddress::calculate(&main_addr(), &Uint4::from(9));
        let mut legs = legs();

        legs.contract_deploy(&mut ctx, req).unwrap();

        use base::action::{ResolvedTransfer, TransferAsset};
        use base::port::HookSide;
        legs.execute_on(&mut ctx, VmRequest::Hook {
            transfer: ResolvedTransfer {
                from: caddr.to_addr(),
                to: main_addr(),
                asset: TransferAsset::Hac(Amount::zhu(1)),
                action_kind: 1,
            },
            side: HookSide::Authorize,
        }).unwrap();

        let cap = SpaceCap::new(0);
        {
            let vs = VMState::wrap(ctx.layer());
            assert_eq!(
                vs.sget(&cap, &caddr.to_addr(), &Value::Bytes(b"b".to_vec())).unwrap(),
                Value::Nil,
                "deferred hook does not run during the action/hook phase"
            );
        }

        legs.drain_callbacks(&mut ctx).unwrap();
        let vs = VMState::wrap(ctx.layer());
        assert_eq!(
            vs.sget(&cap, &caddr.to_addr(), &Value::Bytes(b"b".to_vec())).unwrap(),
            Value::Bool(true),
            "deferred hook ran under the saved intent scope"
        );
    }
}
